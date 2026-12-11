//! Locates the git metadata of a writable root, which stays read-only for
//! sandboxed processes.
//!
//! The user's own git runs code that `.git` configures: `core.fsmonitor`,
//! hooks, and a `commondir` file that redirects git to another config. A
//! sandboxed process that could write `.git` could therefore run code as the
//! user. Protecting only `config` and `hooks` is not enough: git must create
//! `index.lock` in the top level of `.git`, and on NTFS the same right lets
//! the sandbox create `commondir`, so the whole directory is protected.
//!
//! Repositories nested in the root, such as one the user cloned into the
//! workspace or a submodule, are as dangerous: the user's git trusts their
//! `.git` because the user owns it. They are found by a bounded walk of the
//! root (see [`nested_git_metadata`]).

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::policy::{is_same_or_child, normalize_windows_path};
use crate::windows_backend::is_deny_write_placeholder;

/// A git metadata object to protect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitMetadata {
    /// A git directory: protected together with everything below it.
    Directory(PathBuf),
    /// A `.git` file pointing at a git directory: protected itself.
    File(PathBuf),
}

impl GitMetadata {
    pub fn path(&self) -> &Path {
        match self {
            Self::Directory(path) | Self::File(path) => path,
        }
    }
}

/// How far the search for nested repositories goes. It runs whenever a
/// session starts in the workspace, so it must stay cheap on a large one; a
/// repository it does not reach is left as writable as before this search
/// existed, and the guard it once wrote stays.
#[derive(Debug, Clone, Copy)]
struct WalkLimits {
    /// Folder levels below the root that are listed. Cloned and vendored
    /// repositories and submodules sit a few levels down.
    max_depth: usize,
    /// Directory entries read in total.
    max_entries: usize,
    /// Time spent walking, for a slow or cold disk.
    budget: Duration,
}

/// The largest `.git` file read as a gitdir pointer: room for any path.
const MAX_GITDIR_POINTER_BYTES: u64 = 64 * 1024;

const WALK_LIMITS: WalkLimits = WalkLimits {
    max_depth: 8,
    max_entries: 50_000,
    budget: Duration::from_millis(200),
};

/// Folders the walk does not enter, compared without regard to case: package
/// stores, virtual environments, build output and caches. They hold most of
/// the entries of a typical workspace and are written by tools rather than
/// cloned into by the user, so skipping them keeps the walk inside its
/// budget for the folders that matter. The cost is that a repository inside
/// one, such as a VCS dependency pip checks out into `.venv\src`, keeps a
/// writable `.git`.
const SKIPPED_FOLDERS: &[&str] = &[
    "node_modules",
    "bower_components",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".gradle",
    ".next",
    ".turbo",
    ".cache",
];

/// Returns the git metadata of `root` to protect: `root\.git` when it is a
/// directory or a file, and for a `.git` file the git directory it points to
/// when that directory is also inside `root`. A git directory outside `root`
/// is not writable by the sandbox anyway. Fails on a reparse point, whose
/// target the guard would otherwise change.
///
/// Then the same for every repository nested in `root` that
/// [`nested_git_metadata`] finds, including submodules: their `.git` file is
/// protected itself, as a sandbox that rewrote it could point the user's git
/// at a folder it filled with a config of its own. A git directory already
/// below a returned one is left out, as its guard is inherited; that is
/// where a submodule's own git directory, in the root's `.git\modules`, is.
///
/// Every guard written may be listed: uninstall removes them with this.
pub fn git_metadata(root: &Path) -> Result<Vec<GitMetadata>, String> {
    collect(root, None)
}

/// [`git_metadata`] without the nested repositories whose `.git` the sandbox
/// account `account_sid` owns, which is what the guard should protect.
///
/// The user's git refuses a repository another account owns, so a sandboxed
/// command cannot use one it made to run code as the user; guarding it
/// would only leave the sandbox unable to update or delete a clone it made
/// itself. The root's `.git` is guarded whoever owns it, as before.
pub fn git_metadata_to_guard(root: &Path, account_sid: &str) -> Result<Vec<GitMetadata>, String> {
    collect(root, Some(account_sid))
}

fn collect(root: &Path, skip_owner: Option<&str>) -> Result<Vec<GitMetadata>, String> {
    let mut found = root_git_metadata(root)?;
    found.extend(nested_git_metadata(root, WALK_LIMITS, skip_owner));
    Ok(without_covered(found))
}

fn root_git_metadata(root: &Path) -> Result<Vec<GitMetadata>, String> {
    let dot_git = root.join(".git");
    let metadata = match fs::symlink_metadata(&dot_git) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("cannot inspect {}: {error}", dot_git.display())),
    };
    repository_metadata(&dot_git, &metadata, root)
}

/// The metadata to protect for `dot_git`, a `.git` entry whose metadata,
/// not following links, is `metadata`, in a repository inside `root`.
fn repository_metadata(
    dot_git: &Path,
    metadata: &fs::Metadata,
    root: &Path,
) -> Result<Vec<GitMetadata>, String> {
    if is_reparse_point(metadata) {
        return Err(format!(
            "{} is a reparse point; refusing to protect its target",
            dot_git.display()
        ));
    }
    if metadata.is_dir() {
        return Ok(vec![GitMetadata::Directory(dot_git.to_owned())]);
    }
    // A gitdir pointer is one line. A sandboxed command can create a `.git`
    // file anywhere in the workspace, and must not make every session start
    // read a huge one.
    if metadata.len() > MAX_GITDIR_POINTER_BYTES {
        return Err(format!(
            "{} is too large to be a gitdir pointer",
            dot_git.display()
        ));
    }
    let mut paths = vec![GitMetadata::File(dot_git.to_owned())];
    // A verified deny-write placeholder needs the file guard but has no gitdir target.
    if metadata.len() == 0 && is_deny_write_placeholder(dot_git) {
        return Ok(paths);
    }
    if let Some(git_dir) = resolve_gitdir_file(dot_git)? {
        let inside = normalize_windows_path(&git_dir.to_string_lossy())
            .and_then(|dir| {
                normalize_windows_path(&root.to_string_lossy())
                    .map(|root| is_same_or_child(&dir, &root))
            })
            .unwrap_or(false);
        let target = fs::symlink_metadata(&git_dir)
            .map_err(|error| format!("cannot inspect {}: {error}", git_dir.display()))?;
        if inside && target.is_dir() {
            if is_reparse_point(&target) {
                return Err(format!(
                    "{} is a reparse point; refusing to protect its target",
                    git_dir.display()
                ));
            }
            paths.push(GitMetadata::Directory(git_dir));
        }
    }
    Ok(paths)
}

/// The git metadata of the repositories nested in `root`, found by a
/// breadth-first walk within `limits`, so shallow repositories are found
/// first when a large workspace exhausts them.
///
/// The walk never follows a reparse point and never enters a `.git`
/// directory or one of [`SKIPPED_FOLDERS`]. Unlike the root's, a nested
/// `.git` that cannot be protected (a reparse point, an unreadable or
/// malformed file, a name the guard cannot address) is skipped instead of
/// failing: a sandboxed command can create one anywhere in the workspace, and
/// it must not be able to stop every later session from starting. What the
/// sandbox creates is owned by its account, and the user's git refuses such a
/// repository anyway; a link the user made stays writable, where the root's
/// refuses the session.
fn nested_git_metadata(
    root: &Path,
    limits: WalkLimits,
    skip_owner: Option<&str>,
) -> Vec<GitMetadata> {
    let started = Instant::now();
    let mut entries = 0usize;
    let mut found = Vec::new();
    let mut queue = VecDeque::from([(root.to_path_buf(), 0usize)]);
    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(listing) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in listing {
            entries += 1;
            if entries > limits.max_entries || started.elapsed() > limits.budget {
                return found;
            }
            let Ok(entry) = entry else {
                continue;
            };
            // On Windows this comes from the directory listing itself and
            // does not follow links.
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let name = entry.file_name();
            let dot_git = name.eq_ignore_ascii_case(".git");
            let enter = !dot_git
                && metadata.is_dir()
                && !is_reparse_point(&metadata)
                && depth < limits.max_depth
                && !SKIPPED_FOLDERS
                    .iter()
                    .any(|skipped| name.eq_ignore_ascii_case(skipped));
            // Only now, for the few entries that matter, build the path.
            if !(dot_git || enter) {
                continue;
            }
            let path = entry.path();
            if !addressable(&path) {
                continue;
            }
            if enter {
                queue.push_back((path, depth + 1));
            } else if depth > 0 && !skip_owner.is_some_and(|sid| owned_by(&path, sid)) {
                // The root's own `.git` is the strict case above. A git
                // directory a nested `.git` file names is checked like it.
                found.extend(
                    repository_metadata(&path, &metadata, root)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|metadata| addressable(metadata.path())),
                );
            }
        }
    }
    found
}

/// Whether `sid` owns `path`. An owner that cannot be read counts as
/// another, so the entry stays guarded.
fn owned_by(path: &Path, sid: &str) -> bool {
    owner_sid(path).is_some_and(|owner| owner.eq_ignore_ascii_case(sid))
}

/// The SID string of the owner of `path`.
fn owner_sid(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;

    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    let mut found = None;
    if status == 0 && !owner.is_null() {
        let mut text = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(owner, &mut text) } != 0 && !text.is_null() {
            let mut length = 0;
            while unsafe { *text.add(length) } != 0 {
                length += 1;
            }
            found = Some(String::from_utf16_lossy(unsafe {
                std::slice::from_raw_parts(text, length)
            }));
            unsafe {
                LocalFree(text.cast());
            }
        }
    }
    if !descriptor.is_null() {
        unsafe {
            LocalFree(descriptor);
        }
    }
    found
}

/// Whether the guard can name `path`: valid Unicode that normalizes, so not a
/// component Windows APIs would trim or misread, such as a trailing dot.
fn addressable(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|text| normalize_windows_path(text).is_ok())
}

/// `found` without repeats and without entries below a returned directory,
/// whose guard they inherit. Order is kept, the root's entries first.
fn without_covered(found: Vec<GitMetadata>) -> Vec<GitMetadata> {
    let normalized =
        |metadata: &GitMetadata| normalize_windows_path(&metadata.path().to_string_lossy()).ok();
    let directories = found
        .iter()
        .filter(|metadata| matches!(metadata, GitMetadata::Directory(_)))
        .filter_map(normalized)
        .collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    found
        .into_iter()
        .filter(|metadata| {
            let Some(path) = normalized(metadata) else {
                return true;
            };
            let covered = directories
                .iter()
                .any(|directory| *directory != path && is_same_or_child(&path, directory));
            !covered && seen.insert(path)
        })
        .collect()
}

/// Reads `gitdir: <path>` from a `.git` file. The path is relative to the
/// file's directory unless absolute. Returns `None` when the target is
/// missing, as git itself then fails.
fn resolve_gitdir_file(dot_git: &Path) -> Result<Option<PathBuf>, String> {
    let contents = fs::read_to_string(dot_git)
        .map_err(|error| format!("cannot read {}: {error}", dot_git.display()))?;
    let Some(target) = contents.trim().strip_prefix("gitdir:").map(str::trim) else {
        return Err(format!("{} is not a gitdir pointer", dot_git.display()));
    };
    if target.is_empty() {
        return Err(format!("{} has an empty gitdir", dot_git.display()));
    }
    let base = dot_git.parent().unwrap_or(Path::new("."));
    let resolved = base.join(target);
    Ok(resolved.exists().then_some(resolved))
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    // FILE_ATTRIBUTE_REPARSE_POINT
    metadata.file_type().is_symlink() || metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("git-metadata-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_git_directory_is_protected_whole() {
        let root = TempDir::new();
        fs::create_dir(root.0.join(".git")).unwrap();
        assert_eq!(
            git_metadata(&root.0).unwrap(),
            [GitMetadata::Directory(root.0.join(".git"))]
        );
    }

    #[test]
    fn a_gitdir_file_protects_its_target_inside_the_root() {
        let root = TempDir::new();
        fs::create_dir_all(root.0.join("meta").join("worktree")).unwrap();
        fs::write(root.0.join(".git"), "gitdir: meta/worktree\n").unwrap();
        assert_eq!(
            git_metadata(&root.0).unwrap(),
            [
                GitMetadata::File(root.0.join(".git")),
                GitMetadata::Directory(root.0.join("meta/worktree")),
            ]
        );
    }

    #[test]
    fn a_gitdir_outside_the_root_is_left_alone() {
        let outer = TempDir::new();
        let root = outer.0.join("worktree");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(outer.0.join("repo.git")).unwrap();
        fs::write(
            root.join(".git"),
            format!("gitdir: {}\n", outer.0.join("repo.git").display()),
        )
        .unwrap();
        assert_eq!(
            git_metadata(&root).unwrap(),
            [GitMetadata::File(root.join(".git"))]
        );
    }

    #[test]
    fn a_malformed_git_file_fails() {
        let root = TempDir::new();
        fs::write(root.0.join(".git"), "not a pointer").unwrap();
        assert!(git_metadata(&root.0).is_err());
        fs::write(
            root.0.join(".git"),
            vec![b' '; MAX_GITDIR_POINTER_BYTES as usize + 1],
        )
        .unwrap();
        assert!(git_metadata(&root.0).is_err());
    }

    fn sorted(mut found: Vec<GitMetadata>) -> Vec<GitMetadata> {
        found.sort_by_key(|metadata| metadata.path().to_path_buf());
        found
    }

    #[test]
    fn nested_repositories_and_submodule_pointers_are_protected() {
        let root = TempDir::new();
        let path = |relative: &str| root.0.join(relative);
        fs::create_dir_all(path(r".git\modules\sub")).unwrap();
        fs::create_dir_all(path("sub")).unwrap();
        fs::write(path(r"sub\.git"), "gitdir: ../.git/modules/sub\n").unwrap();
        fs::create_dir_all(path(r"vendor\lib\.git")).unwrap();
        // A repository nested in a nested one, as a clone inside a clone.
        fs::create_dir_all(path(r"vendor\lib\deps\inner\.git")).unwrap();
        assert_eq!(
            sorted(git_metadata(&root.0).unwrap()),
            sorted(vec![
                GitMetadata::Directory(path(".git")),
                // Its git directory is in the root's `.git`, guarded already.
                GitMetadata::File(path(r"sub\.git")),
                GitMetadata::Directory(path(r"vendor\lib\.git")),
                GitMetadata::Directory(path(r"vendor\lib\deps\inner\.git")),
            ])
        );
        // Without a repository at the root, nested ones are still found.
        fs::remove_dir_all(path(".git")).unwrap();
        assert_eq!(
            sorted(git_metadata(&root.0).unwrap()),
            sorted(vec![
                GitMetadata::File(path(r"sub\.git")),
                GitMetadata::Directory(path(r"vendor\lib\.git")),
                GitMetadata::Directory(path(r"vendor\lib\deps\inner\.git")),
            ])
        );
    }

    #[test]
    fn the_walk_skips_heavy_and_deep_folders_and_bad_pointers() {
        let root = TempDir::new();
        let path = |relative: &str| root.0.join(relative);
        fs::create_dir_all(path(r"node_modules\pkg\.git")).unwrap();
        fs::create_dir_all(path(r"Target\debug\build\x\.git")).unwrap();
        let deepest = r"a\b\c\d\e\f\g\h";
        fs::create_dir_all(path(&format!(r"{deepest}\.git"))).unwrap();
        fs::create_dir_all(path(&format!(r"{deepest}\i\.git"))).unwrap();
        // A sandboxed command could write this; it must not stop sessions.
        fs::create_dir_all(path("planted")).unwrap();
        fs::write(path(r"planted\.git"), "not a pointer").unwrap();
        assert_eq!(
            git_metadata(&root.0).unwrap(),
            [GitMetadata::Directory(path(&format!(r"{deepest}\.git")))]
        );
    }

    #[test]
    fn nested_repositories_the_sandbox_owns_are_not_guarded() {
        let root = TempDir::new();
        fs::create_dir_all(root.0.join(".git")).unwrap();
        let nested = root.0.join(r"clone\.git");
        fs::create_dir_all(&nested).unwrap();
        let owner = owner_sid(&nested).expect("the test user owns what it made");
        // The test user stands in for the sandbox account that cloned it.
        assert_eq!(
            git_metadata_to_guard(&root.0, &owner).unwrap(),
            [GitMetadata::Directory(root.0.join(".git"))]
        );
        assert_eq!(
            sorted(git_metadata_to_guard(&root.0, "S-1-5-18").unwrap()),
            sorted(vec![
                GitMetadata::Directory(root.0.join(".git")),
                GitMetadata::Directory(nested),
            ])
        );
    }

    #[test]
    fn the_walk_stops_at_its_budget_without_failing() {
        let root = TempDir::new();
        fs::create_dir_all(root.0.join(r"vendor\lib\.git")).unwrap();
        let exhausted = WalkLimits {
            max_entries: 1,
            ..WALK_LIMITS
        };
        assert!(nested_git_metadata(&root.0, exhausted, None).is_empty());
        assert_eq!(nested_git_metadata(&root.0, WALK_LIMITS, None).len(), 1);
    }
}
