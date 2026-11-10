//! Locates the git metadata of a writable root, which stays read-only for
//! sandboxed processes.
//!
//! The user's own git runs code that `.git` configures: `core.fsmonitor`,
//! hooks, and a `commondir` file that redirects git to another config. A
//! sandboxed process that could write `.git` could therefore run code as the
//! user. Protecting only `config` and `hooks` is not enough: git must create
//! `index.lock` in the top level of `.git`, and on NTFS the same right lets
//! the sandbox create `commondir`, so the whole directory is protected.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::policy::{is_same_or_child, normalize_windows_path};

/// A git metadata object to protect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitMetadata {
    /// A git directory: protected together with everything below it.
    Directory(PathBuf),
    /// A `.git` file pointing at a git directory: protected itself.
    File(PathBuf),
}

/// Returns the git metadata of `root` to protect: `root\.git` when it is a
/// directory or a file, and for a `.git` file the git directory it points to
/// when that directory is also inside `root`. A git directory outside `root`
/// is not writable by the sandbox anyway. Fails on a reparse point, whose
/// target the guard would otherwise change.
pub fn git_metadata(root: &Path) -> Result<Vec<GitMetadata>, String> {
    let dot_git = root.join(".git");
    let metadata = match fs::symlink_metadata(&dot_git) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("cannot inspect {}: {error}", dot_git.display())),
    };
    if is_reparse_point(&metadata) {
        return Err(format!(
            "{} is a reparse point; refusing to protect its target",
            dot_git.display()
        ));
    }
    if metadata.is_dir() {
        return Ok(vec![GitMetadata::Directory(dot_git)]);
    }
    let mut paths = vec![GitMetadata::File(dot_git.clone())];
    if let Some(git_dir) = resolve_gitdir_file(&dot_git)? {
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
    fn a_root_without_git_has_nothing_to_protect() {
        let root = TempDir::new();
        assert!(git_metadata(&root.0).unwrap().is_empty());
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
    }
}
