//! Finds the submodules of a repository in its Git index.
//!
//! `git status` and similar commands run Git inside the folder of a submodule
//! with the configuration of whatever repository is there. A command must not
//! be able to supply one, not even where the submodule has no repository yet.
//! Only the index tells where Git looks. `.gitmodules` is an ordinary file that
//! a command can change.

use std::{
    collections::BTreeSet,
    fs,
    io::{self, ErrorKind},
    path::{Component, Path, PathBuf, Prefix},
};

const SUBMODULE: u32 = 0o160000;
const MAX_POINTER_BYTES: u64 = 64 * 1024;

/// The folders below `root` that the user's repository has for submodules, at
/// any depth. The repository can also contain `root`.
pub(crate) fn submodule_folders(root: &Path) -> Result<BTreeSet<PathBuf>, String> {
    let mut found = BTreeSet::new();
    let mut pending: Vec<_> = root.ancestors().find_map(repository).into_iter().collect();
    while let Some((worktree, git_dir)) = pending.pop() {
        for path in submodules(&git_dir)? {
            let folder = worktree.join(path);
            if folder != root && folder.starts_with(root) && found.insert(folder.clone()) {
                pending.extend(repository(&folder));
            }
        }
    }
    Ok(found)
}

/// `worktree` and its Git directory, if it has one. The placeholder of another
/// command is none.
fn repository(worktree: &Path) -> Option<(PathBuf, PathBuf)> {
    let dot_git = worktree.join(".git");
    let metadata = fs::metadata(&dot_git).ok()?;
    let git_dir = if metadata.is_dir() {
        dot_git
    } else if metadata.len() <= MAX_POINTER_BYTES {
        let pointer = fs::read_to_string(dot_git).ok()?;
        let target = pointer
            .trim_end_matches(['\r', '\n'])
            .strip_prefix("gitdir: ")?;
        worktree.join(target)
    } else {
        return None;
    };
    // Looking at a network path could contact another machine.
    let network = matches!(git_dir.components().next(), Some(Component::Prefix(prefix))
        if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)));
    (!network && git_dir.join("HEAD").exists()).then(|| (worktree.to_path_buf(), git_dir))
}

/// The entry that has to stay as it is, so that a command cannot supply the
/// repository of a submodule.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Entrance {
    /// The `.git` entry of a repository that exists.
    Repository(PathBuf),
    /// The folder of the submodule, which has no repository yet, or a file in
    /// its way. A placeholder for the missing `.git` would disturb the user's
    /// own Git. The folder is empty until the user initializes the submodule.
    Entry(PathBuf),
    /// The first folder that is missing on the way to the submodule.
    Missing(PathBuf),
}

/// Finds the [`Entrance`] of the submodule in `folder` below `root`. There is
/// none behind a symbolic link, which Git does not follow. An error comes with
/// the path that could not be read.
pub(crate) fn entrance(
    root: &Path,
    folder: &Path,
) -> Result<Option<Entrance>, (PathBuf, io::Error)> {
    let mut current = root.to_path_buf();
    for part in folder.strip_prefix(root).expect("folder below its root") {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(metadata) if metadata.is_file() => return Ok(Some(Entrance::Entry(current))),
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Some(Entrance::Missing(current)));
            }
            Err(error) => return Err((current, error)),
        }
    }
    let dot_git = current.join(".git");
    Ok(Some(if fs::symlink_metadata(&dot_git).is_ok() {
        Entrance::Repository(dot_git)
    } else {
        Entrance::Entry(current)
    }))
}

/// The folders of the submodules in the index of `git_dir`, relative to the
/// root of the worktree.
fn submodules(git_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let file = git_dir.join("index");
    let mut index = read(&file)?;
    // A split index keeps most entries in a second file.
    if let Some(shared) = index.shared.take() {
        index
            .submodules
            .extend(read(&git_dir.join(shared))?.submodules);
    }
    index
        .submodules
        .iter()
        .map(|path| {
            relative(path).ok_or_else(|| format!("invalid submodule path in {}", file.display()))
        })
        .collect()
}

#[derive(Default)]
struct Index {
    submodules: Vec<Vec<u8>>,
    shared: Option<String>,
}

fn read(file: &Path) -> Result<Index, String> {
    let data = match fs::read(file) {
        Ok(data) => data,
        // A new repository has no index.
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Index::default()),
        Err(error) => return Err(format!("cannot read {}: {error}", file.display())),
    };
    // The index does not name its hash. Its entries end where the extensions
    // begin for only one of the two lengths.
    [20, 32]
        .into_iter()
        .find_map(|hash| parse(&data, hash))
        .ok_or_else(|| format!("unsupported Git index {}", file.display()))
}

/// Reads the [index format], versions 2 to 4, or returns `None` if `data` is
/// not an index with hashes of this length.
///
/// [index format]: https://git-scm.com/docs/index-format
fn parse(data: &[u8], hash: usize) -> Option<Index> {
    let number = |at: usize| {
        let bytes = data.get(at..at + 4)?;
        Some(u32::from_be_bytes(bytes.try_into().expect("four bytes")))
    };
    let version = number(4)?;
    if !data.starts_with(b"DIRC") || !(2..=4).contains(&version) {
        return None;
    }
    let mut index = Index::default();
    let mut at = 12;
    let mut path = Vec::new();
    for _ in 0..number(8)? {
        let entry = at;
        let mode = number(entry + 24)?;
        if ![0o040000, 0o100644, 0o100755, 0o120000, SUBMODULE].contains(&mode) {
            return None;
        }
        at = entry + 40 + hash;
        let extended = version >= 3 && data.get(at)? & 0x40 != 0;
        at += if extended { 4 } else { 2 };
        if version == 4 {
            // The path continues the previous one after dropping its end.
            let dropped = variable_length(data, &mut at)?;
            path.truncate(path.len().checked_sub(dropped)?);
        } else {
            path.clear();
        }
        let length = data.get(at..)?.iter().position(|byte| *byte == 0)?;
        path.extend_from_slice(&data[at..at + length]);
        at += length + 1;
        if version < 4 {
            // Zeros fill the entry up to a multiple of eight bytes.
            at = entry + (at - entry).next_multiple_of(8);
        }
        // An entry of a split index that only replaces a shared one has no path.
        if mode == SUBMODULE && !path.is_empty() {
            index.submodules.push(path.clone());
        }
    }
    let end = data.len().checked_sub(hash)?;
    while at < end {
        let length = number(at + 4)? as usize;
        if data.get(at..at + 4)? == b"link" {
            let name = data.get(at + 8..at + 8 + hash)?;
            if name.iter().any(|byte| *byte != 0) {
                let name: String = name.iter().map(|byte| format!("{byte:02x}")).collect();
                index.shared = Some(format!("sharedindex.{name}"));
            }
        }
        at = at.checked_add(8)?.checked_add(length)?;
    }
    (at == end).then_some(index)
}

fn variable_length(data: &[u8], at: &mut usize) -> Option<usize> {
    let mut value = 0_usize;
    loop {
        let byte = *data.get(*at)?;
        *at += 1;
        value = value.checked_mul(128)? + usize::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some(value);
        }
        value += 1;
    }
}

fn relative(path: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    let path = PathBuf::from(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(path));
    #[cfg(not(unix))]
    let path: PathBuf = std::str::from_utf8(path).ok()?.split('/').collect();
    let plain = path
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    (plain && path.file_name().is_some()).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// Git itself writes every form of the index that it has.
    #[test]
    fn submodules_are_found_in_every_index_format() {
        let root = std::env::temp_dir().join(format!("sandbox-index-{}", uuid::Uuid::new_v4()));
        let commit = "0123456789abcdef0123456789abcdef01234567";
        for (name, hash, format) in [
            ("two", "sha1", &["update-index", "--index-version=2"][..]),
            ("three", "sha1", &["add", "--intent-to-add", "new"]),
            ("four", "sha1", &["update-index", "--index-version=4"]),
            ("split", "sha1", &["update-index", "--split-index"]),
            ("sha256", "sha256", &["update-index", "--index-version=2"]),
        ] {
            let folder = root.join(name);
            fs::create_dir_all(folder.join("deps/lib")).unwrap();
            let git = |args: &[&str]| {
                let output = Command::new("git")
                    .current_dir(&folder)
                    .args(args)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{name} {args:?}: {output:?}");
            };
            git(&["init", "-q", &format!("--object-format={hash}")]);
            let git_dir = folder.join(".git");
            assert_eq!(submodules(&git_dir).unwrap(), Vec::<PathBuf>::new());
            for file in ["a", "deps/lib/file", "deps/other", "new", "z"] {
                fs::write(folder.join(file), file).unwrap();
            }
            git(&["add", "a", "deps", "z"]);
            let commit = if hash == "sha256" {
                format!("{commit}{}", &commit[..24])
            } else {
                commit.to_owned()
            };
            for path in ["deps/engine", "vendor/täst"] {
                let entry = format!("160000,{commit},{path}");
                git(&["update-index", "--add", "--cacheinfo", &entry]);
            }
            git(format);
            // A split index gets an entry that its shared part lacks and one
            // that replaces an entry there.
            let changed = commit.replace('0', "f");
            for path in ["later", "deps/engine"] {
                let entry = format!("160000,{changed},{path}");
                git(&["update-index", "--add", "--cacheinfo", &entry]);
            }
            let mut found = submodules(&git_dir).unwrap();
            found.sort();
            found.dedup();
            let expected = [
                Path::new("deps").join("engine"),
                "later".into(),
                Path::new("vendor").join("täst"),
            ];
            assert_eq!(found, expected, "{name}");
        }
        let damaged = root.join("two/.git/index");
        let mut data = fs::read(&damaged).unwrap();
        data.truncate(data.len() - 30);
        fs::write(&damaged, data).unwrap();
        assert!(submodules(&root.join("two/.git")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
