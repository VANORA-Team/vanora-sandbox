//! denyWrite for paths that do not exist when a session starts.
//!
//! A deny ACE needs an object, so materialization alone protects only what
//! exists at session start: the sandbox could create a denied `.env` that the
//! user's tools later load. Two mechanisms close the gap.
//!
//! - A missing exact path gets a placeholder ("sentinel") while sessions run:
//!   an empty hidden file that then receives the usual deny ACE, so the sandbox
//!   cannot create, replace or rename onto the path. The last session to end
//!   removes it, unless someone wrote to it in the meantime.
//! - Glob matches are kept per write root and updated from a directory
//!   watcher, so a session costs time proportional to the changes since the
//!   previous one instead of a walk of the whole tree. Matches that appear
//!   while a session runs, and exact paths that could get no placeholder, are
//!   moved to a quarantine folder when the session ends.
//!
//! A sandboxed `git status` would list a placeholder as an untracked file the
//! user's own git never shows. The session's private home gets a git ignore
//! file naming the placeholders, so sandboxed git treats them as ignored. It
//! changes only what git reports: the placeholder and its deny stay as they
//! are.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{ERROR_NOTIFY_ENUM_DIR, GetLastError, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, DeleteFileW, FILE_ACTION_ADDED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_INFORMATION, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileAttributesW, GetFileInformationByHandle,
    INVALID_FILE_ATTRIBUTES, MOVEFILE_COPY_ALLOWED, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    OPEN_EXISTING, ReadDirectoryChangesW, SetFileAttributesW,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects,
};

use crate::api::SessionId;
use crate::error::{ErrorStage, SandboxError};
use crate::policy::{PolicySnapshot, is_same_or_child, normalize_windows_path};
use crate::read_isolation::{
    ReadMaterialization, ReadMaterializerConfig, glob_match, validate_object,
};

use super::handles::OwnedHandle;
use super::{wide, win32_error};

/// Marks a placeholder the broker created, so a later broker can tell it from
/// a user's empty file after a crash.
const SENTINEL_STREAM: &str = ":vanora-sandbox-sentinel";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    volume: u32,
    index: u64,
}

struct FileFacts {
    identity: FileIdentity,
    size: u64,
    attributes: u32,
}

fn file_facts(path: &str) -> Option<FileFacts> {
    let raw = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    let handle = unsafe { OwnedHandle::from_raw(raw, "CreateFileW") }.ok()?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle.raw(), &mut info) } == 0 {
        return None;
    }
    Some(FileFacts {
        identity: FileIdentity {
            volume: info.dwVolumeSerialNumber,
            index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        },
        size: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
        attributes: info.dwFileAttributes,
    })
}

fn has_marker(path: &str) -> bool {
    let attributes =
        unsafe { GetFileAttributesW(wide(&format!("{path}{SENTINEL_STREAM}")).as_ptr()) };
    attributes != INVALID_FILE_ATTRIBUTES
}

/// The identity of `path` when it is an untouched placeholder.
fn sentinel_identity(path: &str) -> Option<FileIdentity> {
    let facts = file_facts(path)?;
    (facts.size == 0
        && facts.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
        && has_marker(path))
    .then_some(facts.identity)
}

fn create_new_file(path: &str, attributes: u32) -> Result<(), SandboxError> {
    let raw = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            FILE_GENERIC_WRITE,
            0,
            null(),
            CREATE_NEW,
            attributes,
            null_mut(),
        )
    };
    if unsafe { OwnedHandle::from_raw(raw, "CreateFileW") }.is_err() {
        return Err(win32_error(ErrorStage::Acl, "CreateFileW"));
    }
    Ok(())
}

/// Creates an empty hidden placeholder at `path`. Policy paths are upper case;
/// the file name is created in lower case, which suits names such as `.env`.
/// Lookups are case-insensitive either way.
fn create_sentinel(path: &str) -> Result<(String, FileIdentity), SandboxError> {
    let (parent, name) = path
        .rsplit_once('\\')
        .ok_or_else(|| sentinel_error(format!("denyWrite path has no parent: {path}")))?;
    let created = format!("{parent}\\{}", name.to_lowercase());
    create_new_file(&created, FILE_ATTRIBUTE_HIDDEN)?;
    let identity = create_new_file(&format!("{created}{SENTINEL_STREAM}"), 0).and_then(|()| {
        file_facts(&created)
            .map(|facts| facts.identity)
            .ok_or_else(|| sentinel_error(format!("cannot inspect placeholder {created}")))
    });
    match identity {
        Ok(identity) => Ok((created, identity)),
        Err(error) => {
            unsafe { DeleteFileW(wide(&created).as_ptr()) };
            Err(error)
        }
    }
}

/// Removes the placeholder at `path` if it is still the object the broker
/// created and still empty. A placeholder someone wrote to is a real file
/// now: it keeps its content and loses only the marker and the hidden flag.
fn remove_sentinel(path: &str, identity: FileIdentity) -> Result<(), SandboxError> {
    let Some(facts) = file_facts(path) else {
        return Ok(());
    };
    if facts.identity != identity {
        return Ok(());
    }
    if facts.size == 0 && has_marker(path) {
        if unsafe { DeleteFileW(wide(path).as_ptr()) } == 0 {
            return Err(win32_error(ErrorStage::Acl, "DeleteFileW"));
        }
        return Ok(());
    }
    unsafe {
        DeleteFileW(wide(&format!("{path}{SENTINEL_STREAM}")).as_ptr());
        SetFileAttributesW(
            wide(path).as_ptr(),
            facts.attributes & !FILE_ATTRIBUTE_HIDDEN,
        );
    }
    Ok(())
}

fn sentinel_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Acl, "DenyWriteSentinel", message)
}

fn is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn is_glob(pattern: &str) -> bool {
    pattern.contains(['*', '?'])
}

/// Placeholders shared by the sessions of one broker. A placeholder exists
/// while at least one session that denies its path is running.
#[derive(Default)]
pub(crate) struct DenySentinels {
    entries: Mutex<BTreeMap<String, (String, FileIdentity, usize)>>,
}

impl DenySentinels {
    /// Ensures a placeholder for every missing exact denyWrite path inside a
    /// write root whose parent directory exists. Returns the normalized paths
    /// this session holds; pass them to [`Self::release`].
    pub(crate) fn acquire(&self, policy: &PolicySnapshot) -> Result<Vec<String>, SandboxError> {
        let mut acquired = Vec::new();
        let result = (|| {
            let mut entries = self
                .entries
                .lock()
                .map_err(|_| sentinel_error("poisoned"))?;
            for raw in &policy.policy.deny_write {
                if is_glob(raw) {
                    continue;
                }
                let path = normalize_windows_path(raw)?;
                if acquire_one(&mut entries, &path, &policy.policy.write_roots)? {
                    acquired.push(path);
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => Ok(acquired),
            Err(error) => {
                let _ = self.release(&acquired);
                Err(error)
            }
        }
    }

    pub(crate) fn release(&self, paths: &[String]) -> Result<(), SandboxError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| sentinel_error("poisoned"))?;
        let mut first_error = None;
        for path in paths {
            let Some((_, _, users)) = entries.get_mut(path) else {
                continue;
            };
            *users -= 1;
            if *users == 0 {
                let (created, identity, _) = entries.remove(path).expect("entry exists");
                if let Err(error) = remove_sentinel(&created, identity) {
                    first_error.get_or_insert(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// The paths among `paths` whose placeholder something else replaced:
    /// a different object now has the name. Comparing paths cannot tell, as
    /// the name was in the deny-write set before and after. A placeholder
    /// that was only written to keeps its identity and is not reported: only
    /// the user can write it, since its deny ACE keeps the sandbox out.
    pub(crate) fn replaced(&self, paths: &[String]) -> Vec<String> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        paths
            .iter()
            .filter(|path| {
                entries.get(*path).is_some_and(|(created, identity, _)| {
                    file_facts(created).is_some_and(|facts| facts.identity != *identity)
                })
            })
            .cloned()
            .collect()
    }
}

fn acquire_one(
    entries: &mut BTreeMap<String, (String, FileIdentity, usize)>,
    path: &str,
    write_roots: &[String],
) -> Result<bool, SandboxError> {
    if !write_roots
        .iter()
        .any(|root| path != root && is_same_or_child(path, root))
    {
        return Ok(false);
    }
    // Without a parent there is no place for a placeholder; quarantine at
    // session end covers the path instead.
    let parent_is_directory = Path::new(path)
        .parent()
        .and_then(|parent| fs::symlink_metadata(parent).ok())
        .is_some_and(|metadata| metadata.is_dir() && !is_reparse(&metadata));
    if !parent_is_directory {
        return Ok(false);
    }
    if let Some((created, identity, users)) = entries.get_mut(path) {
        if sentinel_identity(created) == Some(*identity) {
            *users += 1;
            return Ok(true);
        }
        entries.remove(path);
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let (created, identity) = create_sentinel(path)?;
            entries.insert(path.to_owned(), (created, identity, 1));
            Ok(true)
        }
        // A placeholder left by a broker that stopped before removing it.
        Ok(_) => Ok(match sentinel_identity(path) {
            Some(identity) => {
                entries.insert(path.to_owned(), (path.to_owned(), identity, 1));
                true
            }
            None => false,
        }),
        Err(error) => Err(sentinel_error(format!("cannot inspect {path}: {error}"))),
    }
}

/// Writes git's user-level ignore file below `home` (the session's `HOME`)
/// so that a sandboxed git treats the placeholders at `placeholders` as
/// ignored: `git status` leaves them out and `git add` refuses them.
///
/// Git reads `$HOME/.config/git/ignore` when neither `core.excludesFile` nor
/// `XDG_CONFIG_HOME` is set. The policies do not pass `XDG_CONFIG_HOME`, and
/// the global configuration a sandboxed git reads is the host client's, not
/// the user's. Where a repository or command sets `core.excludesFile`, git
/// lists the placeholders as before.
///
/// Call it while no workload of the session has run: the sandbox can write
/// the session temp, so later it could have put a junction below `home` and
/// redirected this write.
pub(crate) fn write_git_ignore(home: &Path, placeholders: &[String]) -> Result<(), SandboxError> {
    let patterns = git_ignore_patterns(placeholders);
    if patterns.is_empty() {
        return Ok(());
    }
    let folder = home.join(".config").join("git");
    let mut content = String::from(
        "# Empty placeholders the sandbox keeps for denyWrite paths that do not exist.\n",
    );
    for pattern in patterns {
        content.push_str(&pattern);
        content.push('\n');
    }
    fs::create_dir_all(&folder)
        .and_then(|()| fs::write(folder.join("ignore"), content))
        .map_err(|error| sentinel_error(format!("cannot write the git ignore file: {error}")))
}

/// One ignore pattern per placeholder, anchored at the top of the nearest
/// repository that contains it (where git matches it) and spelled as on disk,
/// since a repository with `core.ignorecase=false` matches case-sensitively.
/// A placeholder in no repository needs none.
fn git_ignore_patterns(placeholders: &[String]) -> Vec<String> {
    let mut patterns = BTreeSet::new();
    for placeholder in placeholders {
        let path = Path::new(placeholder);
        let Some(repository) = path
            .ancestors()
            .skip(1)
            .find(|folder| fs::symlink_metadata(folder.join(".git")).is_ok())
        else {
            continue;
        };
        // Both resolve the same way, so a junction above the repository
        // cancels out; one between them leaves the placeholder unlisted.
        let (Ok(repository), Ok(path)) = (fs::canonicalize(repository), fs::canonicalize(path))
        else {
            continue;
        };
        let Ok(relative) = path.strip_prefix(&repository) else {
            continue;
        };
        let mut pattern = String::new();
        for component in relative.components() {
            pattern.push('/');
            for ch in component.as_os_str().to_string_lossy().chars() {
                if matches!(ch, '\\' | '*' | '?' | '[') {
                    pattern.push('\\');
                }
                pattern.push(ch);
            }
        }
        if !pattern.is_empty() {
            patterns.insert(pattern);
        }
    }
    patterns.into_iter().collect()
}

/// Name changes below one directory, collected by a background thread.
#[derive(Default)]
struct WatchedChanges {
    paths: BTreeSet<PathBuf>,
    /// Changes were lost (the notification buffer overflowed) or the watch
    /// ended: the tree has to be scanned again.
    lost: bool,
}

struct DirectoryWatcher {
    changes: Arc<Mutex<WatchedChanges>>,
    stopped: Arc<AtomicBool>,
    stop: OwnedHandle,
    worker: Option<JoinHandle<()>>,
}

impl DirectoryWatcher {
    fn start(root: &Path) -> Result<Self, SandboxError> {
        let directory = unsafe {
            OwnedHandle::from_raw(
                CreateFileW(
                    wide(&root.to_string_lossy()).as_ptr(),
                    FILE_LIST_DIRECTORY,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                    null_mut(),
                ),
                "CreateFileW",
            )
        }?;
        let stop =
            unsafe { OwnedHandle::from_raw(CreateEventW(null(), 1, 0, null()), "CreateEventW") }?;
        let ready =
            unsafe { OwnedHandle::from_raw(CreateEventW(null(), 1, 0, null()), "CreateEventW") }?;
        let changes = Arc::new(Mutex::new(WatchedChanges::default()));
        let stopped = Arc::new(AtomicBool::new(false));
        // The watcher joins the worker before it closes `stop`.
        let stop_raw = stop.raw() as usize;
        let worker = {
            let changes = Arc::clone(&changes);
            let stopped = Arc::clone(&stopped);
            let root = root.to_path_buf();
            std::thread::spawn(move || {
                watch(&directory, &ready, stop_raw as HANDLE, &root, &changes);
                stopped.store(true, Ordering::Release);
                if let Ok(mut changes) = changes.lock() {
                    changes.lost = true;
                }
            })
        };
        Ok(Self {
            changes,
            stopped,
            stop,
            worker: Some(worker),
        })
    }

    fn take(&self) -> WatchedChanges {
        let mut changes = match self.changes.lock() {
            Ok(mut changes) => std::mem::take(&mut *changes),
            Err(_) => WatchedChanges {
                lost: true,
                ..WatchedChanges::default()
            },
        };
        changes.lost |= self.stopped.load(Ordering::Acquire);
        changes
    }
}

impl Drop for DirectoryWatcher {
    fn drop(&mut self) {
        unsafe { SetEvent(self.stop.raw()) };
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Collects names added below `root` until `stop` is signaled or the watch
/// fails. Removals need no record: existing matches are checked directly.
fn watch(
    directory: &OwnedHandle,
    event: &OwnedHandle,
    stop: HANDLE,
    root: &Path,
    changes: &Mutex<WatchedChanges>,
) {
    // DWORD-aligned, as ReadDirectoryChangesW requires.
    let mut buffer = vec![0u32; 16 * 1024];
    loop {
        let mut overlapped = OVERLAPPED {
            hEvent: event.raw(),
            ..OVERLAPPED::default()
        };
        unsafe { ResetEvent(event.raw()) };
        let issued = unsafe {
            ReadDirectoryChangesW(
                directory.raw(),
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 4) as u32,
                1,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME,
                null_mut(),
                &mut overlapped,
                None,
            )
        };
        if issued == 0 {
            return;
        }
        let handles = [event.raw(), stop];
        let woke = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        let mut bytes = 0u32;
        if woke != WAIT_OBJECT_0 {
            unsafe {
                CancelIoEx(directory.raw(), &overlapped);
                GetOverlappedResult(directory.raw(), &overlapped, &mut bytes, 1);
            }
            return;
        }
        if unsafe { GetOverlappedResult(directory.raw(), &overlapped, &mut bytes, 0) } == 0 {
            if unsafe { GetLastError() } != ERROR_NOTIFY_ENUM_DIR {
                return;
            }
            bytes = 0;
        }
        let Ok(mut changes) = changes.lock() else {
            return;
        };
        if bytes == 0 {
            // The buffer overflowed and the system dropped the changes.
            changes.lost = true;
            continue;
        }
        let base = buffer.as_ptr().cast::<u8>();
        let mut offset = 0usize;
        loop {
            let info = unsafe { &*base.add(offset).cast::<FILE_NOTIFY_INFORMATION>() };
            if info.Action == FILE_ACTION_ADDED || info.Action == FILE_ACTION_RENAMED_NEW_NAME {
                let name = unsafe {
                    std::slice::from_raw_parts(
                        std::ptr::addr_of!(info.FileName).cast::<u16>(),
                        info.FileNameLength as usize / 2,
                    )
                };
                changes
                    .paths
                    .insert(root.join(String::from_utf16_lossy(name)));
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset += info.NextEntryOffset as usize;
        }
    }
}

struct RootIndex {
    watcher: Option<DirectoryWatcher>,
    matches: BTreeSet<String>,
}

/// denyWrite matches per write root, kept current by a directory watcher.
/// The first session with deny globs for a root scans it once; later sessions
/// re-check the known matches and inspect only names added since.
#[derive(Default)]
pub(crate) struct DenyWriteIndex {
    roots: Mutex<BTreeMap<String, RootIndex>>,
}

impl DenyWriteIndex {
    /// The same result as [`crate::read_isolation::materialize_deny_write`],
    /// with glob matches answered from the index.
    pub(crate) fn materialize(
        &self,
        snapshot: &PolicySnapshot,
        config: &ReadMaterializerConfig,
    ) -> Result<ReadMaterialization, SandboxError> {
        if config.max_depth == 0 || config.max_entries == 0 {
            return Err(index_error("read materializer bounds must be non-zero"));
        }
        let mut deny_paths = BTreeSet::new();
        let mut globs = Vec::new();
        for raw in &snapshot.policy.deny_write {
            let pattern = normalize_windows_path(raw)?;
            if is_glob(&pattern) {
                globs.push(pattern);
            } else if Path::new(&pattern).exists() {
                validate_object(Path::new(&pattern))?;
                deny_paths.insert(pattern);
            }
        }
        if !globs.is_empty() {
            for root in &snapshot.policy.write_roots {
                deny_paths.extend(self.matches(root, &globs, config)?);
            }
        }
        if deny_paths.len() > config.max_entries {
            return Err(index_error(
                "deny-write materialization exceeded max_entries",
            ));
        }
        let scan_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| index_error("system clock is before UNIX epoch"))?
            .as_millis();
        Ok(ReadMaterialization {
            policy_hash: snapshot.policy_hash.clone(),
            scan_roots: snapshot.policy.write_roots.clone(),
            max_depth: config.max_depth,
            max_entries: config.max_entries,
            scan_unix_ms,
            deny_paths: deny_paths.into_iter().collect(),
        })
    }

    fn matches(
        &self,
        root: &str,
        patterns: &[String],
        config: &ReadMaterializerConfig,
    ) -> Result<Vec<String>, SandboxError> {
        let mut roots = self.roots.lock().map_err(|_| index_error("poisoned"))?;
        let index = roots
            .entry(format!("{root}\n{}", patterns.join("\n")))
            .or_insert_with(|| RootIndex {
                watcher: None,
                matches: BTreeSet::new(),
            });
        let changes = index.watcher.as_ref().map(DirectoryWatcher::take);
        match changes {
            Some(changes) if !changes.lost => {
                index
                    .matches
                    .retain(|path| fs::symlink_metadata(path).is_ok());
                for path in changes.paths {
                    scan_tree(&path, patterns, config, &mut index.matches)?;
                }
            }
            _ => {
                // Watch first, so nothing that changes during the scan is missed.
                index.watcher = None;
                index.watcher = Some(DirectoryWatcher::start(Path::new(root))?);
                index.matches.clear();
                scan_tree(Path::new(root), patterns, config, &mut index.matches)?;
            }
        }
        Ok(index.matches.iter().cloned().collect())
    }
}

/// Adds the objects at or below `start` that match a pattern. Reparse points
/// are neither matched (a deny ACE would land on their target) nor followed.
/// Names that cannot be expressed as a policy path are skipped.
fn scan_tree(
    start: &Path,
    patterns: &[String],
    config: &ReadMaterializerConfig,
    matches: &mut BTreeSet<String>,
) -> Result<(), SandboxError> {
    let mut stack = vec![(start.to_path_buf(), 0usize)];
    while let Some((path, depth)) = stack.pop() {
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(index_error(format!(
                    "cannot inspect {}: {error}",
                    path.display()
                )));
            }
        };
        if is_reparse(&metadata) {
            continue;
        }
        if let Ok(normalized) = normalize_windows_path(&path.to_string_lossy()) {
            if patterns
                .iter()
                .any(|pattern| glob_match(pattern, &normalized))
            {
                matches.insert(normalized);
                if matches.len() > config.max_entries {
                    return Err(index_error(
                        "deny-write materialization exceeded max_entries",
                    ));
                }
            }
        }
        if depth >= config.max_depth || !metadata.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&path)
            .map_err(|error| index_error(format!("cannot list {}: {error}", path.display())))?;
        for entry in entries {
            let entry = entry
                .map_err(|error| index_error(format!("cannot list {}: {error}", path.display())))?;
            stack.push((entry.path(), depth + 1));
        }
    }
    Ok(())
}

fn index_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::PolicyResolve, "DenyWriteIndex", message)
}

/// Moves `paths` into `<quarantine_root>\<session>` and records each move in
/// `manifest.tsv` there. Without a quarantine root, or when a move fails, the
/// object is deleted: it appeared during the session under a denied name.
pub(crate) fn quarantine(
    paths: &[String],
    quarantine_root: Option<&Path>,
    session_id: SessionId,
) -> Result<(), SandboxError> {
    let mut first_error = None;
    for path in paths {
        let moved = quarantine_root.and_then(|root| {
            let folder = root.join(session_id.to_string());
            fs::create_dir_all(&folder).ok()?;
            let destination = folder.join(path.replace(['\\', ':'], "_"));
            let flags = MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH;
            let moved = unsafe {
                MoveFileExW(
                    wide(path).as_ptr(),
                    wide(&destination.to_string_lossy()).as_ptr(),
                    flags,
                )
            } != 0;
            moved.then(|| {
                let _ = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(folder.join("manifest.tsv"))
                    .and_then(|mut manifest| {
                        writeln!(manifest, "{path}\t{}", destination.display())
                    });
            })
        });
        if moved.is_some() {
            continue;
        }
        let removed = match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() && !is_reparse(&metadata) => fs::remove_dir_all(path),
            Ok(_) => fs::remove_file(path),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = removed {
            first_error.get_or_insert(index_error(format!(
                "cannot quarantine denyWrite object {path}: {error}"
            )));
        }
    }
    first_error.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{EnvironmentPolicy, NetworkMode, NetworkPolicy, Policy, ProcessPolicy};
    use std::time::Duration;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("deny-write-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn text(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn policy(root: &str, deny_write: Vec<String>) -> PolicySnapshot {
        Policy {
            workspace: root.into(),
            read_roots: vec![root.into()],
            write_roots: vec![root.into()],
            deny_read: vec![],
            deny_write,
            read_only: false,
            network: NetworkPolicy {
                mode: NetworkMode::Offline,
                proxy_ports: vec![],
                allow_local_binding: false,
            },
            process: ProcessPolicy {
                tty: false,
                preserve_descendants: false,
                max_processes: 1,
                max_output_bytes: 1024,
                timeout_ms: 1000,
            },
            environment: EnvironmentPolicy { allow: vec![] },
        }
        .resolve()
        .unwrap()
    }

    #[test]
    fn a_missing_exact_path_gets_a_shared_placeholder() {
        let root = TempDir::new();
        let snapshot = policy(&root.text(), vec![format!("{}\\.env", root.text())]);
        let sentinels = DenySentinels::default();
        let first = sentinels.acquire(&snapshot).unwrap();
        let second = sentinels.acquire(&snapshot).unwrap();
        assert_eq!(first.len(), 1);
        let env = root.0.join(".env");
        assert_eq!(fs::metadata(&env).unwrap().len(), 0);
        assert!(sentinel_identity(&env.to_string_lossy()).is_some());
        sentinels.release(&first).unwrap();
        assert!(env.exists(), "the second session still holds it");
        sentinels.release(&second).unwrap();
        assert!(!env.exists());
    }

    #[test]
    fn a_placeholder_someone_wrote_to_is_kept() {
        let root = TempDir::new();
        let snapshot = policy(&root.text(), vec![format!("{}\\.env", root.text())]);
        let sentinels = DenySentinels::default();
        let held = sentinels.acquire(&snapshot).unwrap();
        let env = root.0.join(".env");
        fs::OpenOptions::new()
            .write(true)
            .open(&env)
            .unwrap()
            .write_all(b"KEY=1\n")
            .unwrap();
        sentinels.release(&held).unwrap();
        assert_eq!(fs::read(&env).unwrap(), b"KEY=1\n");
        assert!(!has_marker(&env.to_string_lossy()));
    }

    #[test]
    fn existing_files_globs_and_missing_parents_get_no_placeholder() {
        let root = TempDir::new();
        fs::write(root.0.join(".env"), b"real").unwrap();
        let snapshot = policy(
            &root.text(),
            vec![
                format!("{}\\.env", root.text()),
                format!("{}\\*.pem", root.text()),
                format!("{}\\missing\\secret.txt", root.text()),
            ],
        );
        let sentinels = DenySentinels::default();
        assert!(sentinels.acquire(&snapshot).unwrap().is_empty());
        assert_eq!(fs::read(root.0.join(".env")).unwrap(), b"real");
    }

    #[test]
    fn a_leftover_placeholder_is_adopted_and_removed() {
        let root = TempDir::new();
        let snapshot = policy(&root.text(), vec![format!("{}\\.env", root.text())]);
        let crashed = DenySentinels::default();
        crashed.acquire(&snapshot).unwrap();
        // A new broker knows nothing about it.
        let restarted = DenySentinels::default();
        let held = restarted.acquire(&snapshot).unwrap();
        assert_eq!(held.len(), 1);
        restarted.release(&held).unwrap();
        assert!(!root.0.join(".env").exists());
    }

    #[test]
    fn a_placeholder_another_file_took_the_place_of_is_reported() {
        let root = TempDir::new();
        let env = format!("{}\\.env", root.text());
        let snapshot = policy(&root.text(), vec![env.clone()]);
        let sentinels = DenySentinels::default();
        let held = sentinels.acquire(&snapshot).unwrap();
        assert_eq!(held.len(), 1);
        assert!(sentinels.replaced(&held).is_empty());

        // Written to, the placeholder is still the same object.
        let placeholder = root.0.join(".env");
        fs::OpenOptions::new()
            .write(true)
            .open(&placeholder)
            .unwrap()
            .write_all(b"USER=1\n")
            .unwrap();
        assert!(sentinels.replaced(&held).is_empty());

        // Deleted and created again, the name holds another object.
        fs::remove_file(&placeholder).unwrap();
        fs::write(&placeholder, b"EVIL=1\n").unwrap();
        assert_eq!(sentinels.replaced(&held), held);

        // Gone, nothing has its place.
        fs::remove_file(&placeholder).unwrap();
        assert!(sentinels.replaced(&held).is_empty());
        sentinels.release(&held).unwrap();
    }

    #[test]
    fn git_ignores_placeholders_where_their_repository_matches_them() {
        let root = TempDir::new();
        fs::create_dir(root.0.join(".git")).unwrap();
        fs::create_dir(root.0.join("Config")).unwrap();
        fs::create_dir_all(root.0.join("nested").join(".git")).unwrap();
        let snapshot = policy(
            &root.text(),
            vec![
                format!("{}\\.env", root.text()),
                format!("{}\\config\\[prod].env", root.text()),
                format!("{}\\nested\\.env", root.text()),
            ],
        );
        let sentinels = DenySentinels::default();
        let held = sentinels.acquire(&snapshot).unwrap();
        assert_eq!(held.len(), 3);
        let home = root.0.join("home");
        write_git_ignore(&home, &held).unwrap();
        let ignore = fs::read_to_string(home.join(".config").join("git").join("ignore")).unwrap();
        let patterns = ignore
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>();
        // Spelled as on disk, glob characters escaped, and the nested
        // repository's `.env` anchored at that repository.
        assert_eq!(patterns, ["/.env", "/Config/\\[prod].env"]);
        sentinels.release(&held).unwrap();

        let empty = root.0.join("empty-home");
        write_git_ignore(&empty, &[]).unwrap();
        assert!(!empty.exists(), "no placeholders, no file");
    }

    fn wait_for_watcher() {
        std::thread::sleep(Duration::from_millis(200));
    }

    #[test]
    fn the_index_follows_changes_between_sessions() {
        let root = TempDir::new();
        fs::create_dir_all(root.0.join("a")).unwrap();
        fs::write(root.0.join("a").join("key.pem"), b"x").unwrap();
        let snapshot = policy(&root.text(), vec![format!("{}\\*.pem", root.text())]);
        let index = DenyWriteIndex::default();
        let config = ReadMaterializerConfig::default();
        let first = index.materialize(&snapshot, &config).unwrap();
        assert_eq!(first.deny_paths.len(), 1);

        fs::create_dir_all(root.0.join("b").join("c")).unwrap();
        fs::write(root.0.join("b").join("c").join("new.pem"), b"x").unwrap();
        // A tree moved in at once reports only its top directory.
        let moved = TempDir::new();
        fs::write(moved.0.join("moved.pem"), b"x").unwrap();
        fs::rename(&moved.0, root.0.join("moved")).unwrap();
        fs::remove_file(root.0.join("a").join("key.pem")).unwrap();
        wait_for_watcher();
        let second = index.materialize(&snapshot, &config).unwrap();
        let names = second
            .deny_paths
            .iter()
            .map(|path| path.rsplit('\\').next().unwrap())
            .collect::<BTreeSet<_>>();
        assert_eq!(names, BTreeSet::from(["MOVED.PEM", "NEW.PEM"]));
    }

    #[test]
    fn quarantine_moves_objects_and_records_them() {
        let root = TempDir::new();
        let quarantine_root = TempDir::new();
        let planted = root.0.join("planted.pem");
        fs::write(&planted, b"x").unwrap();
        let session = uuid::Uuid::new_v4();
        quarantine(
            &[planted.to_string_lossy().into_owned()],
            Some(&quarantine_root.0),
            session,
        )
        .unwrap();
        assert!(!planted.exists());
        let manifest = fs::read_to_string(
            quarantine_root
                .0
                .join(session.to_string())
                .join("manifest.tsv"),
        )
        .unwrap();
        assert!(manifest.contains("planted.pem"));
        // Without a quarantine folder the object is deleted.
        let other = root.0.join("other.pem");
        fs::write(&other, b"x").unwrap();
        quarantine(&[other.to_string_lossy().into_owned()], None, session).unwrap();
        assert!(!other.exists());
    }
}
