//! Host-side state: session folders, placeholder journal, quarantine and
//! crash recovery.
//!
//! ```text
//! <state>/sessions/<id>/lock          flock held by the owning process
//! <state>/sessions/<id>/journal.json  placeholders this session created or adopted
//! <state>/sessions/<id>/tmp/          the session's /tmp (and $HOME at /tmp/home)
//! <state>/placeholders.lock           serializes placeholder changes across processes
//! <state>/quarantine/<id>/            objects moved out of the workspace
//! ```
//!
//! Namespaces need no cleanup: the kernel ends a sandbox's processes and
//! mounts with it. A host crash can leave files behind, including a session's
//! temp folder and the empty placeholders it put in the workspace. Any process
//! that opens the state folder releases what the journal of a dead owner names.
//! Each placeholder also carries a marker naming its session, so one that no
//! journal names after a crash is still recognized and removed by the next
//! command that needs the path, while a user's own file never is.
//!
//! A placeholder is created under its final name, which fails on every file
//! system if something has that name already.
//!
//! It is an empty folder, or an empty file for a path of the policy that may
//! name a file. Git and the application's own tools work with an empty folder
//! as if it were missing. Both belong to the user as soon as they have
//! contents: a file is removed only while its size is zero, and the kernel
//! itself refuses to remove a folder that is not empty.
//!
//! Everything this module does inside a writable folder goes through a
//! directory handle opened without following symbolic links, so a command
//! that swaps a folder for a link cannot redirect the host's own writes.

use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use uuid::Uuid;

// Use a host-specific marker so recovery never treats another application's
// unjournalled placeholder as its own.
fn placeholder_attribute(layout: crate::HostLayout) -> CString {
    CString::new(format!(
        "user.{}-sandbox-placeholder",
        &layout.project_dir[1..]
    ))
    .expect("validated application identifier")
}

/// A protected path that needs an entry while a command runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placeholder {
    pub path: PathBuf,
    pub folder: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PlaceholderEntry {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Journal {
    placeholders: Vec<PlaceholderEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub sessions: usize,
    pub placeholders_removed: usize,
}

#[derive(Debug, Clone)]
pub struct StateDir {
    root: PathBuf,
    marker: CString,
}

impl StateDir {
    /// Opens (creating, mode 0700) the state folder and recovers sessions
    /// whose owner is gone.
    pub fn open(root: &Path, layout: crate::HostLayout) -> Result<(Self, RecoveryReport), String> {
        for dir in [
            root.to_path_buf(),
            root.join("sessions"),
            root.join("quarantine"),
        ] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
        }
        let root = fs::canonicalize(root)
            .map_err(|error| format!("cannot resolve {}: {error}", root.display()))?;
        let state = Self {
            root,
            marker: placeholder_attribute(layout),
        };
        let report = state.recover()?;
        Ok((state, report))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn create_session(&self, id: Uuid) -> Result<SessionDir, String> {
        let sessions = self.root.join("sessions");
        // The folder gets its final name only once its lock is held, so
        // recovery never takes a session that is still being created.
        let staging = sessions.join(format!(".{id}.creating"));
        let path = sessions.join(id.to_string());
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&staging)
            .map_err(|error| format!("cannot create session folder: {error}"))?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(staging.join("lock"))
            .map_err(|error| format!("cannot create session lock: {error}"))?;
        if !try_lock(&lock)? {
            return Err("session lock is already held".into());
        }
        for dir in [staging.join("tmp"), staging.join("tmp/home")] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
        }
        fs::rename(&staging, &path)
            .map_err(|error| format!("cannot publish session folder: {error}"))?;
        let session = SessionDir {
            id,
            path,
            state: self.clone(),
            _lock: lock,
            journal: Journal::default(),
        };
        session.write_journal()?;
        Ok(session)
    }

    pub fn recover(&self) -> Result<RecoveryReport, String> {
        let mut report = RecoveryReport::default();
        let sessions = self.root.join("sessions");
        let entries = fs::read_dir(&sessions)
            .map_err(|error| format!("cannot list {}: {error}", sessions.display()))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                // An interrupted creation; give a live creator time to finish.
                let old = entry
                    .metadata()
                    .and_then(|metadata| metadata.modified())
                    .ok()
                    .and_then(|modified| SystemTime::now().duration_since(modified).ok())
                    .is_some_and(|age| age > Duration::from_secs(60));
                if old {
                    let _ = fs::remove_dir_all(&path);
                }
                continue;
            }
            let lock = match OpenOptions::new()
                .read(true)
                .write(true)
                .open(path.join("lock"))
            {
                Ok(lock) => lock,
                // The rest of a removal that was interrupted.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let _ = fs::remove_dir_all(&path);
                    continue;
                }
                Err(_) => continue,
            };
            // One session folder that cannot be locked or removed must not
            // keep every new sandbox from starting. The next start tries again.
            if !matches!(try_lock(&lock), Ok(true)) {
                continue;
            }
            let journal = read_journal(&path.join("journal.json"));
            let _global = self.placeholder_lock()?;
            report.placeholders_removed += self.release_entries(&path, &journal.placeholders);
            let _ = fs::remove_file(path.join("journal.json"));
            drop(_global);
            remove_tree(&path.join("tmp"));
            // An owner that ended after the lock file was opened here has
            // removed the folder itself.
            if fs::remove_dir_all(&path).is_ok() {
                report.sessions += 1;
            }
        }
        Ok(report)
    }

    /// Whether the session `id` is still owned by a running process: its
    /// folder exists (or is being created) and its lock is held.
    fn session_alive(&self, id: &str) -> bool {
        let sessions = self.root.join("sessions");
        if sessions.join(format!(".{id}.creating")).exists() {
            return true;
        }
        let Ok(lock) = OpenOptions::new()
            .read(true)
            .write(true)
            .open(sessions.join(id).join("lock"))
        else {
            return false;
        };
        // A second open file description conflicts with the owner's lock even
        // in the same process, so this cannot mistake a live session for dead.
        !matches!(try_lock(&lock), Ok(true))
    }

    /// Removes the entry `name` if it is an orphaned placeholder: empty,
    /// marked, and claimed by no live session or journal. The caller must hold
    /// the placeholder lock.
    fn remove_orphan(&self, dir: &OwnedFd, name: &str, journals: &[PlaceholderEntry]) {
        let orphan = stat_at(dir, name).filter(|facts| {
            facts.may_be_placeholder()
                && !journals.iter().any(|entry| facts.is(entry))
                && placeholder_owner(dir, name, &self.marker)
                    .is_some_and(|owner| !self.session_alive(&owner))
        });
        if let Some(facts) = orphan {
            let _ = unlink_at(dir, name, facts.folder);
        }
    }

    fn placeholder_lock(&self) -> Result<File, String> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(self.root.join("placeholders.lock"))
            .map_err(|error| format!("cannot open the placeholder lock: {error}"))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!(
                "cannot take the placeholder lock: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(file)
    }

    /// Journalled placeholders of every session except `except`.
    fn other_entries(&self, except: &Path) -> Vec<PlaceholderEntry> {
        let Ok(entries) = fs::read_dir(self.root.join("sessions")) else {
            return Vec::new();
        };
        entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path != except)
            .flat_map(|path| read_journal(&path.join("journal.json")).placeholders)
            .collect()
    }

    /// Removes the placeholders in `entries` that no other session still
    /// holds and that are still as empty as the sandbox created them. Must be
    /// called with the placeholder lock held and after `entries` left the
    /// owner's journal. Returns how many were removed.
    fn release_entries(&self, owner: &Path, entries: &[PlaceholderEntry]) -> usize {
        let others = self.other_entries(owner);
        let mut removed = 0;
        for entry in entries {
            let Some(parent) = entry.path.parent() else {
                continue;
            };
            let Ok(dir) = open_dir_nofollow(parent) else {
                continue;
            };
            if others
                .iter()
                .any(|other| other.dev == entry.dev && other.ino == entry.ino)
            {
                continue;
            }
            let Some(name) = entry.path.file_name() else {
                continue;
            };
            let name = name.to_string_lossy();
            // A placeholder someone wrote to is the user's now.
            let still_ours =
                stat_at(&dir, &name).filter(|facts| facts.is(entry) && facts.may_be_placeholder());
            if still_ours.is_some_and(|facts| unlink_at(&dir, &name, facts.folder).is_ok()) {
                removed += 1;
            }
        }
        removed
    }
}

/// One session's folder. Dropping it releases its placeholders and deletes
/// the folder.
pub struct SessionDir {
    id: Uuid,
    path: PathBuf,
    state: StateDir,
    _lock: File,
    journal: Journal,
}

impl std::fmt::Debug for SessionDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionDir")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl SessionDir {
    pub fn tmp(&self) -> PathBuf {
        self.path.join("tmp")
    }

    /// Puts an empty placeholder at every missing path, or adopts one another
    /// session placed, so the runner can make it read-only. A path that
    /// appeared in the meantime is left alone: it already exists and gets
    /// the same protection.
    pub fn take_placeholders(&mut self, placeholders: &[Placeholder]) -> Result<(), String> {
        if placeholders.is_empty() {
            return Ok(());
        }
        let _global = self.state.placeholder_lock()?;
        let others = self.state.other_entries(&self.path);
        let journals: Vec<PlaceholderEntry> = others
            .iter()
            .chain(self.journal.placeholders.iter())
            .cloned()
            .collect();
        for Placeholder { path, folder } in placeholders {
            let parent = path.parent().ok_or("placeholder path has no parent")?;
            let name = path
                .file_name()
                .ok_or("placeholder path has no name")?
                .to_string_lossy()
                .into_owned();
            let dir = open_dir_nofollow(parent)?;
            // A placeholder a crashed process left without a journal entry is
            // removed here and replaced by this session's own.
            self.state.remove_orphan(&dir, &name, &journals);
            if let Some(facts) = stat_at(&dir, &name) {
                if let Some(entry) = others
                    .iter()
                    .find(|entry| entry.path == *path && facts.is(entry))
                {
                    if !self.journal.placeholders.contains(entry) {
                        self.journal.placeholders.push(entry.clone());
                        self.write_journal()?;
                    }
                }
                continue;
            }
            self.place(&dir, path, &name, *folder)?;
        }
        Ok(())
    }

    /// Creates a placeholder, unless something has the name by now.
    fn place(
        &mut self,
        dir: &OwnedFd,
        path: &Path,
        name: &str,
        folder: bool,
    ) -> Result<(), String> {
        let file = match create_at(dir, name, folder) {
            Ok(file) => File::from(file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
            Err(error) => {
                return Err(format!(
                    "cannot create a placeholder at {}: {error}",
                    path.display()
                ));
            }
        };
        let owner = self.id.to_string();
        // Without user extended attributes the journal alone identifies it.
        unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                self.state.marker.as_ptr(),
                owner.as_ptr().cast(),
                owner.len(),
                0,
            );
        }
        let recorded = file
            .metadata()
            .map_err(|error| format!("cannot inspect the placeholder {}: {error}", path.display()))
            .and_then(|metadata| {
                self.journal.placeholders.push(PlaceholderEntry {
                    path: path.to_path_buf(),
                    dev: metadata.dev(),
                    ino: metadata.ino(),
                });
                self.write_journal()
            });
        // Without an entry in the journal nothing would remove it.
        recorded.inspect_err(|_| {
            let _ = unlink_at(dir, name, folder);
        })
    }

    /// Removes this session's placeholders unless another session still
    /// holds them. Returns how many were removed.
    pub fn release_placeholders(&mut self) -> Result<usize, String> {
        if self.journal.placeholders.is_empty() {
            return Ok(0);
        }
        let _global = self.state.placeholder_lock()?;
        let entries = std::mem::take(&mut self.journal.placeholders);
        self.write_journal()?;
        Ok(self.state.release_entries(&self.path, &entries))
    }

    /// Moves objects out of the workspace into `<state>/quarantine/<id>`, and
    /// records each move in `manifest.tsv` there. An object that cannot be
    /// moved (another file system) is copied when it is a file and deleted.
    /// Returns the paths that were moved.
    pub fn quarantine(&self, paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let target = self.state.root.join("quarantine").join(self.id.to_string());
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&target)
            .map_err(|error| format!("cannot create the quarantine folder: {error}"))?;
        let target_dir = open_dir_nofollow(&target)?;
        let mut manifest = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(target.join("manifest.tsv"))
            .map_err(|error| format!("cannot open the quarantine manifest: {error}"))?;
        let mut moved = Vec::new();
        for path in paths {
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                continue;
            };
            let name = name.to_string_lossy().into_owned();
            let dir = open_dir_nofollow(parent)?;
            let Some(facts) = stat_at(&dir, &name) else {
                continue;
            };
            let stored = format!("{}-{}", Uuid::new_v4().simple(), name);
            let (from, to) = (
                CString::new(name.as_bytes()).map_err(|_| "name contains NUL")?,
                CString::new(stored.as_bytes()).expect("no NUL"),
            );
            let renamed = unsafe {
                libc::renameat(
                    dir.as_raw_fd(),
                    from.as_ptr(),
                    target_dir.as_raw_fd(),
                    to.as_ptr(),
                )
            };
            if renamed != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EXDEV) {
                    return Err(format!("cannot quarantine {}: {error}", path.display()));
                }
                if facts.regular {
                    copy_at(&dir, &name, &target.join(&stored))?;
                    unlink_at(&dir, &name, false)
                        .map_err(|error| format!("cannot remove {}: {error}", path.display()))?;
                } else {
                    remove_tree(path);
                }
            }
            writeln!(manifest, "{}\t{}", path.display(), stored)
                .map_err(|error| format!("cannot write the quarantine manifest: {error}"))?;
            moved.push(path.clone());
        }
        Ok(moved)
    }

    /// Replaces the journal atomically (write, then rename), without
    /// `fsync`. The journal must outlive this process, which page-cache
    /// writes do; `fsync` would only add survival of an OS crash, where the
    /// worst outcome is one empty placeholder left in the workspace. Under
    /// the placeholder lock it cost about 9 ms per command and serialized
    /// every session on the machine.
    fn write_journal(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec(&self.journal).expect("journal serializes");
        let temp = self.path.join("journal.json.tmp");
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|error| format!("cannot write the session journal: {error}"))?;
        file.write_all(&bytes)
            .map_err(|error| format!("cannot write the session journal: {error}"))?;
        fs::rename(&temp, self.path.join("journal.json"))
            .map_err(|error| format!("cannot write the session journal: {error}"))
    }
}

impl Drop for SessionDir {
    fn drop(&mut self) {
        let _ = self.release_placeholders();
        remove_tree(&self.path.join("tmp"));
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn read_journal(path: &Path) -> Journal {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn try_lock(file: &File) -> Result<bool, String> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(false)
    } else {
        Err(format!("cannot lock a session: {error}"))
    }
}

/// Deletes a tree a sandbox wrote. Commands can create read-only folders
/// (Go's module cache does), so permissions are restored first.
fn remove_tree(path: &Path) {
    if fs::remove_dir_all(path).is_ok() {
        return;
    }
    fn grant(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return;
        };
        if metadata.is_dir() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    grant(&entry.path());
                }
            }
        }
    }
    grant(path);
    let _ = fs::remove_dir_all(path);
}

struct Facts {
    dev: u64,
    ino: u64,
    size: u64,
    regular: bool,
    folder: bool,
}

impl Facts {
    fn is(&self, entry: &PlaceholderEntry) -> bool {
        self.dev == entry.dev && self.ino == entry.ino
    }

    /// Whether removing it can lose nothing: an empty file, or a folder, which
    /// the kernel removes only while it is empty.
    fn may_be_placeholder(&self) -> bool {
        self.folder || (self.regular && self.size == 0)
    }
}

/// Opens a folder without following a symbolic link anywhere in its path.
pub(crate) fn open_dir_nofollow(path: &Path) -> Result<OwnedFd, String> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    let name = CString::new(path.as_os_str().as_bytes()).map_err(|_| "path contains NUL")?;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            name.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open {} without following links: {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    // SAFETY: openat2 returned a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Creates an empty file or folder under a name that must not exist yet.
fn create_at(dir: &OwnedFd, name: &str, folder: bool) -> io::Result<OwnedFd> {
    let name_c = CString::new(name)?;
    let flags = if folder {
        // The mode a user's own `mkdir` gives: host tools may fill the folder
        // while the command runs, and then it stays.
        if unsafe { libc::mkdirat(dir.as_raw_fd(), name_c.as_ptr(), 0o777) } != 0 {
            return Err(io::Error::last_os_error());
        }
        libc::O_RDONLY | libc::O_DIRECTORY
    } else {
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL
    };
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name_c.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if folder {
            let _ = unlink_at(dir, name, true);
        }
        return Err(error);
    }
    // SAFETY: openat returned a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The session named by a file's placeholder marker, if it has one.
fn placeholder_owner(dir: &OwnedFd, name: &str, attribute: &std::ffi::CStr) -> Option<String> {
    let name = CString::new(name.as_bytes()).ok()?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: openat returned a new descriptor.
    let file = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut value = [0u8; 64];
    let read = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            attribute.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if read <= 0 {
        return None;
    }
    let owner = std::str::from_utf8(&value[..read as usize]).ok()?;
    // Only a session id names a session folder; anything else is not ours.
    Uuid::parse_str(owner).ok().map(|id| id.to_string())
}

fn stat_at(dir: &OwnedFd, name: &str) -> Option<Facts> {
    let name = CString::new(name.as_bytes()).ok()?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    (result == 0).then_some(Facts {
        dev: stat.st_dev,
        ino: stat.st_ino,
        size: stat.st_size as u64,
        regular: stat.st_mode & libc::S_IFMT == libc::S_IFREG,
        folder: stat.st_mode & libc::S_IFMT == libc::S_IFDIR,
    })
}

fn unlink_at(dir: &OwnedFd, name: &str, folder: bool) -> io::Result<()> {
    let name =
        CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let flags = if folder { libc::AT_REMOVEDIR } else { 0 };
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn copy_at(dir: &OwnedFd, name: &str, target: &Path) -> Result<(), String> {
    let name_c = CString::new(name.as_bytes()).map_err(|_| "name contains NUL")?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open {name}: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: openat returned a new descriptor.
    let mut source = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let mut destination = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(target)
        .map_err(|error| format!("cannot create {}: {error}", target.display()))?;
    io::copy(&mut source, &mut destination)
        .map_err(|error| format!("cannot copy {name}: {error}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("sandbox-state-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn placeholders_are_created_shared_and_released_by_the_last_holder() {
        let temp = Temp::new();
        let workspace = temp.0.join("ws");
        fs::create_dir(&workspace).unwrap();
        let (state, _) = StateDir::open(&temp.0.join("state"), Default::default()).unwrap();
        let paths = file_and_folder(&workspace);
        let [env, settings] = paths.clone().map(|placeholder| placeholder.path);
        let mut first = state.create_session(Uuid::new_v4()).unwrap();
        let mut second = state.create_session(Uuid::new_v4()).unwrap();
        first.take_placeholders(&paths).unwrap();
        assert_eq!(fs::read(&env).unwrap(), b"");
        assert_eq!(fs::read_dir(&settings).unwrap().count(), 0);
        second.take_placeholders(&paths).unwrap();
        assert_eq!(first.release_placeholders().unwrap(), 0);
        assert!(
            env.exists() && settings.exists(),
            "the second session still holds them"
        );
        assert_eq!(second.release_placeholders().unwrap(), 2);
        assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
    }

    fn file(path: PathBuf) -> Placeholder {
        Placeholder {
            path,
            folder: false,
        }
    }

    fn folder(path: PathBuf) -> Placeholder {
        Placeholder { path, folder: true }
    }

    fn file_and_folder(workspace: &Path) -> [Placeholder; 2] {
        [file(workspace.join(".env")), folder(workspace.join(".git"))]
    }

    #[test]
    fn a_written_placeholder_belongs_to_the_user() {
        let temp = Temp::new();
        let workspace = temp.0.join("ws");
        fs::create_dir(&workspace).unwrap();
        let (state, _) = StateDir::open(&temp.0.join("state"), Default::default()).unwrap();
        let paths = file_and_folder(&workspace);
        let [env, settings] = paths.clone().map(|placeholder| placeholder.path);
        let mut session = state.create_session(Uuid::new_v4()).unwrap();
        session.take_placeholders(&paths).unwrap();
        fs::write(&env, b"KEY=1").unwrap();
        fs::write(settings.join("goal"), b"text").unwrap();
        // A real file or folder is never adopted or replaced either.
        for _ in 0..2 {
            assert_eq!(session.release_placeholders().unwrap(), 0);
            assert_eq!(fs::read(&env).unwrap(), b"KEY=1");
            assert_eq!(fs::read(settings.join("goal")).unwrap(), b"text");
            session.take_placeholders(&paths).unwrap();
        }
    }

    #[test]
    fn placeholders_refuse_symlinked_parents() {
        let temp = Temp::new();
        let real = temp.0.join("real");
        fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, temp.0.join("link")).unwrap();
        let (state, _) = StateDir::open(&temp.0.join("state"), Default::default()).unwrap();
        let mut session = state.create_session(Uuid::new_v4()).unwrap();
        assert!(
            session
                .take_placeholders(&[file(temp.0.join("link/.env"))])
                .is_err()
        );
        assert!(!real.join(".env").exists());
    }

    #[test]
    fn recovery_releases_a_dead_owners_session() {
        let temp = Temp::new();
        let workspace = temp.0.join("ws");
        fs::create_dir(&workspace).unwrap();
        let state_root = temp.0.join("state");
        let (state, _) = StateDir::open(&state_root, Default::default()).unwrap();
        let mut session = state.create_session(Uuid::new_v4()).unwrap();
        session
            .take_placeholders(&file_and_folder(&workspace))
            .unwrap();
        fs::write(session.tmp().join("left-over"), b"x").unwrap();
        // A crash: the lock is released but nothing is cleaned up.
        let session_path = session.path.clone();
        let lock = session._lock.try_clone().unwrap();
        std::mem::forget(session);
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
        // Another stale session, which cannot be removed, is no obstacle.
        let stuck = state_root.join("sessions").join(Uuid::new_v4().to_string());
        fs::create_dir_all(stuck.join("folder/file")).unwrap();
        fs::write(stuck.join("lock"), b"").unwrap();
        let set_mode = |mode| {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(stuck.join("folder"), fs::Permissions::from_mode(mode))
        };
        set_mode(0o500).unwrap();
        let (_, report) = StateDir::open(&state_root, Default::default()).unwrap();
        assert_eq!(report.placeholders_removed, 2);
        assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
        assert!(!session_path.exists());
        let _ = set_mode(0o700);
    }

    fn set_marker(path: &Path, value: &str) {
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = placeholder_attribute(Default::default());
        let result = unsafe {
            libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
    }

    fn marker(path: &Path) -> Option<String> {
        let dir = open_dir_nofollow(path.parent().unwrap()).unwrap();
        placeholder_owner(
            &dir,
            &path.file_name().unwrap().to_string_lossy(),
            &placeholder_attribute(Default::default()),
        )
    }

    /// A crash that loses the session's journal (an OS crash: the journal is
    /// not flushed) leaves a placeholder no journal names. Its marker still
    /// identifies it, and the next session that needs the path removes it.
    #[test]
    fn a_placeholder_whose_journal_was_lost_is_found_by_its_marker() {
        let temp = Temp::new();
        let workspace = temp.0.join("ws");
        fs::create_dir(&workspace).unwrap();
        let state_root = temp.0.join("state");
        let (state, _) = StateDir::open(&state_root, Default::default()).unwrap();
        let paths = file_and_folder(&workspace);
        let mut crashed = state.create_session(Uuid::new_v4()).unwrap();
        crashed.take_placeholders(&paths).unwrap();
        for Placeholder { path, .. } in &paths {
            assert_eq!(marker(path), Some(crashed.id.to_string()));
        }
        // The crash: the process dies and its journal never reached the disk.
        fs::write(crashed.path.join("journal.json"), b"").unwrap();
        let lock = crashed._lock.try_clone().unwrap();
        std::mem::forget(crashed);
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
        let (state, report) = StateDir::open(&state_root, Default::default()).unwrap();
        assert_eq!(
            report,
            RecoveryReport {
                sessions: 1,
                placeholders_removed: 0
            }
        );
        assert!(
            paths.iter().all(|placeholder| placeholder.path.exists()),
            "nothing named them, so recovery could not remove them"
        );
        let mut next = state.create_session(Uuid::new_v4()).unwrap();
        next.take_placeholders(&paths).unwrap();
        for Placeholder { path, .. } in &paths {
            assert_eq!(
                marker(path),
                Some(next.id.to_string()),
                "replaced by the new session's own"
            );
        }
        assert_eq!(next.release_placeholders().unwrap(), 2);
        assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
    }

    #[test]
    fn user_files_are_never_taken_for_placeholders() {
        let temp = Temp::new();
        let (state, _) = StateDir::open(&temp.0.join("state"), Default::default()).unwrap();
        let live = state.create_session(Uuid::new_v4()).unwrap();
        let dead = Uuid::new_v4().to_string();
        let mut cases = Vec::new();
        for (name, content, owner) in [
            ("unmarked-empty", "", None),
            ("marked-with-content", "KEY=1", Some(dead.clone())),
            ("marked-by-live-session", "", Some(live.id.to_string())),
            ("forged-marker", "", Some("../../sessions/x".to_string())),
        ] {
            let workspace = temp.0.join(name);
            fs::create_dir(&workspace).unwrap();
            let env = workspace.join(".env");
            fs::write(&env, content).unwrap();
            if let Some(owner) = &owner {
                set_marker(&env, owner);
            }
            cases.push((name, env, content));
        }
        let mut session = state.create_session(Uuid::new_v4()).unwrap();
        // The user's own settings folder may be empty.
        let settings = temp.0.join("unmarked-empty/.agent-sandbox");
        fs::create_dir(&settings).unwrap();
        session
            .take_placeholders(&[folder(settings.clone())])
            .unwrap();
        session.release_placeholders().unwrap();
        assert!(settings.is_dir());
        for (name, env, content) in &cases {
            session.take_placeholders(&[file(env.clone())]).unwrap();
            assert_eq!(fs::read_to_string(env).unwrap(), *content, "{name}");
            session.release_placeholders().unwrap();
            assert!(env.exists(), "{name} must survive");
        }
        drop(live);
    }

    #[test]
    fn live_sessions_survive_recovery_and_quarantine_records_moves() {
        let temp = Temp::new();
        let workspace = temp.0.join("ws");
        fs::create_dir(&workspace).unwrap();
        let (state, _) = StateDir::open(&temp.0.join("state"), Default::default()).unwrap();
        let session = state.create_session(Uuid::new_v4()).unwrap();
        assert_eq!(state.recover().unwrap().sessions, 0);
        assert!(session.tmp().join("home").is_dir());
        fs::write(workspace.join("key.pem"), b"secret").unwrap();
        let moved = session.quarantine(&[workspace.join("key.pem")]).unwrap();
        assert_eq!(moved, vec![workspace.join("key.pem")]);
        assert!(!workspace.join("key.pem").exists());
        let manifest = fs::read_to_string(
            state
                .root()
                .join("quarantine")
                .join(session.id.to_string())
                .join("manifest.tsv"),
        )
        .unwrap();
        assert!(manifest.contains("key.pem"));
    }
}
