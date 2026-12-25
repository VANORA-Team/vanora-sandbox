//! Empty entries that take the place of protected names while commands run.
//!
//! MXC refuses to create a denied name, but a command can still rename a file
//! or folder to it. Nothing can take the name of a read-only entry that
//! exists, so a missing one gets an empty folder, or an empty file for a path
//! of the policy that may name a file.
//!
//! The user can work with such an entry as if it were missing. `git init`, for
//! example, puts the repository into an empty `.git`. Only the user's own
//! programs can do that, and from then on it belongs to them: a folder is
//! removed only by the call that Windows refuses while it has contents, and a
//! file only while no other program has it open and it is empty.
//!
//! Each command records the placeholders it uses in its private area, and the
//! last one removes them. After a crash the next host does, along with the area.

use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FileDispositionInfo, SetFileInformationByHandle,
};

use super::{
    HostError, denied,
    launcher::areas,
    policy::{FileId, file_id},
    probe_cache::NamedLock,
    transient,
};

const RECORD: &str = "placeholders.json";

#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct Placeholder {
    path: PathBuf,
    id: FileId,
}

/// Creates the missing ones of `names`, or shares those of other commands. The
/// flag tells whether the name gets a folder. An entry of the user stays as it
/// is. On an error nothing new is left behind.
pub fn take(area: &Path, names: &[(PathBuf, bool)]) -> Result<(), HostError> {
    if names.is_empty() {
        return Ok(());
    }
    let _lock = lock().ok_or_else(|| transient(denied("cannot lock the MXC placeholders")))?;
    let others = recorded_by_others(area);
    let mut taken = Vec::new();
    let result = names.iter().try_for_each(|(path, folder)| {
        let (created, id) = match create(path, *folder) {
            Ok(id) => (true, id),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                (false, file_id(&open(path)?)?)
            }
            Err(error) => return Err(error),
        };
        let entry = Placeholder {
            path: path.clone(),
            id,
        };
        if created || others.contains(&entry) {
            taken.push(entry);
        }
        Ok(())
    });
    result.and_then(|()| record(area, &taken)).map_err(|error| {
        remove(&taken, &others);
        // The user may be deleting or creating the same entries right now.
        transient(denied(format!("cannot reserve a protected name: {error}")))
    })
}

/// Removes the placeholders of `area` that no other command uses. Returns
/// whether its record is no longer needed.
pub fn release(area: &Path) -> bool {
    if !area.join(RECORD).exists() {
        return true;
    }
    let Some(_lock) = lock() else {
        return false;
    };
    remove(&recorded(area), &recorded_by_others(area));
    fs::remove_file(area.join(RECORD)).is_ok()
}

fn lock() -> Option<NamedLock> {
    NamedLock::acquire("placeholders")
}

/// Fails if something has the name already.
fn create(path: &Path, folder: bool) -> io::Result<FileId> {
    if !folder {
        return file_id(&File::create_new(path)?);
    }
    fs::create_dir(path)?;
    open(path).and_then(|file| file_id(&file)).inspect_err(|_| {
        let _ = fs::remove_dir(path);
    })
}

fn record(area: &Path, placeholders: &[Placeholder]) -> io::Result<()> {
    if placeholders.is_empty() {
        return Ok(());
    }
    fs::write(area.join(RECORD), serde_json::to_vec(placeholders)?)
}

fn recorded(area: &Path) -> Vec<Placeholder> {
    fs::read(area.join(RECORD))
        .ok()
        .and_then(|data| serde_json::from_slice(&data).ok())
        .unwrap_or_default()
}

/// The record of a host that has crashed counts too, until another host
/// releases it.
fn recorded_by_others(area: &Path) -> Vec<Placeholder> {
    areas()
        .filter(|other| other != area)
        .flat_map(|other| recorded(&other))
        .collect()
}

fn remove(placeholders: &[Placeholder], others: &[Placeholder]) {
    for entry in placeholders.iter().filter(|entry| !others.contains(entry)) {
        // Whoever uses the entry now, or has replaced it, keeps it.
        let _ = remove_one(entry);
    }
}

fn remove_one(entry: &Placeholder) -> io::Result<()> {
    let ours = |file: &File| file_id(file).map(|id| id == entry.id);
    let file = open(&entry.path)?;
    if !ours(&file)? {
        return Ok(());
    }
    if file.metadata()?.is_dir() {
        return fs::remove_dir(&entry.path);
    }
    drop(file);
    // While this handle is open, no other program can open the file. If one
    // has it open already, this fails.
    let file = OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&entry.path)?;
    if !ours(&file)? || file.metadata()?.len() != 0 {
        return Ok(());
    }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: The handle is live and the buffer matches the information class.
    let deleted = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if deleted == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Asking for attributes only leaves the entry free for any use by others.
fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}
