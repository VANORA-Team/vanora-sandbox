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
//!
//! The broker does all of this as SYSTEM in folders the sandbox can change,
//! and a sandboxed command can rename such a folder and leave a junction in
//! its place. Every file the broker creates, moves or deletes there is
//! therefore reached one folder at a time from its volume root, without
//! following a reparse point and with each folder held open so that it
//! cannot be renamed meanwhile ([`PinnedFolder`]), and is then changed
//! through its own handle rather than its path.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_NOT_SAME_DEVICE,
    ERROR_NOTIFY_ENUM_DIR, ERROR_PATH_NOT_FOUND, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, DELETE, FILE_ACTION_ADDED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
    FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_NAME_INFO, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_INFORMATION, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FileBasicInfo,
    FileDispositionInfo, FileDispositionInfoEx, FileNameInfo, FileRenameInfo, FindClose,
    FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
    GetFileInformationByHandle, GetFileInformationByHandleEx, OPEN_EXISTING, ReadDirectoryChangesW,
    SetFileInformationByHandle, WIN32_FIND_DATAW,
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

use super::ensure_delete_child_guard;
use super::handles::OwnedHandle;
use super::{wide, win32_error};

/// Marks a placeholder the broker created, so a later broker can tell it from
/// a user's empty file after a crash.
const SENTINEL_STREAM: &str = ":vanora-sandbox-sentinel";

/// Names a placeholder while the broker sets it up, before it takes the
/// protected name. One that a stopped broker left is removed by the next.
const TEMPORARY_PREFIX: &str = ".vanora-sandbox-placeholder-";

/// Opens the object a name holds, never what a reparse point leads to, and
/// opens folders as well as files.
const NO_FOLLOW: u32 = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// Without FILE_SHARE_DELETE nobody can rename or delete the object while
/// the handle is open.
const SHARE_PINNED: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    volume: u32,
    index: u64,
}

/// The file identity of each of `paths` that exists, taken when a workload
/// starts, for [`replaced_objects`] when it ends.
pub(crate) fn object_identities(paths: &[String]) -> BTreeMap<String, FileIdentity> {
    paths
        .iter()
        .filter_map(|path| Some((path.clone(), file_facts(path)?.identity)))
        .collect()
}

/// The paths of `identities` that a different object holds now.
///
/// Comparing deny paths before and after a workload cannot tell: the path is
/// in both sets. A workload that renamed a folder above a denied file, such
/// as an inner workspace inside an outer one, or deleted a placeholder
/// through a folder that allows it, could put a file of its own at the denied
/// path. A file only written to keeps its identity; the deny ACE keeps the
/// sandbox from writing it, so only the user can have.
pub(crate) fn replaced_objects(identities: &BTreeMap<String, FileIdentity>) -> Vec<String> {
    identities
        .iter()
        .filter(|(path, identity)| {
            file_facts(path).is_some_and(|facts| facts.identity != **identity)
        })
        .map(|(path, _)| path.clone())
        .collect()
}

struct FileFacts {
    identity: FileIdentity,
    size: u64,
    attributes: u32,
}

impl FileFacts {
    /// An empty plain file, as the broker creates a placeholder.
    fn is_untouched(&self) -> bool {
        self.size == 0
            && self.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
    }
}

fn file_facts(path: &str) -> Option<FileFacts> {
    let handle = open_object(path, FILE_READ_ATTRIBUTES, SHARE_ALL, OPEN_EXISTING, 0).ok()?;
    handle_facts(&handle).ok()
}

/// Opens `path` without following a reparse point in its last component. A
/// failure returns the Win32 error code, so that callers can tell a missing
/// object from one they cannot open.
fn open_object(
    path: &str,
    access: u32,
    share: u32,
    disposition: u32,
    attributes: u32,
) -> Result<OwnedHandle, u32> {
    let raw = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            access,
            share,
            null(),
            disposition,
            attributes | NO_FOLLOW,
            null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: CreateFileW returned this live handle, and nothing else owns it.
    unsafe { OwnedHandle::from_raw(raw, "CreateFileW") }.map_err(|_| 0)
}

fn handle_facts(handle: &OwnedHandle) -> Result<FileFacts, SandboxError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle.raw(), &mut info) } == 0 {
        return Err(win32_error(ErrorStage::Acl, "GetFileInformationByHandle"));
    }
    Ok(FileFacts {
        identity: FileIdentity {
            volume: info.dwVolumeSerialNumber,
            index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        },
        size: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
        attributes: info.dwFileAttributes,
    })
}

/// The path of the object `handle` refers to, from the root of its volume,
/// as the file system resolved it: an open that went through a reparse
/// point reports where the reparse point led, not the name it was given.
fn handle_name(handle: &OwnedHandle) -> Result<String, SandboxError> {
    // DWORD-aligned, as FILE_NAME_INFO requires, with room for the longest
    // path Windows allows.
    let mut buffer = vec![0u32; 16 * 1024 + 1];
    let size = (buffer.len() * 4) as u32;
    if unsafe {
        GetFileInformationByHandleEx(handle.raw(), FileNameInfo, buffer.as_mut_ptr().cast(), size)
    } == 0
    {
        return Err(win32_error(ErrorStage::Acl, "GetFileInformationByHandleEx"));
    }
    let info = buffer.as_ptr().cast::<FILE_NAME_INFO>();
    let units = (unsafe { (*info).FileNameLength } as usize / 2).min(buffer.len() * 2 - 2);
    let name = unsafe {
        std::slice::from_raw_parts(std::ptr::addr_of!((*info).FileName).cast::<u16>(), units)
    };
    Ok(String::from_utf16_lossy(name))
}

/// Whether `child`, a path a handle reports, names an entry of the folder
/// whose handle reports `folder`.
fn is_direct_child(folder: &str, child: &str) -> bool {
    let (folder, child) = (folder.to_uppercase(), child.to_uppercase());
    let Some(rest) = child.strip_prefix(folder.as_str()) else {
        return false;
    };
    let name = if folder.ends_with('\\') {
        Some(rest)
    } else {
        rest.strip_prefix('\\')
    };
    name.is_some_and(|name| !name.is_empty() && !name.contains('\\'))
}

/// Splits an absolute path into its volume root (`C:\` or
/// `\\server\share\`) and the names below it. Device paths, streams and
/// relative components have no place in the paths the broker walks.
fn split_volume(path: &str) -> Option<(String, Vec<&str>)> {
    let (volume_root, rest) = if let Some(unc) = path.strip_prefix(r"\\") {
        if unc.starts_with(['?', '.']) {
            return None;
        }
        let mut parts = unc.splitn(3, '\\');
        let server = parts.next().filter(|part| !part.is_empty())?;
        let share = parts.next().filter(|part| !part.is_empty())?;
        (format!(r"\\{server}\{share}\"), parts.next().unwrap_or(""))
    } else {
        let bytes = path.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || bytes[2] != b'\\'
        {
            return None;
        }
        (path[..3].to_owned(), &path[3..])
    };
    let components = rest
        .split('\\')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    if components
        .iter()
        .any(|component| matches!(*component, "." | "..") || component.contains([':', '/']))
    {
        return None;
    }
    Some((volume_root, components))
}

fn path_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Acl, "DenyWritePath", message)
}

fn open_error(path: &str, code: u32) -> SandboxError {
    path_error(format!("cannot open {path}")).with_win32_error(code)
}

/// Deletes the object `handle` refers to, whatever its name leads to now.
fn delete_by_handle(handle: &OwnedHandle) -> Result<(), SandboxError> {
    // POSIX semantics take the name away at once, even while other handles
    // are open; file systems without them get the classic disposition.
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    let deleted = unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileDispositionInfoEx,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } != 0;
    if deleted {
        return Ok(());
    }
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    if unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::Acl,
            "SetFileInformationByHandle(FileDispositionInfo)",
        ));
    }
    Ok(())
}

/// Renames the object `handle` refers to to `destination`, a full path,
/// failing if that exists. A failure returns the Win32 error code.
fn rename_by_handle(handle: &OwnedHandle, destination: &str) -> Result<(), u32> {
    let name = long_path(destination).encode_utf16().collect::<Vec<_>>();
    let offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = offset + (name.len() + 1) * 2;
    // Aligned for the handle the structure holds. Zeroed, so the name is
    // terminated, `RootDirectory` is null and `ReplaceIfExists` is false.
    let mut buffer = vec![0u64; size.div_ceil(8)];
    unsafe {
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        (*info).FileNameLength = (name.len() * 2) as u32;
        let target = buffer.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>();
        std::ptr::copy_nonoverlapping(name.as_ptr(), target, name.len());
    }
    if unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileRenameInfo,
            buffer.as_ptr().cast(),
            size as u32,
        )
    } == 0
    {
        return Err(unsafe { GetLastError() });
    }
    Ok(())
}

/// `path` in the `\\?\` form, which has no length limit, when it is a plain
/// absolute path that the form leaves meaning the same.
fn long_path(path: &str) -> String {
    let plain = !path.contains('/')
        && !path
            .split('\\')
            .any(|component| matches!(component, "." | ".."));
    if !plain || path.starts_with(r"\\?\") {
        return path.to_owned();
    }
    if let Some(unc) = path.strip_prefix(r"\\") {
        return format!(r"\\?\UNC\{unc}");
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 3 && bytes[1] == b':' && bytes[2] == b'\\' {
        return format!(r"\\?\{path}");
    }
    path.to_owned()
}

/// Clears the hidden attribute of the object `handle` refers to.
fn clear_hidden(handle: &OwnedHandle, attributes: u32) {
    let remaining = attributes & !FILE_ATTRIBUTE_HIDDEN;
    // Zero times are left as they are, and so would zero attributes be.
    let info = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: if remaining == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            remaining
        },
    };
    unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileBasicInfo,
            (&raw const info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
}

/// What a walk down to a folder found.
enum Walk {
    Pinned(PinnedFolder),
    /// A folder on the way does not exist.
    Missing,
    /// A folder on the way is a reparse point or no folder, or changed while
    /// the walk opened it.
    Unsafe(String),
}

/// A folder held open together with every folder above it, up to the volume
/// root.
///
/// Each folder was opened without following a reparse point and checked, by
/// the path the file system reports for its handle, to be an entry of the
/// folder above it, so its path leads through no junction or symbolic link.
/// No handle shares delete access, so none of the folders can be renamed or
/// deleted, and therefore not replaced, while this value lives. A folder can
/// still be turned into a junction in place, but only while it is empty:
/// every folder above holds the next one, and whatever the broker opens in
/// the last one is checked to be its entry before the broker relies on it.
///
/// The walk starts at the volume root rather than at the write root: the
/// folders between them are as untrusted for a workspace inside another
/// workspace, and the delete guards already refuse a write root that a
/// reparse point leads to.
struct PinnedFolder {
    path: String,
    /// The folder's path from the volume root, as its handle reports it.
    name: String,
    volume: u32,
    _chain: Vec<OwnedHandle>,
}

/// An entry of a [`PinnedFolder`], open without following a reparse point.
struct Child {
    handle: OwnedHandle,
    facts: FileFacts,
}

impl PinnedFolder {
    fn open(folder: &str) -> Result<Walk, SandboxError> {
        let Some((volume_root, components)) = split_volume(folder) else {
            return Ok(Walk::Unsafe(format!(
                "{folder} is not a plain absolute path"
            )));
        };
        let mut prefixes = vec![volume_root];
        for component in components {
            let last = prefixes.last().expect("the volume root");
            let separator = if last.ends_with('\\') { "" } else { "\\" };
            let next = format!("{last}{separator}{component}");
            prefixes.push(next);
        }
        let mut chain = Vec::with_capacity(prefixes.len());
        let mut name = String::new();
        let mut volume = 0;
        for path in &prefixes {
            let handle =
                match open_object(path, FILE_READ_ATTRIBUTES, SHARE_PINNED, OPEN_EXISTING, 0) {
                    Ok(handle) => handle,
                    Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => return Ok(Walk::Missing),
                    Err(code) => return Err(open_error(path, code)),
                };
            let facts = handle_facts(&handle)?;
            if facts.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Ok(Walk::Unsafe(format!("{path} is a reparse point")));
            }
            if facts.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                return Ok(Walk::Unsafe(format!("{path} is not a folder")));
            }
            let reported = handle_name(&handle)?;
            if !chain.is_empty()
                && (facts.identity.volume != volume || !is_direct_child(&name, &reported))
            {
                return Ok(Walk::Unsafe(format!("{path} changed while it was opened")));
            }
            name = reported;
            volume = facts.identity.volume;
            chain.push(handle);
        }
        Ok(Walk::Pinned(Self {
            path: prefixes.pop().expect("the volume root"),
            name,
            volume,
            _chain: chain,
        }))
    }

    fn child_path(&self, name: &str) -> String {
        if self.path.ends_with('\\') {
            format!("{}{name}", self.path)
        } else {
            format!("{}\\{name}", self.path)
        }
    }

    /// Opens the entry `name` of the folder; `None` when there is none.
    fn open_child(
        &self,
        name: &str,
        access: u32,
        share: u32,
    ) -> Result<Option<Child>, SandboxError> {
        let path = self.child_path(name);
        let handle = match open_object(&path, access, share, OPEN_EXISTING, 0) {
            Ok(handle) => handle,
            Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => return Ok(None),
            Err(code) => return Err(open_error(&path, code)),
        };
        let facts = self.verify_child(&handle, &path)?;
        Ok(Some(Child { handle, facts }))
    }

    /// Checks that `handle`, opened as `path`, is an entry of this folder:
    /// the folder may have become a junction while it was empty.
    fn verify_child(&self, handle: &OwnedHandle, path: &str) -> Result<FileFacts, SandboxError> {
        let facts = handle_facts(handle)?;
        if facts.identity.volume != self.volume
            || !is_direct_child(&self.name, &handle_name(handle)?)
        {
            return Err(path_error(format!(
                "{path} does not lead to an entry of its folder"
            )));
        }
        Ok(facts)
    }

    /// The marker stream of the entry `name`, opened with `access`, when the
    /// entry has one and is the object with `identity`. A stream has its
    /// file's identity, which also proves the name still leads to the object
    /// the caller holds.
    fn marker(&self, name: &str, identity: FileIdentity, access: u32) -> Option<OwnedHandle> {
        let path = format!("{}{SENTINEL_STREAM}", self.child_path(name));
        let stream = open_object(
            &path,
            access | FILE_READ_ATTRIBUTES,
            SHARE_ALL,
            OPEN_EXISTING,
            0,
        )
        .ok()?;
        (handle_facts(&stream).ok()?.identity == identity).then_some(stream)
    }

    /// The identity of the entry `name` when it is an untouched placeholder.
    fn sentinel_identity(&self, name: &str) -> Result<Option<FileIdentity>, SandboxError> {
        let Some(child) = self.open_child(name, FILE_READ_ATTRIBUTES, SHARE_ALL)? else {
            return Ok(None);
        };
        let identity = child.facts.identity;
        Ok(
            (child.facts.is_untouched() && self.marker(name, identity, 0).is_some())
                .then_some(identity),
        )
    }

    /// Creates an empty hidden placeholder for the entry `name`, spelled in
    /// lower case: policy paths are upper case, lookups are case-insensitive
    /// either way, and lower case suits names such as `.env`.
    ///
    /// The file gets its marker under a temporary name and only then takes
    /// `name`, by a rename that fails if `name` exists. A crash never leaves
    /// a hidden file without a marker at the protected path, which no broker
    /// would adopt and which the user's tools could not replace.
    fn create_sentinel(&self, name: &str) -> Result<(String, FileIdentity), SandboxError> {
        let temporary = self.child_path(&format!(
            "{TEMPORARY_PREFIX}{}",
            uuid::Uuid::new_v4().simple()
        ));
        // Held without FILE_SHARE_DELETE, the file keeps its temporary name,
        // and the folder, which holds it, cannot become a junction meanwhile.
        let file = open_object(
            &temporary,
            DELETE | FILE_READ_ATTRIBUTES,
            SHARE_PINNED,
            CREATE_NEW,
            FILE_ATTRIBUTE_HIDDEN,
        )
        .map_err(|code| {
            sentinel_error(format!("cannot create {temporary}")).with_win32_error(code)
        })?;
        let placed = (|| {
            let identity = self.verify_child(&file, &temporary)?.identity;
            let marker = open_object(
                &format!("{temporary}{SENTINEL_STREAM}"),
                FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                SHARE_ALL,
                CREATE_NEW,
                0,
            )
            .map_err(|code| {
                sentinel_error(format!("cannot mark {temporary}")).with_win32_error(code)
            })?;
            if handle_facts(&marker)?.identity != identity {
                return Err(sentinel_error(format!(
                    "the marker of {temporary} is on another file"
                )));
            }
            drop(marker);
            let created = self.child_path(&name.to_lowercase());
            rename_by_handle(&file, &created).map_err(|code| {
                sentinel_error(format!("cannot move the placeholder to {created}"))
                    .with_win32_error(code)
            })?;
            self.verify_child(&file, &created)?;
            Ok((created, identity))
        })();
        if placed.is_err() {
            // Through the handle, so that only the file just created goes,
            // wherever its name leads now.
            let _ = delete_by_handle(&file);
        }
        placed
    }

    /// Removes the temporary placeholders that a broker which stopped while
    /// making one left in the folder: those with the marker, and empty hidden
    /// ones it stopped before marking.
    fn remove_stale_placeholders(&self) {
        let pattern = self.child_path(&format!("{TEMPORARY_PREFIX}*"));
        // SAFETY: plain data, for FindFirstFileExW to fill.
        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        let find = unsafe {
            FindFirstFileExW(
                wide(&pattern).as_ptr(),
                FindExInfoBasic,
                (&raw mut data).cast(),
                FindExSearchNameMatch,
                null(),
                0,
            )
        };
        if find == INVALID_HANDLE_VALUE {
            return;
        }
        let mut names = Vec::new();
        loop {
            let length = data
                .cFileName
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(data.cFileName.len());
            names.push(String::from_utf16_lossy(&data.cFileName[..length]));
            if unsafe { FindNextFileW(find, &mut data) } == 0 {
                break;
            }
        }
        unsafe { FindClose(find) };
        // The listing went by path; each entry is checked by handle.
        for name in names {
            if name.to_ascii_lowercase().starts_with(TEMPORARY_PREFIX) {
                let _ = self.remove_stale_placeholder(&name);
            }
        }
    }

    fn remove_stale_placeholder(&self, name: &str) -> Result<(), SandboxError> {
        let Some(child) = self.open_child(name, DELETE | FILE_READ_ATTRIBUTES, SHARE_ALL)? else {
            return Ok(());
        };
        let facts = &child.facts;
        if facts.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Ok(());
        }
        let marked = self.marker(name, facts.identity, 0).is_some();
        let unmarked = facts.size == 0 && facts.attributes & FILE_ATTRIBUTE_HIDDEN != 0;
        if marked || unmarked {
            delete_by_handle(&child.handle)?;
        }
        Ok(())
    }
}

/// Removes the placeholder at `path` if it is still the object the broker
/// created and still empty. A placeholder someone wrote to is a real file
/// now: it keeps its content and loses only the marker and the hidden flag.
fn remove_sentinel(path: &str, identity: FileIdentity) -> Result<(), SandboxError> {
    let Some((parent, name)) = path.rsplit_once('\\') else {
        return Ok(());
    };
    // A folder that is gone, or that a reparse point now leads to, holds
    // nothing the broker may touch.
    let Walk::Pinned(folder) = PinnedFolder::open(parent)? else {
        return Ok(());
    };
    let Some(file) = folder.open_child(
        name,
        FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        SHARE_ALL,
    )?
    else {
        return Ok(());
    };
    if file.facts.identity != identity {
        return Ok(());
    }
    if file.facts.is_untouched() && folder.marker(name, identity, 0).is_some() {
        // Delete access is asked for only here: a tool that holds the file
        // without sharing delete must not keep a written placeholder from
        // losing its hidden flag.
        let Some(placeholder) =
            folder.open_child(name, DELETE | FILE_READ_ATTRIBUTES, SHARE_ALL)?
        else {
            return Ok(());
        };
        if placeholder.facts.identity != identity {
            return Ok(());
        }
        return delete_by_handle(&placeholder.handle);
    }
    if let Some(marker) = folder.marker(name, identity, DELETE) {
        let _ = delete_by_handle(&marker);
    }
    clear_hidden(&file.handle, file.facts.attributes);
    Ok(())
}

fn sentinel_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Acl, "DenyWriteSentinel", message)
}

/// Checks that the path still names an empty file with its placeholder marker.
pub(crate) fn is_deny_write_placeholder(path: &Path) -> bool {
    let Some(path) = path.to_str() else {
        return false;
    };
    let Ok(path) = normalize_windows_path(path) else {
        return false;
    };
    let Some((parent, name)) = path.rsplit_once('\\') else {
        return false;
    };
    let Ok(Walk::Pinned(folder)) = PinnedFolder::open(parent) else {
        return false;
    };
    folder
        .sentinel_identity(name)
        .is_ok_and(|identity| identity.is_some())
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
    state: Mutex<SentinelState>,
}

#[derive(Default)]
struct SentinelState {
    /// Per normalized path: the placeholder as created, its identity, and
    /// the number of sessions that hold it.
    entries: BTreeMap<String, (String, FileIdentity, usize)>,
    /// Folders this broker has cleared of temporary placeholders.
    swept: BTreeSet<String>,
}

impl DenySentinels {
    /// Ensures a placeholder for every missing exact denyWrite path inside a
    /// write root whose parent directory exists. Returns the normalized paths
    /// this session holds; pass them to [`Self::release`].
    pub(crate) fn acquire(&self, policy: &PolicySnapshot) -> Result<Vec<String>, SandboxError> {
        self.acquire_with(policy, None)
    }

    /// [`Self::acquire`], which first puts the delete guard of
    /// [`ensure_delete_child_guard`] for `account_sid` on the folder of each
    /// path, while the walk holds that folder. A folder that a workload
    /// renamed away and made again since the session started lacks the
    /// guard, and a placeholder in it could be deleted through the folder.
    pub(crate) fn acquire_guarded(
        &self,
        policy: &PolicySnapshot,
        account_sid: &str,
    ) -> Result<Vec<String>, SandboxError> {
        self.acquire_with(policy, Some(account_sid))
    }

    fn acquire_with(
        &self,
        policy: &PolicySnapshot,
        guard: Option<&str>,
    ) -> Result<Vec<String>, SandboxError> {
        let mut acquired = Vec::new();
        let result = (|| {
            let mut state = self.state.lock().map_err(|_| sentinel_error("poisoned"))?;
            for raw in &policy.policy.deny_write {
                if is_glob(raw) {
                    continue;
                }
                let path = normalize_windows_path(raw)?;
                if acquire_one(&mut state, &path, &policy.policy.write_roots, guard)? {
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
        let mut state = self.state.lock().map_err(|_| sentinel_error("poisoned"))?;
        let mut first_error = None;
        for path in paths {
            let Some((_, _, users)) = state.entries.get_mut(path) else {
                continue;
            };
            *users -= 1;
            if *users == 0 {
                let (created, identity, _) = state.entries.remove(path).expect("entry exists");
                if let Err(error) = remove_sentinel(&created, identity) {
                    first_error.get_or_insert(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

fn acquire_one(
    state: &mut SentinelState,
    path: &str,
    write_roots: &[String],
    guard: Option<&str>,
) -> Result<bool, SandboxError> {
    if !write_roots
        .iter()
        .any(|root| path != root && is_same_or_child(path, root))
    {
        return Ok(false);
    }
    let Some((parent, name)) = path.rsplit_once('\\') else {
        return Ok(false);
    };
    // Without a parent there is no place for a placeholder; quarantine at
    // session end covers the path instead. Neither is there one behind a
    // reparse point: SYSTEM would create it wherever that leads.
    let Walk::Pinned(folder) = PinnedFolder::open(parent)? else {
        return Ok(false);
    };
    if let Some(account_sid) = guard {
        ensure_delete_child_guard(parent, account_sid)?;
    }
    if state.swept.insert(parent.to_owned()) {
        folder.remove_stale_placeholders();
    }
    if let Some((_, identity, users)) = state.entries.get_mut(path) {
        if folder.sentinel_identity(name)? == Some(*identity) {
            *users += 1;
            return Ok(true);
        }
        state.entries.remove(path);
    }
    if folder
        .open_child(name, FILE_READ_ATTRIBUTES, SHARE_ALL)?
        .is_none()
    {
        let (created, identity) = folder.create_sentinel(name)?;
        state
            .entries
            .insert(path.to_owned(), (created, identity, 1));
        return Ok(true);
    }
    // A placeholder left by a broker that stopped before removing it.
    Ok(match folder.sentinel_identity(name)? {
        Some(identity) => {
            state
                .entries
                .insert(path.to_owned(), (path.to_owned(), identity, 1));
            true
        }
        None => false,
    })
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
                // The watcher reports names as they were when they changed,
                // and a folder on the way may be a junction by now, which a
                // look by path would go through. Such names are left out, as
                // the scan leaves out everything below a junction.
                let root = Path::new(root);
                let mut folders = BTreeSet::new();
                index.matches.retain(|path| {
                    let path = Path::new(path);
                    reached_without_reparse(root, path, &mut folders)
                        && fs::symlink_metadata(path).is_ok()
                });
                for path in changes.paths {
                    if reached_without_reparse(root, &path, &mut folders) {
                        scan_tree(&path, patterns, config, &mut index.matches)?;
                    }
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

/// Whether every folder between `root` and `path` is a plain folder, so that
/// a look at `path` by name goes through no junction. `known` keeps the
/// folders found plain during one check.
fn reached_without_reparse(root: &Path, path: &Path, known: &mut BTreeSet<PathBuf>) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let mut folder = root.to_path_buf();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        if components.peek().is_none() {
            break;
        }
        folder.push(component);
        if known.contains(&folder) {
            continue;
        }
        match fs::symlink_metadata(&folder) {
            Ok(metadata) if metadata.is_dir() && !is_reparse(&metadata) => {
                known.insert(folder.clone());
            }
            _ => return false,
        }
    }
    true
}

fn index_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::PolicyResolve, "DenyWriteIndex", message)
}

/// Moves `paths` into `<quarantine_root>\<session>` and records each move in
/// `manifest.tsv` there. A file that cannot go there, because there is no
/// quarantine folder or it is on another volume, is deleted: it appeared
/// during the session under a denied name. A folder is only ever moved. An
/// object whose identity is in `kept`, the denied objects the workload
/// started with ([`object_identities`]), stays where it is.
///
/// The paths name objects in folders the sandbox could change. Each one is
/// reached from its volume root without following a reparse point
/// ([`PinnedFolder`]) and then moved or deleted through its handle, so that a
/// junction a command left in the place of a folder cannot make SYSTEM move
/// or delete what the junction leads to.
pub(crate) fn quarantine_objects(
    paths: &[String],
    kept: &BTreeMap<String, FileIdentity>,
    quarantine_root: Option<&Path>,
    session_id: SessionId,
) -> Result<(), SandboxError> {
    if paths.is_empty() {
        return Ok(());
    }
    let kept = kept.values().copied().collect::<Vec<_>>();
    // The quarantine folder is the broker's own, below its state folder.
    let folder = quarantine_root
        .map(|root| root.join(session_id.to_string()))
        .filter(|folder| fs::create_dir_all(folder).is_ok());
    let mut first_error = None;
    for path in paths {
        if let Err(error) = quarantine_one(path, &kept, folder.as_deref()) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn quarantine_one(
    path: &str,
    kept: &[FileIdentity],
    folder: Option<&Path>,
) -> Result<(), SandboxError> {
    let refused =
        |reason: &str| index_error(format!("left denyWrite object {path} in place: {reason}"));
    let Some((parent, name)) = path.rsplit_once('\\') else {
        return Err(refused("it has no folder"));
    };
    let parent = match PinnedFolder::open(parent)? {
        Walk::Pinned(parent) => parent,
        // Gone since the check: nothing to move.
        Walk::Missing => return Ok(()),
        Walk::Unsafe(reason) => return Err(refused(reason.as_str())),
    };
    let Some(object) = parent.open_child(name, DELETE | FILE_READ_ATTRIBUTES, SHARE_ALL)? else {
        return Ok(());
    };
    if kept.contains(&object.facts.identity) {
        // A denied object the workload started with, which a renamed folder
        // brought here: the user's file, still under its own deny ACE.
        return Err(refused("it is a protected object the command started with"));
    }
    let failed_move = match folder {
        Some(folder) => match move_into(&object.handle, folder, path) {
            Ok(destination) => {
                let _ = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(folder.join("manifest.tsv"))
                    .and_then(|mut manifest| {
                        writeln!(manifest, "{path}\t{}", destination.display())
                    });
                return Ok(());
            }
            Err(code) => Some(code),
        },
        None => None,
    };
    // Removing a folder would delete what it holds, entry by entry, as
    // SYSTEM; a file, or a link itself, is deleted only where there is no
    // quarantine folder on its volume to move it to.
    let is_folder = object.facts.attributes
        & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
        == FILE_ATTRIBUTE_DIRECTORY;
    match failed_move {
        None | Some(ERROR_NOT_SAME_DEVICE) if !is_folder => delete_by_handle(&object.handle)
            .map_err(|error| SandboxError {
                message: format!("cannot delete denyWrite object {path}"),
                ..error
            }),
        None => Err(refused(
            "a folder is only moved, and there is no quarantine folder",
        )),
        Some(code) => Err(refused("it cannot be moved").with_win32_error(code)),
    }
}

/// Moves the object `handle` refers to into `folder`, under a name made from
/// its `path`. Returns where it went, or the Win32 error code.
fn move_into(handle: &OwnedHandle, folder: &Path, path: &str) -> Result<PathBuf, u32> {
    let name = quarantine_name(path);
    let mut code = 0;
    for attempt in 0..2 {
        // The same path can appear in two workloads of one session.
        let name = if attempt == 0 {
            name.clone()
        } else {
            format!("{}-{name}", uuid::Uuid::new_v4().simple())
        };
        let destination = folder.join(name);
        match rename_by_handle(handle, &destination.to_string_lossy()) {
            Ok(()) => return Ok(destination),
            Err(error @ (ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS)) => code = error,
            Err(error) => return Err(error),
        }
    }
    Err(code)
}

/// A file name for `path` in the quarantine folder. A name holds at most 255
/// UTF-16 units; the end of a path says most about it, and the manifest keeps
/// the whole.
fn quarantine_name(path: &str) -> String {
    let name = path
        .replace(['\\', ':'], "_")
        .encode_utf16()
        .collect::<Vec<_>>();
    String::from_utf16_lossy(&name[name.len().saturating_sub(200)..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{EnvironmentPolicy, NetworkMode, NetworkPolicy, Policy, ProcessPolicy};
    use std::os::windows::fs::MetadataExt;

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

    fn is_placeholder(path: &Path) -> bool {
        let text = path.to_string_lossy();
        let (folder, name) = text.rsplit_once('\\').unwrap();
        let Walk::Pinned(folder) = PinnedFolder::open(folder).unwrap() else {
            return false;
        };
        folder.sentinel_identity(name).unwrap().is_some()
    }

    fn has_marker(path: &Path) -> bool {
        fs::metadata(format!("{}{SENTINEL_STREAM}", path.display())).is_ok()
    }

    /// Makes `link` a junction to `target`, as `mklink /J` does without any
    /// privilege. False where the shell cannot, and the caller skips.
    fn junction(link: &Path, target: &Path) -> bool {
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .is_ok_and(|output| output.status.success());
        if !made {
            eprintln!("skipped: cannot create a junction at {}", link.display());
        }
        made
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
        assert!(is_placeholder(&env));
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
        assert!(!has_marker(&env));
        assert_eq!(
            fs::metadata(&env).unwrap().file_attributes() & FILE_ATTRIBUTE_HIDDEN,
            0
        );
    }

    #[test]
    fn a_placeholder_is_marked_before_it_takes_its_name_and_leftovers_go() {
        let root = TempDir::new();
        // What a broker that stopped while making a placeholder leaves: one
        // marked, and one it stopped before marking.
        let marked = root.0.join(format!("{TEMPORARY_PREFIX}0"));
        fs::write(&marked, b"").unwrap();
        fs::write(format!("{}{SENTINEL_STREAM}", marked.display()), b"").unwrap();
        let unmarked = root.0.join(format!("{TEMPORARY_PREFIX}1"));
        fs::write(&unmarked, b"").unwrap();
        hide(&unmarked);
        // A file with content is not the broker's.
        let notes = root.0.join(format!("{TEMPORARY_PREFIX}notes"));
        fs::write(&notes, b"keep").unwrap();

        let snapshot = policy(&root.text(), vec![format!(r"{}\.env", root.text())]);
        let sentinels = DenySentinels::default();
        let held = sentinels.acquire(&snapshot).unwrap();
        let mut names = fs::read_dir(&root.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            [".env".to_owned(), format!("{TEMPORARY_PREFIX}notes")]
        );
        let env = root.0.join(".env");
        assert!(is_placeholder(&env));
        assert_ne!(
            fs::metadata(&env).unwrap().file_attributes() & FILE_ATTRIBUTE_HIDDEN,
            0
        );
        sentinels.release(&held).unwrap();
        assert!(!env.exists());
    }

    fn hide(path: &Path) {
        let attributes = fs::metadata(path).unwrap().file_attributes();
        let changed = unsafe {
            windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(
                wide(&path.to_string_lossy()).as_ptr(),
                attributes | FILE_ATTRIBUTE_HIDDEN,
            )
        };
        assert_ne!(changed, 0);
    }

    #[test]
    fn placeholders_are_never_created_through_a_junction() {
        let root = TempDir::new();
        let elsewhere = TempDir::new();
        fs::create_dir(elsewhere.0.join("config")).unwrap();
        if !junction(&root.0.join("app"), &elsewhere.0) {
            return;
        }
        // The folder of the second path is a plain folder, reached through
        // the junction.
        let snapshot = policy(
            &root.text(),
            vec![
                format!(r"{}\app\.env", root.text()),
                format!(r"{}\app\config\.env", root.text()),
            ],
        );
        let sentinels = DenySentinels::default();
        assert!(sentinels.acquire(&snapshot).unwrap().is_empty());
        assert_eq!(fs::read_dir(&elsewhere.0).unwrap().count(), 1);
        assert_eq!(fs::read_dir(elsewhere.0.join("config")).unwrap().count(), 0);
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
    fn a_denied_object_another_one_took_the_place_of_is_reported() {
        let root = TempDir::new();
        let env = format!(r"{}\.env", root.text());
        let snapshot = policy(&root.text(), vec![env.clone()]);
        let sentinels = DenySentinels::default();
        let held = sentinels.acquire(&snapshot).unwrap();
        assert_eq!(held.len(), 1);
        // A user's file in a folder that a rename could move away.
        fs::create_dir(root.0.join("app")).unwrap();
        let inner = format!(r"{}\app\.env", root.text());
        fs::write(&inner, b"USER=1\n").unwrap();
        let mut paths = held.clone();
        paths.push(inner.clone());
        let identities = object_identities(&paths);
        assert_eq!(identities.len(), 2);
        assert!(replaced_objects(&identities).is_empty());

        // Written to, the placeholder is still the same object.
        let placeholder = root.0.join(".env");
        fs::OpenOptions::new()
            .write(true)
            .open(&placeholder)
            .unwrap()
            .write_all(b"USER=1\n")
            .unwrap();
        assert!(replaced_objects(&identities).is_empty());

        // Deleted and created again, or its folder moved away and made again:
        // the name holds another object.
        fs::remove_file(&placeholder).unwrap();
        fs::write(&placeholder, b"EVIL=1\n").unwrap();
        fs::rename(root.0.join("app"), root.0.join("app2")).unwrap();
        fs::create_dir(root.0.join("app")).unwrap();
        fs::write(&inner, b"EVIL=1\n").unwrap();
        let mut replaced = replaced_objects(&identities);
        replaced.sort();
        let mut expected = paths.clone();
        expected.sort();
        assert_eq!(replaced, expected);

        // Gone, nothing has its place.
        fs::remove_file(&placeholder).unwrap();
        fs::remove_file(&inner).unwrap();
        assert!(replaced_objects(&identities).is_empty());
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
        // The watcher reports changes asynchronously; materialize until the
        // index has applied them rather than sleeping for a guessed time.
        let expected = BTreeSet::from(["MOVED.PEM".to_owned(), "NEW.PEM".to_owned()]);
        let mut names = BTreeSet::new();
        for _ in 0..10_000 {
            names = index
                .materialize(&snapshot, &config)
                .unwrap()
                .deny_paths
                .iter()
                .map(|path| path.rsplit('\\').next().unwrap().to_owned())
                .collect();
            if names == expected {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(names, expected);
    }

    #[test]
    fn quarantine_moves_objects_and_records_them() {
        let root = TempDir::new();
        let quarantine_root = TempDir::new();
        let planted = root.0.join("planted.pem");
        fs::write(&planted, b"x").unwrap();
        let session = uuid::Uuid::new_v4();
        let none = BTreeMap::new();
        let path = planted.to_string_lossy().into_owned();
        quarantine_objects(
            std::slice::from_ref(&path),
            &none,
            Some(&quarantine_root.0),
            session,
        )
        .unwrap();
        assert!(!planted.exists());
        let folder = quarantine_root.0.join(session.to_string());
        let manifest = fs::read_to_string(folder.join("manifest.tsv")).unwrap();
        assert!(manifest.contains("planted.pem"));
        assert_eq!(fs::read(folder.join(quarantine_name(&path))).unwrap(), b"x");
        // The same path again, in a later workload, gets a name of its own.
        fs::write(&planted, b"y").unwrap();
        quarantine_objects(&[path], &none, Some(&quarantine_root.0), session).unwrap();
        assert!(!planted.exists());
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 3);
        // Without a quarantine folder the object is deleted.
        let other = root.0.join("other.pem");
        fs::write(&other, b"x").unwrap();
        quarantine_objects(
            &[other.to_string_lossy().into_owned()],
            &none,
            None,
            session,
        )
        .unwrap();
        assert!(!other.exists());
    }

    #[test]
    fn quarantine_never_follows_a_junction() {
        let root = TempDir::new();
        let quarantine_root = TempDir::new();
        let victim = TempDir::new();
        fs::write(victim.0.join("id.pem"), b"user").unwrap();
        // The command made `a\id.pem`, which the index recorded, then moved
        // `a` away and left a junction to the user's folder in its place.
        if !junction(&root.0.join("a"), &victim.0) {
            return;
        }
        let planted = format!(r"{}\a\id.pem", root.text());
        let session = uuid::Uuid::new_v4();
        let none = BTreeMap::new();
        let moved = quarantine_objects(
            std::slice::from_ref(&planted),
            &none,
            Some(&quarantine_root.0),
            session,
        );
        assert!(moved.is_err());
        let deleted = quarantine_objects(&[planted], &none, None, session);
        assert!(deleted.is_err());
        assert_eq!(fs::read(victim.0.join("id.pem")).unwrap(), b"user");
    }

    #[test]
    fn quarantine_moves_a_folder_but_never_deletes_one() {
        let root = TempDir::new();
        let folder = root.0.join("keys.pem");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("inner.txt"), b"x").unwrap();
        let path = folder.to_string_lossy().into_owned();
        let session = uuid::Uuid::new_v4();
        let none = BTreeMap::new();
        assert!(quarantine_objects(std::slice::from_ref(&path), &none, None, session).is_err());
        assert_eq!(fs::read(folder.join("inner.txt")).unwrap(), b"x");

        let quarantine_root = TempDir::new();
        quarantine_objects(
            std::slice::from_ref(&path),
            &none,
            Some(&quarantine_root.0),
            session,
        )
        .unwrap();
        assert!(!folder.exists());
        let moved = quarantine_root
            .0
            .join(session.to_string())
            .join(quarantine_name(&path));
        assert_eq!(fs::read(moved.join("inner.txt")).unwrap(), b"x");
    }

    #[test]
    fn quarantine_leaves_an_object_the_command_started_with() {
        let root = TempDir::new();
        let file = root.0.join("user.pem");
        fs::write(&file, b"user").unwrap();
        let path = file.to_string_lossy().into_owned();
        // Recorded at the start under another path, as a folder rename would
        // have it.
        let kept = object_identities(std::slice::from_ref(&path))
            .into_values()
            .map(|identity| (format!(r"{}\old\user.pem", root.text()), identity))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(kept.len(), 1);
        let session = uuid::Uuid::new_v4();
        assert!(quarantine_objects(&[path], &kept, None, session).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"user");
    }

    #[test]
    fn the_index_leaves_out_names_a_junction_now_leads_to() {
        let root = TempDir::new();
        let elsewhere = TempDir::new();
        fs::write(elsewhere.0.join("x.pem"), b"user").unwrap();
        let snapshot = policy(&root.text(), vec![format!(r"{}\*.pem", root.text())]);
        let index = DenyWriteIndex::default();
        let config = ReadMaterializerConfig::default();
        assert!(
            index
                .materialize(&snapshot, &config)
                .unwrap()
                .deny_paths
                .is_empty()
        );
        // The watcher records `a\x.pem`; by the next check `a` is a junction.
        fs::create_dir(root.0.join("a")).unwrap();
        fs::write(root.0.join("a").join("x.pem"), b"x").unwrap();
        fs::rename(root.0.join("a"), root.0.join("b")).unwrap();
        if !junction(&root.0.join("a"), &elsewhere.0) {
            return;
        }
        // Poll the index instead of sleeping for the watcher.
        let mut paths = Vec::new();
        for _ in 0..10_000 {
            paths = index.materialize(&snapshot, &config).unwrap().deny_paths;
            if paths.len() == 1 && paths[0].ends_with(r"\B\X.PEM") {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(paths.len(), 1, "{paths:?}");
        assert!(paths[0].ends_with(r"\B\X.PEM"), "{paths:?}");
    }

    #[test]
    fn walks_refuse_device_paths_and_check_each_folder() {
        assert!(split_volume(r"\\?\C:\Windows").is_none());
        assert!(split_volume(r"\\.\PhysicalDrive0").is_none());
        assert!(split_volume(r"C:\a\..\b").is_none());
        assert!(split_volume(r"C:\a\b:stream").is_none());
        assert!(split_volume("relative").is_none());
        assert_eq!(
            split_volume(r"\\server\share\a\b"),
            Some((r"\\server\share\".to_owned(), vec!["a", "b"]))
        );
        assert_eq!(
            split_volume(r"C:\a\b"),
            Some((r"C:\".to_owned(), vec!["a", "b"]))
        );
        assert!(is_direct_child(r"\", r"\Users"));
        assert!(is_direct_child(r"\Users\me", r"\USERS\ME\.env"));
        assert!(!is_direct_child(r"\Users\me", r"\Users\me"));
        assert!(!is_direct_child(r"\Users\me", r"\Users\me\a\.env"));
        assert!(!is_direct_child(r"\Users\me", r"\Users\meta"));
        assert!(!is_direct_child(r"\Users\me\proj", r"\Users\me\.ssh\id"));
    }
}
