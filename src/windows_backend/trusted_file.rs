//! Configuration is authority only when its exact file object and namespace
//! are protected. Reads are bounded and deny concurrent content replacement.
use super::{OwnedHandle, wide, win32_error};
use crate::{ErrorStage, SandboxError};
use std::io::Read;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
fn error(message: &str) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "TrustedFile", message)
}
fn open(path: &Path, access: u32, flags: u32) -> Result<OwnedHandle, SandboxError> {
    use std::path::{Component, Prefix};
    if !path.is_absolute() {
        return Err(error("trusted paths must be absolute"));
    }
    if !matches!(path.components().next(),Some(Component::Prefix(prefix)) if matches!(prefix.kind(),Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    {
        return Err(error("authority files require a local drive path"));
    }
    let raw = unsafe {
        CreateFileW(
            wide(&path.to_string_lossy()).as_ptr(),
            access,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            flags | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    unsafe { OwnedHandle::from_raw(raw, "CreateFileW(trusted file)") }
}
fn info(handle: HANDLE) -> Result<BY_HANDLE_FILE_INFORMATION, SandboxError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(win32_error(
            ErrorStage::Setup,
            "GetFileInformationByHandle(trusted file)",
        ));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(error("trusted file cannot be a reparse point"));
    }
    Ok(info)
}
fn check_file_security(handle: HANDLE) -> Result<(), SandboxError> {
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    let code = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(error("cannot inspect trusted file security").with_win32_error(code));
    }
    let trusted = [
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ];
    let result = (|| {
        if dacl.is_null() || !trusted.contains(&super::control::sid_to_string(owner)?.as_str()) {
            return Err(error(
                "configuration must be owned by a trusted administrator",
            ));
        }
        for index in 0..unsafe { (*dacl).AceCount } {
            let mut raw = null_mut();
            if unsafe { GetAce(dacl, u32::from(index), &mut raw) } == 0 {
                return Err(win32_error(ErrorStage::Setup, "GetAce(trusted file)"));
            }
            let header = unsafe { &*raw.cast::<ACE_HEADER>() };
            if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 || header.AceType == 1 {
                continue;
            }
            if header.AceType != 0 {
                return Err(error("unsupported trusted file DACL shape"));
            }
            let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
            let sid =
                super::control::sid_to_string((&ace.SidStart as *const u32).cast_mut().cast())?;
            let writes = WRITE_DAC
                | WRITE_OWNER
                | DELETE
                | FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_WRITE_EA
                | FILE_WRITE_ATTRIBUTES
                | GENERIC_WRITE
                | GENERIC_ALL;
            if ace.Mask & writes != 0 && !trusted.contains(&sid.as_str()) {
                return Err(error("configuration is mutable by an untrusted principal"));
            }
        }
        Ok(())
    })();
    if !descriptor.is_null() {
        unsafe {
            LocalFree(descriptor);
        }
    }
    result
}
pub(crate) fn read_trusted_file(path: &Path, maximum: usize) -> Result<Vec<u8>, SandboxError> {
    let file = open_trusted_file(path)?;
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            error("trusted file read failed").with_win32_error(e.raw_os_error().unwrap_or(0) as u32)
        })?;
    if bytes.len() > maximum {
        return Err(error("trusted file exceeds its size limit"));
    }
    Ok(bytes)
}
pub(crate) fn open_trusted_file(path: &Path) -> Result<std::fs::File, SandboxError> {
    // Open first so missing-file diagnostics retain the actual Win32 error.
    let handle = open(path, FILE_GENERIC_READ, FILE_ATTRIBUTE_NORMAL)?;
    let details = info(handle.raw())?;
    if details.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 || details.nNumberOfLinks != 1 {
        return Err(error("configuration must be a regular single-link file"));
    }
    let _directory = super::profile::protect_record_directory(path)?;
    check_file_security(handle.raw())?;
    let file = unsafe { std::fs::File::from_raw_handle(handle.into_raw()) };
    Ok(file)
}
pub(crate) fn canonical_directory(path: &Path) -> Result<PathBuf, SandboxError> {
    // Approved policy paths are checked before any per-session mutation. This
    // does not replace handle-bound ACL transactions for concurrent changes.
    for ancestor in path.ancestors() {
        let attributes = unsafe { GetFileAttributesW(wide(&ancestor.to_string_lossy()).as_ptr()) };
        if attributes == INVALID_FILE_ATTRIBUTES || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(error(
                "approved directory is missing or has a reparse component",
            ));
        }
    }
    let raw = unsafe {
        CreateFileW(
            wide(&path.to_string_lossy()).as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    let handle = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(approved root)")? };
    if info(handle.raw())?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(error("approved root is not a directory"));
    }
    let file = unsafe { std::fs::File::from_raw_handle(handle.into_raw()) };
    crate::runner::canonical_runner_path(&file, path)
}
