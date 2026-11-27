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
/// Whether `handle` is the object `path` names without passing through a
/// junction, a symbolic link or a mount point. `GetFinalPathNameByHandleW`
/// resolves every one of them on the way, so its answer differs from `path`
/// when a component was one. Differences of case and 8.3 short names are not
/// differences: `path` is compared in its long form, which expands names but
/// resolves no link.
pub(super) fn is_final_path(handle: HANDLE, path: &str) -> Result<bool, SandboxError> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, GetLongPathNameW, VOLUME_NAME_DOS,
    };
    let mut buffer = vec![0u16; 32_768];
    let length = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    };
    if length == 0 || length as usize >= buffer.len() {
        return Err(win32_error(ErrorStage::Setup, "GetFinalPathNameByHandleW"));
    }
    let actual = String::from_utf16_lossy(&buffer[..length as usize]);
    let length = unsafe {
        GetLongPathNameW(
            wide(path).as_ptr(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    };
    let expected = if length == 0 || length as usize >= buffer.len() {
        path.to_owned()
    } else {
        String::from_utf16_lossy(&buffer[..length as usize])
    };
    Ok(comparable_path(&actual).is_some_and(|actual| Some(actual) == comparable_path(&expected)))
}

/// `path` without a `\\?\` prefix, normalized and in upper case (also
/// outside ASCII, which the normalization leaves alone).
fn comparable_path(path: &str) -> Option<String> {
    let path = match path.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => path.strip_prefix(r"\\?\").unwrap_or(path).to_owned(),
    };
    crate::policy::normalize_windows_path(&path)
        .ok()
        .map(|path| path.to_uppercase())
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
    // The open does not follow the file itself if it is a link, but it does
    // follow a junction on a folder above it. The directory check below looks
    // at the folders by name, so this binds what it checked to the object this
    // handle reads: the file the configured path names, and no other file
    // with equally trusted security that a junction leads to.
    if !is_final_path(handle.raw(), &path.to_string_lossy())? {
        return Err(error(
            "configuration path passes through a junction, link or mount point",
        ));
    }
    let _directory = super::profile::protect_record_directory(path)?;
    check_file_security(handle.raw())?;
    let file = unsafe { std::fs::File::from_raw_handle(handle.into_raw()) };
    Ok(file)
}
pub(crate) fn canonical_directory(path: &Path) -> Result<PathBuf, SandboxError> {
    // Approved policy paths are checked before any per-session mutation. This
    // is a check, not a binding: its handle is closed when it returns, and the
    // folder can be swapped for a junction afterwards. Every permission the
    // broker later writes re-opens the object and binds the write to that
    // handle (`BoundObject` in acl.rs).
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

#[cfg(test)]
mod tests {
    use super::*;

    fn open_itself(path: &Path) -> OwnedHandle {
        let raw = unsafe {
            CreateFileW(
                wide(&path.to_string_lossy()).as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        unsafe { OwnedHandle::from_raw(raw, "CreateFileW(test)").unwrap() }
    }

    #[test]
    fn final_paths_compare_without_prefix_case_or_trailing_separator() {
        assert_eq!(
            comparable_path(r"\\?\C:\Users\Me\Proj"),
            comparable_path(r"c:\users\me\proj\")
        );
        assert_eq!(
            comparable_path(r"\\?\UNC\server\share\x"),
            comparable_path(r"\\SERVER\share\X")
        );
        assert_eq!(
            comparable_path(r"C:\Données\Été"),
            comparable_path(r"c:\DONNÉES\été")
        );
        assert_ne!(
            comparable_path(r"\\?\C:\Real\proj"),
            comparable_path(r"C:\Link\proj")
        );
    }

    #[test]
    fn a_folder_reached_through_a_junction_is_not_named_by_its_path() {
        let root = std::env::temp_dir().join(format!("final-path-{}", uuid::Uuid::new_v4()));
        let target = root.join("target");
        let link = root.join("link");
        std::fs::create_dir_all(target.join("sub")).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "mklink /J failed");
        let sub = target.join("sub");
        assert!(is_final_path(open_itself(&sub).raw(), &sub.to_string_lossy()).unwrap());
        // The junction itself is the object its own path names.
        assert!(is_final_path(open_itself(&link).raw(), &link.to_string_lossy()).unwrap());
        // A folder below it is not: its path passes through the junction.
        let through = link.join("sub");
        assert!(!is_final_path(open_itself(&through).raw(), &through.to_string_lossy()).unwrap());
        std::fs::remove_dir(&link).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}
