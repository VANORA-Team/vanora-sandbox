//! Checks a caller's own right to open a folder as a workspace.
//!
//! Opening a folder makes the broker, running as SYSTEM, grant the sandbox
//! write access below it. That is only as safe as the caller's own authority
//! over the folder, so the broker checks, with the token the caller sent the
//! request with, that the caller may change the folder's permissions
//! (`WRITE_DAC`): it could then have granted the same access itself. A folder
//! reached through a junction or link is refused, because its grant would
//! land on the link's target.

use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    AccessCheck, DACL_SECURITY_INFORMATION, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION,
    LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};

use windows_sys::Win32::UI::Shell::GetProfilesDirectoryW;

use super::{OwnedHandle, canonical_directory, wide, win32_error};
use crate::control::ControlMessage;
use crate::error::{ErrorStage, SandboxError};
use crate::policy::normalize_windows_path;
use crate::workspace::{WorkspaceCandidate, WorkspaceRules};

/// Turns a client's [`ControlMessage::OpenWorkspace`] into
/// [`ControlMessage::CheckedWorkspace`], checking `root` and then `cwd` with
/// the caller's `token`, an impersonation token captured from the request.
/// Every other message is returned unchanged.
pub(crate) fn check_workspace_request(message: ControlMessage, token: HANDLE) -> ControlMessage {
    let ControlMessage::OpenWorkspace { profile, cwd, root } = message else {
        return message;
    };
    let mut paths = vec![root];
    if !paths.iter().any(|path| same_path(path, &cwd)) {
        paths.push(cwd.clone());
    }
    let candidates = paths
        .into_iter()
        .map(|path| WorkspaceCandidate {
            refusal: caller_refusal(token, &path),
            path,
        })
        .collect();
    ControlMessage::CheckedWorkspace {
        profile,
        cwd,
        candidates,
    }
}

fn same_path(left: &str, right: &str) -> bool {
    matches!(
        (normalize_windows_path(left), normalize_windows_path(right)),
        (Ok(left), Ok(right)) if left == right
    )
}

/// Why the caller may not open `path`, or `None` when it may.
fn caller_refusal(token: HANDLE, path: &str) -> Option<String> {
    let normalized = match normalize_windows_path(path) {
        Ok(normalized) => normalized,
        Err(error) => return Some(error.message),
    };
    let real = match canonical_directory(Path::new(&normalized)) {
        Ok(real) => real,
        Err(_) => {
            return Some(
                "it is not an existing folder, or a folder on its path is a junction or link"
                    .into(),
            );
        }
    };
    if normalize_windows_path(&real.to_string_lossy()).ok() != Some(normalized.clone()) {
        return Some(format!(
            "it is reached through a junction or link; use its real path {}",
            real.display()
        ));
    }
    match may_change_permissions(token, &normalized) {
        Ok(true) => None,
        Ok(false) => Some("you may not change its permissions".into()),
        Err(error) => Some(format!("its permissions cannot be read: {}", error.message)),
    }
}

/// The rules for this machine: its profiles folder and its system folders.
pub(crate) fn workspace_rules() -> Result<WorkspaceRules, SandboxError> {
    let mut buffer = vec![0u16; 32_768];
    let mut length = buffer.len() as u32;
    if unsafe { GetProfilesDirectoryW(buffer.as_mut_ptr(), &mut length) } == 0 {
        return Err(win32_error(ErrorStage::Setup, "GetProfilesDirectoryW"));
    }
    let end = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    let profiles = String::from_utf16_lossy(&buffer[..end]);
    let mut system = [
        ("SystemRoot", r"C:\Windows"),
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramW6432", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        ("ProgramData", r"C:\ProgramData"),
    ]
    .into_iter()
    .map(|(name, fallback)| {
        normalize_windows_path(&std::env::var(name).unwrap_or_else(|_| fallback.into()))
    })
    .collect::<Result<Vec<_>, _>>()?;
    system.sort();
    system.dedup();
    Ok(WorkspaceRules {
        profiles: normalize_windows_path(&profiles)?,
        system,
    })
}

/// Whether `token` is granted `WRITE_DAC` on the folder `path`, by the
/// folder's owner, DACL and integrity label.
pub(crate) fn may_change_permissions(token: HANDLE, path: &str) -> Result<bool, SandboxError> {
    let raw = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    let folder = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(workspace candidate)")? };
    // The real-path check in `caller_refusal` ran on a handle of its own, and
    // the folder can have been swapped for a junction since. This handle is
    // the junction itself in that case, whose permissions are the caller's,
    // so the answer below must be about the object the path names: a folder,
    // reached through no junction, link or mount point. The broker binds its
    // later writes the same way (see `BoundObject` in acl.rs), so a swap
    // after this check makes the grant fail instead of landing elsewhere.
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(folder.raw(), &mut information) } == 0 {
        return Err(win32_error(
            ErrorStage::PolicyAuthorize,
            "GetFileInformationByHandle(workspace candidate)",
        ));
    }
    if information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || !super::trusted_file::is_final_path(folder.raw(), path)?
    {
        return Err(SandboxError::new(
            ErrorStage::PolicyAuthorize,
            "CreateFileW(workspace candidate)",
            "the folder changed while it was checked, or a folder on its path is a junction or link",
        ));
    }
    file_access(token, &folder, WRITE_DAC)
}

/// Check one specific right against a pinned file or directory.
pub(super) fn file_access(
    token: HANDLE,
    object: &OwnedHandle,
    right: u32,
) -> Result<bool, SandboxError> {
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    let code = unsafe {
        GetSecurityInfo(
            object.raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | GROUP_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(SandboxError::new(
            ErrorStage::PolicyAuthorize,
            "GetSecurityInfo(file access)",
            "cannot read the object's security descriptor",
        )
        .with_win32_error(code));
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    // Room for any privilege set AccessCheck reports; these file rights need none.
    let mut privileges = [0u64; 32];
    let mut privileges_length = std::mem::size_of_val(&privileges) as u32;
    let mut granted = 0u32;
    let mut allowed = 0;
    let checked = unsafe {
        AccessCheck(
            descriptor,
            token,
            right,
            &mapping,
            privileges.as_mut_ptr().cast(),
            &mut privileges_length,
            &mut granted,
            &mut allowed,
        )
    };
    let result = if checked == 0 {
        Err(win32_error(
            ErrorStage::PolicyAuthorize,
            "AccessCheck(file access)",
        ))
    } else {
        Ok(allowed != 0 && granted & right != 0)
    };
    unsafe {
        LocalFree(descriptor as HLOCAL);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TOKEN_DUPLICATE, TOKEN_QUERY, TokenImpersonation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// This process's identity as an impersonation token, as the control
    /// transport captures a client's.
    fn own_token() -> OwnedHandle {
        let mut raw = null_mut();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &mut raw) },
            0
        );
        let process = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(test)").unwrap() };
        let mut duplicate = null_mut();
        assert_ne!(
            unsafe {
                DuplicateTokenEx(
                    process.raw(),
                    TOKEN_QUERY,
                    null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut duplicate,
                )
            },
            0
        );
        unsafe { OwnedHandle::from_raw(duplicate, "DuplicateTokenEx(test)").unwrap() }
    }

    /// A new folder under %TEMP%, by its real path: %TEMP% may use short
    /// (8.3) names, which the check refuses like any other alias.
    fn temp_folder() -> std::path::PathBuf {
        let folder =
            std::env::temp_dir().join(format!("workspace-access-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let real = std::fs::canonicalize(&folder).unwrap();
        let real = real.to_string_lossy();
        std::path::PathBuf::from(real.strip_prefix(r"\\?\").unwrap_or(&real))
    }

    #[test]
    fn the_owner_may_open_its_folder_but_not_the_windows_folder() {
        let token = own_token();
        let folder = temp_folder();
        let path = folder.to_string_lossy().into_owned();
        assert!(may_change_permissions(token.raw(), &path).unwrap());
        assert_eq!(caller_refusal(token.raw(), &path), None);

        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert!(!may_change_permissions(token.raw(), &windows).unwrap());
        assert!(caller_refusal(token.raw(), &windows).is_some());

        assert!(caller_refusal(token.raw(), &folder.join("missing").to_string_lossy()).is_some());
        assert!(caller_refusal(token.raw(), "relative").is_some());
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn a_request_is_checked_once_per_distinct_folder() {
        let token = own_token();
        let folder = temp_folder();
        let inner = folder.join("src");
        std::fs::create_dir_all(&inner).unwrap();
        let checked = |cwd: &std::path::Path, root: &std::path::Path| {
            check_workspace_request(
                ControlMessage::OpenWorkspace {
                    profile: "workspace".into(),
                    cwd: cwd.to_string_lossy().into_owned(),
                    root: root.to_string_lossy().into_owned(),
                },
                token.raw(),
            )
        };
        let ControlMessage::CheckedWorkspace { candidates, .. } = checked(&inner, &folder) else {
            panic!("not checked");
        };
        assert_eq!(candidates.len(), 2);
        assert!(
            candidates
                .iter()
                .all(|candidate| candidate.refusal.is_none())
        );
        assert_eq!(candidates[0].path, folder.to_string_lossy());

        let ControlMessage::CheckedWorkspace { candidates, .. } = checked(&folder, &folder) else {
            panic!("not checked");
        };
        assert_eq!(candidates.len(), 1);

        let other = ControlMessage::ListPolicies;
        assert_eq!(check_workspace_request(other.clone(), token.raw()), other);
        let _ = std::fs::remove_dir_all(folder);
    }
}
