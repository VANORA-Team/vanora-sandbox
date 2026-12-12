//! Real AppContainer process identities and suspended-token verification.
use std::mem::size_of;
use std::ptr::null_mut;

use uuid::Uuid;
use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
};
use windows_sys::Win32::Security::{
    FreeSid, GetTokenInformation, PSID, TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY,
    TokenAppContainerSid, TokenIsAppContainer,
};
use windows_sys::Win32::System::Threading::OpenProcessToken;

use super::handles::OwnedHandle;
use super::{wide, win32_error};
use crate::error::{ErrorStage, SandboxError};

/// Broker-selected identity, never accepted from a Spawn request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppContainerProcessSpec {
    pub sid: String,
    /// Remove implicit ALL APPLICATION PACKAGES grants (LPAC). Unsupported
    /// Windows builds fail creation rather than silently using ordinary AC.
    pub less_privileged: bool,
}

#[derive(Debug)]
pub struct AppContainerProfile {
    name: String,
    sid: String,
    deleted: bool,
    owner_token: Option<OwnedHandle>,
}

impl AppContainerProfile {
    pub(crate) fn owned_name(session_id: Uuid) -> String {
        format!("AgentSandbox-AC-{}", session_id.simple())
    }

    pub(crate) fn create_for_account(
        session_id: Uuid,
        account: &super::AccountToken,
    ) -> Result<Self, SandboxError> {
        let owner = account.profile_token()?;
        let mut profile = super::impersonation::run_as(owner.raw(), || Self::create(session_id))?;
        profile.owner_token = Some(owner);
        Ok(profile)
    }
    pub fn create(session_id: Uuid) -> Result<Self, SandboxError> {
        let name = Self::owned_name(session_id);
        let mut raw = null_mut();
        // Derivation does not check profile existence. Always create first;
        // a UUID collision/pre-existing profile is an error, not ownership.
        let status = unsafe {
            CreateAppContainerProfile(
                wide(&name).as_ptr(),
                wide("Windows Agent Sandbox").as_ptr(),
                wide("Per-session read isolation").as_ptr(),
                null_mut(),
                0,
                &mut raw,
            )
        };
        if status < 0 {
            return Err(profile_error("CreateAppContainerProfile", status));
        }
        let allocated = ProfileSid(raw);
        let sid = match sid_string(allocated.0) {
            Ok(sid) => sid,
            Err(error) => {
                let _ = Self::delete_named(&name);
                return Err(error);
            }
        };
        Ok(Self {
            name,
            sid,
            deleted: false,
            owner_token: None,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn sid(&self) -> &str {
        &self.sid
    }
    pub fn process_spec(&self) -> AppContainerProcessSpec {
        AppContainerProcessSpec {
            sid: self.sid.clone(),
            less_privileged: true,
        }
    }
    pub fn delete(&mut self) -> Result<(), SandboxError> {
        if !self.deleted {
            if let Some(owner) = &self.owner_token {
                super::impersonation::run_as(owner.raw(), || Self::delete_named(&self.name))?;
            } else {
                Self::delete_named(&self.name)?;
            }
            self.deleted = true;
        }
        Ok(())
    }
    pub(crate) fn delete_named(name: &str) -> Result<(), SandboxError> {
        if !name.starts_with("AgentSandbox-AC-")
            || name.len() != 48
            || !name[16..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(SandboxError::new(
                ErrorStage::Acl,
                "DeleteAppContainerProfile",
                "invalid owned profile name",
            ));
        }
        let status = unsafe { DeleteAppContainerProfile(wide(name).as_ptr()) };
        if status < 0 && status as u32 != 0x8007_0002 {
            return Err(profile_error("DeleteAppContainerProfile", status));
        }
        Ok(())
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        let _ = self.delete();
    }
}
// userenv SID allocations require FreeSid, not LocalFree.
struct ProfileSid(PSID);
impl Drop for ProfileSid {
    fn drop(&mut self) {
        unsafe {
            FreeSid(self.0);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppContainerIdentity {
    pub sid: Option<String>,
    pub less_privileged: bool,
}

// The caller keeps the process handle alive while its token is opened.
unsafe fn process_token(process: HANDLE) -> Result<OwnedHandle, SandboxError> {
    let mut token = null_mut();
    if unsafe {
        OpenProcessToken(
            process,
            TOKEN_QUERY | windows_sys::Win32::Security::TOKEN_DUPLICATE,
            &mut token,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "OpenProcessToken(AppContainer)",
        ));
    }
    unsafe { OwnedHandle::from_raw(token, "OpenProcessToken(AppContainer)") }
}

fn identification_token(token: &OwnedHandle) -> Result<OwnedHandle, SandboxError> {
    let mut impersonation = null_mut();
    if unsafe {
        windows_sys::Win32::Security::DuplicateTokenEx(
            token.raw(),
            windows_sys::Win32::Security::TOKEN_QUERY
                | windows_sys::Win32::Security::TOKEN_IMPERSONATE,
            null_mut(),
            windows_sys::Win32::Security::SecurityIdentification,
            windows_sys::Win32::Security::TokenImpersonation,
            &mut impersonation,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "DuplicateTokenEx(AppContainer)",
        ));
    }
    unsafe { OwnedHandle::from_raw(impersonation, "DuplicateTokenEx(AppContainer)") }
}

pub(super) fn access_check_token(process: &OwnedHandle) -> Result<OwnedHandle, SandboxError> {
    let token = unsafe { process_token(process.raw())? };
    identification_token(&token)
}

impl AppContainerIdentity {
    /// Inspect an owned live process handle with PROCESS_QUERY_LIMITED_INFORMATION.
    ///
    /// # Safety
    /// `process` must remain a valid process handle for the duration of this call.
    pub unsafe fn for_process(process: HANDLE) -> Result<Self, SandboxError> {
        let token = unsafe { process_token(process)? };
        let query_bool = |class| -> Result<bool, SandboxError> {
            let mut value = 0u32;
            let mut returned = 0;
            if unsafe {
                GetTokenInformation(
                    token.raw(),
                    class,
                    (&mut value as *mut u32).cast(),
                    size_of::<u32>() as u32,
                    &mut returned,
                )
            } == 0
            {
                return Err(win32_error(
                    ErrorStage::TokenCreate,
                    "GetTokenInformation(TokenIsAppContainer)",
                ));
            }
            Ok(value != 0)
        };
        if !query_bool(TokenIsAppContainer)? {
            return Ok(Self {
                sid: None,
                less_privileged: false,
            });
        }
        // Check effective package membership rather than TokenGroups: package
        // membership is synthesized by the access-check path. The reserved
        // TokenIsLessPrivilegedAppContainer class is rejected by GetTokenInformation.
        let impersonation = identification_token(&token)?;
        let mut descriptor = null_mut();
        if unsafe {
            windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide("O:SYG:SYD:(A;;0x1;;;WD)(A;;0x1;;;S-1-15-2-1)").as_ptr(), 1, &mut descriptor, null_mut())
        } == 0
        {
            return Err(win32_error(
                ErrorStage::TokenCreate,
                "ConvertStringSecurityDescriptorToSecurityDescriptorW(LPAC)",
            ));
        }
        let mapping = windows_sys::Win32::Security::GENERIC_MAPPING::default();
        let mut privileges = vec![0usize; 128];
        let mut privilege_bytes = (privileges.len() * size_of::<usize>()) as u32;
        let mut granted = 0;
        let mut access = 0;
        let checked = unsafe {
            windows_sys::Win32::Security::AccessCheck(
                descriptor,
                impersonation.raw(),
                1,
                &mapping,
                privileges.as_mut_ptr().cast(),
                &mut privilege_bytes,
                &mut granted,
                &mut access,
            )
        };
        let error = if checked == 0 {
            Some(win32_error(ErrorStage::TokenCreate, "AccessCheck(LPAC)"))
        } else {
            None
        };
        unsafe {
            LocalFree(descriptor);
        }
        if let Some(error) = error {
            return Err(error);
        }
        let less_privileged = access == 0;
        let mut bytes = 0;
        unsafe {
            GetTokenInformation(token.raw(), TokenAppContainerSid, null_mut(), 0, &mut bytes);
        }
        if bytes < size_of::<TOKEN_APPCONTAINER_INFORMATION>() as u32 {
            return Err(win32_error(
                ErrorStage::TokenCreate,
                "GetTokenInformation(AppContainerSid size)",
            ));
        }
        let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        if unsafe {
            GetTokenInformation(
                token.raw(),
                TokenAppContainerSid,
                storage.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        } == 0
        {
            return Err(win32_error(
                ErrorStage::TokenCreate,
                "GetTokenInformation(AppContainerSid)",
            ));
        }
        let info = unsafe { &*storage.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>() };
        Ok(Self {
            sid: Some(sid_string(info.TokenAppContainer)?),
            less_privileged,
        })
    }

    pub(crate) fn verify(&self, expected: &AppContainerProcessSpec) -> Result<(), SandboxError> {
        if self.sid.as_deref() != Some(expected.sid.as_str())
            || self.less_privileged != expected.less_privileged
        {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "AppContainer token verification",
                "created process token does not match required AppContainer identity",
            ));
        }
        Ok(())
    }
}

fn sid_string(sid: PSID) -> Result<String, SandboxError> {
    let mut raw = null_mut();
    if sid.is_null() || unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "ConvertSidToStringSidW(AppContainer)",
        ));
    }
    let value = unsafe {
        let mut length = 0;
        while *raw.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(raw, length))
    };
    unsafe {
        LocalFree(raw.cast());
    }
    Ok(value)
}

fn profile_error(api: &str, status: i32) -> SandboxError {
    SandboxError::new(
        ErrorStage::Acl,
        api,
        "AppContainer profile operation failed",
    )
    .with_win32_error(status as u32)
}
