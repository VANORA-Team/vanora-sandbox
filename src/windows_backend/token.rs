use std::mem::size_of;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, GENERIC_ALL, GetLastError, LocalFree,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SetEntriesInAclW, TRUSTEE_IS_SID,
    TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, GetTokenInformation, NO_INHERITANCE,
    SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ACCESS_MASK, TOKEN_ADJUST_DEFAULT,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_QUERY, TokenDefaultDacl,
    WRITE_RESTRICTED,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::error::{ErrorStage, SandboxError};

use super::account::AccountToken;
use super::handles::{OwnedHandle, OwnedSid, empty_handle};
use super::win32_error;

/// Broker-controlled inputs for creating a restricted primary token.
#[derive(Debug, Clone)]
pub struct RestrictedTokenSpec {
    /// Restricting SIDs are produced by provisioning/session management. They
    /// are not accepted as arbitrary SID strings from an Agent request.
    pub restricting_sids: Vec<String>,
}

#[derive(Debug)]
pub struct RestrictedToken {
    handle: OwnedHandle,
}

impl RestrictedToken {
    pub fn from_current_process(spec: &RestrictedTokenSpec) -> Result<Self, SandboxError> {
        let mut raw = empty_handle();
        let desired: TOKEN_ACCESS_MASK =
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), desired, &mut raw) };
        if ok == 0 {
            return Err(win32_error(ErrorStage::TokenCreate, "OpenProcessToken"));
        }
        let base = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken")? };
        Self::from_base(&base, spec)
    }

    /// Create a primary restricted token using `DISABLE_MAX_PRIVILEGE` and
    /// `WRITE_RESTRICTED`. The caller owns the base token and must keep it
    /// broker-controlled.
    pub fn from_base(base: &OwnedHandle, spec: &RestrictedTokenSpec) -> Result<Self, SandboxError> {
        Self::from_raw_base(base.raw(), spec)
    }

    pub fn from_account_token(
        base: &AccountToken,
        spec: &RestrictedTokenSpec,
    ) -> Result<Self, SandboxError> {
        Self::from_raw_base(base.raw(), spec)
    }

    fn from_raw_base(
        base: windows_sys::Win32::Foundation::HANDLE,
        spec: &RestrictedTokenSpec,
    ) -> Result<Self, SandboxError> {
        if spec.restricting_sids.is_empty() {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "CreateRestrictedToken",
                "at least one restricting SID is required",
            ));
        }
        let sids = spec
            .restricting_sids
            .iter()
            .map(|sid| parse_broker_sid(sid))
            .collect::<Result<Vec<_>, _>>()?;
        let attributes = sids
            .iter()
            .map(|sid| SID_AND_ATTRIBUTES {
                Sid: sid.as_ptr(),
                Attributes: 0,
            })
            .collect::<Vec<_>>();
        let mut raw = empty_handle();
        let ok = unsafe {
            CreateRestrictedToken(
                base,
                DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED,
                0,
                null(),
                0,
                null(),
                attributes.len() as u32,
                attributes.as_ptr(),
                &mut raw,
            )
        };
        if ok == 0 {
            return Err(win32_error(
                ErrorStage::TokenCreate,
                "CreateRestrictedToken",
            ));
        }
        let handle = unsafe { OwnedHandle::from_raw(raw, "CreateRestrictedToken")? };
        set_default_dacl(handle.raw(), &sids)?;
        Ok(Self { handle })
    }

    pub fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle.raw()
    }
}

pub(crate) fn parse_broker_sid(value: &str) -> Result<OwnedSid, SandboxError> {
    if value.is_empty() || !value.starts_with("S-") || value.contains('\0') {
        return Err(SandboxError::new(
            ErrorStage::TokenCreate,
            "ConvertStringSidToSidW",
            "invalid broker SID",
        ));
    }
    let wide = value
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut raw = std::ptr::null_mut();
    let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut raw) };
    if ok == 0 {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "ConvertStringSidToSidW",
        ));
    }
    unsafe { OwnedSid::from_raw(raw) }
}

fn set_default_dacl(
    token: windows_sys::Win32::Foundation::HANDLE,
    sids: &[OwnedSid],
) -> Result<(), SandboxError> {
    let mut size = 0u32;
    unsafe {
        let _ = GetTokenInformation(token, TokenDefaultDacl, null_mut(), 0, &mut size);
    }
    if size == 0 {
        let code = unsafe { GetLastError() };
        if code != ERROR_INSUFFICIENT_BUFFER {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "GetTokenInformation",
                "failed to query token default DACL size",
            )
            .with_win32_error(code));
        }
    }
    let mut buffer = vec![0u8; size as usize];
    let old_dacl = if size == 0 {
        null_mut()
    } else {
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenDefaultDacl,
                buffer.as_mut_ptr() as *mut _,
                size,
                &mut size,
            )
        };
        if ok == 0 {
            return Err(win32_error(ErrorStage::TokenCreate, "GetTokenInformation"));
        }
        unsafe { (*(buffer.as_ptr() as *const TOKEN_DEFAULT_DACL)).DefaultDacl }
    };
    let entries = sids
        .iter()
        .map(|sid| EXPLICIT_ACCESS_W {
            grfAccessPermissions: GENERIC_ALL,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: sid.as_ptr() as *mut u16,
            },
        })
        .collect::<Vec<_>>();
    let mut new_dacl: *mut ACL = null_mut();
    let status = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            old_dacl,
            &mut new_dacl,
        )
    };
    if status != 0 {
        return Err(SandboxError::new(
            ErrorStage::TokenCreate,
            "SetEntriesInAclW",
            "failed to compose token default DACL",
        )
        .with_win32_error(status));
    }
    let token_dacl = TOKEN_DEFAULT_DACL {
        DefaultDacl: new_dacl,
    };
    let ok = unsafe {
        SetTokenInformation(
            token,
            TokenDefaultDacl,
            &token_dacl as *const _ as *const _,
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    };
    unsafe {
        let _ = LocalFree(new_dacl as _);
    }
    if ok == 0 {
        return Err(win32_error(ErrorStage::TokenCreate, "SetTokenInformation"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_sid_input_before_calling_windows() {
        let error = parse_broker_sid("Users").expect_err("must reject trustee names");
        assert_eq!(error.stage, ErrorStage::TokenCreate);
    }
}
