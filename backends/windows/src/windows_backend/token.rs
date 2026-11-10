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
    /// SIDs that get full access, besides SYSTEM, to the objects the token's
    /// processes create without their own security descriptor: the processes
    /// and threads themselves and kernel objects such as events or sections.
    /// Empty keeps the base token's default DACL and adds every restricting
    /// SID.
    ///
    /// Sessions of one broker share the account SID, which is both a normal
    /// and a restricting SID, and the logon SID, which is only a normal one.
    /// The broker passes the logon SID (for the normal check) and the
    /// session's own SID (for the restricting check). Another session then
    /// fails the restricting check for every write-type access, such as
    /// writing memory, creating a thread or terminating. Read-type access
    /// (querying, reading memory) needs only the normal check, which every
    /// session passes. An OWNER RIGHTS entry limits the shared owner, the
    /// account, to READ_CONTROL, so no session can rewrite another's DACL.
    pub object_access_sids: Vec<String>,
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
        base.ensure_primary()?;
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
        if spec.object_access_sids.is_empty() {
            set_default_dacl(handle.raw(), &sids, false)?;
        } else {
            let mut full_access = vec![parse_broker_sid(SYSTEM_SID)?];
            for sid in &spec.object_access_sids {
                full_access.push(parse_broker_sid(sid)?);
            }
            set_default_dacl(handle.raw(), &full_access, true)?;
        }
        Ok(Self { handle })
    }

    pub fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle.raw()
    }
}

pub(crate) fn verify_child_token(
    source: windows_sys::Win32::Foundation::HANDLE,
    process: windows_sys::Win32::Foundation::HANDLE,
    legacy_sids: bool,
) -> Result<(), SandboxError> {
    let mut raw = empty_handle();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "OpenProcessToken(child verification)",
        ));
    }
    let target = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(child verification)")? };
    if super::control::token_user_sid(source)? != super::control::token_user_sid(target.raw())?
        || (legacy_sids && restricting_sid_set(source)? != restricting_sid_set(target.raw())?)
    {
        return Err(SandboxError::new(
            ErrorStage::TokenCreate,
            "child token verification",
            "child identity differs from its broker token",
        ));
    }
    Ok(())
}
fn restricting_sid_set(
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<std::collections::BTreeSet<String>, SandboxError> {
    let data = super::control::token_information(
        token,
        windows_sys::Win32::Security::TokenRestrictedSids,
    )?;
    let count = unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<u32>()) } as usize;
    let offset = std::mem::offset_of!(windows_sys::Win32::Security::TOKEN_GROUPS, Groups);
    let needed = count
        .checked_mul(size_of::<SID_AND_ATTRIBUTES>())
        .and_then(|size| offset.checked_add(size))
        .ok_or_else(|| {
            SandboxError::new(
                ErrorStage::TokenCreate,
                "TokenRestrictedSids",
                "SID array size overflow",
            )
        })?;
    if needed > data.len() * size_of::<usize>() {
        return Err(SandboxError::new(
            ErrorStage::TokenCreate,
            "TokenRestrictedSids",
            "invalid SID array size",
        ));
    }
    let entries = unsafe {
        std::slice::from_raw_parts(
            data.as_ptr()
                .cast::<u8>()
                .add(offset)
                .cast::<SID_AND_ATTRIBUTES>(),
            count,
        )
    };
    entries
        .iter()
        .map(|entry| super::control::sid_to_string(entry.Sid))
        .collect()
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

const SYSTEM_SID: &str = "S-1-5-18";
const OWNER_RIGHTS_SID: &str = "S-1-3-4";
// READ_CONTROL: the only implicit right the owner keeps under an explicit DACL.
const OWNER_RIGHTS_ACCESS: u32 = 0x0002_0000;

/// Grants `sids` full access in the token's default DACL. With `replace`, the
/// DACL holds only those grants plus an OWNER RIGHTS entry that limits the
/// owner to READ_CONTROL; otherwise the grants are added to the base token's
/// default DACL.
fn set_default_dacl(
    token: windows_sys::Win32::Foundation::HANDLE,
    sids: &[OwnedSid],
    replace: bool,
) -> Result<(), SandboxError> {
    if replace {
        let owner_rights = parse_broker_sid(OWNER_RIGHTS_SID)?;
        let mut entries = sids
            .iter()
            .map(|sid| full_access_entry(sid, GENERIC_ALL))
            .collect::<Vec<_>>();
        entries.push(full_access_entry(&owner_rights, OWNER_RIGHTS_ACCESS));
        return write_default_dacl(token, &entries, null_mut());
    }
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
        .map(|sid| full_access_entry(sid, GENERIC_ALL))
        .collect::<Vec<_>>();
    write_default_dacl(token, &entries, old_dacl)
}

fn full_access_entry(sid: &OwnedSid, access: u32) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: access,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: sid.as_ptr() as *mut u16,
        },
    }
}

/// Composes `entries` onto `base` (null for an empty DACL) and installs the
/// result as the token's default DACL.
fn write_default_dacl(
    token: windows_sys::Win32::Foundation::HANDLE,
    entries: &[EXPLICIT_ACCESS_W],
    base: *mut ACL,
) -> Result<(), SandboxError> {
    let old_dacl = base;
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

/// Privilege-reduced source for an OS AppContainer token. This type is only
/// accepted by the mandatory AppContainer launch API, never plain execution.
#[derive(Debug)]
pub struct AppContainerToken {
    handle: OwnedHandle,
    profile_context: Option<OwnedHandle>,
}
impl AppContainerToken {
    pub fn from_current_process() -> Result<Self, SandboxError> {
        let mut raw = empty_handle();
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
                &mut raw,
            )
        } == 0
        {
            return Err(win32_error(
                ErrorStage::TokenCreate,
                "OpenProcessToken(AppContainer source)",
            ));
        }
        let base = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(AppContainer source)")? };
        Self::from_raw(base.raw())
    }
    pub fn from_account_token(base: &AccountToken) -> Result<Self, SandboxError> {
        base.ensure_primary()?;
        let mut source = Self::from_raw(base.raw())?;
        source.profile_context = Some(base.profile_token()?);
        Ok(source)
    }
    fn from_raw(base: windows_sys::Win32::Foundation::HANDLE) -> Result<Self, SandboxError> {
        let groups = super::control::token_information(
            base,
            windows_sys::Win32::Security::TokenRestrictedSids,
        )?;
        let count = unsafe { std::ptr::read_unaligned(groups.as_ptr().cast::<u32>()) };
        if count != 0 {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "AppContainer source",
                "base already has legacy restricting SIDs",
            ));
        }
        let mut raw = empty_handle();
        if unsafe {
            CreateRestrictedToken(
                base,
                DISABLE_MAX_PRIVILEGE,
                0,
                null(),
                0,
                null(),
                0,
                null(),
                &mut raw,
            )
        } == 0
        {
            return Err(win32_error(
                ErrorStage::TokenCreate,
                "CreateRestrictedToken(AppContainer source)",
            ));
        }
        let handle =
            unsafe { OwnedHandle::from_raw(raw, "CreateRestrictedToken(AppContainer source)")? };
        // The AppContainer will supply the actual package/capability access
        // boundary at creation. Do not layer legacy custom restricting SIDs
        // onto Win32 initialization or add Everyone as a compatibility retry.
        Ok(Self {
            handle,
            profile_context: None,
        })
    }
    pub(crate) fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle.raw()
    }
    pub(crate) fn profile_context(&self) -> Option<windows_sys::Win32::Foundation::HANDLE> {
        self.profile_context.as_ref().map(OwnedHandle::raw)
    }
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
