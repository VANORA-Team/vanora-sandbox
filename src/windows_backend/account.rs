use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, LOGON32_LOGON_BATCH, LOGON32_PROVIDER_DEFAULT, LogonUserW, TOKEN_USER,
    TokenUser,
};

use crate::error::{ErrorStage, SandboxError};

use super::handles::{OwnedHandle, empty_handle};
use super::{wide, win32_error};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxAccount {
    pub username: String,
    pub domain: Option<String>,
}

#[derive(Debug)]
pub struct AccountToken {
    handle: OwnedHandle,
    pub account: SandboxAccount,
    sid: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AccountPassword(Vec<u16>);

impl AccountPassword {
    pub fn from_utf8(password: &[u8]) -> Result<Self, SandboxError> {
        let value = std::str::from_utf8(password).map_err(|_| {
            SandboxError::new(
                ErrorStage::TokenCreate,
                "AccountPassword",
                "account password is not valid UTF-8",
            )
        })?;
        if value.is_empty() || value.contains('\0') {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "AccountPassword",
                "account password is empty or contains NUL",
            ));
        }
        Ok(Self(value.encode_utf16().collect()))
    }

    pub fn as_wide(&self) -> &[u16] {
        &self.0
    }
}

impl Drop for AccountPassword {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl SandboxAccount {
    /// Authenticate a broker-provisioned account using a transient password.
    /// The caller owns and must clear the password buffer after this call.
    pub fn logon_batch(&self, password: &[u16]) -> Result<AccountToken, SandboxError> {
        if self.username.is_empty() || self.username.contains('\0') {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "LogonUserW",
                "sandbox account username is invalid",
            ));
        }
        if password.is_empty() || password.contains(&0) {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "LogonUserW",
                "password buffer is empty or contains an embedded terminator",
            ));
        }
        let username = wide(&self.username);
        let domain = self.domain.as_deref().map(wide);
        let domain_ptr = domain
            .as_ref()
            .map_or(std::ptr::null(), |value| value.as_ptr());
        let mut raw = empty_handle();
        let ok = unsafe {
            LogonUserW(
                username.as_ptr(),
                domain_ptr,
                password.as_ptr(),
                LOGON32_LOGON_BATCH,
                LOGON32_PROVIDER_DEFAULT,
                &mut raw,
            )
        };
        if ok == 0 {
            return Err(win32_error(ErrorStage::TokenCreate, "LogonUserW"));
        }
        let handle = unsafe { OwnedHandle::from_raw(raw, "LogonUserW")? };
        let sid = token_sid(handle.raw())?;
        Ok(AccountToken {
            handle,
            account: self.clone(),
            sid,
        })
    }

    pub fn logon_batch_secret(
        &self,
        password: &AccountPassword,
    ) -> Result<AccountToken, SandboxError> {
        self.logon_batch(password.as_wide())
    }
}

impl AccountToken {
    pub fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle.raw()
    }

    pub fn sid(&self) -> &str {
        &self.sid
    }
}

fn token_sid(token: windows_sys::Win32::Foundation::HANDLE) -> Result<String, SandboxError> {
    let mut size = 0u32;
    unsafe {
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut size);
    }
    if size == 0 {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "GetTokenInformation(TokenUser)",
        ));
    }
    let mut buffer = vec![0u8; size as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut _,
            size,
            &mut size,
        )
    };
    if ok == 0 {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "GetTokenInformation(TokenUser)",
        ));
    }
    let token_user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    let mut string_sid = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut string_sid) };
    if ok == 0 || string_sid.is_null() {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "ConvertSidToStringSidW",
        ));
    }
    let mut length = 0usize;
    unsafe {
        while *string_sid.add(length) != 0 {
            length += 1;
        }
    }
    let value = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(string_sid, length) });
    unsafe {
        let _ = LocalFree(string_sid as _);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_credentials_before_logon() {
        let account = SandboxAccount {
            username: "SandboxOffline".into(),
            domain: None,
        };
        assert!(account.logon_batch(&[]).is_err());
        assert!(account.logon_batch(&[b'x' as u16, 0]).is_err());
    }

    #[test]
    fn password_buffer_is_validated_and_cleared_on_drop() {
        let password = AccountPassword::from_utf8(b"secret").expect("password");
        assert!(!password.as_wide().is_empty());
        assert!(AccountPassword::from_utf8(b"").is_err());
        assert!(AccountPassword::from_utf8(b"bad\0password").is_err());
    }
}
