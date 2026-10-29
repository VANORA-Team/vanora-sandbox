use windows_sys::Win32::Security::{LOGON32_LOGON_BATCH, LOGON32_PROVIDER_DEFAULT, LogonUserW};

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
        Ok(AccountToken {
            handle,
            account: self.clone(),
        })
    }
}

impl AccountToken {
    pub fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle.raw()
    }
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
}
