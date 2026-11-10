use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, LOGON32_LOGON_BATCH, LOGON32_PROVIDER_DEFAULT, LogonUserW, TOKEN_USER,
    TokenType, TokenUser,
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
    profile: std::sync::Mutex<Option<super::profile::ProfileLease>>,
    defer_profile_drop: std::sync::atomic::AtomicBool,
}

#[derive(PartialEq, Eq)]
pub struct AccountPassword(Vec<u16>);
impl std::fmt::Debug for AccountPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountPassword([REDACTED])")
    }
}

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
        for value in &mut self.0 {
            unsafe {
                std::ptr::write_volatile(value, 0);
            }
        }
    }
}

impl SandboxAccount {
    /// Authenticate a broker-provisioned account using a transient password.
    /// The caller owns and must clear the password buffer after this call.
    pub fn logon_batch(&self, password: &[u16]) -> Result<AccountToken, SandboxError> {
        if self.username.is_empty()
            || self.username.contains('\0')
            || self
                .domain
                .as_ref()
                .is_some_and(|domain| domain.is_empty() || domain.contains('\0'))
        {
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
        // The public slice excludes its terminator. Win32 requires a C string;
        // passing the caller's allocation can read beyond it and authenticate
        // a different password. Keep the terminated copy in a zeroing owner.
        let mut native_password = AccountPassword(password.to_vec());
        native_password.0.push(0);
        let mut raw = empty_handle();
        let ok = unsafe {
            LogonUserW(
                username.as_ptr(),
                domain_ptr,
                native_password.0.as_ptr(),
                LOGON32_LOGON_BATCH,
                LOGON32_PROVIDER_DEFAULT,
                &mut raw,
            )
        };
        if ok == 0 {
            return Err(win32_error(ErrorStage::TokenCreate, "LogonUserW"));
        }
        let handle = unsafe { OwnedHandle::from_raw(raw, "LogonUserW")? };
        // LOGON32_LOGON_BATCH is documented to return a primary token, but
        // keep that property explicit at the broker boundary. Every later
        // CreateRestrictedToken/CreateProcessAsUserW operation depends on
        // this being a primary token; accepting an impersonation token here
        // would turn an API regression into a weaker launch path.
        ensure_primary_token(handle.raw())?;
        let sid = token_sid(handle.raw())?;
        Ok(AccountToken {
            handle,
            account: self.clone(),
            sid,
            profile: std::sync::Mutex::new(None),
            defer_profile_drop: std::sync::atomic::AtomicBool::new(false),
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
    /// Verify that this broker-owned account handle is a primary token before
    /// it is used as the source for a session token.
    pub(crate) fn ensure_primary(&self) -> Result<(), SandboxError> {
        ensure_primary_token(self.raw())
    }

    pub(crate) fn defer_profile_until_owner_exit(&self) {
        self.defer_profile_drop
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub(crate) fn profile_health(&self) -> Result<(), SandboxError> {
        let profile = self.profile.lock().map_err(|_| {
            SandboxError::new(
                ErrorStage::Setup,
                "account profile",
                "profile owner lock poisoned",
            )
        })?;
        match profile.as_ref() {
            Some(lease) if lease.alive()? => Ok(()),
            _ => Err(SandboxError::new(
                ErrorStage::Setup,
                "account profile",
                "profile guardian is unavailable",
            )),
        }
    }
    pub fn load_profile(&self, record_path: &std::path::Path) -> Result<(), SandboxError> {
        let mut profile = self.profile.lock().map_err(|_| {
            SandboxError::new(
                ErrorStage::Setup,
                "account profile",
                "profile owner lock poisoned",
            )
        })?;
        if let Some(lease) = profile.as_ref() {
            if !lease.alive()? {
                return Err(SandboxError::new(
                    ErrorStage::Setup,
                    "account profile",
                    "profile guardian exited unexpectedly",
                ));
            }
            return Ok(());
        }
        *profile = Some(super::profile::ProfileLease::start(self, record_path)?);
        Ok(())
    }
    pub fn unload_profile(&self) -> Result<(), SandboxError> {
        let mut profile = self.profile.lock().map_err(|_| {
            SandboxError::new(
                ErrorStage::Setup,
                "account profile",
                "profile owner lock poisoned",
            )
        })?;
        if let Some(lease) = profile.as_ref() {
            lease.release()?;
            *profile = None;
        }
        Ok(())
    }
    pub(crate) fn profile_token(&self) -> Result<OwnedHandle, SandboxError> {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let profile = self.profile.lock().map_err(|_| {
            SandboxError::new(
                ErrorStage::Setup,
                "account profile",
                "profile lock poisoned",
            )
        })?;
        let alive = match profile.as_ref() {
            Some(lease) => lease.alive()?,
            None => false,
        };
        if !alive {
            return Err(SandboxError::new(
                ErrorStage::Setup,
                "account profile",
                "load the account profile before creating AppContainer identity",
            ));
        }
        let mut raw = empty_handle();
        if unsafe {
            windows_sys::Win32::Foundation::DuplicateHandle(
                GetCurrentProcess(),
                self.raw(),
                GetCurrentProcess(),
                &mut raw,
                0,
                0,
                windows_sys::Win32::Foundation::DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(win32_error(
                ErrorStage::TokenCreate,
                "DuplicateHandle(profile token)",
            ));
        }
        unsafe { OwnedHandle::from_raw(raw, "DuplicateHandle(profile token)") }
    }
    /// The account's profile folder, such as `C:\Users\<account>`.
    pub fn profile_directory(&self) -> Result<String, SandboxError> {
        use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;
        let mut size = 0u32;
        unsafe { GetUserProfileDirectoryW(self.raw(), std::ptr::null_mut(), &mut size) };
        if size == 0 {
            return Err(win32_error(
                ErrorStage::TokenCreate,
                "GetUserProfileDirectoryW",
            ));
        }
        let mut buffer = vec![0u16; size as usize];
        if unsafe { GetUserProfileDirectoryW(self.raw(), buffer.as_mut_ptr(), &mut size) } == 0 {
            return Err(win32_error(
                ErrorStage::TokenCreate,
                "GetUserProfileDirectoryW",
            ));
        }
        let length = buffer
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(buffer.len());
        Ok(String::from_utf16_lossy(&buffer[..length]))
    }

    pub fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle.raw()
    }

    pub fn sid(&self) -> &str {
        &self.sid
    }
}
impl Drop for AccountToken {
    fn drop(&mut self) {
        if self
            .defer_profile_drop
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        if let Err(error) = self.unload_profile() {
            eprintln!(
                "sandbox-broker profile cleanup: {:?}",
                crate::service_diagnostics::FailureSummary::from(&error)
            );
        }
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
    let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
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

fn ensure_primary_token(token: windows_sys::Win32::Foundation::HANDLE) -> Result<(), SandboxError> {
    let mut token_type = 0u32;
    let mut returned = 0u32;
    if unsafe {
        GetTokenInformation(
            token,
            TokenType,
            (&mut token_type as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "GetTokenInformation(TokenType)",
        ));
    }
    // TOKEN_TYPE uses the stable Win32 values TokenPrimary=1 and
    // TokenImpersonation=2. Reject every value other than primary so a future
    // token kind cannot silently pass this gate.
    if token_type != 1 {
        return Err(SandboxError::new(
            ErrorStage::TokenCreate,
            "LogonUserW",
            "sandbox account token is not a primary token",
        )
        .with_win32_error(token_type));
    }
    if returned < std::mem::size_of::<u32>() as u32 {
        return Err(SandboxError::new(
            ErrorStage::TokenCreate,
            "GetTokenInformation(TokenType)",
            "token type query returned a truncated value",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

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
        assert_eq!(format!("{password:?}"), "AccountPassword([REDACTED])");
        assert!(AccountPassword::from_utf8(b"").is_err());
        assert!(AccountPassword::from_utf8(b"bad\0password").is_err());
    }

    #[test]
    fn primary_token_guard_accepts_a_process_primary_token() {
        let mut raw = empty_handle();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) },
            0
        );
        let token = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(test)") }
            .expect("owned process token");
        ensure_primary_token(token.raw()).expect("current process token is primary");
    }
}
