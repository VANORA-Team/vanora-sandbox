//! Synchronous account-scoped userenv calls. Restore the prior thread token;
//! never leak a client's security context into the next privileged operation.
use super::{OwnedHandle, win32_error};
use crate::error::{ErrorStage, SandboxError};
use windows_sys::Win32::Foundation::{ERROR_NO_TOKEN, GetLastError, HANDLE};
use windows_sys::Win32::Security::{
    ImpersonateLoggedOnUser, RevertToSelf, TOKEN_IMPERSONATE, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken, SetThreadToken};
struct Restore {
    previous: Option<OwnedHandle>,
    active: bool,
}
impl Restore {
    fn restore(&mut self) -> Result<(), SandboxError> {
        if !self.active {
            return Ok(());
        }
        let ok = unsafe {
            match &self.previous {
                Some(token) => SetThreadToken(std::ptr::null(), token.raw()),
                None => RevertToSelf(),
            }
        };
        if ok == 0 {
            return Err(win32_error(
                ErrorStage::TokenCreate,
                "restore broker thread token",
            ));
        }
        self.active = false;
        Ok(())
    }
}
impl Drop for Restore {
    fn drop(&mut self) {
        if self.restore().is_err() {
            // Windows requires shutdown if reverting fails. Continuing under
            // an unknown thread identity would invalidate broker authority.
            std::process::abort();
        }
    }
}
pub(crate) fn run_as<T>(
    token: HANDLE,
    action: impl FnOnce() -> Result<T, SandboxError>,
) -> Result<T, SandboxError> {
    let mut raw = std::ptr::null_mut();
    let previous = if unsafe {
        OpenThreadToken(
            GetCurrentThread(),
            TOKEN_IMPERSONATE | TOKEN_QUERY,
            1,
            &mut raw,
        )
    } != 0
    {
        Some(unsafe { OwnedHandle::from_raw(raw, "OpenThreadToken(profile context)")? })
    } else if unsafe { GetLastError() } == ERROR_NO_TOKEN {
        None
    } else {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "OpenThreadToken(profile context)",
        ));
    };
    if unsafe { ImpersonateLoggedOnUser(token) } == 0 {
        return Err(win32_error(
            ErrorStage::TokenCreate,
            "ImpersonateLoggedOnUser(profile)",
        ));
    }
    let mut restore = Restore {
        previous,
        active: true,
    };
    let result = action();
    if let Err(error) = restore.restore() {
        eprintln!(
            "sandbox-broker thread-token restoration: {:?}",
            crate::service_diagnostics::FailureSummary::from(&error)
        );
        std::process::abort();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn thread_sid() -> Option<String> {
        let mut raw = std::ptr::null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) } == 0 {
            assert_eq!(unsafe { GetLastError() }, ERROR_NO_TOKEN);
            return None;
        }
        let token = unsafe { OwnedHandle::from_raw(raw, "OpenThreadToken(test)").unwrap() };
        Some(super::super::control::token_user_sid(token.raw()).unwrap())
    }
    #[test]
    fn nested_profile_context_restores_prior_token_even_during_unwind() {
        use windows_sys::Win32::Security::TOKEN_DUPLICATE;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let previous = thread_sid();
        let mut raw = std::ptr::null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw)
            },
            0
        );
        let token = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(test)").unwrap() };
        let sid = super::super::control::token_user_sid(token.raw()).unwrap();
        run_as(token.raw(), || {
            assert_eq!(thread_sid(), Some(sid.clone()));
            let panic = std::panic::catch_unwind(|| {
                run_as(token.raw(), || -> Result<(), SandboxError> {
                    panic!("profile callback fixture")
                })
            });
            assert!(panic.is_err());
            assert_eq!(thread_sid(), Some(sid));
            Ok(())
        })
        .unwrap();
        assert_eq!(thread_sid(), previous);
    }
}
