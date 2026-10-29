use std::sync::Mutex;

use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_WINDOW_OBJECT, SET_ACCESS,
    SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorLength,
    NO_INHERITANCE,
};
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, DESKTOP_CREATEWINDOW, DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP,
    DESKTOP_WRITE_DAC, DESKTOP_WRITEOBJECTS, HDESK, OpenDesktopW,
};

use crate::error::{ErrorStage, SandboxError};

use super::{wide, win32_error};

#[derive(Debug)]
pub struct PrivateDesktop {
    handle: HDESK,
    qualified_name: String,
    original_descriptor: Mutex<Option<Vec<u8>>>,
}

unsafe impl Send for PrivateDesktop {}
unsafe impl Sync for PrivateDesktop {}

impl PrivateDesktop {
    /// Create a desktop in the caller's window station. Provisioning must set
    /// its DACL so the sandbox account is a participant before launching work.
    pub fn create(name: &str) -> Result<Self, SandboxError> {
        validate_desktop_name(name)?;
        let handle = unsafe {
            CreateDesktopW(
                wide(name).as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DESKTOP_CREATEWINDOW
                    | DESKTOP_READOBJECTS
                    | DESKTOP_WRITEOBJECTS
                    | DESKTOP_SWITCHDESKTOP,
                std::ptr::null(),
            )
        };
        if handle.is_null() {
            return Err(win32_error(ErrorStage::Desktop, "CreateDesktopW"));
        }
        Ok(Self {
            handle,
            qualified_name: format!(r"winsta0\{name}"),
            original_descriptor: Mutex::new(None),
        })
    }

    pub fn qualified_name(&self) -> &str {
        &self.qualified_name
    }

    pub fn raw(&self) -> HDESK {
        self.handle
    }

    pub fn grant_participants(
        &self,
        account_sid: &str,
        session_sid: &str,
    ) -> Result<(), SandboxError> {
        self.grant_sids(&[account_sid, session_sid])
    }

    pub fn grant_app_container(&self, sid: &str) -> Result<(), SandboxError> {
        self.grant_sids(&[sid])
    }

    fn grant_sids(&self, values: &[&str]) -> Result<(), SandboxError> {
        let sids = values
            .iter()
            .map(|sid| super::token::parse_broker_sid(sid))
            .collect::<Result<Vec<_>, _>>()?;
        let original = capture_descriptor(self.handle)?;
        let original_dacl = dacl_from_descriptor(&original)?;
        let entries = sids
            .iter()
            .map(|sid| desktop_entry(sid.as_ptr()))
            .collect::<Vec<_>>();
        let mut new_dacl = std::ptr::null_mut();
        let status = unsafe {
            SetEntriesInAclW(
                entries.len() as u32,
                entries.as_ptr(),
                original_dacl,
                &mut new_dacl,
            )
        };
        if status != 0 {
            return Err(desktop_error("SetEntriesInAclW", status));
        }
        let status = unsafe {
            SetSecurityInfo(
                self.handle,
                SE_WINDOW_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                new_dacl,
                std::ptr::null_mut(),
            )
        };
        unsafe {
            let _ = LocalFree(new_dacl as _);
        }
        if status != 0 {
            return Err(desktop_error("SetSecurityInfo", status));
        }
        self.original_descriptor
            .lock()
            .map_err(|_| desktop_error("PrivateDesktop", 0))?
            .get_or_insert(original);
        Ok(())
    }

    pub fn restore_participants(&self) -> Result<(), SandboxError> {
        let original = self
            .original_descriptor
            .lock()
            .map_err(|_| desktop_error("PrivateDesktop", 0))?
            .take();
        let Some(original) = original else {
            return Ok(());
        };
        let dacl = dacl_from_descriptor(&original)?;
        let status = unsafe {
            SetSecurityInfo(
                self.handle,
                SE_WINDOW_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(desktop_error("SetSecurityInfo(restore)", status));
        }
        Ok(())
    }

    pub fn participant_descriptor(&self) -> Result<Option<Vec<u8>>, SandboxError> {
        Ok(self
            .original_descriptor
            .lock()
            .map_err(|_| desktop_error("PrivateDesktop", 0))?
            .clone())
    }

    /// # Safety
    ///
    /// `handle` must be a live desktop handle with write-DAC permission owned
    /// by the broker, and `descriptor` must be a valid self-relative security
    /// descriptor captured from that object.
    pub(crate) unsafe fn restore_descriptor(
        handle: HDESK,
        descriptor: &[u8],
    ) -> Result<(), SandboxError> {
        let dacl = dacl_from_descriptor(descriptor)?;
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_WINDOW_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(desktop_error("SetSecurityInfo(recovery)", status));
        }
        Ok(())
    }

    pub fn open_for_recovery(name: &str) -> Result<Option<HDESK>, SandboxError> {
        let handle = unsafe {
            OpenDesktopW(
                wide(name).as_ptr(),
                0,
                0,
                DESKTOP_READOBJECTS | DESKTOP_WRITE_DAC,
            )
        };
        if handle.is_null() {
            let error = unsafe { GetLastError() };
            if error == 2 || error == 6 {
                return Ok(None);
            }
            return Err(desktop_error("OpenDesktopW(recovery)", error));
        }
        Ok(Some(handle))
    }
}

impl Drop for PrivateDesktop {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            let _ = self.restore_participants();
            unsafe {
                let _ = CloseDesktop(self.handle);
            }
        }
    }
}

fn desktop_entry(sid: windows_sys::Win32::Security::PSID) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: DESKTOP_CREATEWINDOW
            | DESKTOP_READOBJECTS
            | DESKTOP_WRITEOBJECTS
            | DESKTOP_SWITCHDESKTOP
            | READ_CONTROL,
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid as *mut u16,
        },
    }
}

fn capture_descriptor(handle: HDESK) -> Result<Vec<u8>, SandboxError> {
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() {
        return Err(desktop_error(
            "GetSecurityInfo",
            if status == 0 {
                unsafe { GetLastError() }
            } else {
                status
            },
        ));
    }
    let length = unsafe { GetSecurityDescriptorLength(descriptor) } as usize;
    let bytes = unsafe { std::slice::from_raw_parts(descriptor as *const u8, length) }.to_vec();
    unsafe {
        let _ = LocalFree(descriptor as _);
    }
    Ok(bytes)
}

fn dacl_from_descriptor(descriptor: &[u8]) -> Result<*mut ACL, SandboxError> {
    let mut present = 0;
    let mut dacl = std::ptr::null_mut();
    let mut defaulted = 0;
    let ok = unsafe {
        GetSecurityDescriptorDacl(
            descriptor.as_ptr() as *mut _,
            &mut present,
            &mut dacl,
            &mut defaulted,
        )
    };
    if ok == 0 {
        return Err(desktop_error("GetSecurityDescriptorDacl", unsafe {
            GetLastError()
        }));
    }
    if present == 0 {
        Ok(std::ptr::null_mut())
    } else {
        Ok(dacl)
    }
}

fn desktop_error(api: &'static str, code: u32) -> SandboxError {
    SandboxError::new(
        ErrorStage::Desktop,
        api,
        "desktop security operation failed",
    )
    .with_win32_error(code)
}

fn validate_desktop_name(name: &str) -> Result<(), SandboxError> {
    if name.is_empty()
        || name.len() > 128
        || name.contains('\0')
        || name.contains(['\\', '/'])
        || name == "."
        || name == ".."
    {
        return Err(SandboxError::new(
            ErrorStage::Desktop,
            "CreateDesktopW",
            "desktop name is invalid",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_desktop_name_without_touching_user32() {
        assert!(validate_desktop_name("Sandbox-123").is_ok());
        assert!(validate_desktop_name(r"winsta0\Desktop").is_err());
        assert!(validate_desktop_name("").is_err());
    }
}
