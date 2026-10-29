use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, DESKTOP_CREATEWINDOW, DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP,
    DESKTOP_WRITEOBJECTS, HDESK,
};

use crate::error::{ErrorStage, SandboxError};

use super::{wide, win32_error};

#[derive(Debug)]
pub struct PrivateDesktop {
    handle: HDESK,
    qualified_name: String,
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
        })
    }

    pub fn qualified_name(&self) -> &str {
        &self.qualified_name
    }

    pub fn raw(&self) -> HDESK {
        self.handle
    }
}

impl Drop for PrivateDesktop {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                let _ = CloseDesktop(self.handle);
            }
        }
    }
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
