use std::ffi::c_void;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::PSID;

use crate::error::{ErrorStage, SandboxError};

use super::win32_error;

/// A process/kernel handle owned by the broker or runner.
#[derive(Debug)]
pub struct OwnedHandle(HANDLE);

// Windows kernel handles are process-global references. The wrapper owns one
// close operation and does not expose interior mutation; sharing it across the
// broker's synchronized backend is safe when the owner outlives all users.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    /// Adopt a handle returned by a successful Win32 call.
    ///
    /// # Safety
    ///
    /// `handle` must be a live handle returned by the documented Win32 API
    /// named by `api`, and ownership must be transferred to this value exactly
    /// once.
    pub unsafe fn from_raw(handle: HANDLE, api: &'static str) -> Result<Self, SandboxError> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            Err(win32_error(ErrorStage::Setup, api))
        } else {
            Ok(Self(handle))
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }

    /// Transfer ownership to a Win32 API that takes ownership of the handle.
    pub fn into_raw(self) -> HANDLE {
        let handle = self.0;
        std::mem::forget(self);
        handle
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// A SID allocated by `ConvertStringSidToSidW` and released with `LocalFree`.
#[derive(Debug)]
pub struct OwnedSid {
    ptr: PSID,
}

impl OwnedSid {
    pub(crate) unsafe fn from_raw(ptr: PSID) -> Result<Self, SandboxError> {
        if ptr.is_null() {
            Err(win32_error(
                ErrorStage::TokenCreate,
                "ConvertStringSidToSidW",
            ))
        } else {
            Ok(Self { ptr })
        }
    }

    pub(crate) fn as_ptr(&self) -> PSID {
        self.ptr
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let _ = LocalFree(self.ptr as HLOCAL);
            }
        }
    }
}

pub(crate) fn empty_handle() -> HANDLE {
    null_mut::<c_void>()
}
