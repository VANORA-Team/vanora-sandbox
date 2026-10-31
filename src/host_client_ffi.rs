//! Small panic-safe C ABI around the high-level host client.
//!
//! The ABI intentionally has no constructor that accepts a token, SID, pipe
//! name or policy path.  A platform binding links an authenticated transport
//! and then hands the opaque host handle to these polling functions.

use crate::{SandboxEvent, SandboxHost};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostAbiVersion {
    pub abi_major: u16,
    pub abi_minor: u16,
    pub protocol_version: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HostBuffer {
    pub ptr: *mut u8,
    pub len: usize,
}

#[repr(C)]
pub struct HostHandle {
    pub(crate) host: SandboxHost,
    pub(crate) workload: Option<crate::WorkloadHandle>,
}

impl HostHandle {
    pub fn from_host(host: SandboxHost) -> Self {
        Self {
            host,
            workload: None,
        }
    }
}

pub const HOST_ABI_MAJOR: u16 = 1;
pub const HOST_ABI_MINOR: u16 = 0;

/// Return the ABI and control-protocol versions without allocating memory.
///
/// # Safety
/// `out` must be null or point to writable storage for one `HostAbiVersion`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn agent_sandbox_host_abi_version(out: *mut HostAbiVersion) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out.is_null() {
            return -1;
        }
        // SAFETY: the caller supplied a non-null output pointer for one value.
        unsafe {
            *out = HostAbiVersion {
                abi_major: HOST_ABI_MAJOR,
                abi_minor: HOST_ABI_MINOR,
                protocol_version: crate::host_client::HOST_CLIENT_PROTOCOL_VERSION,
            };
        }
        0
    }));
    result.unwrap_or(-2)
}

/// Free a host handle and perform best-effort workload/session cleanup.
///
/// # Safety
/// `handle` must be null or a handle returned by this ABI that has not already
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn agent_sandbox_host_free(handle: *mut HostHandle) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return 0;
        }
        // SAFETY: handles are only returned by this ABI and are consumed once.
        let handle = unsafe { Box::from_raw(handle) };
        handle.host.close().map_or(1, |_| 0)
    }));
    result.unwrap_or(-2)
}

/// Poll the next event into caller-owned storage.
///
/// Return values: `1` wrote an event, `0` no event, `-1` invalid arguments or
/// a client error, `-2` panic caught at the ABI boundary.  When `out` is too
/// small, `required_len` is filled and `-3` is returned; no allocation crosses
/// the ABI.
///
/// # Safety
/// `handle` and `required_len` must be null or valid pointers for the duration
/// of this call. If an event is returned, `out` must point to a writable buffer
/// of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn agent_sandbox_host_next_event(
    handle: *mut HostHandle,
    _timeout_ms: u32,
    _out: *mut u8,
    _out_len: usize,
    required_len: *mut usize,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || required_len.is_null() {
            return -1;
        }
        // SAFETY: handle is validated non-null and remains owned by caller.
        let handle = unsafe { &mut *handle };
        let Some(workload) = handle.workload.as_mut() else {
            return -1;
        };
        let event = match workload.next_event() {
            Ok(event) => event,
            Err(_) => return -1,
        };
        let result = encode_event(&event, _out, _out_len, required_len);
        if matches!(
            event,
            SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }
        ) {
            handle.workload = None;
        }
        result
    }));
    result.unwrap_or(-2)
}

/// Start one workload from a UTF-8 JSON argv array and UTF-8 absolute cwd.
/// The command remains argv-shaped; no shell parsing is performed.
///
/// # Safety
/// `handle` must be valid; `command_ptr`/`cwd_ptr` must reference readable
/// buffers for the supplied lengths; `error_required` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn agent_sandbox_host_run_json(
    handle: *mut HostHandle,
    command_ptr: *const u8,
    command_len: usize,
    cwd_ptr: *const u8,
    cwd_len: usize,
    error_required: *mut usize,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null()
            || command_ptr.is_null()
            || cwd_ptr.is_null()
            || error_required.is_null()
        {
            return -1;
        }
        // SAFETY: the caller provides readable buffers for the declared sizes.
        let command_bytes = unsafe { std::slice::from_raw_parts(command_ptr, command_len) };
        let cwd_bytes = unsafe { std::slice::from_raw_parts(cwd_ptr, cwd_len) };
        let command: Vec<String> = match serde_json::from_slice(command_bytes) {
            Ok(command) => command,
            Err(_) => return -1,
        };
        let cwd = match std::str::from_utf8(cwd_bytes) {
            Ok(cwd) => cwd,
            Err(_) => return -1,
        };
        // SAFETY: handle is validated non-null.
        let handle = unsafe { &mut *handle };
        let mut options = crate::RunOptions::new(cwd);
        options.timeout = None;
        match handle.host.run(&command, options) {
            Ok(workload) => {
                handle.workload = Some(workload);
                0
            }
            Err(error) => {
                let message = error.to_string();
                // SAFETY: error_required is validated non-null.
                unsafe { *error_required = message.len() };
                -1
            }
        }
    }));
    result.unwrap_or(-2)
}

#[allow(dead_code)]
fn encode_event(
    event: &SandboxEvent,
    out: *mut u8,
    out_len: usize,
    required_len: *mut usize,
) -> i32 {
    let bytes = match serde_json::to_vec(event) {
        Ok(bytes) => bytes,
        Err(_) => return -1,
    };
    // SAFETY: required_len is validated by the public caller before use.
    unsafe { *required_len = bytes.len() };
    if out.is_null() || out_len < bytes.len() {
        return -3;
    }
    // SAFETY: caller provided a writable buffer of at least bytes.len().
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_is_explicit_and_null_safe() {
        assert_eq!(
            unsafe { agent_sandbox_host_abi_version(std::ptr::null_mut()) },
            -1
        );
        let mut version = HostAbiVersion {
            abi_major: 0,
            abi_minor: 0,
            protocol_version: 0,
        };
        assert_eq!(unsafe { agent_sandbox_host_abi_version(&mut version) }, 0);
        assert_eq!(version.abi_major, HOST_ABI_MAJOR);
        assert_eq!(
            version.protocol_version,
            crate::host_client::HOST_CLIENT_PROTOCOL_VERSION
        );
    }

    #[test]
    fn event_encoding_uses_caller_buffer_and_reports_required_size() {
        let event = SandboxEvent::NoEvent;
        let mut required = 0;
        assert_eq!(
            encode_event(&event, std::ptr::null_mut(), 0, &mut required),
            -3
        );
        assert!(required > 0);
        let mut buffer = vec![0u8; required];
        assert_eq!(
            encode_event(&event, buffer.as_mut_ptr(), buffer.len(), &mut required),
            1
        );
        assert_eq!(
            serde_json::from_slice::<SandboxEvent>(&buffer).unwrap(),
            event
        );
    }

    #[test]
    fn free_is_null_safe() {
        assert_eq!(unsafe { agent_sandbox_host_free(std::ptr::null_mut()) }, 0);
    }
}
