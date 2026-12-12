//! Small panic-safe C ABI around the high-level host client.
//!
//! The ABI intentionally has no constructor that accepts a token, SID, pipe
//! name or policy path.  A binding opens a [`Sandbox`] in Rust and hands the
//! opaque handle to these polling functions.
//!
//! No allocation crosses the ABI: events and error texts are copied into
//! caller-owned buffers. A buffer that is too small gets the size it needs,
//! and what did not fit stays on the handle for the next call.

use crate::contract::host_client::HOST_CLIENT_PROTOCOL_VERSION;
use crate::{Command, Sandbox, SandboxEvent, WorkloadHandle};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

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
    pub(crate) sandbox: Sandbox,
    pub(crate) workload: Option<WorkloadHandle>,
    /// An event already read from the workload, encoded, that did not fit
    /// the caller's buffer. It is delivered before another is read, so a
    /// small buffer never loses one, not even the workload's end, which
    /// already let go of the workload.
    pending: Option<Vec<u8>>,
    /// The text of the last error on this handle.
    last_error: Option<String>,
}

impl HostHandle {
    pub fn from_sandbox(sandbox: Sandbox) -> Self {
        Self {
            sandbox,
            workload: None,
            pending: None,
            last_error: None,
        }
    }

    /// Records `message` as the last error and returns the ABI's error code.
    fn fail(&mut self, message: impl Into<String>) -> i32 {
        self.last_error = Some(message.into());
        -1
    }

    /// Reads the workload's next event, reading again past empty reads
    /// until `timeout` has passed. The workload is let go once its end was
    /// read.
    fn read_event(&mut self, timeout: Duration) -> Result<Option<SandboxEvent>, String> {
        let deadline = Instant::now() + timeout;
        let event = loop {
            let workload = self
                .workload
                .as_mut()
                .ok_or_else(|| "no workload is running".to_owned())?;
            match workload.next_event().map_err(|error| error.to_string())? {
                SandboxEvent::NoEvent if Instant::now() < deadline => {}
                SandboxEvent::NoEvent => return Ok(None),
                event => break event,
            }
        };
        if matches!(
            event,
            SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }
        ) {
            self.workload = None;
        }
        Ok(Some(event))
    }
}

pub const HOST_ABI_MAJOR: u16 = 1;
/// 1 added [`agent_sandbox_host_last_error`], the wait of
/// [`agent_sandbox_host_next_event`], and its keeping of an event that did
/// not fit.
/// 2 added JSON capability reporting for an already-open sandbox.
pub const HOST_ABI_MINOR: u16 = 2;

/// Return the actual backend capabilities as UTF-8 JSON. A null or undersized
/// output buffer receives -3 and the required byte count.
///
/// # Safety
/// The caller owns the live host and output buffers throughout this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn agent_sandbox_host_capabilities(
    handle: *mut HostHandle,
    out: *mut u8,
    out_len: usize,
    required_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || required_len.is_null() {
            return -1;
        }
        // SAFETY: the caller supplies a live, exclusively borrowed handle.
        let handle = unsafe { &mut *handle };
        let encoded = handle
            .sandbox
            .capabilities()
            .map_err(|error| error.to_string())
            .and_then(|report| serde_json::to_vec(&report).map_err(|error| error.to_string()));
        match encoded {
            // SAFETY: the caller guarantees the output storage.
            Ok(bytes) => unsafe { write_buffer(&bytes, out, out_len, required_len) },
            Err(error) => handle.fail(error),
        }
    }))
    .unwrap_or(-2)
}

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
                protocol_version: HOST_CLIENT_PROTOCOL_VERSION,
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
        handle.sandbox.close().map_or(1, |_| 0)
    }));
    result.unwrap_or(-2)
}

/// Poll the next event, as UTF-8 JSON, into caller-owned storage.
///
/// Waits up to `timeout_ms` milliseconds for an event; `0` reads once. Each
/// read may itself wait briefly in the backend, up to about half a second,
/// so a call can return that much after its timeout.
///
/// Return values: `1` wrote an event of `required_len` bytes, `0` no event
/// arrived, `-1` invalid arguments, no workload, or a client error (read it
/// with [`agent_sandbox_host_last_error`]), `-2` panic caught at the ABI
/// boundary. When `out` is null or smaller than the event, `required_len`
/// is filled, `-3` is returned, and the event stays on the handle: the next
/// call delivers it, without reading another, once `out` is large enough.
/// The workload's last event (`exited` or `failed`) ends it; the call after
/// its delivery returns `-1`.
///
/// # Safety
/// `handle` and `required_len` must be null or valid pointers for the duration
/// of this call. `out` must be null or point to a writable buffer of
/// `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn agent_sandbox_host_next_event(
    handle: *mut HostHandle,
    timeout_ms: u32,
    out: *mut u8,
    out_len: usize,
    required_len: *mut usize,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || required_len.is_null() {
            return -1;
        }
        // SAFETY: handle is validated non-null and remains owned by caller.
        let handle = unsafe { &mut *handle };
        if handle.pending.is_none() {
            let event = match handle.read_event(Duration::from_millis(timeout_ms.into())) {
                Ok(Some(event)) => event,
                Ok(None) => return 0,
                Err(message) => return handle.fail(message),
            };
            match serde_json::to_vec(&event) {
                Ok(bytes) => handle.pending = Some(bytes),
                Err(error) => return handle.fail(format!("cannot encode the event: {error}")),
            }
        }
        let Some(bytes) = handle.pending.as_deref() else {
            return 0;
        };
        // SAFETY: required_len is validated non-null, and the caller vouches
        // for `out` and `out_len`.
        let written = unsafe { write_buffer(bytes, out, out_len, required_len) };
        if written == 1 {
            handle.pending = None;
        }
        written
    }));
    result.unwrap_or(-2)
}

/// Start one workload from a UTF-8 JSON argv array and a UTF-8 cwd, absolute
/// or relative to the workspace. The command runs offline without shell
/// parsing or a timeout. Its standard input is empty and closed at startup.
///
/// Returns `0` on success. On `-1`, `error_required` holds the length of the
/// error's text, which [`agent_sandbox_host_last_error`] copies out.
/// Starting a workload discards an event of the previous one that was never
/// delivered.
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
        // SAFETY: handle is validated non-null.
        let handle = unsafe { &mut *handle };
        let started = serde_json::from_slice::<Vec<String>>(command_bytes)
            .map_err(|error| format!("command is not a JSON array of strings: {error}"))
            .and_then(|command| {
                let cwd = std::str::from_utf8(cwd_bytes)
                    .map_err(|_| "cwd is not valid UTF-8".to_owned())?;
                handle
                    .sandbox
                    .run(&Command::new(command).cwd(cwd).stdin(Vec::new()))
                    .map_err(|error| error.to_string())
            });
        match started {
            Ok(workload) => {
                handle.workload = Some(workload);
                handle.pending = None;
                0
            }
            Err(message) => {
                // SAFETY: error_required is validated non-null.
                unsafe { *error_required = message.len() };
                handle.fail(message)
            }
        }
    }));
    result.unwrap_or(-2)
}

/// Copy the text of the handle's last error, UTF-8 without a terminating
/// NUL, into caller-owned storage. The text stays until a later error
/// replaces it.
///
/// Return values: `1` wrote `required_len` bytes, `0` no error happened yet,
/// `-1` invalid arguments, `-2` panic caught at the ABI boundary, `-3` `out`
/// is null or smaller than the text, whose length is in `required_len`.
///
/// # Safety
/// `handle` and `required_len` must be null or valid pointers for the
/// duration of this call. `out` must be null or point to a writable buffer
/// of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn agent_sandbox_host_last_error(
    handle: *const HostHandle,
    out: *mut u8,
    out_len: usize,
    required_len: *mut usize,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || required_len.is_null() {
            return -1;
        }
        // SAFETY: handle is validated non-null and remains owned by caller.
        let handle = unsafe { &*handle };
        let Some(message) = handle.last_error.as_deref() else {
            return 0;
        };
        // SAFETY: required_len is validated non-null, and the caller vouches
        // for `out` and `out_len`.
        unsafe { write_buffer(message.as_bytes(), out, out_len, required_len) }
    }));
    result.unwrap_or(-2)
}

/// Copies `bytes` into the caller's buffer: `1` when it fits, `-3` when it
/// does not. Either way `required_len` gets the length of `bytes`.
///
/// # Safety
/// `required_len` must be valid for a write. `out` must be null or point to
/// a writable buffer of `out_len` bytes.
unsafe fn write_buffer(
    bytes: &[u8],
    out: *mut u8,
    out_len: usize,
    required_len: *mut usize,
) -> i32 {
    // SAFETY: the caller vouches for required_len.
    unsafe { *required_len = bytes.len() };
    if out.is_null() || out_len < bytes.len() {
        return -3;
    }
    // SAFETY: the caller provided a writable buffer of at least bytes.len().
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WorkloadId;
    use crate::tests::{exited, sandbox};
    use std::ptr::null_mut;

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
        assert_eq!(version.protocol_version, HOST_CLIENT_PROTOCOL_VERSION);
        let (sandbox, _) = sandbox([]);
        let mut handle = HostHandle::from_sandbox(sandbox);
        let mut required = 0;
        assert_eq!(
            unsafe { agent_sandbox_host_capabilities(&mut handle, null_mut(), 0, &mut required) },
            -3
        );
        let mut buffer = vec![0; required];
        assert_eq!(
            unsafe {
                agent_sandbox_host_capabilities(
                    &mut handle,
                    buffer.as_mut_ptr(),
                    buffer.len(),
                    &mut required,
                )
            },
            1
        );
        let report: crate::BackendCapabilities =
            serde_json::from_slice(&buffer[..required]).unwrap();
        assert_eq!(report.backend, crate::PLATFORM_BACKEND);
        assert_eq!(report.protocol_version, version.protocol_version);
    }

    /// Starts `command`, a JSON argv, in the workspace.
    fn run(handle: &mut HostHandle, command: &str) -> (i32, usize) {
        let mut error_len = 0;
        let result = unsafe {
            agent_sandbox_host_run_json(
                handle,
                command.as_ptr(),
                command.len(),
                ".".as_ptr(),
                1,
                &mut error_len,
            )
        };
        (result, error_len)
    }

    /// Polls with a buffer of `len` bytes; returns the result, the required
    /// length, and the event when one was written.
    fn poll(
        handle: &mut HostHandle,
        timeout_ms: u32,
        len: usize,
    ) -> (i32, usize, Option<SandboxEvent>) {
        let mut buffer = vec![0u8; len];
        let mut required = 0;
        let out = if len == 0 {
            null_mut()
        } else {
            buffer.as_mut_ptr()
        };
        let result =
            unsafe { agent_sandbox_host_next_event(handle, timeout_ms, out, len, &mut required) };
        let event = (result == 1).then(|| serde_json::from_slice(&buffer[..required]).unwrap());
        (result, required, event)
    }

    #[test]
    fn an_event_too_large_for_the_buffer_waits_for_a_larger_one() {
        let output = SandboxEvent::Stdout {
            workload_id: WorkloadId::nil(),
            bytes: b"hello".to_vec(),
        };
        let (sandbox, seen) = sandbox([output.clone(), exited(7)]);
        let mut handle = HostHandle::from_sandbox(sandbox);
        assert_eq!(run(&mut handle, r#"["tool"]"#).0, 0);
        // The C caller can only poll for output. A tool waiting for EOF
        // must be able to finish without a separate stdin operation.
        assert!(seen.lock().unwrap().stdin_closed);
        let (result, required, _) = poll(&mut handle, 0, 0);
        assert_eq!(result, -3);
        assert_eq!(poll(&mut handle, 0, required), (1, required, Some(output)));
        // The workload's end is kept too, though reading it let the
        // workload go.
        let (result, required, _) = poll(&mut handle, 0, 4);
        assert_eq!(result, -3);
        assert_eq!(
            poll(&mut handle, 0, required),
            (1, required, Some(exited(7)))
        );
        assert_eq!(poll(&mut handle, 0, 1024).0, -1);
    }

    #[test]
    fn the_text_of_an_error_can_be_read() {
        let (sandbox, _) = sandbox([]);
        let mut handle = HostHandle::from_sandbox(sandbox);
        let mut required = 0;
        let last_error = |handle: &HostHandle, out: &mut [u8], required: &mut usize| unsafe {
            agent_sandbox_host_last_error(
                handle,
                if out.is_empty() {
                    null_mut()
                } else {
                    out.as_mut_ptr()
                },
                out.len(),
                required,
            )
        };
        assert_eq!(last_error(&handle, &mut [], &mut required), 0);
        let (result, error_len) = run(&mut handle, "[]");
        assert_eq!(result, -1);
        assert_eq!(last_error(&handle, &mut [], &mut required), -3);
        assert_eq!(required, error_len);
        let mut text = vec![0u8; required];
        assert_eq!(last_error(&handle, &mut text, &mut required), 1);
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains("command must not be empty"), "{text}");
        // Polling without a workload says why, too.
        assert_eq!(poll(&mut handle, 0, 1024).0, -1);
        let mut text = vec![0u8; 64];
        assert_eq!(last_error(&handle, &mut text, &mut required), 1);
        assert_eq!(&text[..required], b"no workload is running");
    }
}
