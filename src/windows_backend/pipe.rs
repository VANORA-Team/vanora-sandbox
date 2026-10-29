use std::ptr::null_mut;

use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, GetLastError, LocalFree, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use crate::error::{ErrorStage, SandboxError};
use crate::ipc::{IpcFrame, MAX_FRAME_LEN, RunnerExpectation, validate_spawn_ready};

use super::handles::OwnedHandle;
use super::token::parse_broker_sid;
use super::{wide, win32_error};

pub const PIPE_BUFFER_SIZE: u32 = 1024 * 1024;
pub const PIPE_CONNECT_TIMEOUT_MS: u32 = 30_000;

#[derive(Debug, Clone)]
pub struct NamedPipeSpec {
    /// Both the sandbox account SID and any restricting/capability SID needed
    /// by the runner token should be supplied. The list is broker-generated.
    pub allowed_sids: Vec<String>,
}

#[derive(Debug)]
pub struct NamedPipeServer {
    name: String,
    handle: OwnedHandle,
}

#[derive(Debug, Clone, Copy)]
pub struct PipeConnection {
    pub client_pid: u32,
}

#[derive(Debug)]
pub struct NamedPipeClient {
    handle: OwnedHandle,
}

impl NamedPipeServer {
    pub fn create(spec: &NamedPipeSpec) -> Result<Self, SandboxError> {
        let name = format!(r"\\.\pipe\agent-sandbox-{}", Uuid::new_v4());
        Self::create_named(&name, spec)
    }

    pub(crate) fn create_named(name: &str, spec: &NamedPipeSpec) -> Result<Self, SandboxError> {
        if spec.allowed_sids.is_empty() {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "CreateNamedPipeW",
                "at least one broker-approved SID is required",
            ));
        }
        for sid in &spec.allowed_sids {
            parse_broker_sid(sid)?;
        }
        if !name.starts_with(r"\\.\pipe\") || name.contains('\0') {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "CreateNamedPipeW",
                "named pipe path must use the Windows pipe namespace",
            ));
        }
        let name = name.to_owned();
        let sddl = build_pipe_sddl(&spec.allowed_sids);
        let sddl_wide = wide(&sddl);
        let mut descriptor = null_mut();
        let mut descriptor_size = 0u32;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                &mut descriptor_size,
            )
        };
        if ok == 0 {
            return Err(win32_error(
                ErrorStage::Ipc,
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                wide(&name).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                1,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                PIPE_CONNECT_TIMEOUT_MS,
                &attributes,
            )
        };
        unsafe {
            let _ = LocalFree(descriptor as _);
        }
        let handle = unsafe { OwnedHandle::from_raw(handle, "CreateNamedPipeW")? };
        Ok(Self { name, handle })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn accept(&self, expected_pid: Option<u32>) -> Result<PipeConnection, SandboxError> {
        let event = unsafe { CreateEventW(null_mut(), 1, 0, null_mut()) };
        let event = unsafe { OwnedHandle::from_raw(event, "CreateEventW")? };
        let mut overlapped = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        let ok = unsafe { ConnectNamedPipe(self.handle.raw(), &mut overlapped) };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if error == ERROR_PIPE_CONNECTED {
                // The client connected between CreateNamedPipeW and this call.
            } else if error == ERROR_IO_PENDING {
                let wait = unsafe { WaitForSingleObject(event.raw(), PIPE_CONNECT_TIMEOUT_MS) };
                if wait == WAIT_TIMEOUT {
                    unsafe {
                        let _ = CancelIoEx(self.handle.raw(), &overlapped);
                    }
                    let _ = self.disconnect();
                    return Err(SandboxError::new(
                        ErrorStage::Ipc,
                        "ConnectNamedPipe",
                        "runner named pipe connection timed out",
                    )
                    .with_win32_error(WAIT_TIMEOUT));
                }
                if wait != 0 {
                    let _ = self.disconnect();
                    return Err(win32_error(ErrorStage::Ipc, "WaitForSingleObject"));
                }
                let mut transferred = 0u32;
                let completed = unsafe {
                    GetOverlappedResult(self.handle.raw(), &overlapped, &mut transferred, 0)
                };
                if completed == 0 {
                    let error = unsafe { GetLastError() };
                    let _ = self.disconnect();
                    return Err(SandboxError::new(
                        ErrorStage::Ipc,
                        "GetOverlappedResult",
                        "runner named pipe connection failed",
                    )
                    .with_win32_error(error));
                }
            } else {
                let _ = self.disconnect();
                return Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ConnectNamedPipe",
                    "named pipe client connection failed",
                )
                .with_win32_error(error));
            }
        }
        let mut client_pid = 0u32;
        let ok = unsafe { GetNamedPipeClientProcessId(self.handle.raw(), &mut client_pid) };
        if ok == 0 || client_pid == 0 {
            let error = unsafe { GetLastError() };
            let _ = self.disconnect();
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "GetNamedPipeClientProcessId",
                "failed to identify named pipe client",
            )
            .with_win32_error(error));
        }
        if expected_pid.is_some_and(|expected| expected != client_pid) {
            let _ = self.disconnect();
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "GetNamedPipeClientProcessId",
                "named pipe client PID does not match runner PID",
            )
            .with_win32_error(5));
        }
        Ok(PipeConnection { client_pid })
    }

    pub fn disconnect(&self) -> Result<(), SandboxError> {
        let ok = unsafe { DisconnectNamedPipe(self.handle.raw()) };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            // Disconnect is intentionally idempotent. The peer may already
            // have closed the pipe, which is the exact state cleanup is
            // trying to establish.
            if is_pipe_disconnect_code(error) {
                return Ok(());
            }
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "DisconnectNamedPipe",
                "failed to disconnect named pipe",
            )
            .with_win32_error(error));
        }
        Ok(())
    }

    pub fn runner_handshake(&self, expectation: &RunnerExpectation) -> Result<(), SandboxError> {
        let frame = self.read_frame()?;
        validate_spawn_ready(&frame, expectation)
    }

    pub fn write_frame(&self, frame: &IpcFrame) -> Result<(), SandboxError> {
        let encoded = frame.encode()?;
        self.write_message(&encoded)
    }

    pub(crate) fn write_message(&self, encoded: &[u8]) -> Result<(), SandboxError> {
        if encoded.len() > MAX_FRAME_LEN + 4 {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "WriteFile",
                "named pipe message exceeds maximum frame size",
            ));
        }
        let written = self.overlapped_write(encoded)?;
        if written != encoded.len() as u32 {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "WriteFile",
                "named pipe frame was only partially written",
            ));
        }
        Ok(())
    }

    pub fn read_frame(&self) -> Result<IpcFrame, SandboxError> {
        let bytes = self.read_message()?;
        IpcFrame::decode(&bytes)
    }

    pub(crate) fn read_message(&self) -> Result<Vec<u8>, SandboxError> {
        let mut bytes = vec![0u8; MAX_FRAME_LEN + 4];
        let read = self.overlapped_read(&mut bytes)? as usize;
        if read == 0 {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "ReadFile(named pipe)",
                "runner named pipe disconnected",
            )
            .with_win32_error(ERROR_BROKEN_PIPE));
        }
        bytes.truncate(read);
        Ok(bytes)
    }

    fn overlapped_read(&self, buffer: &mut [u8]) -> Result<u32, SandboxError> {
        let event = unsafe { CreateEventW(null_mut(), 1, 0, null_mut()) };
        let event = unsafe { OwnedHandle::from_raw(event, "CreateEventW")? };
        let mut overlapped = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        let ok = unsafe {
            ReadFile(
                self.handle.raw(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                null_mut(),
                &mut overlapped,
            )
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if error == ERROR_MORE_DATA {
                return Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ReadFile",
                    "named pipe message exceeds maximum frame size",
                )
                .with_win32_error(error));
            }
            if error != ERROR_IO_PENDING {
                return Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ReadFile",
                    "named pipe frame read failed",
                )
                .with_win32_error(error));
            }
        }
        self.finish_overlapped(&event, &overlapped)
    }

    fn overlapped_write(&self, buffer: &[u8]) -> Result<u32, SandboxError> {
        let event = unsafe { CreateEventW(null_mut(), 1, 0, null_mut()) };
        let event = unsafe { OwnedHandle::from_raw(event, "CreateEventW")? };
        let mut overlapped = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        let ok = unsafe {
            WriteFile(
                self.handle.raw(),
                buffer.as_ptr(),
                buffer.len() as u32,
                null_mut(),
                &mut overlapped,
            )
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if error != ERROR_IO_PENDING {
                return Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "WriteFile",
                    "named pipe frame write failed",
                )
                .with_win32_error(error));
            }
        }
        self.finish_overlapped(&event, &overlapped)
    }

    fn finish_overlapped(
        &self,
        event: &OwnedHandle,
        overlapped: &OVERLAPPED,
    ) -> Result<u32, SandboxError> {
        let wait = unsafe { WaitForSingleObject(event.raw(), PIPE_CONNECT_TIMEOUT_MS) };
        if wait == WAIT_TIMEOUT {
            unsafe {
                let _ = CancelIoEx(self.handle.raw(), overlapped);
            }
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "overlapped pipe I/O",
                "named pipe I/O timed out",
            )
            .with_win32_error(WAIT_TIMEOUT));
        }
        if wait != 0 {
            return Err(win32_error(ErrorStage::Ipc, "WaitForSingleObject"));
        }
        let mut transferred = 0u32;
        let ok = unsafe { GetOverlappedResult(self.handle.raw(), overlapped, &mut transferred, 0) };
        if ok == 0 {
            return Err(win32_error(ErrorStage::Ipc, "GetOverlappedResult"));
        }
        Ok(transferred)
    }

    pub fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle.raw()
    }
}

impl NamedPipeClient {
    pub fn connect(name: &str) -> Result<Self, SandboxError> {
        let name_wide = wide(name);
        let ok = unsafe {
            windows_sys::Win32::System::Pipes::WaitNamedPipeW(
                name_wide.as_ptr(),
                PIPE_CONNECT_TIMEOUT_MS,
            )
        };
        if ok == 0 {
            return Err(win32_error(ErrorStage::Ipc, "WaitNamedPipeW"));
        }
        let raw = unsafe {
            CreateFileW(
                name_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        let handle = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(named pipe)")? };
        Ok(Self { handle })
    }

    pub fn send_frame(&self, frame: &IpcFrame) -> Result<(), SandboxError> {
        let bytes = frame.encode()?;
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                self.handle.raw(),
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(win32_error(ErrorStage::Ipc, "WriteFile(named pipe)"));
        }
        if written as usize != bytes.len() {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "WriteFile(named pipe)",
                "runner handshake frame was only partially written",
            ));
        }
        Ok(())
    }

    pub fn wait_for_close(&self) -> Result<(), SandboxError> {
        let mut byte = [0u8; 1];
        let mut read = 0u32;
        loop {
            let ok = unsafe {
                ReadFile(
                    self.handle.raw(),
                    byte.as_mut_ptr(),
                    1,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let error = unsafe { GetLastError() };
                if is_pipe_disconnect_code(error) {
                    return Ok(());
                }
                return Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ReadFile(named pipe)",
                    "runner pipe wait failed",
                )
                .with_win32_error(error));
            }
            if read == 0 {
                return Ok(());
            }
        }
    }

    pub fn read_frame(&self) -> Result<IpcFrame, SandboxError> {
        let mut prefix = [0u8; 4];
        read_sync(self.handle.raw(), &mut prefix)?;
        let length = u32::from_le_bytes(prefix) as usize;
        if length > MAX_FRAME_LEN {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "ReadFile(named pipe)",
                "runner control frame exceeds maximum length",
            ));
        }
        let mut encoded = Vec::with_capacity(4 + length);
        encoded.extend_from_slice(&prefix);
        let mut payload = vec![0u8; length];
        read_sync(self.handle.raw(), &mut payload)?;
        encoded.extend_from_slice(&payload);
        IpcFrame::decode(&encoded)
    }
}

pub(crate) fn is_pipe_disconnect_code(error: u32) -> bool {
    matches!(
        error,
        ERROR_BROKEN_PIPE
            | ERROR_PIPE_NOT_CONNECTED
            | ERROR_NO_DATA
            | ERROR_OPERATION_ABORTED
            | ERROR_HANDLE_EOF
    )
}

fn read_sync(
    handle: windows_sys::Win32::Foundation::HANDLE,
    buffer: &mut [u8],
) -> Result<(), SandboxError> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        let mut read = 0u32;
        let ok = unsafe {
            ReadFile(
                handle,
                buffer[offset..].as_mut_ptr(),
                (buffer.len() - offset) as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || read == 0 {
            return Err(win32_error(ErrorStage::Ipc, "ReadFile(named pipe)"));
        }
        offset += read as usize;
    }
    Ok(())
}

fn build_pipe_sddl(sids: &[String]) -> String {
    let entries = sids
        .iter()
        .map(|sid| format!("(A;;GA;;;{sid})"))
        .collect::<String>();
    format!("D:{entries}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_allow_only_sddl() {
        assert_eq!(
            build_pipe_sddl(&["S-1-5-18".into(), "S-1-5-32-545".into()]),
            "D:(A;;GA;;;S-1-5-18)(A;;GA;;;S-1-5-32-545)"
        );
    }

    #[test]
    fn generated_pipe_names_use_the_windows_named_pipe_namespace() {
        let name = format!(r"\\.\pipe\agent-sandbox-{}", Uuid::new_v4());
        assert!(name.starts_with(r"\\.\pipe\agent-sandbox-"));
    }

    #[test]
    fn classifies_all_terminal_pipe_disconnects() {
        assert!(is_pipe_disconnect_code(ERROR_BROKEN_PIPE));
        assert!(is_pipe_disconnect_code(ERROR_PIPE_NOT_CONNECTED));
        assert!(is_pipe_disconnect_code(ERROR_NO_DATA));
        assert!(is_pipe_disconnect_code(ERROR_OPERATION_ABORTED));
        assert!(is_pipe_disconnect_code(ERROR_HANDLE_EOF));
        assert!(!is_pipe_disconnect_code(5));
    }
}
