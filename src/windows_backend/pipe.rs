use std::ptr::null_mut;

use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GetLastError, LocalFree, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use crate::error::{ErrorStage, SandboxError};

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

impl NamedPipeServer {
    pub fn create(spec: &NamedPipeSpec) -> Result<Self, SandboxError> {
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
        let name = format!(r"\.pipeagent-sandbox-{}", Uuid::new_v4());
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
            return Err(win32_error(ErrorStage::Ipc, "DisconnectNamedPipe"));
        }
        Ok(())
    }

    pub fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle.raw()
    }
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
}
