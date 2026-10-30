use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};

use crate::error::{ErrorStage, SandboxError};

use super::handles::{OwnedHandle, empty_handle};

#[derive(Debug)]
pub struct ConPty {
    handle: HPCON,
}

unsafe impl Send for ConPty {}
unsafe impl Sync for ConPty {}

#[derive(Debug)]
pub struct ConPtyStreams {
    pub pty: ConPty,
    /// Host writes workload input to this handle.
    pub input: OwnedHandle,
    /// Host reads combined workload output from this handle.
    pub output: OwnedHandle,
    // Keep console-facing endpoints open until the child has attached.
    pub(crate) console_ends: Vec<OwnedHandle>,
}

impl ConPty {
    pub fn create(rows: u16, cols: u16) -> Result<ConPtyStreams, SandboxError> {
        validate_size(rows, cols)?;
        let mut input_read = empty_handle();
        let mut input_write = empty_handle();
        let mut output_read = empty_handle();
        let mut output_write = empty_handle();
        let attributes = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            bInheritHandle: 0,
            ..Default::default()
        };
        let ok = unsafe {
            windows_sys::Win32::System::Pipes::CreatePipe(
                &mut input_read,
                &mut input_write,
                &attributes,
                0,
            )
        };
        if ok == 0 {
            return Err(pty_error("CreatePipe(input)"));
        }
        let ok = unsafe {
            windows_sys::Win32::System::Pipes::CreatePipe(
                &mut output_read,
                &mut output_write,
                &attributes,
                0,
            )
        };
        if ok == 0 {
            close_raw(input_read);
            close_raw(input_write);
            return Err(pty_error("CreatePipe(output)"));
        }
        let input_read = unsafe { OwnedHandle::from_raw(input_read, "CreatePipe(input)")? };
        let input_write = unsafe { OwnedHandle::from_raw(input_write, "CreatePipe(input)")? };
        let output_read = unsafe { OwnedHandle::from_raw(output_read, "CreatePipe(output)")? };
        let output_write = unsafe { OwnedHandle::from_raw(output_write, "CreatePipe(output)")? };
        let mut raw = 0isize;
        let result = unsafe {
            CreatePseudoConsole(
                COORD {
                    X: cols as i16,
                    Y: rows as i16,
                },
                input_read.raw(),
                output_write.raw(),
                0,
                &mut raw,
            )
        };
        if result < 0 || raw == 0 {
            return Err(pty_hresult_error("CreatePseudoConsole", result));
        }
        Ok(ConPtyStreams {
            pty: ConPty { handle: raw },
            input: input_write,
            output: output_read,
            console_ends: vec![input_read, output_write],
        })
    }

    pub fn resize(&self, rows: u16, cols: u16) -> Result<(), SandboxError> {
        validate_size(rows, cols)?;
        let result = unsafe {
            ResizePseudoConsole(
                self.handle,
                COORD {
                    X: cols as i16,
                    Y: rows as i16,
                },
            )
        };
        if result < 0 {
            Err(pty_hresult_error("ResizePseudoConsole", result))
        } else {
            Ok(())
        }
    }

    pub fn raw(&self) -> HPCON {
        self.handle
    }
}

impl Drop for ConPty {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe { ClosePseudoConsole(self.handle) };
        }
    }
}

fn validate_size(rows: u16, cols: u16) -> Result<(), SandboxError> {
    if rows == 0 || cols == 0 || rows > i16::MAX as u16 || cols > i16::MAX as u16 {
        return Err(pty_error("ConPTY size is outside the Windows COORD range"));
    }
    Ok(())
}

fn close_raw(handle: HANDLE) {
    if !handle.is_null() {
        unsafe {
            let _ = CloseHandle(handle);
        }
    }
}

fn pty_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::StdioCreate, "ConPTY", message)
}

fn pty_hresult_error(api: &'static str, result: i32) -> SandboxError {
    SandboxError::new(ErrorStage::StdioCreate, api, "ConPTY API failed")
        .with_win32_error(result as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_console_size() {
        assert!(validate_size(0, 80).is_err());
        assert!(validate_size(24, 80).is_ok());
    }
}
