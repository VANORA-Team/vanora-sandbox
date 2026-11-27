use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
    ERROR_SEM_TIMEOUT, GENERIC_READ, GetLastError, INVALID_HANDLE_VALUE, LocalFree, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE, PIPE_WAIT, PeekNamedPipe,
};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

use crate::error::{ErrorStage, SandboxError};
use crate::ipc::{IpcFrame, MAX_FRAME_LEN, RunnerExpectation, validate_spawn_ready};

use super::handles::OwnedHandle;
use super::token::parse_broker_sid;
use super::{wide, win32_error};

pub const PIPE_BUFFER_SIZE: u32 = 1024 * 1024;
pub const PIPE_CONNECT_TIMEOUT_MS: u32 = 30_000;

/// How long a control client waits for the broker's reply to one request
/// before it gives up on the connection (see [`NamedPipeClient::read_message`]).
///
/// Replies are prompt. `ReadEvent` answers `NoEvent` after at most half a
/// second (`READ_EVENT_WAIT` in the service application), so a command that
/// runs for hours is many short reads, never one long one. The slowest
/// replies are the first session of a large workspace, which propagates the
/// workspace grant to every file in it, and the first command of a policy
/// whose `denyWrite` globs are scanned for the first time (about 8 seconds for
/// 700,000 entries). Ten minutes leaves room for both on large trees. A reply
/// later than that comes from a broker that is stuck; the client gives up
/// instead of holding the locks above it forever, and can connect again (the
/// grant persists, so the next session is fast).
pub const CONTROL_REPLY_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct NamedPipeSpec {
    /// The SIDs granted full access to the pipe. The list is broker-generated
    /// and, for a runner pipe, must name only SIDs that belong to that one
    /// session (see [`NamedPipeSpec::for_session`]).
    pub allowed_sids: Vec<String>,
}

impl NamedPipeSpec {
    /// The DACL of one session's runner pipe: the session's logon SID and its
    /// session SID, plus its AppContainer package SID when it has one.
    ///
    /// Never the sandbox account's SID. Every session's processes run as that
    /// account, so a pipe granted to it can be opened by the workload of any
    /// session, and one that connected before the runner did would turn the
    /// runner's handshake into a failed session (the broker refuses a client
    /// whose process id is not the runner's). The runner's write-restricted
    /// token opens the pipe to read and to write: the read is checked against
    /// its normal SIDs, among which the logon SID is this session's alone, and
    /// the write also against its restricting SIDs, among which the session
    /// SID is. Another session's token holds neither.
    pub fn for_session(
        logon_sid: &str,
        session_sid: &str,
        app_container_sid: Option<&str>,
    ) -> Self {
        let mut allowed_sids = vec![logon_sid.to_owned(), session_sid.to_owned()];
        allowed_sids.extend(app_container_sid.map(str::to_owned));
        Self { allowed_sids }
    }
}

#[derive(Debug)]
pub struct NamedPipeServer {
    name: String,
    handle: OwnedHandle,
    canceled: AtomicBool,
}

#[derive(Debug, Clone, Copy)]
pub struct PipeConnection {
    pub client_pid: u32,
}

#[derive(Debug)]
pub struct NamedPipeClient {
    handle: OwnedHandle,
    canceled: AtomicBool,
    /// How long [`NamedPipeClient::read_message`] waits for a whole message,
    /// in milliseconds; `INFINITE` waits without a deadline.
    reply_timeout_ms: AtomicU32,
}

impl NamedPipeServer {
    pub fn create(spec: &NamedPipeSpec) -> Result<Self, SandboxError> {
        let name = format!(r"\\.\pipe\agent-sandbox-{}", Uuid::new_v4());
        Self::create_named(&name, spec)
    }

    pub fn create_app_container(spec: &NamedPipeSpec) -> Result<Self, SandboxError> {
        let name = format!(r"\\.\pipe\agent-sandbox-{}", Uuid::new_v4());
        Self::create_named_with_label(&name, spec, true)
    }

    pub(crate) fn create_named(name: &str, spec: &NamedPipeSpec) -> Result<Self, SandboxError> {
        Self::create_named_with_label(name, spec, false)
    }

    fn create_named_with_label(
        name: &str,
        spec: &NamedPipeSpec,
        low: bool,
    ) -> Result<Self, SandboxError> {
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
        let mut sddl = build_pipe_sddl(&spec.allowed_sids);
        if low {
            sddl.push_str("S:(ML;;NW;;;LW)");
        }
        Self::create_instance(name, &sddl, true, 1)
    }

    /// Creates one server instance of `name`. The first instance of a pipe
    /// passes `first_instance`, so creation fails when another process already
    /// owns the name. Every instance of one pipe must use the same
    /// `max_instances`.
    pub(crate) fn create_instance(
        name: &str,
        sddl: &str,
        first_instance: bool,
        max_instances: u32,
    ) -> Result<Self, SandboxError> {
        if !name.starts_with(r"\\.\pipe\") || name.contains('\0') {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "CreateNamedPipeW",
                "named pipe path must use the Windows pipe namespace",
            ));
        }
        let name = name.to_owned();
        let sddl_wide = wide(sddl);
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
        let open_mode = PIPE_ACCESS_DUPLEX
            | FILE_FLAG_OVERLAPPED
            | if first_instance {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        let handle = unsafe {
            CreateNamedPipeW(
                wide(&name).as_ptr(),
                open_mode,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                max_instances,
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
        Ok(Self {
            name,
            handle,
            canceled: AtomicBool::new(false),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Permanent shutdown. Owners must join active I/O users before dropping
    /// the handle. Each operation drains its own OVERLAPPED completion.
    pub fn cancel_io(&self) {
        self.canceled.store(true, Ordering::Release);
        unsafe {
            let _ = CancelIoEx(self.handle.raw(), null_mut());
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.canceled.load(Ordering::Acquire)
    }

    fn check_cancelled(&self) -> Result<(), SandboxError> {
        if self.is_cancelled() {
            Err(pipe_cancelled())
        } else {
            Ok(())
        }
    }

    pub fn accept(&self, expected_pid: Option<u32>) -> Result<PipeConnection, SandboxError> {
        self.accept_with_timeout(expected_pid, PIPE_CONNECT_TIMEOUT_MS)
    }

    pub fn accept_with_timeout(
        &self,
        expected_pid: Option<u32>,
        timeout_ms: u32,
    ) -> Result<PipeConnection, SandboxError> {
        self.check_cancelled()?;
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
                // Close the race where shutdown precedes queueing this I/O.
                if self.is_cancelled() {
                    unsafe {
                        cancel_and_drain(self.handle.raw(), &overlapped);
                    }
                    return Err(pipe_cancelled());
                }
                let wait = unsafe { WaitForSingleObject(event.raw(), timeout_ms) };
                if wait == WAIT_TIMEOUT {
                    unsafe {
                        cancel_and_drain(self.handle.raw(), &overlapped);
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
                    let error = win32_error(ErrorStage::Ipc, "WaitForSingleObject");
                    unsafe {
                        cancel_and_drain(self.handle.raw(), &overlapped);
                    }
                    let _ = self.disconnect();
                    return Err(error);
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
        self.check_cancelled()?;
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

    /// Poll one complete message without creating a pending read or consuming
    /// a partial frame. The owner must serialize readers for this pipe.
    pub fn try_read_frame(&self) -> Result<Option<IpcFrame>, SandboxError> {
        self.check_cancelled()?;
        let mut available = 0;
        let mut message_bytes = 0;
        if unsafe {
            PeekNamedPipe(
                self.handle.raw(),
                null_mut(),
                0,
                null_mut(),
                &mut available,
                &mut message_bytes,
            )
        } == 0
        {
            return Err(win32_error(ErrorStage::Ipc, "PeekNamedPipe"));
        }
        if available == 0 {
            return Ok(None);
        }
        if message_bytes == 0 || message_bytes as usize > MAX_FRAME_LEN + 4 {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "PeekNamedPipe",
                "invalid runner message size",
            ));
        }
        self.read_frame().map(Some)
    }

    pub(crate) fn read_message(&self) -> Result<Vec<u8>, SandboxError> {
        self.read_message_waiting(PIPE_CONNECT_TIMEOUT_MS)
    }

    /// Reads one message, waiting at most `wait_ms` (`INFINITE` waits until
    /// the message arrives, the peer disconnects or `cancel_io` is called).
    pub(crate) fn read_message_waiting(&self, wait_ms: u32) -> Result<Vec<u8>, SandboxError> {
        let mut bytes = vec![0u8; MAX_FRAME_LEN + 4];
        let read = self.overlapped_read(&mut bytes, wait_ms)? as usize;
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

    fn overlapped_read(&self, buffer: &mut [u8], wait_ms: u32) -> Result<u32, SandboxError> {
        self.check_cancelled()?;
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
        self.finish_overlapped(&event, &overlapped, wait_ms)
    }

    fn overlapped_write(&self, buffer: &[u8]) -> Result<u32, SandboxError> {
        self.check_cancelled()?;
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
        self.finish_overlapped(&event, &overlapped, PIPE_CONNECT_TIMEOUT_MS)
    }

    fn finish_overlapped(
        &self,
        event: &OwnedHandle,
        overlapped: &OVERLAPPED,
        wait_ms: u32,
    ) -> Result<u32, SandboxError> {
        if self.is_cancelled() {
            unsafe {
                cancel_and_drain(self.handle.raw(), overlapped);
            }
            return Err(pipe_cancelled());
        }
        let wait = unsafe { WaitForSingleObject(event.raw(), wait_ms) };
        if wait == WAIT_TIMEOUT {
            unsafe {
                cancel_and_drain(self.handle.raw(), overlapped);
            }
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "overlapped pipe I/O",
                "named pipe I/O timed out",
            )
            .with_win32_error(WAIT_TIMEOUT));
        }
        if wait != 0 {
            let error = win32_error(ErrorStage::Ipc, "WaitForSingleObject");
            unsafe {
                cancel_and_drain(self.handle.raw(), overlapped);
            }
            return Err(error);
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
    /// Connects to a listening server instance. While every instance is busy
    /// the client waits for one, up to `PIPE_CONNECT_TIMEOUT_MS`; several
    /// clients can be woken for the same instance, so a lost race retries
    /// instead of failing. The client asks only for read and write-data
    /// access: `GENERIC_WRITE` would also request `FILE_CREATE_PIPE_INSTANCE`
    /// (the `FILE_APPEND_DATA` bit), which the broker control pipe withholds
    /// from clients so they cannot add server instances of its name.
    pub fn connect(name: &str) -> Result<Self, SandboxError> {
        let name = wide(name);
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(u64::from(PIPE_CONNECT_TIMEOUT_MS));
        loop {
            let raw = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | FILE_WRITE_DATA,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                    null_mut(),
                )
            };
            if raw != INVALID_HANDLE_VALUE {
                return Ok(Self {
                    handle: unsafe { OwnedHandle::from_raw(raw, "CreateFileW(named pipe)")? },
                    canceled: AtomicBool::new(false),
                    reply_timeout_ms: AtomicU32::new(timeout_ms(Some(CONTROL_REPLY_TIMEOUT))),
                });
            }
            let error = unsafe { GetLastError() };
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if error != ERROR_PIPE_BUSY || remaining.is_zero() {
                return Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "CreateFileW(named pipe)",
                    "cannot connect to the named pipe",
                )
                .with_win32_error(error));
            }
            let wait_ms = u32::try_from(remaining.as_millis())
                .unwrap_or(u32::MAX)
                .max(1);
            if unsafe { windows_sys::Win32::System::Pipes::WaitNamedPipeW(name.as_ptr(), wait_ms) }
                == 0
            {
                let error = unsafe { GetLastError() };
                if error != ERROR_SEM_TIMEOUT {
                    return Err(SandboxError::new(
                        ErrorStage::Ipc,
                        "WaitNamedPipeW",
                        "named pipe server is unavailable",
                    )
                    .with_win32_error(error));
                }
            }
        }
    }

    pub fn cancel_io(&self) {
        self.canceled.store(true, Ordering::Release);
        unsafe {
            let _ = CancelIoEx(self.handle.raw(), null_mut());
        }
    }

    /// Sets how long [`Self::read_message`] waits for one whole message.
    /// `None` waits until it arrives, the broker disconnects or
    /// [`Self::cancel_io`] is called. The default is [`CONTROL_REPLY_TIMEOUT`].
    pub fn set_reply_timeout(&self, timeout: Option<Duration>) {
        self.reply_timeout_ms
            .store(timeout_ms(timeout), Ordering::Release);
    }

    pub fn send_frame(&self, frame: &IpcFrame) -> Result<(), SandboxError> {
        let bytes = frame.encode()?;
        self.write_message(&bytes)
    }

    /// Send an already encoded bounded message. The Windows frontend control
    /// adapter uses the same message-mode transport with its own versioned
    /// control-frame codec.
    pub(crate) fn write_message(&self, bytes: &[u8]) -> Result<(), SandboxError> {
        let written = self.transfer(
            bytes.as_ptr() as *mut u8,
            bytes.len(),
            false,
            PIPE_CONNECT_TIMEOUT_MS,
        )?;
        if written != bytes.len() {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "WriteFile(named pipe)",
                "partial frame write",
            ));
        }
        Ok(())
    }

    /// Read one bounded message without interpreting its payload: the reply
    /// to a control request, which the service control adapter decodes as a
    /// `ControlReplyFrame`. Runner IPC uses [`Self::read_frame`] instead.
    ///
    /// The whole message must arrive within the reply timeout (see
    /// [`Self::set_reply_timeout`]); the adapter holds its transport, and the
    /// host the locks above it, while it waits. A late reply cancels the read
    /// (`CancelIoEx`) and fails with `WAIT_TIMEOUT`. The client is unusable
    /// afterwards: part of the message may already have been consumed, so
    /// every later call fails as cancelled instead of reading from the middle
    /// of a frame.
    pub(crate) fn read_message(&self) -> Result<Vec<u8>, SandboxError> {
        let deadline = match self.reply_timeout_ms.load(Ordering::Acquire) {
            INFINITE => None,
            milliseconds => Some(Instant::now() + Duration::from_millis(milliseconds.into())),
        };
        self.read_message_until(deadline)
    }

    fn read_message_until(&self, deadline: Option<Instant>) -> Result<Vec<u8>, SandboxError> {
        let mut prefix = [0u8; 4];
        self.read_exact(&mut prefix, deadline)?;
        let length = u32::from_le_bytes(prefix) as usize;
        if length > MAX_FRAME_LEN {
            return Err(SandboxError::new(
                ErrorStage::Ipc,
                "ReadFile(named pipe)",
                "message exceeds maximum frame size",
            ));
        }
        let mut encoded = vec![0; 4 + length];
        encoded[..4].copy_from_slice(&prefix);
        self.read_exact(&mut encoded[4..], deadline)?;
        Ok(encoded)
    }

    pub fn wait_for_close(&self) -> Result<(), SandboxError> {
        let mut byte = [0u8];
        loop {
            match self.transfer(byte.as_mut_ptr(), 1, true, INFINITE) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(error) if error.win32_error.is_some_and(is_pipe_disconnect_code) => {
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Runner IPC: waits for the broker's next frame without a deadline. The
    /// broker sends one only when a command starts, gets input, is resized or
    /// is ended, so an idle session or a long, quiet command leaves the runner
    /// waiting here for as long as it lives. That is safe to wait out: the
    /// runner's reader thread holds no lock, and the broker's exit breaks the
    /// pipe and ends the wait.
    pub fn read_frame(&self) -> Result<IpcFrame, SandboxError> {
        IpcFrame::decode(&self.read_message_until(None)?)
    }

    fn read_exact(&self, buffer: &mut [u8], deadline: Option<Instant>) -> Result<(), SandboxError> {
        let mut offset = 0;
        while offset < buffer.len() {
            let read = self.transfer(
                buffer[offset..].as_mut_ptr(),
                buffer.len() - offset,
                true,
                wait_until(deadline),
            )?;
            if read == 0 {
                return Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ReadFile(named pipe)",
                    "broker disconnected",
                )
                .with_win32_error(ERROR_BROKEN_PIPE));
            }
            offset += read;
        }
        Ok(())
    }

    // Each direction has its own OVERLAPPED; a pending read cannot block writes.
    fn transfer(
        &self,
        buffer: *mut u8,
        length: usize,
        read: bool,
        wait_ms: u32,
    ) -> Result<usize, SandboxError> {
        if self.canceled.load(Ordering::Acquire) {
            return Err(
                SandboxError::new(ErrorStage::Ipc, "named pipe I/O", "pipe canceled")
                    .with_win32_error(ERROR_OPERATION_ABORTED),
            );
        }
        let event = unsafe {
            OwnedHandle::from_raw(CreateEventW(null_mut(), 1, 0, null_mut()), "CreateEventW")?
        };
        let mut overlapped = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        let ok = unsafe {
            if read {
                ReadFile(
                    self.handle.raw(),
                    buffer,
                    length as u32,
                    null_mut(),
                    &mut overlapped,
                )
            } else {
                WriteFile(
                    self.handle.raw(),
                    buffer,
                    length as u32,
                    null_mut(),
                    &mut overlapped,
                )
            }
        };
        if ok == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
            return Err(win32_error(ErrorStage::Ipc, "named pipe I/O"));
        }
        if self.canceled.load(Ordering::Acquire) {
            unsafe {
                cancel_and_drain(self.handle.raw(), &overlapped);
            }
            return Err(
                SandboxError::new(ErrorStage::Ipc, "named pipe I/O", "pipe canceled")
                    .with_win32_error(ERROR_OPERATION_ABORTED),
            );
        }
        let wait = unsafe { WaitForSingleObject(event.raw(), wait_ms) };
        if wait != 0 {
            let error = if wait == WAIT_TIMEOUT {
                WAIT_TIMEOUT
            } else {
                unsafe { GetLastError() }
            };
            unsafe {
                cancel_and_drain(self.handle.raw(), &overlapped);
            }
            // Part of a message may have been transferred before the wait
            // ended, so the stream no longer starts at a frame boundary.
            self.canceled.store(true, Ordering::Release);
            let message = if error == WAIT_TIMEOUT {
                "the other end did not answer in time"
            } else {
                "I/O wait failed"
            };
            return Err(
                SandboxError::new(ErrorStage::Ipc, "named pipe I/O", message)
                    .with_win32_error(error),
            );
        }
        let mut transferred = 0;
        if unsafe { GetOverlappedResult(self.handle.raw(), &overlapped, &mut transferred, 0) } == 0
        {
            return Err(win32_error(ErrorStage::Ipc, "GetOverlappedResult"));
        }
        Ok(transferred as usize)
    }
}

// CancelIoEx only requests cancellation. OVERLAPPED and buffers must stay alive
// until completion has been observed, including on timeout/error paths.
unsafe fn cancel_and_drain(
    handle: windows_sys::Win32::Foundation::HANDLE,
    overlapped: &OVERLAPPED,
) {
    unsafe {
        let _ = CancelIoEx(handle, overlapped);
        let mut transferred = 0;
        let _ = GetOverlappedResult(handle, overlapped, &mut transferred, 1);
    }
}

/// A wait timeout in milliseconds: `INFINITE` for no timeout, and never
/// `INFINITE` by accident for a long one.
fn timeout_ms(timeout: Option<Duration>) -> u32 {
    timeout.map_or(INFINITE, |timeout| {
        u32::try_from(timeout.as_millis())
            .unwrap_or(INFINITE)
            .min(INFINITE - 1)
    })
}

/// The wait timeout left until `deadline`: `INFINITE` without one, and 0 once
/// it has passed, which still collects an I/O that already completed.
fn wait_until(deadline: Option<Instant>) -> u32 {
    timeout_ms(deadline.map(|deadline| deadline.saturating_duration_since(Instant::now())))
}

fn pipe_cancelled() -> SandboxError {
    SandboxError::new(ErrorStage::Ipc, "named pipe I/O", "pipe is shutting down")
        .with_win32_error(ERROR_OPERATION_ABORTED)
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
    fn a_runner_pipe_names_only_its_own_sessions_sids() {
        let spec =
            NamedPipeSpec::for_session("S-1-5-5-0-12345", "S-1-5-21-1-2-3-4", Some("S-1-15-2-1"));
        assert_eq!(
            build_pipe_sddl(&spec.allowed_sids),
            "D:(A;;GA;;;S-1-5-5-0-12345)(A;;GA;;;S-1-5-21-1-2-3-4)(A;;GA;;;S-1-15-2-1)"
        );
        assert_eq!(
            NamedPipeSpec::for_session("S-1-5-5-0-1", "S-1-5-21-5-6-7-8", None).allowed_sids,
            ["S-1-5-5-0-1", "S-1-5-21-5-6-7-8"]
        );
    }

    #[test]
    fn wait_timeouts_never_become_infinite_by_accident() {
        assert_eq!(timeout_ms(None), INFINITE);
        assert_eq!(timeout_ms(Some(Duration::from_millis(250))), 250);
        assert_eq!(
            timeout_ms(Some(Duration::from_secs(u64::MAX))),
            INFINITE - 1
        );
        assert_eq!(wait_until(None), INFINITE);
        assert_eq!(wait_until(Some(Instant::now())), 0);
    }

    /// A connected pair: a runner-style server granted to this process's own
    /// user, and a client of it.
    fn connected_pair() -> (NamedPipeServer, NamedPipeClient) {
        use windows_sys::Win32::Security::TOKEN_QUERY;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = null_mut();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
            0
        );
        let token = unsafe { OwnedHandle::from_raw(token, "OpenProcessToken(test)").unwrap() };
        let own_sid = super::super::control::token_user_sid(token.raw()).unwrap();
        let server = NamedPipeServer::create(&NamedPipeSpec {
            allowed_sids: vec![own_sid],
        })
        .unwrap();
        let client = NamedPipeClient::connect(server.name()).unwrap();
        server.accept(None).unwrap();
        (server, client)
    }

    #[test]
    fn a_prompt_reply_is_read_within_the_reply_timeout() {
        let (server, client) = connected_pair();
        client.set_reply_timeout(Some(Duration::from_secs(5)));
        server
            .write_message(&[3, 0, 0, 0, b'a', b'b', b'c'])
            .unwrap();
        assert_eq!(
            client.read_message().unwrap(),
            [3, 0, 0, 0, b'a', b'b', b'c']
        );
    }

    #[test]
    fn a_reply_that_never_comes_times_out_and_retires_the_client() {
        let (server, client) = connected_pair();
        client.set_reply_timeout(Some(Duration::from_millis(100)));
        let started = Instant::now();
        let error = client.read_message().unwrap_err();
        assert_eq!(error.stage, ErrorStage::Ipc);
        assert_eq!(error.win32_error, Some(WAIT_TIMEOUT));
        assert!(started.elapsed() < Duration::from_secs(5));
        // A reply that arrives afterwards is not read from wherever the
        // cancelled read stopped.
        server.write_message(&[1, 0, 0, 0, 7]).unwrap();
        assert_eq!(
            client.read_message().unwrap_err().win32_error,
            Some(ERROR_OPERATION_ABORTED)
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
