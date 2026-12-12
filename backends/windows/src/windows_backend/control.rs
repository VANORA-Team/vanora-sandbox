use std::collections::BTreeMap;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TOKEN_USER, TokenIntegrityLevel, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, INFINITE, OpenProcessToken};

use crate::control::ControlPeerIdentity;
use crate::control::{ControlFrame, ControlReply, ControlReplyFrame};
use crate::error::{ErrorStage, SandboxError};

use super::pipe::NamedPipeServer;
use super::win32_error;

/// Authenticates the OS peer behind a broker control named pipe.
///
/// The transport must obtain the client PID from
/// `GetNamedPipeClientProcessId` and pass it here. The PID, user SID and
/// integrity level are read from the live process token; values supplied in a
/// JSON request are never trusted as authority.
#[derive(Debug, Clone)]
pub struct ControlPeerAuthenticator {
    allowed_user_sid: String,
    minimum_integrity_level: u32,
}

/// Upper bound on simultaneous control connections, and so on pipe instances
/// and connection threads. Clients beyond it wait in `WaitNamedPipeW`.
pub const MAX_CONTROL_CONNECTIONS: u32 = 64;

/// Access granted to the allowlisted control user: read, write data and
/// write attributes. It deliberately excludes `FILE_APPEND_DATA`, which on a
/// pipe is `FILE_CREATE_PIPE_INSTANCE`: with several instances allowed, a
/// client holding it could add its own server instance of the broker's name
/// and receive other clients' connections.
const CONTROL_CLIENT_ACCESS: u32 = 0x0012_018B;

/// Fixed-name control endpoint serving many clients at once. It owns a pool
/// of pipe instances: one waits for the next client, the others each serve a
/// [`ControlConnection`]. Instances are reused after their client leaves and
/// are closed only when the server stops, so the pipe name stays owned by the
/// broker for its whole lifetime. Peer authentication and bounded frame I/O
/// live here; message dispatch remains in the service application layer.
#[derive(Debug)]
pub struct ControlPipeServer {
    name: String,
    sddl: String,
    authenticator: ControlPeerAuthenticator,
    canceled: AtomicBool,
    pool: Mutex<InstancePool>,
    released: Condvar,
}

#[derive(Debug, Default)]
struct InstancePool {
    /// Disconnected instances ready for the next client.
    idle: Vec<Arc<NamedPipeServer>>,
    /// The instance currently waiting in `ConnectNamedPipe`.
    listening: Option<Arc<NamedPipeServer>>,
    /// Instances serving a connection, keyed by connection id.
    connected: BTreeMap<u64, Arc<NamedPipeServer>>,
    created: u32,
    next_connection: u64,
}

impl ControlPipeServer {
    pub fn create(
        pipe_name: &str,
        allowed_user_sid: impl Into<String>,
        minimum_integrity_level: u32,
    ) -> Result<Self, SandboxError> {
        let allowed_user_sid = allowed_user_sid.into();
        let authenticator =
            ControlPeerAuthenticator::new(allowed_user_sid.clone(), minimum_integrity_level)?;
        super::token::parse_broker_sid(&allowed_user_sid)?;
        // The broker's own identity (SYSTEM for the service, the user for a
        // sidecar) needs FILE_CREATE_PIPE_INSTANCE to add instances.
        let broker_sid = current_process_sid()?;
        let sddl = format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;{broker_sid})(A;;0x{CONTROL_CLIENT_ACCESS:x};;;{allowed_user_sid})"
        );
        // The first instance fails if another process already owns the name.
        let first =
            NamedPipeServer::create_instance(pipe_name, &sddl, true, MAX_CONTROL_CONNECTIONS)?;
        Ok(Self {
            name: pipe_name.to_owned(),
            sddl,
            authenticator,
            canceled: AtomicBool::new(false),
            pool: Mutex::new(InstancePool {
                idle: vec![Arc::new(first)],
                created: 1,
                ..InstancePool::default()
            }),
            released: Condvar::new(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Permanent shutdown: cancels the pending accept and the I/O of every
    /// live connection. Connection owners observe the cancellation and end.
    pub fn cancel_io(&self) {
        self.canceled.store(true, Ordering::Release);
        let pool = self
            .pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for instance in pool
            .idle
            .iter()
            .chain(pool.listening.iter())
            .chain(pool.connected.values())
        {
            instance.cancel_io();
        }
        self.released.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.canceled.load(Ordering::Acquire)
    }

    /// Waits for the next client. `Ok(None)` means no client arrived in this
    /// round (timeout, or the client left before it was served).
    pub fn accept(self: &Arc<Self>) -> Result<Option<ControlConnection>, SandboxError> {
        let instance = self.listening_instance()?;
        let accepted = instance.accept(None);
        let mut pool = self.lock_pool()?;
        pool.listening = None;
        match accepted {
            Ok(connection) => {
                if self.is_cancelled() {
                    instance.cancel_io();
                }
                let id = pool.next_connection;
                pool.next_connection += 1;
                pool.connected.insert(id, Arc::clone(&instance));
                Ok(Some(ControlConnection {
                    server: Arc::clone(self),
                    id,
                    pipe: instance,
                    client_pid: connection.client_pid,
                }))
            }
            Err(error) => {
                let retryable = !self.is_cancelled()
                    && error.win32_error.is_some_and(|code| {
                        code == windows_sys::Win32::Foundation::WAIT_TIMEOUT
                            || super::pipe::is_pipe_disconnect_code(code)
                    });
                if retryable && instance.disconnect().is_ok() {
                    pool.idle.push(instance);
                    return Ok(None);
                }
                // The instance is closed when dropped here; free its slot.
                pool.created -= 1;
                if retryable { Ok(None) } else { Err(error) }
            }
        }
    }

    /// Takes an idle instance, or creates one while under the cap, and
    /// records it as the listening instance so `cancel_io` can reach it.
    fn listening_instance(&self) -> Result<Arc<NamedPipeServer>, SandboxError> {
        let mut pool = self.lock_pool()?;
        loop {
            if self.is_cancelled() {
                return Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ControlPipeServer",
                    "control pipe is shutting down",
                )
                .with_win32_error(windows_sys::Win32::Foundation::ERROR_OPERATION_ABORTED));
            }
            if let Some(instance) = pool.idle.pop() {
                pool.listening = Some(Arc::clone(&instance));
                return Ok(instance);
            }
            if pool.created < MAX_CONTROL_CONNECTIONS {
                let instance = Arc::new(NamedPipeServer::create_instance(
                    &self.name,
                    &self.sddl,
                    false,
                    MAX_CONTROL_CONNECTIONS,
                )?);
                pool.created += 1;
                pool.listening = Some(Arc::clone(&instance));
                return Ok(instance);
            }
            // Every instance serves a client. Wait for one to be returned.
            pool = self
                .released
                .wait(pool)
                .map_err(|_| control_pool_poisoned())?;
        }
    }

    fn lock_pool(&self) -> Result<std::sync::MutexGuard<'_, InstancePool>, SandboxError> {
        self.pool.lock().map_err(|_| control_pool_poisoned())
    }

    fn release(&self, id: u64) {
        let mut pool = self
            .pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(instance) = pool.connected.remove(&id) {
            if !self.is_cancelled() && instance.disconnect().is_ok() {
                pool.idle.push(instance);
            } else {
                // A failed disconnect leaves the instance unusable; free its
                // slot. Other instances keep the pipe name owned.
                pool.created -= 1;
            }
        }
        self.released.notify_all();
    }
}

/// One authenticated client connection. Its pipe instance returns to the
/// server's pool when the connection is dropped.
#[derive(Debug)]
pub struct ControlConnection {
    server: Arc<ControlPipeServer>,
    id: u64,
    pipe: Arc<NamedPipeServer>,
    client_pid: u32,
}

impl ControlConnection {
    pub fn client_pid(&self) -> u32 {
        self.client_pid
    }

    /// Authenticates the client behind the last message read. Returns its
    /// identity and its impersonation token, which checks the caller's own
    /// access, as [`super::check_workspace_request`] does.
    pub fn authenticate_read_peer(
        &self,
    ) -> Result<(ControlPeerIdentity, super::OwnedHandle), SandboxError> {
        // Capture the effective security context attached to the last message,
        // then restore broker identity before authorization or dispatch.
        let token = super::impersonation::capture_pipe_client(self.pipe.raw())?;
        let identity = self
            .server
            .authenticator
            .authenticate_token(self.client_pid, token.raw())?;
        Ok((identity, token))
    }

    /// Waits for the next request without a deadline: a connection ends when
    /// the client closes its handle (including process exit) or the server
    /// stops, not because the client is idle.
    pub fn read_frame(&self) -> Result<ControlFrame, SandboxError> {
        let encoded = self.pipe.read_message_waiting(INFINITE)?;
        ControlFrame::decode(&encoded)
    }

    pub fn write_reply(
        &self,
        sequence: u64,
        request_id: uuid::Uuid,
        reply: ControlReply,
    ) -> Result<(), SandboxError> {
        self.pipe
            .write_message(&ControlReplyFrame::new(sequence, request_id, reply).encode()?)
    }
}

impl Drop for ControlConnection {
    fn drop(&mut self) {
        self.server.release(self.id);
    }
}

fn control_pool_poisoned() -> SandboxError {
    SandboxError::new(
        ErrorStage::Ipc,
        "ControlPipeServer",
        "control pipe pool is poisoned",
    )
}

pub(super) fn current_process_sid() -> Result<String, SandboxError> {
    let mut raw = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(win32_error(
            ErrorStage::Ipc,
            "OpenProcessToken(control owner)",
        ));
    }
    let token = unsafe { super::handles::OwnedHandle::from_raw(raw, "OpenProcessToken")? };
    token_user_sid(token.raw())
}

impl ControlPeerAuthenticator {
    pub fn new(
        allowed_user_sid: impl Into<String>,
        minimum_integrity_level: u32,
    ) -> Result<Self, SandboxError> {
        let allowed_user_sid = allowed_user_sid.into();
        if allowed_user_sid.is_empty()
            || !allowed_user_sid.starts_with("S-")
            || allowed_user_sid.contains('\0')
        {
            return Err(control_auth_error("allowed control user SID is invalid"));
        }
        if minimum_integrity_level == 0 {
            return Err(control_auth_error(
                "minimum control integrity level must be non-zero",
            ));
        }
        Ok(Self {
            allowed_user_sid,
            minimum_integrity_level,
        })
    }

    fn authenticate_token(
        &self,
        pid: u32,
        token: windows_sys::Win32::Foundation::HANDLE,
    ) -> Result<ControlPeerIdentity, SandboxError> {
        if pid == 0 {
            return Err(control_auth_error("control peer PID must be non-zero"));
        }
        let user_sid = token_user_sid(token)?;
        let integrity_level = token_integrity_level(token)?;
        let identity = ControlPeerIdentity {
            pid,
            user_sid,
            integrity_level,
        };
        identity.validate()?;
        if identity.user_sid != self.allowed_user_sid {
            return Err(control_auth_error(
                "control peer user SID is not allowlisted",
            ));
        }
        if identity.integrity_level < self.minimum_integrity_level {
            return Err(control_auth_error(
                "control peer integrity level is below the service minimum",
            ));
        }
        Ok(identity)
    }
}

pub(crate) fn token_user_sid(
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<String, SandboxError> {
    let bytes = token_information(token, TokenUser)?;
    let value = unsafe { &*(bytes.as_ptr() as *const TOKEN_USER) };
    sid_to_string(value.User.Sid)
}

/// The logon SID (`S-1-5-5-x-y`) of the token's logon session.
pub(crate) fn token_logon_sid(
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<String, SandboxError> {
    let bytes = token_information(token, windows_sys::Win32::Security::TokenLogonSid)?;
    let groups = unsafe { &*(bytes.as_ptr() as *const windows_sys::Win32::Security::TOKEN_GROUPS) };
    if groups.GroupCount == 0 {
        return Err(control_auth_error("token has no logon SID"));
    }
    sid_to_string(groups.Groups[0].Sid)
}

fn token_integrity_level(
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<u32, SandboxError> {
    let bytes = token_information(token, TokenIntegrityLevel)?;
    let value = unsafe { &*(bytes.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    let sid = value.Label.Sid;
    if sid.is_null() {
        return Err(control_auth_error("control token integrity SID is null"));
    }
    let count = unsafe { *GetSidSubAuthorityCount(sid) };
    if count == 0 {
        return Err(control_auth_error("control token integrity SID has no RID"));
    }
    let rid = unsafe { *GetSidSubAuthority(sid, u32::from(count - 1)) };
    Ok(rid)
}

pub(crate) fn token_information(
    token: windows_sys::Win32::Foundation::HANDLE,
    class: windows_sys::Win32::Security::TOKEN_INFORMATION_CLASS,
) -> Result<Vec<usize>, SandboxError> {
    let mut size = 0u32;
    unsafe {
        let _ = GetTokenInformation(token, class, null_mut(), 0, &mut size);
    }
    if size == 0 {
        return Err(win32_error(ErrorStage::Ipc, "GetTokenInformation(size)"));
    }
    let mut bytes = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe { GetTokenInformation(token, class, bytes.as_mut_ptr() as *mut _, size, &mut size) }
        == 0
    {
        return Err(win32_error(ErrorStage::Ipc, "GetTokenInformation"));
    }
    Ok(bytes)
}

pub(crate) fn sid_to_string(
    sid: windows_sys::Win32::Security::PSID,
) -> Result<String, SandboxError> {
    if sid.is_null() {
        return Err(control_auth_error("control token user SID is null"));
    }
    let mut raw = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 {
        return Err(win32_error(ErrorStage::Ipc, "ConvertSidToStringSidW"));
    }
    let value = unsafe {
        let mut length = 0usize;
        while *raw.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(raw, length))
    };
    unsafe {
        let _ = LocalFree(raw as HLOCAL);
    }
    Ok(value)
}

fn control_auth_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Ipc, "ControlPeerAuthenticator", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_allowlist_before_touching_windows() {
        assert!(ControlPeerAuthenticator::new("Users", 8192).is_err());
        assert!(ControlPeerAuthenticator::new("S-1-5-21-1", 0).is_err());
    }

    #[test]
    fn authenticator_uses_supplied_token_sid_and_integrity() {
        use super::super::handles::OwnedHandle;
        use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut raw = std::ptr::null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw)
            },
            0
        );
        let token =
            unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(control test)").unwrap() };
        let sid = token_user_sid(token.raw()).unwrap();
        let integrity = token_integrity_level(token.raw()).unwrap();
        let accepted = ControlPeerAuthenticator::new(sid.clone(), integrity)
            .unwrap()
            .authenticate_token(std::process::id(), token.raw())
            .unwrap();
        assert_eq!(accepted.user_sid, sid);
        assert_eq!(accepted.integrity_level, integrity);
        let rejected = ControlPeerAuthenticator::new(sid, integrity.saturating_add(1)).unwrap();
        assert!(
            rejected
                .authenticate_token(std::process::id(), token.raw())
                .is_err()
        );
    }
}
