use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_ACCESS_MASK,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenIntegrityLevel, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::control::ControlPeerIdentity;
use crate::control::{ControlFrame, ControlReply, ControlReplyFrame};
use crate::error::{ErrorStage, SandboxError};

use super::handles::OwnedHandle;
use super::pipe::{NamedPipeServer, NamedPipeSpec};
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

/// Fixed-name control transport wrapper. It only owns named-pipe creation,
/// peer authentication and bounded frame I/O; dispatching messages remains in
/// the service application layer.
#[derive(Debug)]
pub struct ControlPipeServer {
    pipe: NamedPipeServer,
    authenticator: ControlPeerAuthenticator,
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
        let pipe = NamedPipeServer::create_named(
            pipe_name,
            &NamedPipeSpec {
                allowed_sids: vec![allowed_user_sid],
            },
        )?;
        Ok(Self {
            pipe,
            authenticator,
        })
    }

    pub fn name(&self) -> &str {
        self.pipe.name()
    }

    pub fn cancel_io(&self) {
        self.pipe.cancel_io();
    }
    pub fn is_cancelled(&self) -> bool {
        self.pipe.is_cancelled()
    }

    pub fn accept_peer(&self) -> Result<Option<ControlPeerIdentity>, SandboxError> {
        let connection = match self.pipe.accept(None) {
            Ok(connection) => connection,
            Err(error) => {
                if self.is_cancelled() {
                    return Err(error);
                }
                if error.win32_error.is_some_and(|code| {
                    code == windows_sys::Win32::Foundation::WAIT_TIMEOUT
                        || super::pipe::is_pipe_disconnect_code(code)
                }) {
                    self.pipe.disconnect()?;
                    return Ok(None);
                }
                return Err(error);
            }
        };
        match self.authenticator.authenticate_pid(connection.client_pid) {
            Ok(identity) => Ok(Some(identity)),
            Err(_error) => {
                self.pipe.disconnect()?;
                // Authentication failures are isolated to this connection;
                // the listener remains available for the next legitimate
                // client. The detailed error is intentionally not sent to an
                // unauthenticated peer.
                Ok(None)
            }
        }
    }

    pub fn read_frame(&self) -> Result<ControlFrame, SandboxError> {
        let encoded = self.pipe.read_message()?;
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

    pub fn disconnect(&self) -> Result<(), SandboxError> {
        self.pipe.disconnect()
    }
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

    pub fn authenticate_pid(&self, pid: u32) -> Result<ControlPeerIdentity, SandboxError> {
        if pid == 0 {
            return Err(control_auth_error("control peer PID must be non-zero"));
        }
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        let process = unsafe { OwnedHandle::from_raw(process, "OpenProcess(control peer)")? };
        let mut token_raw = null_mut();
        if unsafe {
            OpenProcessToken(
                process.raw(),
                TOKEN_QUERY as TOKEN_ACCESS_MASK,
                &mut token_raw,
            )
        } == 0
        {
            return Err(win32_error(
                ErrorStage::Ipc,
                "OpenProcessToken(control peer)",
            ));
        }
        let token = unsafe { OwnedHandle::from_raw(token_raw, "OpenProcessToken(control peer)")? };
        let user_sid = token_user_sid(token.raw())?;
        let integrity_level = token_integrity_level(token.raw())?;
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
}
