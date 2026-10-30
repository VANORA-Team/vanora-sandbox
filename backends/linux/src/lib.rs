//! Linux backend placeholder.
//!
//! The crate is deliberately linkable on every host, but refuses all
//! operations until a Linux implementation can prove the portable security
//! model. It never falls back to the ambient user.
use agent_sandbox_frontend::*;

#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxBackend;

impl SandboxBackend for LinuxBackend {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::unavailable(BackendKind::Linux, "Linux backend is not implemented")
    }
    fn create_session(&mut self, _: CreateSessionRequest) -> Result<Session, SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Linux,
            "Linux backend is not implemented",
        ))
    }
    fn spawn(&mut self, _: SpawnRequest) -> Result<Workload, SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Linux,
            "Linux backend is not implemented",
        ))
    }
    fn poll_event(&mut self, _: SessionId) -> Result<SandboxEvent, SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Linux,
            "Linux backend is not implemented",
        ))
    }
    fn write_stdin(&mut self, _: SessionId, _: Vec<u8>) -> Result<(), SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Linux,
            "Linux backend is not implemented",
        ))
    }
    fn terminate(&mut self, _: SessionId, _: &str) -> Result<(), SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Linux,
            "Linux backend is not implemented",
        ))
    }
    fn release_session(&mut self, _: SessionId) -> Result<(), SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Linux,
            "Linux backend is not implemented",
        ))
    }
}
