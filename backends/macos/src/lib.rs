//! macOS backend placeholder.
//!
//! This package is intentionally fail-closed until a sandbox-exec, token,
//! filesystem and network implementation can satisfy the portable model.
use agent_sandbox_frontend::*;

#[derive(Debug, Default, Clone, Copy)]
pub struct MacosBackend;

impl SandboxBackend for MacosBackend {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::unavailable(BackendKind::Macos, "macOS backend is not implemented")
    }
    fn create_session(&mut self, _: CreateSessionRequest) -> Result<Session, SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Macos,
            "macOS backend is not implemented",
        ))
    }
    fn spawn(&mut self, _: SpawnRequest) -> Result<Workload, SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Macos,
            "macOS backend is not implemented",
        ))
    }
    fn poll_event(&mut self, _: SessionId) -> Result<SandboxEvent, SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Macos,
            "macOS backend is not implemented",
        ))
    }
    fn write_stdin(&mut self, _: SessionId, _: Vec<u8>) -> Result<(), SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Macos,
            "macOS backend is not implemented",
        ))
    }
    fn terminate(&mut self, _: SessionId, _: &str) -> Result<(), SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Macos,
            "macOS backend is not implemented",
        ))
    }
    fn release_session(&mut self, _: SessionId) -> Result<(), SandboxError> {
        Err(SandboxError::unsupported(
            BackendKind::Macos,
            "macOS backend is not implemented",
        ))
    }
}
