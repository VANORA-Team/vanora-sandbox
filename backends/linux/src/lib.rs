//! Linux backend for the Agent Sandbox contract.
//!
//! Each command runs in fresh, unprivileged Linux namespaces (user, mount,
//! PID, IPC, UTS, cgroup and, when not unrestricted, network) built by
//! `linux-sandbox-runner`. No root, setuid helper or installation step is
//! needed; the kernel must allow unprivileged user namespaces. See
//! `backends/linux/README.md` for the model and its limits.
//!
//! On other hosts the crate still links, and [`LinuxBackend`] refuses every
//! operation. It never falls back to running a command unsandboxed.

pub mod plan;
pub mod policy;
pub mod spec;

#[cfg(target_os = "linux")]
mod backend;
#[cfg(target_os = "linux")]
mod managed_proxy;
#[cfg(target_os = "linux")]
mod namespaces;
#[cfg(target_os = "linux")]
mod proxy_transport;
#[cfg(target_os = "linux")]
pub mod runner;
#[cfg(target_os = "linux")]
mod seccomp;
#[cfg(target_os = "linux")]
pub mod state;

#[cfg(target_os = "linux")]
pub use backend::{
    LinuxBackend, LinuxHostTransport, LinuxSandbox, LinuxSandboxConfig, linux_capabilities,
};
#[cfg(target_os = "linux")]
pub use namespaces::namespaces_available;

#[cfg(not(target_os = "linux"))]
mod unsupported {
    use agent_sandbox_core::*;

    const REASON: &str = "the Linux backend runs only on Linux";

    #[derive(Debug, Default, Clone, Copy)]
    pub struct LinuxBackend;

    impl SandboxBackend for LinuxBackend {
        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities::unavailable(BackendKind::Linux, REASON)
        }
        fn create_session(&mut self, _: CreateSessionRequest) -> Result<Session, SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Linux, REASON))
        }
        fn spawn(&mut self, _: SpawnRequest) -> Result<Workload, SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Linux, REASON))
        }
        fn poll_event(&mut self, _: SessionId) -> Result<SandboxEvent, SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Linux, REASON))
        }
        fn write_stdin(&mut self, _: SessionId, _: Vec<u8>) -> Result<(), SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Linux, REASON))
        }
        fn terminate(&mut self, _: SessionId, _: &str) -> Result<(), SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Linux, REASON))
        }
        fn release_session(&mut self, _: SessionId) -> Result<(), SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Linux, REASON))
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub use unsupported::LinuxBackend;
