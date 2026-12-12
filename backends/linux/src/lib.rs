//! Linux backend for the Agent Sandbox contract.
//!
//! System Bubblewrap creates per-command namespaces and an explicit mount
//! tree. A trusted PID 1 launcher handles proxy handoff, terminals, seccomp
//! and process cleanup. See `backends/linux/README.md` for requirements.
//!
//! On other hosts the crate still links, and [`LinuxBackend`] refuses every
//! operation. It never falls back to running a command unsandboxed.

/// Restrictions shared by the backend and the portable host report.
pub const LIMITATIONS: &[&str] = &[
    "commands-run-as-the-user-uid-inside-a-user-namespace",
    "system-runtime-directories-remain-readable",
    "with-host-network-unix-sockets-outside-hidden-folders-stay-connectable",
    "max-processes-counts-threads",
    "a-pseudo-terminal-merges-stderr-into-stdout",
    "closing-stdin-does-not-end-a-pseudo-terminal",
];

pub mod plan;
pub mod policy;
pub mod spec;

#[cfg(target_os = "linux")]
mod backend;
#[cfg(target_os = "linux")]
pub mod embedded;
#[cfg(target_os = "linux")]
mod namespaces;
#[cfg(target_os = "linux")]
mod proxy_transport;
#[cfg(target_os = "linux")]
mod runner;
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
