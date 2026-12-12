//! What the host tells the runner, and what the runner reports back.
//!
//! The host computes every decision (which folders to hide, bind or protect,
//! which program to start with which environment) and the runner executes the
//! plan literally inside fresh namespaces. The runner makes no policy
//! decision of its own, so all policy code runs, and is tested, on the host.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const RUNNER_PROTOCOL_VERSION: u32 = 3;

/// The runner reads its spec from this descriptor, a `SOCK_SEQPACKET`
/// socket, and writes [`RunnerMessage`]s back on it.
pub const RUNNER_CONTROL_FD: i32 = 3;

/// Largest spec the host sends in one packet.
pub const MAX_SPEC_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "op")]
pub enum MountOp {
    /// An empty tmpfs over a directory. It is writable while the plan runs,
    /// so later binds can create their mount points in it, and read-only
    /// before the command starts.
    Hide { target: PathBuf },
    /// An empty read-only file over a file (`denyRead` on a file).
    HideFile { target: PathBuf },
    /// A host path at the same place inside the sandbox.
    Bind { path: PathBuf, writable: bool },
    /// A read-only bind of a path over itself (`.git`, `denyWrite`).
    ReadOnly { path: PathBuf },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerNetwork {
    Offline,
    ProxyOnly,
    Unrestricted,
}

impl From<agent_sandbox_core::NetworkMode> for RunnerNetwork {
    fn from(network: agent_sandbox_core::NetworkMode) -> Self {
        use agent_sandbox_core::NetworkMode;
        match network {
            NetworkMode::Offline => Self::Offline,
            NetworkMode::ProxyOnly => Self::ProxyOnly,
            NetworkMode::Unrestricted => Self::Unrestricted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerSpec {
    pub version: u32,
    pub network: RunnerNetwork,
    /// Host folder mounted at `/tmp` and `/var/tmp`.
    pub session_tmp: PathBuf,
    pub mounts: Vec<MountOp>,
    pub executable: PathBuf,
    pub argv: Vec<String>,
    pub environment: Vec<(String, String)>,
    pub cwd: PathBuf,
    /// RLIMIT_NPROC inside the sandbox's own user namespace.
    pub max_processes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "type")]
pub enum RunnerMessage {
    /// Carries exactly one SCM_RIGHTS descriptor for the private TCP listener.
    ProxyListener { version: u32 },
    /// The command's program is running; `pid` is its id inside the sandbox.
    Started { pid: u32 },
    /// The command ended and every other process in the sandbox was killed.
    /// A signal `n` is reported as `128 + n`, as shells do.
    Exited { code: u32 },
    /// Nothing ran: the sandbox could not be built or the program not started.
    Error { stage: String, message: String },
}

/// Host acceptance of the listener. The runner cannot fork the workload
/// until this packet arrives on the control socket.
#[cfg(target_os = "linux")]
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProxyAck {
    pub proxy_ready: u32,
}
