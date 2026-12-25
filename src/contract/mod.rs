//! Policies, workload events and host transports shared by the sandbox backends.
//!
//! [`SandboxHost`] drives the platform's [`HostTransport`]. Backends translate
//! trusted policy into native process, filesystem and network restrictions.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

pub mod command;
pub(crate) mod environment;
// Seatbelt matches `.git` at any depth, so macOS does not need the submodules.
#[cfg(any(target_os = "linux", windows))]
pub(crate) mod git_index;
pub mod host_client;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod managed_proxy;

#[cfg(all(test, windows))]
mod windows_shell;

pub use host_client::{
    HostError, HostErrorStage, HostTransport, ResolvedProfile, RunOptions, SandboxHost,
    SandboxHostConfig, ToolDescriptor, WorkloadEvents, WorkloadHandle,
};

pub type SessionId = Uuid;
pub type WorkloadId = Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackendKind {
    Windows,
    Linux,
    Macos,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Enforcement {
    Partial,
    Strong,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    ReadRoots,
    /// The backend can confine writable roots. Read-only policies still reject them.
    WriteRoots,
    ProxyDomains,
    DirectNetwork,
    FilesystemWriteIsolation,
    ReadIsolation,
    NetworkIsolation,
    ProcessTreeIsolation,
    InteractiveDesktop,
    Pseudoconsole,
    AuthenticatedControl,
    CrashRecovery,
}

/// Portable security domains. A backend reports these as an explicit model so
/// callers can make the same fail-closed decision on Windows, Linux and macOS
/// without inspecting native token, ACL, provider or handle details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityDomain {
    Identity,
    FilesystemWrite,
    FilesystemRead,
    Network,
    ProcessTree,
    InteractiveDesktop,
    ControlTransport,
    CrashRecovery,
    RuntimeDependencies,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityAssurance {
    Strong,
    Partial,
    Unavailable,
    FailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityGuarantee {
    pub domain: SecurityDomain,
    pub assurance: SecurityAssurance,
    pub mechanism: String,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityModel {
    pub model_version: u32,
    pub guarantees: Vec<SecurityGuarantee>,
    pub fail_closed_boundaries: Vec<String>,
}

impl SecurityModel {
    pub const MODEL_VERSION: u32 = 1;

    pub fn unavailable(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        let domains = [
            SecurityDomain::Identity,
            SecurityDomain::FilesystemWrite,
            SecurityDomain::FilesystemRead,
            SecurityDomain::Network,
            SecurityDomain::ProcessTree,
            SecurityDomain::InteractiveDesktop,
            SecurityDomain::ControlTransport,
            SecurityDomain::CrashRecovery,
            SecurityDomain::RuntimeDependencies,
        ];
        Self {
            model_version: Self::MODEL_VERSION,
            guarantees: domains
                .into_iter()
                .map(|domain| SecurityGuarantee {
                    domain,
                    assurance: SecurityAssurance::Unavailable,
                    mechanism: "no platform backend selected".into(),
                    limitations: vec![reason.clone()],
                })
                .collect(),
            fail_closed_boundaries: vec![reason],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub backend: BackendKind,
    pub enforcement: Enforcement,
    pub capabilities: Vec<Capability>,
    pub limitations: Vec<String>,
    pub protocol_version: u32,
    pub security: SecurityModel,
}

impl BackendCapabilities {
    pub const PROTOCOL_VERSION: u32 = 1;

    pub fn unavailable(backend: BackendKind, limitation: impl Into<String>) -> Self {
        let limitation = limitation.into();
        Self {
            backend,
            enforcement: Enforcement::Unavailable,
            capabilities: Vec::new(),
            limitations: vec![limitation.clone()],
            protocol_version: Self::PROTOCOL_VERSION,
            security: SecurityModel::unavailable(limitation),
        }
    }
}

/// One authorized HTTP proxy destination. Ports are always explicit after normalization.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkTarget {
    pub host: String,
    pub port: u16,
}

/// The trusted host binds this resource set to one sandbox instance. Backends
/// must reject any entry that cannot be enforced under the host policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ResourcePolicy {
    /// Only the embedding host can select where trusted settings live.
    #[serde(skip)]
    pub layout: crate::HostLayout,
    /// The trusted host may place a checkout below its own protected data
    /// directory. Only the selected workspace inside that checkout may be
    /// exposed to commands. This field never grants the checkout itself.
    #[serde(skip)]
    pub managed_checkout: Option<std::path::PathBuf>,
    pub tool_roots: Vec<std::path::PathBuf>,
    pub read_roots: Vec<std::path::PathBuf>,
    pub write_roots: Vec<std::path::PathBuf>,
    pub deny_read: Vec<std::path::PathBuf>,
    pub deny_write: Vec<std::path::PathBuf>,
    pub domains: Vec<NetworkTarget>,
}

/// Return the boundary around a managed workspace. Protect its enclosing
/// application data when present, and at least the checkout in every layout.
pub fn validate_managed_workspace<'a>(
    checkout: &'a std::path::Path,
    workspace: &'a std::path::Path,
    layout: crate::HostLayout,
) -> Result<&'a std::path::Path, String> {
    if !checkout.is_absolute() || checkout.parent().is_none() || !workspace.starts_with(checkout) {
        return Err("workspace must be inside the host-managed checkout".into());
    }
    let mut data_dir = None;
    for path in workspace.ancestors() {
        let Some(name) = path.file_name() else {
            continue;
        };
        if name.eq_ignore_ascii_case(".git") {
            return Err("managed workspace overlaps protected project metadata".into());
        }
        if name.eq_ignore_ascii_case(layout.project_dir) {
            if data_dir.is_some() || path.starts_with(checkout) {
                return Err("managed workspace overlaps protected project settings".into());
            }
            data_dir = Some(path);
        }
    }
    Ok(data_dir.unwrap_or(checkout))
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub mode: NetworkMode,
    pub proxy_ports: Vec<u16>,
    pub allow_local_binding: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    Offline,
    ProxyOnly,
    Unrestricted,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLimits {
    pub max_processes: u32,
    /// `None` leaves the amount of output to the command.
    pub max_output_bytes: Option<u64>,
    /// `None` leaves the running time to the command and its caller.
    pub timeout_ms: Option<u64>,
    pub tty: bool,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub workspace: String,
    pub read_roots: Vec<String>,
    pub write_roots: Vec<String>,
    pub deny_read: Vec<String>,
    pub deny_write: Vec<String>,
    pub network: NetworkPolicy,
    pub process: ProcessLimits,
    pub environment_allow: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type", content = "payload")]
pub enum SandboxEvent {
    Started {
        workload_id: WorkloadId,
        process_id: u32,
    },
    Stdout {
        workload_id: WorkloadId,
        bytes: Vec<u8>,
    },
    Stderr {
        workload_id: WorkloadId,
        bytes: Vec<u8>,
    },
    Exited {
        workload_id: WorkloadId,
        code: Option<u32>,
    },
    Failed {
        workload_id: WorkloadId,
        error: SandboxError,
    },
    NoEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxError {
    pub stage: ErrorStage,
    pub message: String,
    pub backend: Option<BackendKind>,
    pub retryable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorStage {
    Configuration,
    Authorization,
    Session,
    Workload,
    Transport,
    Recovery,
    Unsupported,
    /// The workload ran past its timeout and was ended. A backend may end it
    /// before the host notices and report that as a failure of its own; the
    /// host client reports such a failure with this stage once the
    /// workload's timeout has passed, so callers need not read its message.
    Timeout,
}

impl SandboxError {
    pub fn unsupported(backend: BackendKind, message: impl Into<String>) -> Self {
        Self {
            stage: ErrorStage::Unsupported,
            message: message.into(),
            backend: Some(backend),
            retryable: false,
        }
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.stage, self.message)
    }
}

impl std::error::Error for SandboxError {}
