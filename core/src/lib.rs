//! Internal contract of the Agent sandbox.
//!
//! This crate holds what the `agent-sandbox` facade and every platform
//! backend share: the [`SandboxBackend`] and [`HostTransport`] traits, policy
//! and event types, and the [`SandboxHost`] client that drives a transport.
//! Backends depend on this crate and nothing above it; `agent-sandbox`
//! re-exports it and links the backend for the build target. Downstream code
//! depends on `agent-sandbox`, not on this crate.
//!
//! Platform backends translate these values into native service, token,
//! filesystem, network, desktop and process primitives. The contract never
//! accepts platform-specific handles, SIDs, ACL masks or executable paths as
//! authority from an Agent.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use uuid::Uuid;

pub mod command;
pub mod environment;
pub mod host_client;
pub mod managed_proxy;
pub mod runtime;

pub use environment::{EnvironmentPolicy, EnvironmentSnapshot};
pub use host_client::{
    HostError, HostErrorStage, HostTransport, RegisteredToolRegistry, ResolvedProfile, RunOptions,
    RunResult, SandboxHost, SandboxHostConfig, ToolDescriptor, WorkloadEvents, WorkloadHandle,
    run_command_with_transport,
};
pub use runtime::{
    LauncherKind, LauncherRule, ResolvedLaunch, RuntimeBundleManifest, RuntimeProfile,
    standard_runtime_profiles,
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

/// Validate canonical checkout and workspace paths and return the protected
/// host data directory above them, if present. Git metadata, environment files
/// and nested project settings stay protected inside a managed workspace.
pub fn validate_managed_workspace<'a>(
    checkout: &std::path::Path,
    workspace: &'a std::path::Path,
) -> Result<Option<&'a std::path::Path>, String> {
    if !checkout.is_absolute() || checkout.parent().is_none() || !workspace.starts_with(checkout) {
        return Err("workspace must be inside the host-managed checkout".into());
    }
    let mut data_dir = None;
    for path in workspace.ancestors() {
        let Some(name) = path.file_name() else {
            continue;
        };
        if name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case(".env") {
            return Err("managed workspace overlaps protected project metadata".into());
        }
        if name.eq_ignore_ascii_case(".vanora") {
            if data_dir.is_some() || path.starts_with(checkout) {
                return Err("managed workspace overlaps protected project settings".into());
            }
            data_dir = Some(path);
        }
    }
    Ok(data_dir)
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLimits {
    pub max_processes: u32,
    pub max_output_bytes: u64,
    pub timeout_ms: u64,
    pub tty: bool,
}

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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionConstraints {
    /// Optional narrowing of administrator-registered read roots. A backend
    /// must reject roots outside the registered grant; an omitted value keeps
    /// the grant's read roots unchanged.
    pub read_roots: Option<Vec<String>>,
    /// Optional narrowing of administrator-registered write roots.
    pub write_roots: Option<Vec<String>>,
    pub max_processes: Option<u32>,
    pub max_output_bytes: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub offline: bool,
    pub disable_local_binding: bool,
    pub environment_allow: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    pub agent_id: String,
    /// A backend may accept an inline policy only when its trusted policy
    /// authority allows it. Service backends should normally use a registered
    /// policy reference so the frontend cannot smuggle ACL/network authority.
    pub policy: PolicySource,
    #[serde(default)]
    pub constraints: SessionConstraints,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum PolicySource {
    Inline(Policy),
    Registered { id: String, hash: String },
}

impl From<Policy> for PolicySource {
    fn from(policy: Policy) -> Self {
        Self::Inline(policy)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub session_id: SessionId,
    pub policy_hash: String,
    pub backend: BackendKind,
    pub enforcement: Enforcement,
    pub limitations: Vec<String>,
    /// Backend-owned diagnostics are intentionally returned as names and
    /// statuses only. SIDs, handles, ACL masks and credentials stay private.
    pub metadata: BTreeMap<String, String>,
    /// Effective security model for this session. This is the portable view
    /// of backend restrictions; native identities and handles remain private.
    pub security: SecurityModel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnRequest {
    pub session_id: SessionId,
    pub argv: Vec<String>,
    pub cwd: String,
    pub environment: BTreeMap<String, String>,
    pub tty: bool,
}

/// Fully resolved, immutable spawn input shared by platform adapters.  The
/// Agent supplies only `command` and `argv`; executable and prefix arguments
/// are populated after broker-authorized runtime resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnContext {
    pub command: String,
    pub executable: std::path::PathBuf,
    pub argv_prefix: Vec<String>,
    pub cwd: std::path::PathBuf,
    pub environment: BTreeMap<String, String>,
    pub runtime_profile_id: String,
    pub policy_hash: String,
    pub timeout: Option<std::time::Duration>,
    pub tty: bool,
    pub stdin_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workload {
    pub workload_id: WorkloadId,
    pub process_id: Option<u32>,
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

/// Native backend contract used by the portable frontend.
pub trait SandboxBackend {
    fn capabilities(&self) -> BackendCapabilities;
    fn create_session(&mut self, request: CreateSessionRequest) -> Result<Session, SandboxError>;
    fn spawn(&mut self, request: SpawnRequest) -> Result<Workload, SandboxError>;
    fn poll_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, SandboxError>;
    fn write_stdin(&mut self, session_id: SessionId, bytes: Vec<u8>) -> Result<(), SandboxError>;
    fn terminate(&mut self, session_id: SessionId, reason: &str) -> Result<(), SandboxError>;
    fn release_session(&mut self, session_id: SessionId) -> Result<(), SandboxError>;
}

/// Thin frontend coordinator. Policy validation and authorization belong in
/// the selected backend's trusted broker; this type only enforces the common
/// session/workload ownership shape at the API boundary.
#[derive(Debug)]
pub struct AgentSandbox<B> {
    backend: B,
    sessions: BTreeMap<SessionId, Session>,
}

impl<B: SandboxBackend> AgentSandbox<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            sessions: BTreeMap::new(),
        }
    }

    pub fn capabilities(&self) -> BackendCapabilities {
        self.backend.capabilities()
    }

    pub fn create_session(
        &mut self,
        request: CreateSessionRequest,
    ) -> Result<Session, SandboxError> {
        let session = self.backend.create_session(request)?;
        self.sessions.insert(session.session_id, session.clone());
        Ok(session)
    }

    pub fn spawn(&mut self, request: SpawnRequest) -> Result<Workload, SandboxError> {
        self.require_session(request.session_id)?;
        self.backend.spawn(request)
    }

    pub fn poll_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, SandboxError> {
        self.require_session(session_id)?;
        self.backend.poll_event(session_id)
    }

    pub fn write_stdin(
        &mut self,
        session_id: SessionId,
        bytes: Vec<u8>,
    ) -> Result<(), SandboxError> {
        self.require_session(session_id)?;
        self.backend.write_stdin(session_id, bytes)
    }

    pub fn terminate(&mut self, session_id: SessionId, reason: &str) -> Result<(), SandboxError> {
        self.require_session(session_id)?;
        self.backend.terminate(session_id, reason)
    }

    pub fn release_session(&mut self, session_id: SessionId) -> Result<(), SandboxError> {
        self.require_session(session_id)?;
        self.backend.release_session(session_id)?;
        self.sessions.remove(&session_id);
        Ok(())
    }

    fn require_session(&self, session_id: SessionId) -> Result<(), SandboxError> {
        if self.sessions.contains_key(&session_id) {
            Ok(())
        } else {
            Err(SandboxError {
                stage: ErrorStage::Session,
                message: "unknown session".into(),
                backend: Some(self.backend.capabilities().backend),
                retryable: false,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontend_rejects_workload_operations_for_unknown_session() {
        let backend = UnavailableBackend;
        let mut frontend = AgentSandbox::new(backend);
        let error = frontend
            .poll_event(Uuid::new_v4())
            .expect_err("unknown session");
        assert_eq!(error.stage, ErrorStage::Session);
    }

    #[derive(Debug)]
    struct UnavailableBackend;

    impl SandboxBackend for UnavailableBackend {
        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities::unavailable(BackendKind::Other, "no backend selected")
        }
        fn create_session(
            &mut self,
            _request: CreateSessionRequest,
        ) -> Result<Session, SandboxError> {
            Err(SandboxError::unsupported(
                BackendKind::Other,
                "no backend selected",
            ))
        }
        fn spawn(&mut self, _request: SpawnRequest) -> Result<Workload, SandboxError> {
            Err(SandboxError::unsupported(
                BackendKind::Other,
                "no backend selected",
            ))
        }
        fn poll_event(&mut self, _session_id: SessionId) -> Result<SandboxEvent, SandboxError> {
            Err(SandboxError::unsupported(
                BackendKind::Other,
                "no backend selected",
            ))
        }
        fn write_stdin(
            &mut self,
            _session_id: SessionId,
            _bytes: Vec<u8>,
        ) -> Result<(), SandboxError> {
            Err(SandboxError::unsupported(
                BackendKind::Other,
                "no backend selected",
            ))
        }
        fn terminate(&mut self, _session_id: SessionId, _reason: &str) -> Result<(), SandboxError> {
            Err(SandboxError::unsupported(
                BackendKind::Other,
                "no backend selected",
            ))
        }
        fn release_session(&mut self, _session_id: SessionId) -> Result<(), SandboxError> {
            Err(SandboxError::unsupported(
                BackendKind::Other,
                "no backend selected",
            ))
        }
    }
}
