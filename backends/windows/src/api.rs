use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use crate::capability::{CapabilitySet, SessionTemp};
use crate::error::{ErrorStage, SandboxError};
use crate::policy::{Policy, PolicySnapshot, is_same_or_child, normalize_windows_path};

pub type SessionId = Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    WindowsElevated,
}

impl Backend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsElevated => "windows-elevated",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Enforcement {
    Full,
    Partial,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    #[serde(flatten)]
    pub values: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnRequest {
    pub session_id: SessionId,
    pub argv: Vec<String>,
    pub cwd: String,
    pub env: Environment,
    pub tty: bool,
    /// Kills this workload after this many milliseconds. Must not exceed the
    /// session policy's `timeoutMs`, which applies when this is absent. A
    /// reused session carries no per-command timeout of its own.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnResponse {
    pub process_id: u32,
    pub streams: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub session_id: SessionId,
    pub policy_hash: String,
    pub backend: Backend,
    pub enforcement: Enforcement,
    pub limitations: Vec<String>,
    pub capabilities: CapabilitySet,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub backend: Backend,
    pub enforcement: Enforcement,
    pub setup_ready: bool,
    pub temp_root: Option<std::path::PathBuf>,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            backend: Backend::WindowsElevated,
            enforcement: Enforcement::Partial,
            setup_ready: false,
            temp_root: None,
        }
    }
}

/// Common control-plane API.  A production implementation will be backed by
/// the privileged Windows service; the in-memory implementation is useful for
/// protocol clients and tests and remains fail-closed.
pub trait Broker: Send + Sync {
    fn create_session(&self, policy: Policy, agent_id: &str) -> Result<Session, SandboxError>;
    fn spawn(&self, request: SpawnRequest) -> Result<SpawnResponse, SandboxError>;
    fn terminate(&self, session_id: SessionId, reason: &str) -> Result<(), SandboxError>;
    fn get_status(&self, session_id: SessionId) -> Result<Session, SandboxError>;
    fn release_session(&self, session_id: SessionId) -> Result<(), SandboxError>;
}

#[derive(Clone)]
pub struct InMemoryBroker {
    config: BrokerConfig,
    sessions: Arc<Mutex<BTreeMap<SessionId, SessionRecord>>>,
}

struct SessionRecord {
    session: Session,
    policy: PolicySnapshot,
    _temp: Option<SessionTemp>,
}

impl InMemoryBroker {
    pub fn new(config: BrokerConfig) -> Self {
        Self {
            config,
            sessions: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn setup_error(&self, stage: ErrorStage, message: impl Into<String>) -> SandboxError {
        SandboxError::new(stage, "Broker", message).with_backend(self.config.backend.as_str())
    }
}

impl Broker for InMemoryBroker {
    fn create_session(&self, policy: Policy, agent_id: &str) -> Result<Session, SandboxError> {
        if !self.config.setup_ready {
            return Err(self.setup_error(
                ErrorStage::Setup,
                "sandbox setup is incomplete; refusing to create a session",
            ));
        }
        if agent_id.trim().is_empty() {
            return Err(self.setup_error(ErrorStage::SessionCreate, "agent id must not be empty"));
        }
        let snapshot: PolicySnapshot = policy.resolve()?;
        let capabilities = CapabilitySet::for_workspace(&snapshot.policy.workspace)?;
        let session_id = SessionId::new_v4();
        let temp = self
            .config
            .temp_root
            .as_ref()
            .map(|root| SessionTemp::create(root, session_id))
            .transpose()?;
        let session = Session {
            session_id,
            policy_hash: snapshot.policy_hash.clone(),
            backend: self.config.backend,
            enforcement: self.config.enforcement,
            limitations: snapshot.limitations.clone(),
            temp_path: temp
                .as_ref()
                .map(|value| value.path().to_string_lossy().into_owned()),
            capabilities,
        };
        self.sessions
            .lock()
            .map_err(|_| self.setup_error(ErrorStage::SessionCreate, "session store poisoned"))?
            .insert(
                session.session_id,
                SessionRecord {
                    session: session.clone(),
                    policy: snapshot,
                    _temp: temp,
                },
            );
        Ok(session)
    }

    fn spawn(&self, request: SpawnRequest) -> Result<SpawnResponse, SandboxError> {
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| self.setup_error(ErrorStage::ProcessCreate, "session store poisoned"))?;
        let record = sessions.get(&request.session_id).ok_or_else(|| {
            self.setup_error(
                ErrorStage::ProcessCreate,
                "unknown session; refusing to spawn",
            )
            .with_session(request.session_id)
        })?;
        let session = &record.session;
        let reject = |message: String| {
            self.setup_error(ErrorStage::ProcessCreate, message)
                .with_session(session.session_id)
                .with_policy_hash(&session.policy_hash)
        };
        if request.argv.is_empty() {
            return Err(reject("argv must not be empty".to_owned()));
        }
        if request.argv.iter().any(|argument| argument.contains('\0')) {
            return Err(reject("argv contains NUL".to_owned()));
        }
        if request.tty && !record.policy.policy.process.tty {
            return Err(reject(
                "TTY was requested but policy.process.tty is false".to_owned(),
            ));
        }
        let cwd = normalize_windows_path(&request.cwd).map_err(|_| {
            self.setup_error(
                ErrorStage::ProcessCreate,
                "cwd is not an absolute Windows path",
            )
            .with_session(session.session_id)
            .with_policy_hash(&session.policy_hash)
        })?;
        if !record
            .policy
            .policy
            .read_roots
            .iter()
            .any(|root| is_same_or_child(&cwd, root))
        {
            return Err(reject("cwd is outside readRoots".to_owned()));
        }
        if record
            .policy
            .policy
            .deny_read
            .iter()
            .any(|deny| is_same_or_child(&cwd, deny))
        {
            return Err(reject("cwd is inside denyRead".to_owned()));
        }
        for name in request.env.values.keys() {
            if !record
                .policy
                .policy
                .environment
                .allow
                .iter()
                .any(|allowed| allowed == &name.to_ascii_uppercase())
            {
                return Err(reject(format!(
                    "environment variable is not allowed: {name}"
                )));
            }
        }
        // The in-memory broker deliberately does not execute commands.  This
        // prevents tests and protocol clients from accidentally bypassing the
        // Windows runner while the privileged backend is not installed.
        Err(self
            .setup_error(
                ErrorStage::ProcessCreate,
                "Windows runner backend is not installed; refusing to execute",
            )
            .with_session(session.session_id)
            .with_policy_hash(&session.policy_hash))
    }

    fn terminate(&self, session_id: SessionId, _reason: &str) -> Result<(), SandboxError> {
        if !self
            .sessions
            .lock()
            .map_err(|_| self.setup_error(ErrorStage::Terminate, "session store poisoned"))?
            .contains_key(&session_id)
        {
            return Err(self
                .setup_error(ErrorStage::Terminate, "unknown session")
                .with_session(session_id));
        }
        Ok(())
    }

    fn get_status(&self, session_id: SessionId) -> Result<Session, SandboxError> {
        self.sessions
            .lock()
            .map_err(|_| self.setup_error(ErrorStage::SessionCreate, "session store poisoned"))?
            .get(&session_id)
            .map(|record| record.session.clone())
            .ok_or_else(|| {
                self.setup_error(ErrorStage::SessionCreate, "unknown session")
                    .with_session(session_id)
            })
    }

    fn release_session(&self, session_id: SessionId) -> Result<(), SandboxError> {
        let removed = self
            .sessions
            .lock()
            .map_err(|_| self.setup_error(ErrorStage::SessionCreate, "session store poisoned"))?
            .remove(&session_id);
        if removed.is_none() {
            return Err(self
                .setup_error(ErrorStage::SessionCreate, "unknown session")
                .with_session(session_id));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{EnvironmentPolicy, NetworkMode, NetworkPolicy, ProcessPolicy};

    fn policy() -> Policy {
        Policy {
            workspace: r"C:\Repo".into(),
            read_roots: vec![r"C:\Repo".into()],
            write_roots: vec![r"C:\Repo".into()],
            deny_read: vec![],
            deny_write: vec![],
            read_only: false,
            network: NetworkPolicy {
                mode: NetworkMode::Offline,
                proxy_ports: vec![],
                allow_local_binding: false,
            },
            process: ProcessPolicy {
                tty: true,
                preserve_descendants: false,
                max_processes: 4,
                max_output_bytes: 64 * 1024 * 1024,
                timeout_ms: 30 * 60 * 1000,
            },
            environment: EnvironmentPolicy { allow: vec![] },
        }
    }

    #[test]
    fn setup_failure_is_fail_closed() {
        let broker = InMemoryBroker::new(BrokerConfig::default());
        let error = broker
            .create_session(policy(), "agent")
            .expect_err("must fail");
        assert_eq!(error.stage, ErrorStage::Setup);
    }

    #[test]
    fn spawn_never_falls_back_to_current_user() {
        let broker = InMemoryBroker::new(BrokerConfig {
            setup_ready: true,
            ..BrokerConfig::default()
        });
        let session = broker.create_session(policy(), "agent").expect("session");
        let error = broker
            .spawn(SpawnRequest {
                session_id: session.session_id,
                argv: vec!["cmd.exe".into()],
                cwd: r"C:\Repo".into(),
                env: Environment::default(),
                tty: false,
                timeout_ms: None,
            })
            .expect_err("backend is intentionally absent");
        assert_eq!(error.stage, ErrorStage::ProcessCreate);
        assert_eq!(error.session_id, Some(session.session_id));
        assert_eq!(error.policy_hash, Some(session.policy_hash));
    }

    #[test]
    fn session_temp_is_released_with_session() {
        let root = std::env::temp_dir().join(format!("broker-temp-{}", SessionId::new_v4()));
        let broker = InMemoryBroker::new(BrokerConfig {
            setup_ready: true,
            temp_root: Some(root.clone()),
            ..BrokerConfig::default()
        });
        let session = broker.create_session(policy(), "agent").expect("session");
        let temp_path = session.temp_path.clone().expect("temp path");
        assert!(std::path::Path::new(&temp_path).exists());
        broker.release_session(session.session_id).expect("release");
        assert!(!std::path::Path::new(&temp_path).exists());
        let _ = std::fs::remove_dir_all(root);
    }
}
