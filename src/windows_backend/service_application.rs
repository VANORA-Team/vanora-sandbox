use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::{Arc, Mutex};

use crate::api::SpawnRequest;
use crate::api::{Session, SessionId};
use crate::control::{ControlFrame, ControlMessage, ControlPeerIdentity, ControlReply};
use crate::coordinator::{CoordinatorConfig, ProvisionedSession, SessionProvisioner};
use crate::error::{ErrorStage, SandboxError};
use crate::ipc::IpcFrame;
use crate::policy::Policy;
use crate::provisioning::ProvisioningState;
use crate::service_config::ProvisioningConfig;
use crate::service_host::ServiceApplication;
use crate::windows_backend::unprotect_machine;
use crate::windows_backend::{
    AccountPassword, LocalGroupCapabilityProvisioner, SandboxAccount, WfpBackend,
    WindowsCoordinatorBackend, WindowsCoordinatorConfig,
};

pub struct ProvisionedServiceApplication {
    config: ProvisioningConfig,
    provisioner: Option<SessionProvisioner<WindowsCoordinatorBackend>>,
    sessions: Mutex<BTreeMap<SessionId, ProvisionedSession>>,
}

impl ProvisionedServiceApplication {
    pub fn from_config(config: ProvisioningConfig) -> Result<Self, SandboxError> {
        config.validate()?;
        Ok(Self {
            config,
            provisioner: None,
            sessions: Mutex::new(BTreeMap::new()),
        })
    }

    fn create_session_lease(
        &self,
        policy: Policy,
        agent_id: &str,
    ) -> Result<ProvisionedSession, SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .provision_policy(policy, agent_id)
    }

    pub fn create_session(&self, policy: Policy, agent_id: &str) -> Result<Session, SandboxError> {
        let lease = self.create_session_lease(policy, agent_id)?;
        let session = lease.session.clone();
        self.sessions
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?
            .insert(session.session_id, lease);
        Ok(session)
    }

    pub fn release_session(&self, session_id: SessionId) -> Result<(), SandboxError> {
        let lease = self
            .sessions
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?
            .remove(&session_id)
            .ok_or_else(|| service_error("unknown service session"))?;
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .release(lease)
    }

    pub fn get_status(&self, session_id: SessionId) -> Result<Session, SandboxError> {
        self.sessions
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?
            .get(&session_id)
            .map(|lease| lease.session.clone())
            .ok_or_else(|| service_error("unknown service session"))
    }

    pub fn send_spawn(&self, request: SpawnRequest) -> Result<(), SandboxError> {
        if !self
            .sessions
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?
            .contains_key(&request.session_id)
        {
            return Err(service_error("unknown service session"));
        }
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .send_spawn(request)
    }

    pub fn read_event(&self, session_id: crate::api::SessionId) -> Result<IpcFrame, SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .read_event(session_id)
    }

    pub fn poll_event(&self, session_id: SessionId) -> Result<Option<IpcFrame>, SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .poll_event(session_id)
    }

    pub fn write_stdin(
        &self,
        session_id: crate::api::SessionId,
        bytes: Vec<u8>,
    ) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .write_stdin(session_id, bytes)
    }

    pub fn close_stdin(&self, session_id: crate::api::SessionId) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .close_stdin(session_id)
    }

    pub fn resize(
        &self,
        session_id: crate::api::SessionId,
        rows: u16,
        cols: u16,
    ) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .resize(session_id, rows, cols)
    }

    pub fn terminate_workload(
        &self,
        session_id: crate::api::SessionId,
        reason: &str,
    ) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .terminate_workload(session_id, reason)
    }

    pub fn handle_control_message(
        &self,
        _peer: &ControlPeerIdentity,
        message: ControlMessage,
    ) -> Result<ControlReply, SandboxError> {
        match message {
            ControlMessage::Hello { .. } => Ok(ControlReply::HelloAccepted {
                protocol_version: crate::control::CONTROL_PROTOCOL_VERSION,
            }),
            ControlMessage::CreateSession { agent_id, policy } => self
                .create_session(policy, &agent_id)
                .map(ControlReply::Session),
            ControlMessage::Spawn(request) => {
                self.send_spawn(request)?;
                Ok(ControlReply::Accepted)
            }
            ControlMessage::WriteStdin { session_id, bytes } => {
                self.write_stdin(session_id, bytes)?;
                Ok(ControlReply::Accepted)
            }
            ControlMessage::CloseStdin { session_id } => {
                self.close_stdin(session_id)?;
                Ok(ControlReply::Accepted)
            }
            ControlMessage::Resize {
                session_id,
                rows,
                cols,
            } => {
                self.resize(session_id, rows, cols)?;
                Ok(ControlReply::Accepted)
            }
            ControlMessage::Terminate { session_id, reason } => {
                self.terminate_workload(session_id, &reason)?;
                Ok(ControlReply::Accepted)
            }
            ControlMessage::GetStatus { session_id } => {
                self.get_status(session_id).map(ControlReply::Status)
            }
            ControlMessage::ReadEvent { session_id } => self
                .poll_event(session_id)
                .map(|event| event.map_or(ControlReply::NoEvent, ControlReply::Event)),
            ControlMessage::ReleaseSession { session_id } => {
                self.release_session(session_id)?;
                Ok(ControlReply::Accepted)
            }
        }
    }
}

impl ServiceApplication for ProvisionedServiceApplication {
    fn health_check(&self) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .health_check()
    }
    fn start(&mut self) -> Result<(), SandboxError> {
        if self.provisioner.is_some() {
            return Err(service_error("service application is already started"));
        }
        let setup = ProvisioningState::load(&self.config.marker_path, &self.config.runner_path)?;
        let protected = fs::read(&self.config.protected_password_path).map_err(|error| {
            service_error(format!("read protected account credential: {error}"))
        })?;
        let password = unprotect_machine(&protected, &[])?;
        let password = AccountPassword::from_utf8(password.as_slice())?;
        let account = SandboxAccount {
            username: self.config.account_name.clone(),
            domain: self.config.account_domain.clone(),
        };
        let account_token = account.logon_batch_secret(&password)?;
        account_token.load_profile(
            &self
                .config
                .service_state
                .with_extension("profile-lease.json"),
        )?;
        let capability = LocalGroupCapabilityProvisioner::with_registry(
            self.config.account_name.clone(),
            account_token.sid().to_owned(),
            &self.config.capability_registry,
        )?;
        let firewall = WfpBackend::new(self.config.firewall_group.clone())?;
        let coordinator = WindowsCoordinatorBackend::new(
            account_token,
            firewall,
            Arc::new(capability),
            WindowsCoordinatorConfig {
                recovery_registry: Some(self.config.recovery_registry.clone()),
                service_state: None, // Service host is the single lifecycle marker publisher.
                runtime_version: self.config.runtime_version.clone(),
                read_isolation_backend: self.config.read_isolation_backend,
                read_isolation_interval_ms: self.config.read_isolation_interval_ms,
                ..WindowsCoordinatorConfig::default()
            },
        );
        coordinator.startup(&setup, &BTreeSet::new())?;
        let mut limitations = CoordinatorConfig::default().limitations;
        limitations.push(
            match self.config.read_isolation_backend {
                crate::read_isolation::ReadIsolationBackendKind::SnapshotAcl => {
                    "read-roots-not-confined"
                }
                crate::read_isolation::ReadIsolationBackendKind::AppContainer => {
                    "app-container-platform-read-grants"
                }
                crate::read_isolation::ReadIsolationBackendKind::Mxc => "mxc-provider-required",
            }
            .into(),
        );
        if self.config.read_isolation_backend
            == crate::read_isolation::ReadIsolationBackendKind::SnapshotAcl
        {
            limitations.push("strict-token-user32-compatibility-unverified".into());
        }
        limitations.push("shared-account-is-not-mutual-isolation".into());
        let provisioner = SessionProvisioner::new(
            setup,
            CoordinatorConfig {
                limitations,
                temp_root: Some(self.config.temp_root.to_string_lossy().into_owned()),
                ..CoordinatorConfig::default()
            },
            coordinator,
        );
        self.provisioner = Some(provisioner);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), SandboxError> {
        let Some(provisioner) = self.provisioner.take() else {
            return Ok(());
        };
        let mut first_error = None;
        let active = provisioner
            .backend_active_session_ids()
            .map_err(|error| {
                first_error.get_or_insert(error);
            })
            .unwrap_or_default();
        for session_id in active {
            if let Err(error) = provisioner.backend_terminate(session_id, "service shutdown", 5_000)
            {
                first_error.get_or_insert(error);
            }
        }
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.clear();
        }
        if let Err(error) = provisioner.shutdown() {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(()), Err)
    }

    fn handle_control(
        &mut self,
        peer: &ControlPeerIdentity,
        frame: ControlFrame,
    ) -> Result<ControlReply, SandboxError> {
        self.handle_control_message(peer, frame.message)
    }
}

fn service_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "ProvisionedServiceApplication", message)
}
