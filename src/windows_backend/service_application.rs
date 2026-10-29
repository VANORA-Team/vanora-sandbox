use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;

use crate::api::SpawnRequest;
use crate::coordinator::{CoordinatorConfig, ProvisionedSession, SessionProvisioner};
use crate::error::{ErrorStage, SandboxError};
use crate::ipc::IpcFrame;
use crate::policy::Policy;
use crate::provisioning::ProvisioningState;
use crate::service_config::ProvisioningConfig;
use crate::service_host::ServiceApplication;
use crate::windows_backend::unprotect_machine;
use crate::windows_backend::{
    AccountPassword, LocalGroupCapabilityProvisioner, NetFwBackend, SandboxAccount,
    WindowsCoordinatorBackend, WindowsCoordinatorConfig,
};

pub struct ProvisionedServiceApplication {
    config: ProvisioningConfig,
    provisioner: Option<SessionProvisioner<WindowsCoordinatorBackend>>,
}

impl ProvisionedServiceApplication {
    pub fn from_config(config: ProvisioningConfig) -> Result<Self, SandboxError> {
        config.validate()?;
        Ok(Self {
            config,
            provisioner: None,
        })
    }

    pub fn create_session(
        &self,
        policy: Policy,
        agent_id: &str,
    ) -> Result<ProvisionedSession, SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .provision_policy(policy, agent_id)
    }

    pub fn release_session(&self, session: ProvisionedSession) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .release(session)
    }

    pub fn send_spawn(&self, request: SpawnRequest) -> Result<(), SandboxError> {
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
}

impl ServiceApplication for ProvisionedServiceApplication {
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
        let capability = LocalGroupCapabilityProvisioner::with_registry(
            self.config.account_name.clone(),
            account_token.sid().to_owned(),
            &self.config.capability_registry,
        )?;
        let firewall = NetFwBackend::new(self.config.firewall_group.clone())?;
        let coordinator = WindowsCoordinatorBackend::new(
            account_token,
            firewall,
            Arc::new(capability),
            WindowsCoordinatorConfig {
                recovery_registry: Some(self.config.recovery_registry.clone()),
                service_state: Some(self.config.service_state.clone()),
                runtime_version: self.config.runtime_version.clone(),
                read_isolation_backend: self.config.read_isolation_backend,
                read_isolation_interval_ms: self.config.read_isolation_interval_ms,
                ..WindowsCoordinatorConfig::default()
            },
        );
        coordinator.startup(&setup, &BTreeSet::new())?;
        let provisioner = SessionProvisioner::new(
            setup,
            CoordinatorConfig {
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
        if let Err(error) = provisioner.shutdown() {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(()), Err)
    }
}

fn service_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "ProvisionedServiceApplication", message)
}
