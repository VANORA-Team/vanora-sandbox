use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;

use crate::coordinator::{CoordinatorConfig, SessionProvisioner};
use crate::error::{ErrorStage, SandboxError};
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
