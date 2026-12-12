//! Fail-closed session provisioning transaction.
//!
//! The coordinator owns ordering and rollback. Platform backends only perform
//! one privileged operation at a time; they cannot expose a session until the
//! final runner handshake succeeds.

use std::collections::BTreeSet;
use std::path::Path;

use crate::api::{Backend, Enforcement, Session, SessionId, SpawnRequest};
use crate::capability::{CapabilityBindings, CapabilitySet};
use crate::error::ErrorStage;
use crate::error::SandboxError;
use crate::firewall::FirewallPlan;
use crate::ipc::IpcFrame;
use crate::policy::{Policy, PolicySnapshot};
use crate::provisioning::ProvisioningState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProvisionStage {
    Setup = 0,
    Capabilities = 1,
    Temp = 2,
    Acl = 3,
    Firewall = 4,
    Runtime = 5,
    RunnerHandshake = 6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorConfig {
    pub backend: Backend,
    pub enforcement: Enforcement,
    pub limitations: Vec<String>,
    pub temp_root: Option<String>,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            backend: Backend::WindowsElevated,
            enforcement: Enforcement::Partial,
            limitations: vec![
                "deny-glob-is-snapshot".into(),
                "hard-link-is-path-based".into(),
            ],
            temp_root: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceLease {
    pub session_id: Option<SessionId>,
    pub capability_bindings: Option<CapabilityBindings>,
    pub capabilities_bound: bool,
    pub temp_path: Option<String>,
    pub acl_applied: bool,
    pub firewall_applied: bool,
    pub runtime_ready: bool,
    pub runner_ready: bool,
}

pub trait CoordinatorBackend: Send + Sync {
    fn verify_host(&self, setup: &ProvisioningState) -> Result<(), SandboxError>;
    fn account_sid(&self) -> Result<String, SandboxError> {
        Err(SandboxError::new(
            ErrorStage::Setup,
            "CoordinatorBackend",
            "backend does not expose a broker account SID",
        ))
    }
    fn bind_capabilities(
        &self,
        session_id: SessionId,
        capabilities: &CapabilitySet,
    ) -> Result<CapabilityBindings, SandboxError>;
    /// Bind the immutable policy identity before the first persistent ACL or
    /// temp mutation. Backends with a recovery journal use this to make their
    /// write-ahead intents self-describing.
    fn set_policy_hash(
        &self,
        _session_id: SessionId,
        _policy_hash: &str,
    ) -> Result<(), SandboxError> {
        Ok(())
    }
    fn create_temp(
        &self,
        session_id: SessionId,
        root: Option<&Path>,
        capabilities: &CapabilitySet,
        bindings: &CapabilityBindings,
    ) -> Result<Option<String>, SandboxError>;
    fn apply_acl(
        &self,
        session_id: SessionId,
        policy: &PolicySnapshot,
        capabilities: &CapabilitySet,
        bindings: &CapabilityBindings,
    ) -> Result<(), SandboxError>;
    fn apply_firewall(
        &self,
        session_id: SessionId,
        plan: &FirewallPlan,
    ) -> Result<(), SandboxError>;
    fn create_runtime(
        &self,
        session_id: SessionId,
        policy: &PolicySnapshot,
        capabilities: &CapabilitySet,
        bindings: &CapabilityBindings,
    ) -> Result<(), SandboxError>;
    fn runner_handshake(
        &self,
        session_id: SessionId,
        policy: &PolicySnapshot,
        policy_hash: &str,
        capabilities: &CapabilitySet,
        bindings: &CapabilityBindings,
    ) -> Result<(), SandboxError>;
    fn cleanup(&self, lease: &ResourceLease) -> Result<(), SandboxError>;
    fn shutdown(&self) -> Result<(), SandboxError> {
        Ok(())
    }
    fn health_check(&self) -> Result<(), SandboxError> {
        Ok(())
    }
    fn active_session_ids(&self) -> Result<BTreeSet<SessionId>, SandboxError> {
        Ok(BTreeSet::new())
    }
    fn terminate_session(
        &self,
        _session_id: SessionId,
        _reason: &str,
        _grace_ms: u64,
    ) -> Result<(), SandboxError> {
        Err(SandboxError::new(
            ErrorStage::Terminate,
            "CoordinatorBackend",
            "backend does not support session termination",
        ))
    }
    fn send_spawn(&self, _request: SpawnRequest) -> Result<(), SandboxError> {
        Err(SandboxError::new(
            ErrorStage::Ipc,
            "CoordinatorBackend",
            "backend does not support workload spawn",
        ))
    }
    fn read_event(&self, _session_id: SessionId) -> Result<IpcFrame, SandboxError> {
        Err(SandboxError::new(
            ErrorStage::Ipc,
            "CoordinatorBackend",
            "backend does not support workload events",
        ))
    }
    fn poll_event(&self, _session_id: SessionId) -> Result<Option<IpcFrame>, SandboxError> {
        Err(SandboxError::new(
            ErrorStage::Ipc,
            "CoordinatorBackend",
            "backend does not support event polling",
        ))
    }
    /// Waits up to `wait` for the next event; `Ok(None)` when none arrived.
    fn wait_event(
        &self,
        session_id: SessionId,
        _wait: std::time::Duration,
    ) -> Result<Option<IpcFrame>, SandboxError> {
        self.poll_event(session_id)
    }
    fn write_stdin(&self, _session_id: SessionId, _bytes: Vec<u8>) -> Result<(), SandboxError> {
        Err(SandboxError::new(
            ErrorStage::Ipc,
            "CoordinatorBackend",
            "backend does not support workload stdin",
        ))
    }
    fn close_stdin(&self, _session_id: SessionId) -> Result<(), SandboxError> {
        Err(SandboxError::new(
            ErrorStage::Ipc,
            "CoordinatorBackend",
            "backend does not support workload stdin",
        ))
    }
    fn resize(&self, _session_id: SessionId, _rows: u16, _cols: u16) -> Result<(), SandboxError> {
        Err(SandboxError::new(
            ErrorStage::Ipc,
            "CoordinatorBackend",
            "backend does not support workload resize",
        ))
    }
    fn terminate_workload(
        &self,
        _session_id: SessionId,
        _reason: &str,
    ) -> Result<(), SandboxError> {
        Err(SandboxError::new(
            ErrorStage::Terminate,
            "CoordinatorBackend",
            "backend does not support workload termination",
        ))
    }
}

pub struct SessionProvisioner<B> {
    setup: ProvisioningState,
    config: CoordinatorConfig,
    backend: B,
}

#[derive(Debug)]
pub struct ProvisionedSession {
    pub session: Session,
    lease: ResourceLease,
}

impl<B: CoordinatorBackend> SessionProvisioner<B> {
    pub fn new(setup: ProvisioningState, config: CoordinatorConfig, backend: B) -> Self {
        Self {
            setup,
            config,
            backend,
        }
    }

    pub fn provision(
        &self,
        session_id: SessionId,
        policy: PolicySnapshot,
        capabilities: CapabilitySet,
        account_sid: &str,
    ) -> Result<ProvisionedSession, SandboxError> {
        let mut lease = ResourceLease::default();
        let _timing = crate::phase_timing::SessionScope::enter(session_id);
        let result = crate::phase_timing::measure("session.provision", || {
            self.provision_inner(&mut lease, session_id, &policy, &capabilities, account_sid)
        });
        match result {
            Ok(()) => Ok(ProvisionedSession {
                session: Session {
                    session_id,
                    policy_hash: policy.policy_hash.clone(),
                    backend: self.config.backend,
                    enforcement: self.config.enforcement,
                    limitations: self.config.limitations.clone(),
                    capabilities,
                    temp_path: lease.temp_path.clone(),
                },
                lease,
            }),
            Err(error) => {
                let cleanup_result = self.backend.cleanup(&lease);
                Err(merge_cleanup_error(
                    error,
                    cleanup_result,
                    session_id,
                    &policy.policy_hash,
                ))
            }
        }
    }

    /// Resolve a public policy and provision a session using only the
    /// broker-owned account identity from the backend. This is the service
    /// adapter entry point; callers never supply an SID or capability binding.
    pub fn provision_policy(
        &self,
        policy: Policy,
        agent_id: &str,
    ) -> Result<ProvisionedSession, SandboxError> {
        if agent_id.trim().is_empty() {
            return Err(SandboxError::new(
                ErrorStage::SessionCreate,
                "SessionProvisioner",
                "agent id must not be empty",
            ));
        }
        let snapshot = policy.resolve()?;
        let capabilities = CapabilitySet::for_workspace(&snapshot.policy.workspace)?;
        let account_sid = self.backend.account_sid()?;
        self.provision(SessionId::new_v4(), snapshot, capabilities, &account_sid)
    }

    pub fn release(&self, session: ProvisionedSession) -> Result<(), SandboxError> {
        self.backend.cleanup(&session.lease).map_err(|error| {
            bind_error(
                error,
                session.session.session_id,
                &session.session.policy_hash,
            )
        })
    }

    pub fn shutdown(&self) -> Result<(), SandboxError> {
        self.backend.shutdown()
    }
    pub fn health_check(&self) -> Result<(), SandboxError> {
        self.backend.health_check()
    }

    pub fn backend_active_session_ids(&self) -> Result<BTreeSet<SessionId>, SandboxError> {
        self.backend.active_session_ids()
    }

    pub fn backend_terminate(
        &self,
        session_id: SessionId,
        reason: &str,
        grace_ms: u64,
    ) -> Result<(), SandboxError> {
        self.backend.terminate_session(session_id, reason, grace_ms)
    }

    pub fn send_spawn(&self, request: SpawnRequest) -> Result<(), SandboxError> {
        self.backend.send_spawn(request)
    }

    pub fn read_event(&self, session_id: SessionId) -> Result<IpcFrame, SandboxError> {
        self.backend.read_event(session_id)
    }

    pub fn poll_event(&self, session_id: SessionId) -> Result<Option<IpcFrame>, SandboxError> {
        self.backend.poll_event(session_id)
    }

    pub fn wait_event(
        &self,
        session_id: SessionId,
        wait: std::time::Duration,
    ) -> Result<Option<IpcFrame>, SandboxError> {
        self.backend.wait_event(session_id, wait)
    }

    pub fn write_stdin(&self, session_id: SessionId, bytes: Vec<u8>) -> Result<(), SandboxError> {
        self.backend.write_stdin(session_id, bytes)
    }

    pub fn close_stdin(&self, session_id: SessionId) -> Result<(), SandboxError> {
        self.backend.close_stdin(session_id)
    }

    pub fn resize(&self, session_id: SessionId, rows: u16, cols: u16) -> Result<(), SandboxError> {
        self.backend.resize(session_id, rows, cols)
    }

    pub fn terminate_workload(
        &self,
        session_id: SessionId,
        reason: &str,
    ) -> Result<(), SandboxError> {
        self.backend.terminate_workload(session_id, reason)
    }

    fn provision_inner(
        &self,
        lease: &mut ResourceLease,
        session_id: SessionId,
        policy: &PolicySnapshot,
        capabilities: &CapabilitySet,
        account_sid: &str,
    ) -> Result<(), SandboxError> {
        lease.session_id = Some(session_id);
        self.backend
            .verify_host(&self.setup)
            .map_err(|error| bind_error(error, session_id, &policy.policy_hash))?;

        let bindings = crate::phase_timing::measure("session.bind", || {
            self.backend.bind_capabilities(session_id, capabilities)
        })
        .map_err(|error| bind_error(error, session_id, &policy.policy_hash))?;
        lease.capability_bindings = Some(bindings.clone());
        lease.capabilities_bound = true;

        self.backend
            .set_policy_hash(session_id, &policy.policy_hash)
            .map_err(|error| bind_error(error, session_id, &policy.policy_hash))?;

        let root = self.config.temp_root.as_deref().map(Path::new);
        lease.temp_path = crate::phase_timing::measure("session.temp", || {
            self.backend
                .create_temp(session_id, root, capabilities, &bindings)
        })
        .map_err(|error| bind_error(error, session_id, &policy.policy_hash))?;

        crate::phase_timing::measure("session.acl", || {
            self.backend
                .apply_acl(session_id, policy, capabilities, &bindings)
        })
        .map_err(|error| bind_error(error, session_id, &policy.policy_hash))?;
        lease.acl_applied = true;

        let firewall = FirewallPlan::from_policy(&policy.policy, account_sid)
            .map_err(|error| bind_error(error, session_id, &policy.policy_hash))?;
        crate::phase_timing::measure("session.firewall", || {
            self.backend.apply_firewall(session_id, &firewall)
        })
        .map_err(|error| bind_error(error, session_id, &policy.policy_hash))?;
        lease.firewall_applied = true;

        crate::phase_timing::measure("session.runtime", || {
            self.backend
                .create_runtime(session_id, policy, capabilities, &bindings)
        })
        .map_err(|error| bind_error(error, session_id, &policy.policy_hash))?;
        lease.runtime_ready = true;

        crate::phase_timing::measure("session.runner", || {
            self.backend.runner_handshake(
                session_id,
                policy,
                &policy.policy_hash,
                capabilities,
                &bindings,
            )
        })
        .map_err(|error| bind_error(error, session_id, &policy.policy_hash))?;
        lease.runner_ready = true;
        Ok(())
    }
}

fn bind_error(mut error: SandboxError, session_id: SessionId, policy_hash: &str) -> SandboxError {
    if error.session_id.is_none() {
        error.session_id = Some(session_id);
    }
    if error.policy_hash.is_none() {
        error.policy_hash = Some(policy_hash.to_owned());
    }
    error
}

fn merge_cleanup_error(
    primary: SandboxError,
    cleanup: Result<(), SandboxError>,
    session_id: SessionId,
    policy_hash: &str,
) -> SandboxError {
    let mut primary = bind_error(primary, session_id, policy_hash);
    if let Err(cleanup) = cleanup {
        primary.message = format!(
            "{}; cleanup failed at {}: {}",
            primary.message, cleanup.stage, cleanup.message
        );
    }
    primary
}
