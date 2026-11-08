use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::api::SessionId;
use crate::api::SpawnRequest;
use crate::capability::{CapabilityBindings, CapabilitySet, SessionTemp};
use crate::coordinator::{CoordinatorBackend, ResourceLease};
use crate::error::{ErrorStage, SandboxError};
use crate::firewall::{FirewallBackend, FirewallPlan};
use crate::ipc::{IpcEventValidator, IpcFrame, IpcMessage};
use crate::policy::{PolicySnapshot, is_same_or_child, normalize_windows_path};
use crate::provisioning::ProvisioningState;
use crate::read_isolation::{
    ReadIsolationBackendKind, ReadIsolationMonitor, ReadMaterialization, ReadMaterializerConfig,
    materialize_deny_read, materialize_deny_write,
};
use crate::recovery::SharedAclRecord;
use crate::recovery::{LeaseLifecycle, RecoveryLease, RecoveryRegistry};
use crate::service_state::{ServiceLifecycle, ServiceState};

use super::JobLimits;
use super::account::AccountToken;
use super::acl::{
    AclSnapshot, SharedAclGrant, acquire_shared_writable_root, rehydrate_shared_acl,
    release_shared_writable_root, shared_acl_expected, shared_acl_snapshot,
    verify_shared_acl_drift, writable_root_acl_paths,
};
use super::desktop::PrivateDesktop;
use super::pipe::{NamedPipeServer, NamedPipeSpec};
use super::process::{ProcessSpec, SpawnedProcess};
use super::read_isolation::{AppContainerReadIsolation, AppContainerReadMonitor, MxcReadIsolation};
use super::token::{RestrictedToken, RestrictedTokenSpec};
use super::wfp::WfpBackend;

pub trait CapabilityProvisioner: Send + Sync {
    fn bind(
        &self,
        session_id: SessionId,
        keys: &CapabilitySet,
    ) -> Result<CapabilityBindings, SandboxError>;
    fn revoke(&self, bindings: &CapabilityBindings) -> Result<(), SandboxError>;
    fn grant_desktop(
        &self,
        desktop: &PrivateDesktop,
        account_sid: &str,
        session_sid: &str,
    ) -> Result<(), SandboxError>;
    fn revoke_desktop(
        &self,
        desktop: &PrivateDesktop,
        account_sid: &str,
        session_sid: &str,
    ) -> Result<(), SandboxError>;
    /// Verify a prior startup already revoked a journal's bindings. The default
    /// delegates to the provider's idempotent revoke contract.
    fn confirm_stale_revoked(
        &self,
        _session_id: SessionId,
        bindings: &CapabilityBindings,
    ) -> Result<(), SandboxError> {
        self.revoke(bindings)
    }

    fn reconcile_stale(
        &self,
        _active_sessions: &BTreeSet<SessionId>,
    ) -> Result<BTreeSet<SessionId>, SandboxError> {
        Ok(BTreeSet::new())
    }
}

#[derive(Debug, Clone)]
pub struct StaticCapabilityProvisioner {
    bindings: CapabilityBindings,
}

impl StaticCapabilityProvisioner {
    pub fn new(bindings: CapabilityBindings) -> Self {
        Self { bindings }
    }
}

impl CapabilityProvisioner for StaticCapabilityProvisioner {
    fn bind(
        &self,
        _session_id: SessionId,
        _keys: &CapabilitySet,
    ) -> Result<CapabilityBindings, SandboxError> {
        Ok(self.bindings.clone())
    }

    fn revoke(&self, _bindings: &CapabilityBindings) -> Result<(), SandboxError> {
        Ok(())
    }

    fn grant_desktop(
        &self,
        _desktop: &PrivateDesktop,
        _account_sid: &str,
        _session_sid: &str,
    ) -> Result<(), SandboxError> {
        Err(backend_error(
            ErrorStage::Desktop,
            "StaticCapabilityProvisioner cannot grant desktop participant ACL",
        ))
    }

    fn revoke_desktop(
        &self,
        _desktop: &PrivateDesktop,
        _account_sid: &str,
        _session_sid: &str,
    ) -> Result<(), SandboxError> {
        Ok(())
    }

    fn reconcile_stale(
        &self,
        _active_sessions: &BTreeSet<SessionId>,
    ) -> Result<BTreeSet<SessionId>, SandboxError> {
        Ok(BTreeSet::new())
    }
}

#[derive(Debug, Clone)]
pub struct WindowsCoordinatorConfig {
    pub desktop_prefix: String,
    pub read_materializer: ReadMaterializerConfig,
    /// Explicit administrator-owned directories/files needed by an LPAC
    /// runner's dependency closure. They are never inferred from PATH or
    /// ambient System32 grants.
    pub lpac_runtime_roots: Vec<PathBuf>,
    pub app_container_less_privileged: bool,
    pub recovery_registry: Option<PathBuf>,
    pub service_state: Option<PathBuf>,
    pub runtime_version: String,
    pub read_isolation_backend: ReadIsolationBackendKind,
    pub read_isolation_interval_ms: u64,
}

impl Default for WindowsCoordinatorConfig {
    fn default() -> Self {
        Self {
            desktop_prefix: "AgentSandbox".into(),
            read_materializer: ReadMaterializerConfig::default(),
            lpac_runtime_roots: Vec::new(),
            app_container_less_privileged: false,
            recovery_registry: None,
            service_state: None,
            runtime_version: "0.1.0".into(),
            read_isolation_backend: ReadIsolationBackendKind::SnapshotAcl,
            read_isolation_interval_ms: 1_000,
        }
    }
}

enum SessionToken {
    Restricted(RestrictedToken),
    AppContainer(super::AppContainerToken),
}

struct WindowsLease {
    bindings: CapabilityBindings,
    temp: Option<SessionTemp>,
    acl_snapshots: Vec<AclSnapshot>,
    pending_acl_snapshots: Vec<AclSnapshot>,
    shared_acl_grants: Vec<SharedAclGrant>,
    firewall_plan: Option<FirewallPlan>,
    token: Option<SessionToken>,
    desktop: Option<PrivateDesktop>,
    pipe: Option<NamedPipeServer>,
    runner: Option<SpawnedProcess>,
    runner_pid: Option<u32>,
    runner_creation_time_100ns: Option<u64>,
    pipe_name: Option<String>,
    policy: Option<PolicySnapshot>,
    policy_hash: Option<String>,
    next_sequence: AtomicU64,
    event_validator: Option<IpcEventValidator>,
    read_materialization: Option<ReadMaterialization>,
    deny_write_materialization: Option<ReadMaterialization>,
    read_monitor: Option<ReadIsolationMonitor>,
    app_container: Option<Arc<Mutex<AppContainerReadIsolation>>>,
    pending_app_container_name: Option<String>,
    app_container_monitor: Option<AppContainerReadMonitor>,
    loopback_exemption_owned: bool,
    lifecycle: LeaseLifecycle,
}

pub struct WindowsCoordinatorBackend {
    account_token: AccountToken,
    firewall: WfpBackend,
    capabilities: Arc<dyn CapabilityProvisioner>,
    config: WindowsCoordinatorConfig,
    setup: Mutex<Option<ProvisioningState>>,
    leases: Mutex<BTreeMap<SessionId, WindowsLease>>,
    acl_mutation: Mutex<()>,
    firewall_health: Mutex<Option<Instant>>,
    startup_ready: AtomicBool,
}

impl Drop for WindowsCoordinatorBackend {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown_all() {
            eprintln!(
                "sandbox-broker coordinator teardown: {:?}",
                crate::service_diagnostics::FailureSummary::from(&error)
            );
        }
        let remaining = std::mem::take(
            self.leases
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if !remaining.is_empty() {
            // No profile release or ACL/temp Drop may precede an unconfirmed
            // process-tree join. Close the Job/transport first, retain the
            // durable grants and journal, and let guardian wait for owner exit.
            self.account_token.defer_profile_until_owner_exit();
            for (_, mut lease) in remaining {
                drop(lease.runner.take());
                drop(lease.pipe.take());
                drop(lease.read_monitor.take());
                drop(lease.app_container_monitor.take());
                std::mem::forget(lease);
            }
        }
    }
}

impl WindowsCoordinatorBackend {
    pub fn new(
        account_token: AccountToken,
        firewall: WfpBackend,
        capabilities: Arc<dyn CapabilityProvisioner>,
        config: WindowsCoordinatorConfig,
    ) -> Self {
        Self {
            account_token,
            firewall,
            capabilities,
            config,
            setup: Mutex::new(None),
            leases: Mutex::new(BTreeMap::new()),
            acl_mutation: Mutex::new(()),
            firewall_health: Mutex::new(None),
            startup_ready: AtomicBool::new(false),
        }
    }

    fn lease_error(message: impl Into<String>) -> SandboxError {
        backend_error(ErrorStage::SessionCreate, message)
    }

    fn setup_snapshot(&self) -> Result<ProvisioningState, SandboxError> {
        self.setup
            .lock()
            .map_err(|_| Self::lease_error("coordinator setup store poisoned"))?
            .clone()
            .ok_or_else(|| backend_error(ErrorStage::Setup, "host setup was not verified"))
    }

    pub fn startup(
        &self,
        setup: &ProvisioningState,
        active_sessions: &BTreeSet<SessionId>,
    ) -> Result<StartupReport, SandboxError> {
        self.startup_ready.store(false, Ordering::Release);
        self.write_service_state(ServiceLifecycle::Starting, None)?;
        let result = (|| {
            self.verify_host(setup)?;
            self.reconcile_recovery(active_sessions)
        })();
        let recovered = match result {
            Ok(recovered) => recovered,
            Err(error) => {
                let _ = self.write_service_state(ServiceLifecycle::Degraded, Some(&error));
                return Err(error);
            }
        };
        self.write_service_state(ServiceLifecycle::Ready, None)?;
        self.startup_ready.store(true, Ordering::Release);
        Ok(StartupReport {
            recovered_sessions: recovered,
            active_sessions: active_sessions.len(),
        })
    }

    pub fn is_startup_ready(&self) -> bool {
        self.startup_ready.load(Ordering::Acquire)
    }

    /// Return the broker-verified sandbox account SID for the control-plane
    /// adapter. Callers cannot supply or override this identity.
    pub fn account_sid(&self) -> &str {
        self.account_token.sid()
    }

    pub fn active_session_ids(&self) -> Result<BTreeSet<SessionId>, SandboxError> {
        Ok(self
            .leases
            .lock()
            .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?
            .keys()
            .copied()
            .collect())
    }

    pub fn shutdown(&self) -> Result<(), SandboxError> {
        self.startup_ready.store(false, Ordering::Release);
        self.write_service_state(ServiceLifecycle::Stopping, None)
    }

    fn write_service_state(
        &self,
        lifecycle: ServiceLifecycle,
        error: Option<&SandboxError>,
    ) -> Result<(), SandboxError> {
        let Some(path) = &self.config.service_state else {
            return Ok(());
        };
        let mut state = ServiceState::new(&self.config.runtime_version, lifecycle);
        if let Some(path) = &self.config.recovery_registry {
            if let Ok(registry) = RecoveryRegistry::load_trusted(path) {
                let pending = registry.leases.len();
                let degraded = registry
                    .leases
                    .iter()
                    .filter(|lease| {
                        matches!(
                            lease.lifecycle,
                            LeaseLifecycle::Terminating | LeaseLifecycle::Exited
                        )
                    })
                    .count();
                state = state.with_recovery_counts(pending, degraded);
            }
        }
        if let Some(error) = error {
            state = state.with_error(error);
        }
        state.write_atomic(path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupReport {
    pub recovered_sessions: Vec<SessionId>,
    pub active_sessions: usize,
}

impl CoordinatorBackend for WindowsCoordinatorBackend {
    fn account_sid(&self) -> Result<String, SandboxError> {
        Ok(WindowsCoordinatorBackend::account_sid(self).to_owned())
    }

    fn verify_host(&self, setup: &ProvisioningState) -> Result<(), SandboxError> {
        if self.account_token.sid().is_empty() {
            return Err(backend_error(
                ErrorStage::Setup,
                "account token has no user SID",
            ));
        }
        if !setup.runner.path.is_file() {
            return Err(backend_error(
                ErrorStage::RunnerVerify,
                "setup runner image is not present",
            ));
        }
        self.firewall.verify_host_profiles()?;
        self.setup
            .lock()
            .map_err(|_| backend_error(ErrorStage::Setup, "coordinator setup store poisoned"))?
            .replace(setup.clone());
        Ok(())
    }

    fn bind_capabilities(
        &self,
        session_id: SessionId,
        capabilities: &CapabilitySet,
    ) -> Result<CapabilityBindings, SandboxError> {
        if !self.startup_ready.load(Ordering::Acquire) {
            return Err(backend_error(
                ErrorStage::Setup,
                "Windows coordinator startup reconciliation is not complete",
            ));
        }
        let bindings = self.capabilities.bind(session_id, capabilities)?;
        self.leases
            .lock()
            .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?
            .insert(
                session_id,
                WindowsLease {
                    bindings: bindings.clone(),
                    temp: None,
                    acl_snapshots: Vec::new(),
                    pending_acl_snapshots: Vec::new(),
                    shared_acl_grants: Vec::new(),
                    firewall_plan: None,
                    token: None,
                    desktop: None,
                    pipe: None,
                    runner: None,
                    runner_pid: None,
                    runner_creation_time_100ns: None,
                    pipe_name: None,
                    policy: None,
                    policy_hash: None,
                    next_sequence: AtomicU64::new(1),
                    event_validator: None,
                    read_materialization: None,
                    deny_write_materialization: None,
                    read_monitor: None,
                    app_container: None,
                    pending_app_container_name: None,
                    app_container_monitor: None,
                    loopback_exemption_owned: false,
                    lifecycle: LeaseLifecycle::Provisioning,
                },
            );
        Ok(bindings)
    }

    fn set_policy_hash(
        &self,
        session_id: SessionId,
        policy_hash: &str,
    ) -> Result<(), SandboxError> {
        if policy_hash.len() != 64 || !policy_hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(backend_error(
                ErrorStage::PolicyResolve,
                "policy hash is not canonical",
            ));
        }
        self.with_lease_mut(session_id, |lease| {
            lease.policy_hash = Some(policy_hash.to_ascii_lowercase());
            Ok(())
        })
    }

    fn create_temp(
        &self,
        session_id: SessionId,
        root: Option<&Path>,
        _capabilities: &CapabilitySet,
        bindings: &CapabilityBindings,
    ) -> Result<Option<String>, SandboxError> {
        let root = root.ok_or_else(|| {
            backend_error(
                ErrorStage::SessionCreate,
                "Windows coordinator requires an explicit private temp root",
            )
        })?;
        let temp = SessionTemp::create(root, session_id)?;
        let path = temp.path().to_string_lossy().into_owned();
        let paths = writable_root_acl_paths(&path)?;
        let snapshots = paths
            .iter()
            .map(|item| AclSnapshot::capture(item))
            .collect::<Result<Vec<_>, _>>()?;
        self.with_lease_mut(session_id, |lease| {
            lease.temp = Some(temp);
            lease.pending_acl_snapshots = snapshots.clone();
            Ok(())
        })?;
        if let Err(error) = self.persist_recovery(session_id) {
            let _ = self.with_lease_mut(session_id, |lease| {
                lease.pending_acl_snapshots.clear();
                lease.temp.take();
                Ok(())
            });
            return Err(error);
        }
        let path = self.with_lease_mut(session_id, |lease| {
            lease
                .temp
                .as_ref()
                .map(|temp| temp.path().to_string_lossy().into_owned())
                .ok_or_else(|| backend_error(ErrorStage::SessionCreate, "temp lease is missing"))
        })?;
        let grants = match acquire_shared_writable_root(
            &path,
            session_id,
            &bindings.temp_sid,
            self.account_token.sid(),
        ) {
            Ok(grants) => grants,
            Err(error) => {
                let _ = self.persist_recovery(session_id);
                return Err(error);
            }
        };
        self.with_lease_mut(session_id, |lease| {
            lease.shared_acl_grants.extend(grants);
            lease.pending_acl_snapshots.clear();
            Ok(())
        })?;
        self.persist_recovery(session_id)?;
        Ok(Some(path))
    }

    fn apply_acl(
        &self,
        session_id: SessionId,
        policy: &PolicySnapshot,
        _capabilities: &CapabilitySet,
        bindings: &CapabilityBindings,
    ) -> Result<(), SandboxError> {
        for root in &policy.policy.write_roots {
            let paths = writable_root_acl_paths(root)?;
            let snapshots = paths
                .iter()
                .map(|path| AclSnapshot::capture(path))
                .collect::<Result<Vec<_>, _>>()?;
            self.journal_pending_acl(session_id, &snapshots)?;
            let grants = match acquire_shared_writable_root(
                root,
                session_id,
                &bindings.workspace_sid,
                self.account_token.sid(),
            ) {
                Ok(grants) => grants,
                Err(error) => {
                    let _ = self.persist_recovery(session_id);
                    return Err(error);
                }
            };
            self.with_lease_mut(session_id, |lease| {
                lease.shared_acl_grants.extend(grants);
                lease.pending_acl_snapshots.clear();
                Ok(())
            })?;
            self.persist_recovery(session_id)?;
        }
        match self.config.read_isolation_backend {
            ReadIsolationBackendKind::SnapshotAcl => {
                let read_materialization =
                    materialize_deny_read(policy, &self.config.read_materializer)?;
                let pending = read_materialization
                    .deny_paths
                    .iter()
                    .map(|path| AclSnapshot::capture(path))
                    .collect::<Result<Vec<_>, _>>()?;
                self.journal_pending_acl(session_id, &pending)?;
                let read_snapshots = super::acl::apply_materialized_deny_read(
                    &read_materialization,
                    self.account_token.sid(),
                )?;
                self.commit_acl_snapshots(session_id, read_snapshots)?;
                self.with_lease_mut(session_id, |lease| {
                    lease.read_materialization = Some(read_materialization);
                    lease.read_monitor = Some(ReadIsolationMonitor::start(
                        policy.clone(),
                        self.config.read_materializer.clone(),
                        Duration::from_millis(self.config.read_isolation_interval_ms),
                    )?);
                    Ok(())
                })?;
            }
            ReadIsolationBackendKind::AppContainer => {
                let setup = self.setup_snapshot()?;
                let profile_name = super::AppContainerProfile::owned_name(session_id);
                self.with_lease_mut(session_id, |lease| {
                    lease.pending_app_container_name = Some(profile_name.clone());
                    Ok(())
                })?;
                self.persist_recovery(session_id)?;
                let read_materialization =
                    materialize_deny_read(policy, &self.config.read_materializer)?;
                let mut protected_paths = BTreeSet::new();
                protected_paths.extend(policy.policy.read_roots.iter().cloned());
                protected_paths.extend(policy.policy.write_roots.iter().cloned());
                protected_paths.extend(read_materialization.deny_paths.iter().cloned());
                protected_paths.insert(setup.runner.path.to_string_lossy().into_owned());
                if let Some(temp) = self.with_lease_mut(session_id, |lease| {
                    Ok(lease
                        .temp
                        .as_ref()
                        .map(|temp| temp.path().to_string_lossy().into_owned()))
                })? {
                    protected_paths.insert(temp);
                }
                let pending = protected_paths
                    .iter()
                    .map(|path| AclSnapshot::capture(path))
                    .collect::<Result<Vec<_>, _>>()?;
                self.journal_pending_acl(session_id, &pending)?;
                let (mut isolation, read_materialization) = AppContainerReadIsolation::for_account(
                    session_id,
                    policy,
                    &self.config.read_materializer,
                    &self.account_token,
                )?;
                if self.config.app_container_less_privileged
                    && self.config.lpac_runtime_roots.is_empty()
                {
                    return Err(backend_error(
                        ErrorStage::Acl,
                        "LPAC runtime dependency roots are not configured",
                    ));
                }
                for root in &self.config.lpac_runtime_roots {
                    isolation.grant_runtime_path(&root.to_string_lossy(), false)?;
                }
                isolation.grant_runtime_path(&setup.runner.path.to_string_lossy(), false)?;
                self.with_lease_mut(session_id, |lease| {
                    if let Some(temp) = &lease.temp {
                        isolation.grant_runtime_path(&temp.path().to_string_lossy(), true)?;
                    }
                    Ok(())
                })?;
                let isolation = Arc::new(Mutex::new(isolation));
                let monitor = AppContainerReadMonitor::start(
                    policy.clone(),
                    self.config.read_materializer.clone(),
                    Duration::from_millis(self.config.read_isolation_interval_ms),
                )?;
                self.with_lease_mut(session_id, |lease| {
                    lease.read_materialization = Some(read_materialization);
                    lease.app_container = Some(isolation);
                    lease.pending_app_container_name = None;
                    lease.pending_acl_snapshots.clear();
                    lease.app_container_monitor = Some(monitor);
                    Ok(())
                })?;
                self.persist_recovery(session_id)?;
            }
            ReadIsolationBackendKind::Mxc => {
                // MXC has a dedicated backend boundary. Never silently fall
                // back to snapshot ACL when the host lacks the provider.
                MxcReadIsolation::new()?;
            }
        }
        // denyWrite is an independent account-scoped boundary. Apply it after
        // the read backend so a read-backend failure never leaves a write
        // deny without a corresponding lease and cleanup path.
        let deny_write_materialization =
            materialize_deny_write(policy, &self.config.read_materializer)?;
        let pending = deny_write_materialization
            .deny_paths
            .iter()
            .map(|path| AclSnapshot::capture(path))
            .collect::<Result<Vec<_>, _>>()?;
        self.journal_pending_acl(session_id, &pending)?;
        let deny_write_snapshots = super::acl::apply_materialized_deny_write(
            &deny_write_materialization,
            self.account_token.sid(),
        )?;
        self.commit_acl_snapshots(session_id, deny_write_snapshots)?;
        self.with_lease_mut(session_id, |lease| {
            lease.deny_write_materialization = Some(deny_write_materialization);
            Ok(())
        })?;
        self.persist_recovery(session_id)?;
        Ok(())
    }

    fn apply_firewall(
        &self,
        session_id: SessionId,
        plan: &FirewallPlan,
    ) -> Result<(), SandboxError> {
        if plan.account_sid != self.account_token.sid() {
            return Err(backend_error(
                ErrorStage::Firewall,
                "network account SID mismatch",
            ));
        }
        if self.config.read_isolation_backend == ReadIsolationBackendKind::AppContainer
            && plan.allow_local_binding
        {
            return Err(backend_error(
                ErrorStage::Firewall,
                "AppContainer inbound loopback authorization is not configured",
            ));
        }
        // Intent is durable before any persistent network object is created.
        self.with_lease_mut(session_id, |lease| {
            lease.firewall_plan = Some(plan.clone());
            Ok(())
        })?;
        self.persist_recovery(session_id)?;
        self.firewall.apply(plan)?;
        self.firewall.verify(plan)?;
        if self.config.read_isolation_backend == ReadIsolationBackendKind::AppContainer
            && !plan.loopback_ports.is_empty()
        {
            let sid = self.with_lease_mut(session_id, |lease| {
                let profile = lease.app_container.as_ref().ok_or_else(|| {
                    backend_error(ErrorStage::Firewall, "package missing for loopback policy")
                })?;
                let sid = profile
                    .lock()
                    .map_err(|_| backend_error(ErrorStage::Firewall, "package lock poisoned"))?
                    .app_container_sid()
                    .to_owned();
                Ok(sid)
            })?;
            if !super::loopback::contains(&sid)? {
                self.with_lease_mut(session_id, |lease| {
                    lease.loopback_exemption_owned = true;
                    Ok(())
                })?;
                self.persist_recovery(session_id)?;
                super::loopback::set_owned(&sid, true)?;
            }
        }
        Ok(())
    }

    fn create_runtime(
        &self,
        session_id: SessionId,
        policy: &PolicySnapshot,
        _capabilities: &CapabilitySet,
        bindings: &CapabilityBindings,
    ) -> Result<(), SandboxError> {
        let app_container_sid = self.with_lease_mut(session_id, |lease| {
            lease
                .app_container
                .as_ref()
                .map(|isolation| {
                    isolation
                        .lock()
                        .map(|isolation| isolation.app_container_sid().to_owned())
                        .map_err(|_| {
                            backend_error(
                                ErrorStage::TokenCreate,
                                "AppContainer read-isolation lease is poisoned",
                            )
                        })
                })
                .transpose()
        })?;
        let restricting_sids = vec![
            self.account_token.sid().to_owned(),
            bindings.workspace_sid.clone(),
            bindings.session_sid.clone(),
            bindings.temp_sid.clone(),
            bindings.network_sid.clone(),
        ];
        let spec = RestrictedTokenSpec { restricting_sids };
        let token = match self.config.read_isolation_backend {
            ReadIsolationBackendKind::AppContainer => {
                if app_container_sid.is_none() {
                    return Err(backend_error(
                        ErrorStage::TokenCreate,
                        "AppContainer profile missing",
                    ));
                }
                SessionToken::AppContainer(super::AppContainerToken::from_account_token(
                    &self.account_token,
                )?)
            }
            ReadIsolationBackendKind::SnapshotAcl => SessionToken::Restricted(
                RestrictedToken::from_account_token(&self.account_token, &spec)?,
            ),
            ReadIsolationBackendKind::Mxc => {
                return Err(backend_error(
                    ErrorStage::TokenCreate,
                    "MXC token provider missing",
                ));
            }
        };
        let desktop_name = format!("{}-{}", self.config.desktop_prefix, session_id);
        let desktop = PrivateDesktop::create(&desktop_name)?;
        self.capabilities.grant_desktop(
            &desktop,
            self.account_token.sid(),
            &bindings.session_sid,
        )?;
        if let Some(sid) = &app_container_sid {
            desktop.grant_app_container(sid)?;
        }
        self.with_lease_mut(session_id, |lease| {
            lease.token = Some(token);
            lease.desktop = Some(desktop);
            lease.policy = Some(policy.clone());
            Ok(())
        })?;
        self.persist_recovery(session_id)?;
        Ok(())
    }

    fn runner_handshake(
        &self,
        session_id: SessionId,
        policy: &PolicySnapshot,
        policy_hash: &str,
        _capabilities: &CapabilitySet,
        bindings: &CapabilityBindings,
    ) -> Result<(), SandboxError> {
        let setup = self.setup_snapshot()?;
        let (token, desktop) = self.with_lease_mut(session_id, |lease| {
            Ok((
                lease
                    .token
                    .take()
                    .ok_or_else(|| Self::lease_error("runtime token missing"))?,
                lease
                    .desktop
                    .take()
                    .ok_or_else(|| Self::lease_error("private desktop missing"))?,
            ))
        })?;
        let app_container = self.with_lease_mut(session_id, |lease| {
            lease
                .app_container
                .as_ref()
                .map(|isolation| {
                    isolation
                        .lock()
                        .map(|isolation| {
                            let mut spec = isolation.process_spec();
                            spec.less_privileged = self.config.app_container_less_privileged;
                            spec
                        })
                        .map_err(|_| {
                            backend_error(ErrorStage::TokenCreate, "AppContainer lease poisoned")
                        })
                })
                .transpose()
        })?;
        let mut allowed_sids = vec![
            self.account_token.sid().to_owned(),
            bindings.session_sid.clone(),
        ];
        if let Some(ac) = &app_container {
            allowed_sids.push(ac.sid.clone());
        }
        let pipe_spec = NamedPipeSpec { allowed_sids };
        let pipe = match if app_container.is_some() {
            NamedPipeServer::create_app_container(&pipe_spec)
        } else {
            NamedPipeServer::create(&pipe_spec)
        } {
            Ok(pipe) => pipe,
            Err(error) => {
                let _ = self.capabilities.revoke_desktop(
                    &desktop,
                    self.account_token.sid(),
                    &bindings.session_sid,
                );
                return Err(error);
            }
        };
        let process_spec = ProcessSpec {
            application_path: setup.runner.path.to_string_lossy().into_owned(),
            argv: vec![
                setup.runner.path.to_string_lossy().into_owned(),
                "--pipe".into(),
                pipe.name().to_owned(),
                "--session".into(),
                session_id.to_string(),
                "--policy-hash".into(),
                policy_hash.to_owned(),
                "--image-hash".into(),
                setup.runner.sha256.clone(),
                "--max-output-bytes".into(),
                policy.policy.process.max_output_bytes.to_string(),
                "--timeout-ms".into(),
                policy.policy.process.timeout_ms.to_string(),
            ],
            current_directory: policy.policy.workspace.clone(),
            environment: vec![],
            tty: false,
            desktop: Some(desktop.qualified_name().to_owned()),
            app_container,
            job_limits: JobLimits {
                max_processes: Some(policy.policy.process.max_processes),
                ..JobLimits::default()
            },
        };
        let launched = match &token {
            SessionToken::Restricted(token) => {
                SpawnedProcess::spawn_suspended(token, &process_spec)
            }
            SessionToken::AppContainer(token) => {
                SpawnedProcess::spawn_app_container_suspended(token, &process_spec)
            }
        };
        let runner = match launched {
            Ok(runner) => runner,
            Err(error) => {
                let _ = self.capabilities.revoke_desktop(
                    &desktop,
                    self.account_token.sid(),
                    &bindings.session_sid,
                );
                return Err(error);
            }
        };
        let expected = crate::ipc::RunnerExpectation {
            session_id,
            process_id: runner.process_id(),
            policy_hash: policy_hash.to_owned(),
            image_hash: setup.runner.sha256,
        };
        let runner_pid = runner.process_id();
        let runner_creation_time = runner.creation_time_100ns()?;
        let pipe_name = pipe.name().to_owned();
        self.with_lease_mut(session_id, |lease| {
            lease.token = Some(token);
            lease.desktop = Some(desktop);
            lease.pipe = Some(pipe);
            lease.runner = Some(runner);
            lease.runner_pid = Some(runner_pid);
            lease.runner_creation_time_100ns = Some(runner_creation_time);
            lease.pipe_name = Some(pipe_name);
            lease.event_validator = Some(IpcEventValidator::new(
                session_id,
                policy.policy.process.max_output_bytes,
            )?);
            lease.lifecycle = LeaseLifecycle::Provisioning;
            Ok(())
        })?;
        self.persist_recovery(session_id)?;
        self.with_lease_mut(session_id, |lease| {
            lease
                .runner
                .as_mut()
                .ok_or_else(|| Self::lease_error("suspended runner missing"))?
                .resume()?;
            let pipe = lease
                .pipe
                .as_ref()
                .ok_or_else(|| Self::lease_error("runner pipe missing"))?;
            pipe.accept(Some(expected.process_id))?;
            pipe.runner_handshake(&expected)?;
            lease.lifecycle = LeaseLifecycle::Ready;
            Ok(())
        })?;
        self.persist_recovery(session_id)
    }

    fn cleanup(&self, lease: &ResourceLease) -> Result<(), SandboxError> {
        let mut state = self
            .leases
            .lock()
            .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?;
        let id = lease.session_id.unwrap_or(SessionId::nil());
        if let Some(current) = state.get_mut(&id) {
            current.lifecycle = LeaseLifecycle::Terminating;
        }
        // Make the terminating state durable before touching the runner or
        // any ACL.  A broker crash during cleanup must be recoverable as a
        // termination, rather than looking like a still-ready session.
        drop(state);
        let _ = self.persist_recovery(id);
        let mut state = self
            .leases
            .lock()
            .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?;
        if let Some(runner) = state.get(&id).and_then(|lease| lease.runner.as_ref()) {
            // Keep every grant/deny and the lease alive if quiescence fails.
            runner.terminate_tree_and_wait(10_000)?;
        }
        let Some(mut owned) = state.remove(&id) else {
            return Ok(());
        };
        drop(owned.runner.take());
        drop(owned.pipe.take());
        let mut first_error = None;
        // Stop the dynamic ACL worker before restoring descriptors and
        // deleting the session's profile. The worker owns no authority after
        // this point and cannot race cleanup with a late refresh.
        drop(owned.app_container_monitor.take());
        if owned.loopback_exemption_owned {
            if let Some(profile) = &owned.app_container {
                match profile.lock() {
                    Ok(profile) => {
                        if let Err(error) =
                            super::loopback::set_owned(profile.app_container_sid(), false)
                        {
                            first_error.get_or_insert(error);
                        }
                    }
                    Err(_) => {
                        first_error.get_or_insert(backend_error(
                            ErrorStage::Firewall,
                            "package lock poisoned during loopback cleanup",
                        ));
                    }
                }
            }
        }
        if let Some(isolation) = owned.app_container.take() {
            let release_result = match isolation.lock() {
                Ok(mut isolation) => isolation.release(),
                Err(_) => Err(backend_error(
                    ErrorStage::Acl,
                    "AppContainer read-isolation lease is poisoned",
                )),
            };
            if let Err(error) = release_result {
                first_error.get_or_insert(error);
                owned.app_container = Some(isolation);
            }
        }
        if let Some(profile_name) = owned.pending_app_container_name.take() {
            if let Err(error) =
                AppContainerReadIsolation::delete_profile(&profile_name, &self.account_token)
            {
                first_error.get_or_insert(error);
                owned.pending_app_container_name = Some(profile_name);
            }
        }
        if let Some(plan) = owned.firewall_plan.take() {
            // Firewall rules are account-scoped and may be shared by more
            // than one session. Only remove the rule prefix when no other
            // live lease still references it.
            let still_in_use = state.values().any(|other| {
                other
                    .firewall_plan
                    .as_ref()
                    .is_some_and(|candidate| candidate.rule_prefix == plan.rule_prefix)
            });
            if still_in_use {
                owned.firewall_plan = Some(plan);
            } else if let Err(error) = self.firewall.remove(&plan) {
                first_error.get_or_insert(error);
                owned.firewall_plan = Some(plan);
            }
        }
        let shared_acl_ok = match release_shared_writable_root(&owned.shared_acl_grants) {
            Ok(()) => true,
            Err(error) => {
                first_error.get_or_insert(error);
                false
            }
        };
        // Keep the grant records when any release failed.  The in-memory
        // ledger and the durable journal must describe the same retryable
        // authority; clearing this vector would strand a live grant until a
        // broker restart.
        if shared_acl_ok {
            owned.shared_acl_grants.clear();
        }
        let mut pending_acl_ok = true;
        for snapshot in owned.pending_acl_snapshots.iter().rev() {
            if let Err(error) = snapshot.restore() {
                first_error.get_or_insert(error);
                pending_acl_ok = false;
            }
        }
        if pending_acl_ok {
            owned.pending_acl_snapshots.clear();
        }
        let mut acl_ok = pending_acl_ok;
        let mut committed_acl_ok = true;
        for snapshot in owned.acl_snapshots.iter().rev() {
            if let Err(error) = snapshot.restore() {
                first_error.get_or_insert(error);
                committed_acl_ok = false;
            }
        }
        if committed_acl_ok {
            owned.acl_snapshots.clear();
        }
        acl_ok &= committed_acl_ok && shared_acl_ok;
        if let Some(mut temp) = owned.temp.take() {
            // Never delete a temp path after an ACL identity/reparse restore
            // failure. The path may have been replaced by a different object
            // or junction; retain it with the recovery record for inspection.
            if first_error.is_none() && acl_ok {
                if let Err(error) = temp.cleanup() {
                    first_error.get_or_insert(error);
                    temp.retain_on_drop();
                    owned.temp = Some(temp);
                }
            } else {
                temp.retain_on_drop();
                owned.temp = Some(temp);
            }
        }
        // Capability revocation is deliberately last.  If an earlier
        // resource is still pending, retain the capability identity so a
        // later recovery attempt can still validate and restore its ACL.
        if first_error.is_none() {
            if let Some(desktop) = owned.desktop.take() {
                if let Err(error) = self.capabilities.revoke_desktop(
                    &desktop,
                    self.account_token.sid(),
                    &owned.bindings.session_sid,
                ) {
                    first_error.get_or_insert(error);
                    owned.desktop = Some(desktop);
                }
            }
            if first_error.is_none() {
                if let Err(error) = self.capabilities.revoke(&owned.bindings) {
                    first_error.get_or_insert(error);
                }
            }
        }
        if first_error.is_none() {
            let _ = self.remove_recovery_record(lease.session_id.unwrap_or(SessionId::nil()));
        } else {
            // Keep a retryable lease in the broker as well as in the journal.
            // This prevents a failed release from becoming an orphaned
            // shared-ledger entry while the service remains alive.
            owned.lifecycle = LeaseLifecycle::Exited;
            state.insert(id, owned);
            drop(state);
            let _ = self.persist_recovery(id);
        }
        first_error.map_or(Ok(()), Err)
    }

    fn shutdown(&self) -> Result<(), SandboxError> {
        self.shutdown_all()
    }
    fn health_check(&self) -> Result<(), SandboxError> {
        self.account_token.profile_health()?;
        if let Err(error) = verify_shared_acl_drift() {
            // A descriptor drift is scoped to the sessions that currently
            // hold shared grants.  Quarantine those leases and terminate
            // their runners, while allowing the broker to continue serving
            // unrelated control traffic.  Global account/profile failures
            // still propagate and stop the service readiness loop.
            if error.stage == ErrorStage::Acl && error.resource.is_some() {
                let ids = self
                    .leases
                    .lock()
                    .map_err(|_| {
                        backend_error(ErrorStage::Acl, "coordinator lease store poisoned")
                    })?
                    .keys()
                    .copied()
                    .collect::<Vec<_>>();
                for session_id in ids {
                    let _ = self.terminate_with_grace(session_id, "ACL drift", 1_000);
                    let _ = self.persist_recovery(session_id);
                }
            }
            return Err(error);
        }
        let should_verify_firewall = {
            let mut last = self.firewall_health.lock().map_err(|_| {
                backend_error(ErrorStage::Firewall, "firewall health lock poisoned")
            })?;
            if last.is_some_and(|timestamp| timestamp.elapsed() < Duration::from_secs(5)) {
                false
            } else {
                *last = None;
                true
            }
        };
        if should_verify_firewall {
            let plans = self
                .leases
                .lock()
                .map_err(|_| {
                    backend_error(ErrorStage::Firewall, "coordinator lease store poisoned")
                })?
                .values()
                .filter_map(|lease| lease.firewall_plan.clone())
                .collect::<Vec<_>>();
            for plan in plans {
                self.firewall.verify(&plan)?;
            }
            *self.firewall_health.lock().map_err(|_| {
                backend_error(ErrorStage::Firewall, "firewall health lock poisoned")
            })? = Some(Instant::now());
        }
        Ok(())
    }

    fn active_session_ids(&self) -> Result<BTreeSet<SessionId>, SandboxError> {
        WindowsCoordinatorBackend::active_session_ids(self)
    }

    fn terminate_session(
        &self,
        session_id: SessionId,
        reason: &str,
        grace_ms: u64,
    ) -> Result<(), SandboxError> {
        self.terminate_with_grace(session_id, reason, grace_ms)
    }

    fn send_spawn(&self, request: SpawnRequest) -> Result<(), SandboxError> {
        WindowsCoordinatorBackend::send_spawn(self, request)
    }

    fn read_event(&self, session_id: SessionId) -> Result<IpcFrame, SandboxError> {
        WindowsCoordinatorBackend::read_event(self, session_id)
    }

    fn poll_event(&self, session_id: SessionId) -> Result<Option<IpcFrame>, SandboxError> {
        WindowsCoordinatorBackend::poll_event(self, session_id)
    }

    fn write_stdin(&self, session_id: SessionId, bytes: Vec<u8>) -> Result<(), SandboxError> {
        WindowsCoordinatorBackend::write_stdin(self, session_id, bytes)
    }

    fn close_stdin(&self, session_id: SessionId) -> Result<(), SandboxError> {
        WindowsCoordinatorBackend::close_stdin(self, session_id)
    }

    fn resize(&self, session_id: SessionId, rows: u16, cols: u16) -> Result<(), SandboxError> {
        WindowsCoordinatorBackend::resize(self, session_id, rows, cols)
    }

    fn terminate_workload(&self, session_id: SessionId, reason: &str) -> Result<(), SandboxError> {
        WindowsCoordinatorBackend::terminate(self, session_id, reason)
    }
}

impl WindowsCoordinatorBackend {
    pub fn shutdown_all(&self) -> Result<(), SandboxError> {
        let ids = self
            .leases
            .lock()
            .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?
            .keys()
            .copied()
            .collect::<Vec<_>>();
        let mut first_error = None;
        for session_id in ids {
            let lease = ResourceLease {
                session_id: Some(session_id),
                ..ResourceLease::default()
            };
            if let Err(error) = self.cleanup(&lease) {
                first_error.get_or_insert(error);
            }
        }
        self.startup_ready.store(false, Ordering::Release);
        if first_error.is_none() {
            if let Err(error) = self.account_token.unload_profile() {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    pub fn reconcile_recovery(
        &self,
        active_sessions: &BTreeSet<SessionId>,
    ) -> Result<Vec<SessionId>, SandboxError> {
        let registry = self
            .config
            .recovery_registry
            .as_ref()
            .map(RecoveryRegistry::load_trusted)
            .transpose()?
            .unwrap_or_else(RecoveryRegistry::empty);
        if registry.has_legacy_acl_snapshots() {
            return Err(backend_error(
                ErrorStage::Acl,
                "recovery registry contains legacy ACL snapshots without object identity; manual reconciliation is required",
            ));
        }
        let stale = registry.stale(active_sessions);
        // Never remove a network block, ACL or capability while a stale
        // runner could still execute. Ambiguous/failed process queries abort
        // startup before any resource cleanup, keeping the journal for retry.
        for lease in &stale {
            if let Some(pid) = lease.runner_pid {
                super::process::reap_recorded_process(pid, lease.runner_creation_time_100ns)
                    .map_err(|error| {
                        error
                            .with_session(lease.session_id)
                            .with_policy_hash(&lease.policy_hash)
                    })?;
            }
        }
        let capability_recovered = self.capabilities.reconcile_stale(active_sessions)?;
        let capability_recovered = capability_recovered.into_iter().collect::<BTreeSet<_>>();
        let active_rule_prefixes = registry
            .leases
            .iter()
            .filter(|lease| active_sessions.contains(&lease.session_id))
            .filter_map(|lease| lease.firewall_plan.as_ref())
            .map(|plan| plan.rule_prefix.clone())
            .collect::<BTreeSet<_>>();
        let active_shared_paths = registry
            .leases
            .iter()
            .filter(|lease| active_sessions.contains(&lease.session_id))
            .flat_map(|lease| lease.shared_acl_paths.iter().cloned())
            .collect::<BTreeSet<_>>();
        for lease in registry
            .leases
            .iter()
            .filter(|lease| active_sessions.contains(&lease.session_id))
        {
            for grant in &lease.shared_acl_grants {
                let snapshot = lease
                    .acl_snapshots
                    .iter()
                    .find(|snapshot| snapshot.path.eq_ignore_ascii_case(&grant.path))
                    .ok_or_else(|| {
                        backend_error(
                            ErrorStage::Acl,
                            "active shared ACL grant has no persisted baseline snapshot",
                        )
                    })?;
                rehydrate_shared_acl(&grant.path, snapshot, &grant.expected, &grant.key)?;
            }
        }
        // Enumerate the configured broker group on every service start. This
        // handles crashes that happened before a recovery lease was journaled
        // and removes old rules whose session record is gone.
        self.firewall.reconcile_stale(&active_rule_prefixes)?;
        let Some(path) = &self.config.recovery_registry else {
            return Ok(Vec::new());
        };
        let mut progress = crate::recovery::RecoveryProgress::new(registry);
        for lease in stale {
            let mut failed = None;
            if let Some(plan) = &lease.firewall_plan {
                if !active_rule_prefixes.contains(&plan.rule_prefix) {
                    if let Err(error) = self.firewall.remove(plan) {
                        failed.get_or_insert(error);
                    }
                }
            }
            // A pending write-ahead intent describes ACLs captured immediately
            // before a dynamic mutation. Restore it even when the broker died
            // before the new descriptor set was folded into the lease.
            for snapshot in lease.pending_acl_snapshots.iter().rev() {
                if active_shared_paths.contains(&snapshot.path) {
                    continue;
                }
                if let Err(error) = snapshot.restore() {
                    failed.get_or_insert(error);
                }
            }
            for snapshot in lease.acl_snapshots.iter().rev() {
                if active_shared_paths.contains(&snapshot.path) {
                    continue;
                }
                if let Err(error) = snapshot.restore() {
                    failed.get_or_insert(error);
                }
            }
            if let Some(temp_path) = &lease.temp_path {
                if failed.is_none() {
                    if let Err(error) = std::fs::remove_dir_all(temp_path) {
                        if error.kind() != std::io::ErrorKind::NotFound {
                            failed.get_or_insert(backend_error(
                                ErrorStage::SessionCreate,
                                format!("stale temp cleanup failed: {error}"),
                            ));
                        }
                    }
                }
            }
            if let (Some(desktop_name), Some(descriptor)) =
                (&lease.desktop_name, &lease.desktop_descriptor)
            {
                match PrivateDesktop::open_for_recovery(desktop_name) {
                    Ok(Some(handle)) => {
                        if let Err(error) =
                            unsafe { PrivateDesktop::restore_descriptor(handle, descriptor) }
                        {
                            failed.get_or_insert(error);
                        }
                        if unsafe {
                            windows_sys::Win32::System::StationsAndDesktops::CloseDesktop(handle)
                        } == 0
                        {
                            failed.get_or_insert(super::win32_error(
                                ErrorStage::Desktop,
                                "CloseDesktop(recovery)",
                            ));
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        failed.get_or_insert(error);
                    }
                }
            }
            if let (Some(name), Some(descriptor)) =
                (&lease.window_station_name, &lease.window_station_descriptor)
            {
                if let Err(error) = PrivateDesktop::restore_window_station(name, descriptor) {
                    failed.get_or_insert(error);
                }
            }
            if lease.loopback_exemption_owned {
                if let Some(sid) = &lease.app_container_sid {
                    if let Err(error) = super::loopback::set_owned(sid, false) {
                        failed.get_or_insert(error);
                    }
                }
            }
            if let Some(profile_name) = &lease.app_container_name {
                if let Err(error) =
                    AppContainerReadIsolation::delete_profile(profile_name, &self.account_token)
                {
                    failed.get_or_insert(error);
                }
            }
            if let Some(profile_name) = &lease.pending_app_container_name {
                if let Err(error) =
                    AppContainerReadIsolation::delete_profile(profile_name, &self.account_token)
                {
                    failed.get_or_insert(error);
                }
            }
            if !capability_recovered.contains(&lease.session_id) {
                if let Err(error) = self
                    .capabilities
                    .confirm_stale_revoked(lease.session_id, &lease.bindings)
                {
                    failed.get_or_insert(error);
                }
            }
            progress.record(&lease, failed);
        }
        progress.finish(path)
    }

    fn persist_recovery(&self, session_id: SessionId) -> Result<(), SandboxError> {
        let Some(path) = &self.config.recovery_registry else {
            return Ok(());
        };
        let lease = self.with_lease_mut(session_id, |lease| {
            let mut acl_snapshots = lease.acl_snapshots.clone();
            let mut shared_paths = BTreeSet::new();
            let mut shared_grants = lease
                .shared_acl_grants
                .iter()
                .map(|grant| {
                    let expected = shared_acl_expected(&grant.path).ok_or_else(|| {
                        backend_error(
                            ErrorStage::Acl,
                            "shared ACL expected baseline is missing while journaling",
                        )
                    })?;
                    Ok(SharedAclRecord {
                        path: grant.path.clone(),
                        key: grant.key.clone(),
                        expected,
                    })
                })
                .collect::<Result<Vec<_>, SandboxError>>()?;
            for grant in &lease.shared_acl_grants {
                if shared_paths.insert(grant.path.clone()) {
                    if let Some(snapshot) = shared_acl_snapshot(&grant.path) {
                        acl_snapshots.push(snapshot);
                    }
                }
            }
            let (app_container_name, app_container_sid) =
                if let Some(app_container) = &lease.app_container {
                    let app_container = app_container.lock().map_err(|_| {
                        backend_error(
                            ErrorStage::Acl,
                            "AppContainer read-isolation lease is poisoned",
                        )
                    })?;
                    shared_paths.extend(app_container.shared_paths());
                    let app_grants = app_container
                        .shared_grants()
                        .into_iter()
                        .map(|(path, key)| {
                            let expected = shared_acl_expected(&path).ok_or_else(|| {
                                backend_error(
                                    ErrorStage::Acl,
                                    "AppContainer shared ACL expected baseline is missing while journaling",
                                )
                            })?;
                            Ok(SharedAclRecord { path, key, expected })
                        })
                        .collect::<Result<Vec<_>, SandboxError>>()?;
                    shared_grants.extend(app_grants);
                    acl_snapshots.extend(app_container.snapshots());
                    (
                        Some(app_container.profile_name().to_owned()),
                        Some(app_container.app_container_sid().to_owned()),
                    )
                } else {
                    (None, None)
                };
            shared_grants.sort_by(|left, right| {
                left.path
                    .cmp(&right.path)
                    .then_with(|| left.key.cmp(&right.key))
            });
            shared_grants.dedup_by(|left, right| left.path == right.path && left.key == right.key);
            Ok(RecoveryLease {
                session_id,
                policy_hash: lease.policy_hash.clone().ok_or_else(|| {
                    backend_error(ErrorStage::Setup, "policy hash missing from lease")
                })?,
                bindings: lease.bindings.clone(),
                temp_path: lease
                    .temp
                    .as_ref()
                    .map(|temp| temp.path().to_string_lossy().into_owned()),
                acl_snapshots,
                pending_acl_snapshots: lease.pending_acl_snapshots.clone(),
                shared_acl_paths: shared_paths.into_iter().collect(),
                shared_acl_grants: shared_grants,
                firewall_plan: lease.firewall_plan.clone(),
                desktop_name: lease
                    .desktop
                    .as_ref()
                    .map(|desktop| desktop.qualified_name().to_owned()),
                desktop_descriptor: lease
                    .desktop
                    .as_ref()
                    .map(|desktop| desktop.participant_descriptor())
                    .transpose()?
                    .flatten(),
                window_station_name: lease
                    .desktop
                    .as_ref()
                    .map(|desktop| desktop.window_station_name().to_owned()),
                window_station_descriptor: lease
                    .desktop
                    .as_ref()
                    .map(PrivateDesktop::window_station_descriptor)
                    .transpose()?
                    .flatten(),
                app_container_name,
                pending_app_container_name: lease.pending_app_container_name.clone(),
                app_container_sid,
                loopback_exemption_owned: lease.loopback_exemption_owned,
                runner_pid: lease.runner_pid,
                runner_creation_time_100ns: lease.runner_creation_time_100ns,
                pipe_name: lease
                    .pipe
                    .as_ref()
                    .map(|pipe| pipe.name().to_owned())
                    .or_else(|| lease.pipe_name.clone()),
                created_unix_ms: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| backend_error(ErrorStage::Setup, "system clock is before epoch"))?
                    .as_millis(),
                lifecycle: lease.lifecycle,
            })
        })?;
        let mut registry = RecoveryRegistry::load_trusted(path)?;
        registry.upsert(lease)?;
        registry.write_atomic(path)
    }

    fn journal_pending_acl(
        &self,
        session_id: SessionId,
        snapshots: &[AclSnapshot],
    ) -> Result<(), SandboxError> {
        self.with_lease_mut(session_id, |lease| {
            lease.pending_acl_snapshots = snapshots.to_vec();
            Ok(())
        })?;
        self.persist_recovery(session_id)
    }

    fn commit_acl_snapshots(
        &self,
        session_id: SessionId,
        snapshots: Vec<AclSnapshot>,
    ) -> Result<(), SandboxError> {
        self.with_lease_mut(session_id, |lease| {
            lease.acl_snapshots.extend(snapshots);
            lease.pending_acl_snapshots.clear();
            Ok(())
        })?;
        self.persist_recovery(session_id)
    }

    fn remove_recovery_record(&self, session_id: SessionId) -> Result<(), SandboxError> {
        let Some(path) = &self.config.recovery_registry else {
            return Ok(());
        };
        let mut registry = RecoveryRegistry::load_trusted(path)?;
        registry.remove(session_id);
        registry.write_atomic(path)
    }

    pub fn send_spawn(&self, mut request: SpawnRequest) -> Result<(), SandboxError> {
        self.account_token.profile_health()?;
        let session_id = request.session_id;
        let materializer_config = self.config.read_materializer.clone();
        // Serialize dynamic ACL refreshes. Besides preventing concurrent
        // DACL writers, this keeps the write-ahead intent and the subsequent
        // refresh as one coordinator-owned critical section.
        let _acl_guard = self
            .acl_mutation
            .lock()
            .map_err(|_| backend_error(ErrorStage::Acl, "ACL mutation lock poisoned"))?;
        let mut dynamic_state_changed = false;
        let mut refresh_attempted = false;
        let mut dynamic_current = None;
        let mut dynamic_new_paths = Vec::new();
        let mut dynamic_policy = None;
        let mut restart_read_monitor = false;
        let result = self.with_lease_mut(session_id, |lease| {
            if lease.lifecycle != LeaseLifecycle::Ready {
                return Err(backend_error(
                    ErrorStage::SessionCreate,
                    "session is terminating or requires recovery",
                ));
            }
            lease.event_validator.as_ref()
                .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner event validator is missing"))?
                .ensure_idle()?;
            let policy = lease.policy.as_ref().ok_or_else(|| {
                backend_error(ErrorStage::ProcessCreate, "session policy is missing")
            })?;
            validate_spawn_request(policy, &request)?;
            let temp = lease.temp.as_ref().ok_or_else(|| backend_error(ErrorStage::ProcessCreate, "private session temp is missing"))?;
            let temp_path = temp.path().to_string_lossy().into_owned();
            request.env.values.insert("TEMP".into(), temp_path.clone());
            request.env.values.insert("TMP".into(), temp_path);
            if let Some(plan) = &lease.firewall_plan {
                self.firewall.verify(plan)?;
            }
            if lease.app_container.is_some() {
                if lease
                    .app_container_monitor
                    .as_ref()
                    .is_some_and(AppContainerReadMonitor::failed)
                {
                    return Err(backend_error(
                        ErrorStage::PolicyResolve,
                        "dynamic AppContainer read-isolation monitor failed; recreate the session",
                    ));
                }
                refresh_attempted = true;
                dynamic_policy = Some(policy.clone());
                restart_read_monitor = lease
                    .app_container_monitor
                    .as_ref()
                    .is_some_and(AppContainerReadMonitor::changed);
                let current = materialize_deny_read(policy, &materializer_config)?;
                let old_paths = lease
                    .read_materialization
                    .as_ref()
                    .map(|materialization| {
                        materialization
                            .deny_paths
                            .iter()
                            .cloned()
                            .collect::<BTreeSet<_>>()
                    })
                    .unwrap_or_default();
                dynamic_new_paths = current
                    .deny_paths
                    .iter()
                    .filter(|path| !old_paths.contains(*path))
                    .cloned()
                    .collect();
                dynamic_state_changed = lease
                    .read_materialization
                    .as_ref()
                    .is_some_and(|initial| initial.deny_paths != current.deny_paths);
                dynamic_current = Some(current);
            } else if let Some(initial) = &lease.read_materialization {
                if lease.read_monitor.as_ref().is_some_and(ReadIsolationMonitor::changed) {
                    return Err(backend_error(
                        ErrorStage::PolicyResolve,
                        "read isolation monitor detected a policy object change; recreate the session",
                    ));
                }
                let current = materialize_deny_read(policy, &materializer_config)?;
                if current.deny_paths != initial.deny_paths {
                    return Err(backend_error(
                        ErrorStage::PolicyResolve,
                        "deny-read materialization changed; recreate the session",
                    ));
                }
            }
            if let Some(initial) = &lease.deny_write_materialization {
                let current = materialize_deny_write(policy, &materializer_config)?;
                if current.deny_paths != initial.deny_paths {
                    return Err(backend_error(
                        ErrorStage::PolicyResolve,
                        "deny-write materialization changed; recreate the session",
                    ));
                }
            }
            Ok(())
        });
        if let Err(error) = result {
            if refresh_attempted {
                self.fail_closed_after_pipe_error(session_id);
                let _ = self.persist_recovery(session_id);
            }
            return Err(error);
        }
        if let Some(current) = dynamic_current.take() {
            let pending = dynamic_new_paths
                .iter()
                .map(|path| AclSnapshot::capture(path))
                .collect::<Result<Vec<_>, _>>()?;
            if !pending.is_empty() {
                self.with_lease_mut(session_id, |lease| {
                    lease.pending_acl_snapshots = pending;
                    Ok(())
                })?;
                if let Err(error) = self.persist_recovery(session_id) {
                    self.fail_closed_after_pipe_error(session_id);
                    return Err(error);
                }
            }
            let refresh_result = self.with_lease_mut(session_id, |lease| {
                let app_container = lease.app_container.as_ref().ok_or_else(|| {
                    backend_error(
                        ErrorStage::Acl,
                        "AppContainer read-isolation lease is missing",
                    )
                })?;
                let refreshed = app_container
                    .lock()
                    .map_err(|_| {
                        backend_error(
                            ErrorStage::Acl,
                            "AppContainer read-isolation lease is poisoned",
                        )
                    })?
                    .refresh_materialization(current)?;
                lease.read_materialization = Some(refreshed);
                lease.pending_acl_snapshots.clear();
                Ok(())
            });
            if let Err(error) = refresh_result {
                self.fail_closed_after_pipe_error(session_id);
                let _ = self.persist_recovery(session_id);
                return Err(error);
            }
            if restart_read_monitor {
                let policy = dynamic_policy.clone().ok_or_else(|| {
                    backend_error(
                        ErrorStage::PolicyResolve,
                        "AppContainer monitor restart policy is missing",
                    )
                })?;
                let restart_result = self.with_lease_mut(session_id, |lease| {
                    lease
                        .app_container_monitor
                        .as_mut()
                        .ok_or_else(|| {
                            backend_error(
                                ErrorStage::PolicyResolve,
                                "AppContainer read monitor is missing",
                            )
                        })?
                        .restart(
                            policy,
                            materializer_config.clone(),
                            Duration::from_millis(self.config.read_isolation_interval_ms),
                        )
                });
                if let Err(error) = restart_result {
                    self.fail_closed_after_pipe_error(session_id);
                    let _ = self.persist_recovery(session_id);
                    return Err(error);
                }
            }
        }
        if dynamic_state_changed {
            if let Err(error) = self.persist_recovery(session_id) {
                self.fail_closed_after_pipe_error(session_id);
                return Err(error);
            }
        }
        let result = self.with_lease_mut(session_id, |lease| {
            lease
                .event_validator
                .as_mut()
                .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner event validator is missing"))?
                .begin_workload()
        });
        if let Err(error) = result {
            self.fail_closed_after_pipe_error(session_id);
            let _ = self.persist_recovery(session_id);
            return Err(error);
        }
        let result = self.with_lease_mut(session_id, |lease| {
            let pipe = lease
                .pipe
                .as_ref()
                .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner pipe is missing"))?;
            let sequence = lease.next_sequence.fetch_add(1, Ordering::Relaxed);
            pipe.write_frame(&IpcFrame::new(
                sequence,
                session_id,
                IpcMessage::SpawnRequest(request),
            ))
        });
        if result.is_err() {
            self.fail_closed_after_pipe_error(session_id);
            let _ = self.persist_recovery(session_id);
        }
        result
    }

    /// Blocking library read; external control requests use poll_event instead.
    pub fn read_event(&self, session_id: SessionId) -> Result<IpcFrame, SandboxError> {
        self.read_event_inner(session_id, false)?
            .ok_or_else(|| backend_error(ErrorStage::Ipc, "blocking event read returned empty"))
    }

    pub fn poll_event(&self, session_id: SessionId) -> Result<Option<IpcFrame>, SandboxError> {
        self.read_event_inner(session_id, true)
    }

    fn read_event_inner(
        &self,
        session_id: SessionId,
        poll: bool,
    ) -> Result<Option<IpcFrame>, SandboxError> {
        let result = self.with_lease_mut(session_id, |lease| {
            let pipe = lease
                .pipe
                .as_ref()
                .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner pipe is missing"))?;
            let frame = if poll {
                pipe.try_read_frame()?
            } else {
                Some(pipe.read_frame()?)
            };
            let Some(frame) = frame else {
                if !lease
                    .runner
                    .as_ref()
                    .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner process is missing"))?
                    .is_running()?
                {
                    return Err(backend_error(
                        ErrorStage::Ipc,
                        "runner exited without another event",
                    ));
                }
                return Ok(None);
            };
            lease
                .event_validator
                .as_mut()
                .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner event validator is missing"))?
                .accept(&frame)?;
            Ok(Some(frame))
        });
        // Transport errors, dead runners and malformed events all invalidate the
        // control channel. Idle polls are successful and never terminate it.
        if result.is_err() {
            self.fail_closed_after_pipe_error(session_id);
            let _ = self.persist_recovery(session_id);
        }
        result
    }

    pub fn write_stdin(&self, session_id: SessionId, bytes: Vec<u8>) -> Result<(), SandboxError> {
        self.send_control(session_id, IpcMessage::Stdin(bytes))
    }

    pub fn close_stdin(&self, session_id: SessionId) -> Result<(), SandboxError> {
        self.send_control(session_id, IpcMessage::CloseStdin)
    }

    pub fn resize(&self, session_id: SessionId, rows: u16, cols: u16) -> Result<(), SandboxError> {
        if rows == 0 || cols == 0 {
            return Err(backend_error(
                ErrorStage::StdioCreate,
                "terminal size must be non-zero",
            ));
        }
        self.send_control(session_id, IpcMessage::Resize { rows, cols })
    }

    pub fn terminate(
        &self,
        session_id: SessionId,
        reason: impl Into<String>,
    ) -> Result<(), SandboxError> {
        self.send_control(
            session_id,
            IpcMessage::Terminate {
                reason: reason.into(),
            },
        )
    }

    pub fn terminate_with_grace(
        &self,
        session_id: SessionId,
        reason: impl Into<String>,
        grace_ms: u64,
    ) -> Result<(), SandboxError> {
        self.with_lease_mut(session_id, |lease| {
            lease.lifecycle = LeaseLifecycle::Terminating;
            Ok(())
        })?;
        self.persist_recovery(session_id)?;
        self.terminate(session_id, reason)?;
        let deadline = std::time::Instant::now() + Duration::from_millis(grace_ms);
        loop {
            let running = self.with_lease_mut(session_id, |lease| {
                lease
                    .runner
                    .as_ref()
                    .ok_or_else(|| {
                        backend_error(ErrorStage::Terminate, "runner process is missing")
                    })?
                    .is_running()
            })?;
            if !running {
                self.with_lease_mut(session_id, |lease| {
                    lease.lifecycle = LeaseLifecycle::Exited;
                    Ok(())
                })?;
                self.persist_recovery(session_id)?;
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                let result = self.with_lease_mut(session_id, |lease| {
                    lease
                        .runner
                        .as_ref()
                        .ok_or_else(|| {
                            backend_error(ErrorStage::Terminate, "runner process is missing")
                        })?
                        .terminate(1)
                });
                self.with_lease_mut(session_id, |lease| {
                    lease.lifecycle = LeaseLifecycle::Exited;
                    Ok(())
                })?;
                self.persist_recovery(session_id)?;
                return result;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn send_control(&self, session_id: SessionId, message: IpcMessage) -> Result<(), SandboxError> {
        let result = self.with_lease_mut(session_id, |lease| {
            let pipe = lease
                .pipe
                .as_ref()
                .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner pipe is missing"))?;
            let sequence = lease.next_sequence.fetch_add(1, Ordering::Relaxed);
            pipe.write_frame(&IpcFrame::new(sequence, session_id, message))
        });
        if result.is_err() {
            self.fail_closed_after_pipe_error(session_id);
            let _ = self.persist_recovery(session_id);
        }
        result
    }

    /// Invalidate transport, then quiesce the owned Job. Retain its handle on
    /// failure so cleanup cannot remove persistent denies while descendants
    /// are still exiting. The journal retains the process-instance identity.
    fn fail_closed_after_pipe_error(&self, session_id: SessionId) {
        let _ = self.with_lease_mut(session_id, |lease| {
            lease.pipe.take();
            lease.lifecycle = LeaseLifecycle::Terminating;
            if let Some(process) = lease.runner.as_ref() {
                process.terminate_tree_and_wait(10_000)?;
            }
            lease.runner.take();
            lease.lifecycle = LeaseLifecycle::Exited;
            Ok(())
        });
    }
}

fn validate_spawn_request(
    policy: &PolicySnapshot,
    request: &SpawnRequest,
) -> Result<(), SandboxError> {
    if request.argv.is_empty() || request.argv.iter().any(|value| value.contains('\0')) {
        return Err(backend_error(
            ErrorStage::ProcessCreate,
            "invalid workload argv",
        ));
    }
    let cwd = normalize_windows_path(&request.cwd)
        .map_err(|_| backend_error(ErrorStage::ProcessCreate, "workload cwd is not absolute"))?;
    if !policy
        .policy
        .read_roots
        .iter()
        .any(|root| is_same_or_child(&cwd, root))
    {
        return Err(backend_error(
            ErrorStage::ProcessCreate,
            "workload cwd is outside readRoots",
        ));
    }
    if policy
        .policy
        .deny_read
        .iter()
        .any(|deny| is_same_or_child(&cwd, deny))
    {
        return Err(backend_error(
            ErrorStage::ProcessCreate,
            "workload cwd is inside denyRead",
        ));
    }
    if request.tty && !policy.policy.process.tty {
        return Err(backend_error(
            ErrorStage::StdioCreate,
            "TTY is disabled by policy",
        ));
    }
    for (name, value) in &request.env.values {
        if !policy
            .policy
            .environment
            .allow
            .iter()
            .any(|allowed| allowed == &name.to_ascii_uppercase())
            || value.contains(['\0', '\r', '\n'])
        {
            return Err(backend_error(
                ErrorStage::ProcessCreate,
                "workload environment is not allowed",
            ));
        }
    }
    Ok(())
}

impl WindowsCoordinatorBackend {
    fn with_lease_mut<T>(
        &self,
        session_id: SessionId,
        operation: impl FnOnce(&mut WindowsLease) -> Result<T, SandboxError>,
    ) -> Result<T, SandboxError> {
        let mut state = self
            .leases
            .lock()
            .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?;
        let lease = state
            .get_mut(&session_id)
            .ok_or_else(|| Self::lease_error("session capability lease is missing"))?;
        operation(lease)
    }
}

fn backend_error(stage: ErrorStage, message: impl Into<String>) -> SandboxError {
    SandboxError::new(stage, "WindowsCoordinatorBackend", message)
}
