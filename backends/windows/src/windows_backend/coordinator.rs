use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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
    materialize_deny_read,
};
use crate::recovery::SharedAclRecord;
use crate::recovery::{LeaseLifecycle, RecoveryLease, RecoveryRegistry};
use crate::service_state::{ServiceLifecycle, ServiceState};

use super::JobLimits;
use super::account::{AccountPassword, AccountToken, SandboxAccount};
use super::acl::{
    AclSnapshot, DenyKind, SharedAclGrant, acquire_shared_deny, acquire_shared_temp_root,
    ensure_delete_child_guard, ensure_git_metadata_guard, ensure_parent_delete_guard,
    ensure_persistent_workspace_grant, is_deny_grant_key, is_deny_write_grant_key,
    rehydrate_shared_acl, release_shared_writable_root, shared_acl_expected, shared_acl_snapshot,
    verify_shared_acl_drift, verify_shared_denies,
};
use super::deny_write::{
    DenySentinels, DenyWriteIndex, FileIdentity, object_identities, quarantine_objects,
    replaced_objects, write_git_ignore,
};
use super::desktop::PrivateDesktop;
use super::job::JobMember;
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
    /// Grants the session's processes participant access to its private
    /// station and desktop: `normal_sid` passes the normal access check and
    /// `session_sid` the restricting one.
    fn grant_desktop(
        &self,
        desktop: &PrivateDesktop,
        normal_sid: &str,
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
    /// The deny-write ACEs a reused session put on its own placeholders
    /// ([`WindowsCoordinatorBackend::reacquire_idle_sentinels`]). Unlike
    /// `shared_acl_grants` they are kept out of the recovery journal: the
    /// journal restores a DACL after a crash, and a placeholder is the
    /// broker's own empty file, which the next session that denies its path
    /// adopts by its marker and deletes. No workload outlives the broker, so
    /// nothing can use a deny that recovery leaves behind, and a leftover one
    /// only restricts the sandbox account. Skipping the journal spares every
    /// command after a session's first three synchronous journal writes.
    placeholder_grants: Vec<SharedAclGrant>,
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
    /// A runner frame read and handled while output frames were joined, but
    /// not joined: the next read returns it.
    pending_event: Option<IpcFrame>,
    /// The file identity of each denyWrite object when the current workload
    /// started, so its end can tell an object that took a denied path's place.
    deny_write_identities: BTreeMap<String, FileIdentity>,
    /// When the session last started a workload or produced an event; see
    /// `wait_event`.
    last_activity: Option<Instant>,
    /// The processes running in the session's Job, by id and creation time,
    /// just before the current workload was sent: the runner's own. Any other
    /// process in the Job belongs to a workload.
    runner_processes: BTreeSet<(u32, u64)>,
    /// When the broker ends the current workload itself if the runner has not
    /// reported its end: its timeout, capped by the policy's, plus
    /// [`WORKLOAD_END_GRACE`]. See `enforce_workload_deadline`.
    workload_deadline: Option<Instant>,
    read_materialization: Option<ReadMaterialization>,
    deny_write_materialization: Option<ReadMaterialization>,
    /// The policy `deny_write_materialization` came from, for the quarantine
    /// check when the session ends.
    deny_write_policy: Option<PolicySnapshot>,
    /// denyWrite placeholders this session holds in `deny_sentinels`.
    deny_sentinels: Vec<String>,
    /// Placeholders released while the session is idle, taken again by the
    /// next spawn (see `release_idle_sentinels`).
    idle_sentinels: Vec<String>,
    /// This session's own logon of the sandbox account and its logon SID.
    /// The token is dropped with the lease, after the process tree is gone.
    logon: Option<AccountToken>,
    logon_sid: Option<String>,
    read_monitor: Option<ReadIsolationMonitor>,
    app_container: Option<Arc<Mutex<AppContainerReadIsolation>>>,
    pending_app_container_name: Option<String>,
    app_container_monitor: Option<AppContainerReadMonitor>,
    loopback_exemption_owned: bool,
    /// Whether this lease holds a reference in `firewall_users`.
    firewall_counted: bool,
    lifecycle: LeaseLifecycle,
}

type LeaseCell = Arc<Mutex<WindowsLease>>;

/// In-memory recovery journal with group commit (see `update_journal`).
#[derive(Default)]
struct JournalState {
    registry: Option<RecoveryRegistry>,
    /// Incremented by every change.
    version: u64,
    /// Highest version a completed write contained.
    durable: u64,
    writing: bool,
    /// The last failed write: changes up to this version get its error.
    failed: Option<(u64, SandboxError)>,
}

/// Locking: `leases` is held only to look up, insert or remove a cell, never
/// while a lease is locked. A lease lock serializes work on one session only,
/// so a slow session (runner start, termination, cleanup) never blocks
/// another. Shared host state has its own short locks: `recovery_io` for the
/// journal (held only to change the in-memory registry; file writes happen
/// outside it and are shared by concurrent changes), `firewall_users` and
/// `firewall_verified` for account-wide network filters, and the ACL ledger
/// inside `acl.rs`. Code holding one of those never takes a lease lock.
pub struct WindowsCoordinatorBackend {
    account_token: AccountToken,
    firewall: WfpBackend,
    capabilities: Arc<dyn CapabilityProvisioner>,
    config: WindowsCoordinatorConfig,
    setup: Mutex<Option<ProvisioningState>>,
    leases: Mutex<BTreeMap<SessionId, LeaseCell>>,
    acl_mutation: Mutex<()>,
    recovery_io: Mutex<JournalState>,
    journal_written: Condvar,
    /// Network filters are scoped to the sandbox account, so every session
    /// with the same plan shares them. Counting users here, under one lock
    /// with the WFP apply and remove, keeps a session that ends from deleting
    /// filters that a concurrently starting session has just verified.
    firewall_users: Mutex<BTreeMap<String, (FirewallPlan, usize)>>,
    /// When the last successful per-spawn verification of each plan started.
    firewall_verified: Mutex<BTreeMap<String, Instant>>,
    firewall_health: Mutex<Option<Instant>>,
    startup_ready: AtomicBool,
    /// Placeholders for missing exact denyWrite paths, shared by sessions.
    deny_sentinels: DenySentinels,
    /// denyWrite glob matches per write root, shared by sessions.
    deny_index: DenyWriteIndex,
    /// Logs the account on again for each session; absent in tests and
    /// hosts without the stored password, which share the broker's logon.
    session_logon: Option<SessionLogon>,
}

/// The account and its DPAPI-protected password, kept to log the account on
/// for each session. The password is decrypted only for each logon.
struct SessionLogon {
    account: SandboxAccount,
    protected_password: Vec<u8>,
}

impl SessionLogon {
    fn logon(&self) -> Result<AccountToken, SandboxError> {
        let password = super::unprotect_machine(&self.protected_password, &[])?;
        let password = AccountPassword::from_utf8(password.as_slice())?;
        self.account.logon_batch_secret(&password)
    }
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
            for (_, cell) in remaining {
                {
                    let mut lease = cell
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    drop(lease.runner.take());
                    drop(lease.pipe.take());
                    drop(lease.read_monitor.take());
                    drop(lease.app_container_monitor.take());
                }
                std::mem::forget(cell);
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
            recovery_io: Mutex::new(JournalState::default()),
            journal_written: Condvar::new(),
            firewall_users: Mutex::new(BTreeMap::new()),
            firewall_verified: Mutex::new(BTreeMap::new()),
            firewall_health: Mutex::new(None),
            startup_ready: AtomicBool::new(false),
            deny_sentinels: DenySentinels::default(),
            deny_index: DenyWriteIndex::default(),
            session_logon: None,
        }
    }

    /// Gives every session its own logon of `account`, whose password is the
    /// machine-scope DPAPI blob `protected_password`.
    ///
    /// Sessions that share one logon share its logon SID, which is a normal
    /// SID in each of their tokens. A write-restricted token checks reads and
    /// some other access (querying or reading a process's memory, terminating
    /// it, opening a window station) against its normal SIDs only, so no DACL
    /// can keep such sessions apart. A separate logon gives each session a
    /// logon SID no other session's token holds; the broker grants the
    /// session's objects to that SID.
    pub fn with_session_logon(
        mut self,
        account: SandboxAccount,
        protected_password: Vec<u8>,
    ) -> Self {
        self.session_logon = Some(SessionLogon {
            account,
            protected_password,
        });
        self
    }

    /// The logon SID of the session's own logon, created on first use.
    fn ensure_session_logon(&self, session_id: SessionId) -> Result<String, SandboxError> {
        if let Some(sid) = self.with_lease_mut(session_id, |lease| Ok(lease.logon_sid.clone()))? {
            return Ok(sid);
        }
        let Some(source) = &self.session_logon else {
            return super::control::token_logon_sid(self.account_token.raw());
        };
        let token = crate::phase_timing::measure("session.logon", || source.logon())?;
        if token.sid() != self.account_token.sid() {
            return Err(backend_error(
                ErrorStage::TokenCreate,
                "session logon returned a different account",
            ));
        }
        let sid = super::control::token_logon_sid(token.raw())?;
        self.with_lease_mut(session_id, |lease| {
            lease.logon = Some(token);
            lease.logon_sid = Some(sid.clone());
            Ok(())
        })?;
        Ok(sid)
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
                Arc::new(Mutex::new(WindowsLease {
                    bindings: bindings.clone(),
                    temp: None,
                    acl_snapshots: Vec::new(),
                    pending_acl_snapshots: Vec::new(),
                    shared_acl_grants: Vec::new(),
                    placeholder_grants: Vec::new(),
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
                    pending_event: None,
                    deny_write_identities: BTreeMap::new(),
                    last_activity: None,
                    runner_processes: BTreeSet::new(),
                    workload_deadline: None,
                    read_materialization: None,
                    deny_write_materialization: None,
                    deny_write_policy: None,
                    deny_sentinels: Vec::new(),
                    idle_sentinels: Vec::new(),
                    logon: None,
                    logon_sid: None,
                    read_monitor: None,
                    app_container: None,
                    pending_app_container_name: None,
                    app_container_monitor: None,
                    loopback_exemption_owned: false,
                    firewall_counted: false,
                    lifecycle: LeaseLifecycle::Provisioning,
                })),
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
        let snapshots = vec![AclSnapshot::capture(&path)?];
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
        let grants = match self.ensure_session_logon(session_id).and_then(|logon_sid| {
            acquire_shared_temp_root(&path, session_id, &bindings.temp_sid, &logon_sid)
        }) {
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
        // Write roots keep a persistent, check-first grant for the workspace
        // capability and a persistent delete guard on their parent: nothing to
        // journal or restore per session, and no propagation over the
        // workspace or its parent once both exist.
        for root in &policy.policy.write_roots {
            ensure_persistent_workspace_grant(root, &bindings.workspace_sid)?;
            ensure_parent_delete_guard(root, self.account_token.sid())?;
            ensure_git_metadata_guard(root, self.account_token.sid())?;
        }
        // The folder of each exact denyWrite path in a write root keeps the
        // same delete guard, so nothing can delete the protected file, or
        // its placeholder, and put a file of its own in its place.
        for folder in deny_write_folders(policy) {
            ensure_delete_child_guard(&folder, self.account_token.sid())?;
        }
        match self.config.read_isolation_backend {
            ReadIsolationBackendKind::SnapshotAcl => {
                let read_materialization =
                    materialize_deny_read(policy, &self.config.read_materializer)?;
                self.acquire_deny_grants(
                    session_id,
                    &read_materialization.deny_paths,
                    DenyKind::Read,
                )?;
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
        // The workloads' private home is created here, after the temp's
        // grants so it inherits them, and while no workload of the session
        // has run. Spawns never create it: by then the sandbox could have
        // replaced a folder in its temp with a junction.
        if let Some(session_temp) = self.with_lease_mut(session_id, |lease| {
            Ok(lease.temp.as_ref().map(|temp| temp.path().to_path_buf()))
        })? {
            create_session_home(&session_temp)?;
        }
        // denyWrite is an independent account-scoped boundary. Apply it after
        // the read backend so a read-backend failure never leaves a write
        // deny without a corresponding lease and cleanup path. Missing exact
        // paths get placeholders first, so the deny ACEs cover them too.
        let sentinels = self.deny_sentinels.acquire(policy)?;
        let temp = match self.with_lease_mut(session_id, |lease| {
            lease.deny_sentinels = sentinels.clone();
            Ok(lease.temp.as_ref().map(|temp| temp.path().to_path_buf()))
        }) {
            Ok(temp) => temp,
            Err(error) => {
                let _ = self.deny_sentinels.release(&sentinels);
                return Err(error);
            }
        };
        // Keeps the placeholders out of sandboxed git's untracked files. No
        // workload of this session has run yet, so the session temp is still
        // as the broker made it. Later workloads of the session keep the same
        // file: a path whose placeholder the user replaced with a real file
        // in between stays ignored, which hides only a protected file.
        let ignore = temp.map(|temp| write_git_ignore(&session_home_path(&temp), &sentinels));
        if let Some(Err(error)) = ignore {
            eprintln!(
                "sandbox-broker: git ignore for the placeholders of session {session_id} failed: {}",
                error.message
            );
        }
        let deny_write_materialization = self
            .deny_index
            .materialize(policy, &self.config.read_materializer)?;
        self.acquire_deny_grants(
            session_id,
            &deny_write_materialization.deny_paths,
            DenyKind::Write,
        )?;
        self.with_lease_mut(session_id, |lease| {
            lease.deny_write_materialization = Some(deny_write_materialization);
            lease.deny_write_policy = Some(policy.clone());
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
        {
            let mut users = self
                .firewall_users
                .lock()
                .map_err(|_| backend_error(ErrorStage::Firewall, "firewall user lock poisoned"))?;
            if let Some((_, users_of_plan)) = users.get_mut(&plan.rule_prefix) {
                // Installed and verified when first applied, and kept while
                // idle. Every spawn verifies it again, and the health check
                // re-verifies it every 5 seconds.
                *users_of_plan += 1;
            } else {
                // One account runs one network plan. A different plan left
                // installed by sessions that have ended goes first; a plan
                // still in use makes `apply` refuse the conflict.
                let idle = users
                    .values()
                    .filter(|(_, count)| *count == 0)
                    .map(|(installed, _)| installed.clone())
                    .collect::<Vec<_>>();
                for installed in idle {
                    self.firewall.remove(&installed)?;
                    users.remove(&installed.rule_prefix);
                }
                // `apply` verifies the filters it installs.
                if let Err(error) = self.firewall.apply(plan) {
                    let _ = self.firewall.remove(plan);
                    return Err(error);
                }
                users.insert(plan.rule_prefix.clone(), (plan.clone(), 1));
            }
        }
        if let Err(error) = self.with_lease_mut(session_id, |lease| {
            lease.firewall_counted = true;
            Ok(())
        }) {
            self.release_firewall_user(plan);
            return Err(error);
        }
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
        // A write check passes only if the restricting SIDs are granted too.
        // Windows grants some writes almost every program needs only to
        // Everyone: creating named objects (user32 initialization, MSYS2),
        // the NUL, crypto (KsecDD, CNG; the .NET runtime), socket and pipe
        // devices, and objects that runtimes create with an Everyone-only
        // descriptor (MSYS2's shared directory). RESTRICTED covers what
        // Windows grants restricted code, such as COM/RPC endpoints.
        //
        // Accepted cost of Everyone: a workload may write any file, registry
        // key or object that grants Everyone write access. Workspace,
        // sibling, parent, profile and tool-root isolation rely on grants
        // that never name Everyone and are unchanged; the session reports
        // the `world-writable-objects-writable` limitation.
        //
        // The account SID stays a restricting SID: runtimes create objects
        // whose descriptor names only the user, such as Git Bash's signal
        // pipes, and the workload must pass the restricting check for them.
        // What the account itself is granted and sessions share, its profile
        // and registry hives, is kept read-only by deny ACEs instead
        // (`ensure_account_profile_guard`), and workloads get a private HOME
        // and AppData in their temp.
        if policy.policy.read_only
            && self.config.read_isolation_backend != ReadIsolationBackendKind::SnapshotAcl
        {
            // An AppContainer session writes through grants to its package
            // SID, not through the workspace capability withheld below.
            return Err(backend_error(
                ErrorStage::TokenCreate,
                "read-only sessions need the restricted-token backend",
            ));
        }
        let restricting_sids =
            session_restricting_sids(self.account_token.sid(), bindings, policy.policy.read_only);
        // Sessions share the account SID, so anything granted to it is open to
        // every other session. The workload's own objects (default DACL), its
        // window station and desktop are granted instead to this session's
        // logon SID (a normal SID) and session SID (a restricting SID). With
        // a logon per session (`with_session_logon`), no other session holds
        // either one: it cannot read or write another workload's memory,
        // terminate it, or open its window station or desktop.
        let logon_sid = self.ensure_session_logon(session_id)?;
        let spec = RestrictedTokenSpec {
            restricting_sids,
            object_access_sids: vec![logon_sid.clone(), bindings.session_sid.clone()],
        };
        let token = match self.config.read_isolation_backend {
            ReadIsolationBackendKind::AppContainer => {
                if app_container_sid.is_none() {
                    return Err(backend_error(
                        ErrorStage::TokenCreate,
                        "AppContainer profile missing",
                    ));
                }
                // From the session's own logon, as the restricted token is:
                // the runner pipe and the desktop are granted to its logon SID.
                SessionToken::AppContainer(self.with_lease_mut(session_id, |lease| {
                    match &lease.logon {
                        Some(logon) => {
                            super::AppContainerToken::from_session_logon(logon, &self.account_token)
                        }
                        None => super::AppContainerToken::from_account_token(&self.account_token),
                    }
                })?)
            }
            ReadIsolationBackendKind::SnapshotAcl => {
                let token = self.with_lease_mut(session_id, |lease| {
                    let base = lease.logon.as_ref().unwrap_or(&self.account_token);
                    RestrictedToken::from_account_token(base, &spec)
                })?;
                // This token is the runner's. Its default DACL grants what the
                // runner creates to SYSTEM alone; each workload gets a copy
                // with the grants above (`RestrictedToken::for_workload`), and
                // the runner learns the session SID from `--session-sid`.
                token.protect_runner_objects(&logon_sid)?;
                SessionToken::Restricted(token)
            }
            ReadIsolationBackendKind::Mxc => {
                return Err(backend_error(
                    ErrorStage::TokenCreate,
                    "MXC token provider missing",
                ));
            }
        };
        let desktop_name = format!("{}-{}", self.config.desktop_prefix, session_id);
        let desktop = PrivateDesktop::create(&desktop_name)?;
        crate::phase_timing::measure("desktop.grant", || {
            self.capabilities
                .grant_desktop(&desktop, &logon_sid, &bindings.session_sid)
        })?;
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
        let logon_sid = match self.ensure_session_logon(session_id) {
            Ok(sid) => sid,
            Err(error) => {
                let _ = self.capabilities.revoke_desktop(
                    &desktop,
                    self.account_token.sid(),
                    &bindings.session_sid,
                );
                return Err(error);
            }
        };
        let pipe_spec = NamedPipeSpec::for_session(
            &logon_sid,
            &bindings.session_sid,
            app_container.as_ref().map(|ac| ac.sid.as_str()),
        );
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
        let mut argv = vec![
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
        ];
        // A restricted runner starts each workload with a token of its own,
        // whose objects it grants to this SID (`WorkloadLauncher`). Read from
        // the broker's command line rather than guessed among the token's
        // restricting SIDs. An AppContainer runner's workloads share its token.
        if matches!(token, SessionToken::Restricted(_)) {
            argv.extend(["--session-sid".into(), bindings.session_sid.clone()]);
        }
        let process_spec = ProcessSpec {
            application_path: setup.runner.path.to_string_lossy().into_owned(),
            argv,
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
                SpawnedProcess::spawn_runner_suspended(token, &process_spec)
            }
            SessionToken::AppContainer(token) => {
                SpawnedProcess::spawn_app_container_runner_suspended(token, &process_spec)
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
        let id = lease.session_id.unwrap_or(SessionId::nil());
        let _timing = crate::phase_timing::SessionScope::enter(id);
        crate::phase_timing::measure("cleanup.total", || self.cleanup_session(id))
    }

    fn shutdown(&self) -> Result<(), SandboxError> {
        self.shutdown_all()
    }
    fn health_check(&self) -> Result<(), SandboxError> {
        self.enforce_workload_deadlines();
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
            // Verify under the user lock: a plan counted here cannot be
            // removed by an ending session halfway through verification.
            let users = self
                .firewall_users
                .lock()
                .map_err(|_| backend_error(ErrorStage::Firewall, "firewall user lock poisoned"))?;
            for (plan, _) in users.values() {
                self.firewall.verify(plan)?;
            }
            drop(users);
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

    fn wait_event(
        &self,
        session_id: SessionId,
        wait: Duration,
    ) -> Result<Option<IpcFrame>, SandboxError> {
        WindowsCoordinatorBackend::wait_event(self, session_id, wait)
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
        // Network plans no session uses any more are left installed while
        // the broker runs (see `release_firewall_user`); remove them now.
        if let Ok(mut users) = self.firewall_users.lock() {
            let idle = users
                .values()
                .filter(|(_, count)| *count == 0)
                .map(|(plan, _)| plan.clone())
                .collect::<Vec<_>>();
            for plan in idle {
                match self.firewall.remove(&plan) {
                    Ok(()) => {
                        users.remove(&plan.rule_prefix);
                    }
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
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

    /// Verifies `plan`'s filters with a check that started no earlier than
    /// `requested`, so a spawn never relies on a verification older than its
    /// own request. Concurrent spawns share checks: whoever holds the lock
    /// verifies, and spawns that arrived before that check started reuse it.
    /// The check looks up the plan's sublayer and filters by key; the full
    /// enumeration runs at session creation and in the health check.
    fn verify_firewall_since(
        &self,
        plan: &FirewallPlan,
        requested: Instant,
    ) -> Result<(), SandboxError> {
        let mut verified = self.firewall_verified.lock().map_err(|_| {
            backend_error(ErrorStage::Firewall, "firewall verification lock poisoned")
        })?;
        if verified
            .get(&plan.rule_prefix)
            .is_some_and(|started| *started >= requested)
        {
            return Ok(());
        }
        let started = Instant::now();
        self.firewall.verify_filters(plan)?;
        verified.insert(plan.rule_prefix.clone(), started);
        Ok(())
    }

    /// Drops one session's reference to an account-wide network plan. A plan
    /// whose last user ends stays installed: it only restricts the sandbox
    /// account, which runs nothing between sessions, and the next session
    /// with the same plan then needs no WFP transaction. A session with a
    /// different plan removes it first; shutdown removes it; startup
    /// recovery removes filters of any plan that survived a crash.
    fn release_firewall_user(&self, plan: &FirewallPlan) {
        let mut users = self
            .firewall_users
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, count)) = users.get_mut(&plan.rule_prefix) {
            *count = count.saturating_sub(1);
        }
    }

    /// Places the session's deny ACEs through the shared ledger. The current
    /// DACLs are journaled first so that a broker crash mid-way is restored
    /// at startup. On an in-process failure the ledger has already undone
    /// this session's part, and replaying the journal could strip a deny
    /// that a concurrent session placed on the same path, so it is dropped.
    /// Moves denyWrite matches that appeared while the session ran, which its
    /// deny ACEs therefore never covered, into quarantine. Failures are logged
    /// rather than returned, so they never keep the session's other resources
    /// from being released.
    /// Moves away the denyWrite objects that appeared during a workload: new
    /// matches of the policy, and objects that took the place of one the
    /// workload started with (`identities`), such as a placeholder deleted
    /// through its folder or a file whose folder was renamed and made again.
    fn quarantine_new_deny_write(
        &self,
        session_id: SessionId,
        policy: &PolicySnapshot,
        start: &ReadMaterialization,
        identities: &BTreeMap<String, FileIdentity>,
    ) {
        let current = match self
            .deny_index
            .materialize(policy, &self.config.read_materializer)
        {
            Ok(current) => current,
            Err(error) => {
                eprintln!(
                    "sandbox-broker: denyWrite check after session {session_id} failed: {}",
                    error.message
                );
                return;
            }
        };
        let before = start.deny_paths.iter().collect::<BTreeSet<_>>();
        let mut appeared = current
            .deny_paths
            .iter()
            .filter(|path| !before.contains(path))
            .cloned()
            .collect::<Vec<_>>();
        for replaced in replaced_objects(identities) {
            if !appeared.contains(&replaced) {
                appeared.push(replaced);
            }
        }
        if appeared.is_empty() {
            return;
        }
        let root = self
            .config
            .recovery_registry
            .as_deref()
            .and_then(Path::parent)
            .map(|state| state.join("quarantine"));
        match quarantine_objects(&appeared, identities, root.as_deref(), session_id) {
            Ok(()) => eprintln!(
                "sandbox-broker: quarantined denyWrite objects that appeared during session {session_id}: {}",
                appeared.join(", ")
            ),
            Err(error) => eprintln!(
                "sandbox-broker: denyWrite quarantine after session {session_id} failed: {}",
                error.message
            ),
        }
    }

    /// Releases this session's denyWrite placeholders and their deny ACEs
    /// after a workload ended. Between workloads the session runs no process
    /// (the runner reports the end after the tree exited), so they protect
    /// nothing, while a hidden placeholder makes the user's own tools fail to
    /// create the file: Node, Python and cmd open with `CREATE_ALWAYS`, which
    /// Windows refuses for an existing hidden file. Other sessions' references
    /// keep both in place while those sessions run. The next spawn takes them
    /// again before its checks ([`Self::reacquire_idle_sentinels`]).
    fn release_idle_sentinels(&self, session_id: SessionId) -> Result<(), SandboxError> {
        let (journaled, result) = self.with_lease_mut(session_id, |lease| {
            if lease.deny_sentinels.is_empty() {
                return Ok((false, Ok(())));
            }
            let sentinels = lease.deny_sentinels.clone();
            // The session's first denies went through the journal; those a
            // reused session placed went only into `placeholder_grants`.
            let (journaled, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut lease.shared_acl_grants)
                .into_iter()
                .partition(|grant| {
                    is_deny_write_grant_key(&grant.key) && sentinels.contains(&grant.path)
                });
            lease.shared_acl_grants = kept;
            // The deny goes first, then the file it is on. On failure what
            // was not released stays recorded, and the session releases it
            // when it ends; what was released is not recorded again, since a
            // second release would drop another session's reference.
            if let Err(error) = release_shared_writable_root(&journaled) {
                lease.shared_acl_grants.extend(journaled);
                return Ok((false, Err(error)));
            }
            let released_journaled = !journaled.is_empty();
            let unjournaled = std::mem::take(&mut lease.placeholder_grants);
            if let Err(error) = release_shared_writable_root(&unjournaled) {
                lease.placeholder_grants = unjournaled;
                return Ok((released_journaled, Err(error)));
            }
            if let Err(error) = self.deny_sentinels.release(&sentinels) {
                return Ok((released_journaled, Err(error)));
            }
            lease.idle_sentinels = std::mem::take(&mut lease.deny_sentinels);
            Ok((released_journaled, Ok(())))
        })?;
        // Only a release of journaled grants changes what the journal says,
        // and it did change even when a later step failed.
        if journaled {
            self.persist_recovery(session_id)?;
        }
        result
    }

    /// Takes the placeholders released by [`Self::release_idle_sentinels`]
    /// again, and denies every path that had one: a new placeholder, or the
    /// file the user created there meanwhile. Runs before a spawn's checks,
    /// so the deny-write set and the deny ACEs match the session's start.
    fn reacquire_idle_sentinels(&self, session_id: SessionId) -> Result<(), SandboxError> {
        let (policy, idle) = self.with_lease_mut(session_id, |lease| {
            if lease.lifecycle != LeaseLifecycle::Ready || lease.idle_sentinels.is_empty() {
                return Ok((None, Vec::new()));
            }
            Ok((
                lease.deny_write_policy.clone(),
                std::mem::take(&mut lease.idle_sentinels),
            ))
        })?;
        let Some(policy) = policy else {
            return Ok(());
        };
        let held = self
            .deny_sentinels
            .acquire_guarded(&policy, self.account_token.sid())?;
        // Record them at once, so the session releases them on any failure.
        if let Err(error) = self.with_lease_mut(session_id, |lease| {
            lease.deny_sentinels = held.clone();
            Ok(())
        }) {
            let _ = self.deny_sentinels.release(&held);
            return Err(error);
        }
        // A path whose parent disappeared has nothing to deny; the deny-write
        // set then differs from the session's start and the spawn refuses.
        let (placeholders, files): (Vec<_>, Vec<_>) = idle
            .into_iter()
            .filter(|path| std::fs::symlink_metadata(path).is_ok())
            .partition(|path| held.contains(path));
        // The placeholders are the broker's own files: their denies stay out
        // of the journal (see `WindowsLease::placeholder_grants`).
        if !placeholders.is_empty() {
            let grants = acquire_shared_deny(
                &placeholders,
                session_id,
                self.account_token.sid(),
                DenyKind::Write,
            )?;
            let recorded = grants.clone();
            if let Err(error) = self.with_lease_mut(session_id, |lease| {
                lease.placeholder_grants.extend(recorded);
                Ok(())
            }) {
                let _ = release_shared_writable_root(&grants);
                return Err(error);
            }
        }
        // A file the user created at a placeholder's path meanwhile is the
        // user's: its deny is journaled, so recovery can restore its DACL.
        self.acquire_deny_grants(session_id, &files, DenyKind::Write)
    }

    fn acquire_deny_grants(
        &self,
        session_id: SessionId,
        paths: &[String],
        kind: DenyKind,
    ) -> Result<(), SandboxError> {
        if paths.is_empty() {
            // Nothing to deny, so nothing to journal.
            return Ok(());
        }
        let pending = paths
            .iter()
            .map(|path| AclSnapshot::capture(path))
            .collect::<Result<Vec<_>, _>>()?;
        self.journal_pending_acl(session_id, &pending)?;
        let grants = match acquire_shared_deny(paths, session_id, self.account_token.sid(), kind) {
            Ok(grants) => grants,
            Err(error) => {
                let _ = self.with_lease_mut(session_id, |lease| {
                    lease.pending_acl_snapshots.clear();
                    Ok(())
                });
                let _ = self.persist_recovery(session_id);
                return Err(error);
            }
        };
        self.with_lease_mut(session_id, |lease| {
            lease.shared_acl_grants.extend(grants);
            lease.pending_acl_snapshots.clear();
            Ok(())
        })?;
        self.persist_recovery(session_id)
    }

    /// Waits up to `wait` for the session's next runner event. Each check
    /// holds only this session's lock, and only to peek at its pipe.
    pub fn wait_event(
        &self,
        session_id: SessionId,
        wait: Duration,
    ) -> Result<Option<IpcFrame>, SandboxError> {
        let deadline = Instant::now() + wait;
        // A short command's events follow its start and each other within a
        // fraction of a second, and each one used to wait for the next 5 ms
        // peek. Peeking is a few microseconds, so the broker peeks often
        // right after the session was active; a long, quiet command is
        // peeked at the usual pace whichever request waits for it.
        let fast_until = self
            .with_lease_mut(session_id, |lease| Ok(lease.last_activity))?
            .map(|last| last + EVENT_POLL_FAST_FOR);
        loop {
            if let Some(frame) = self.read_event_inner(session_id, true)? {
                return Ok(Some(frame));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let interval = if fast_until.is_some_and(|until| Instant::now() < until) {
                EVENT_POLL_FAST_INTERVAL
            } else {
                EVENT_POLL_INTERVAL
            };
            std::thread::sleep(remaining.min(interval));
        }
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
            // An object that no longer exists (typically the session temp
            // directory, already removed) has nothing to restore.
            for snapshot in lease.pending_acl_snapshots.iter().rev() {
                if active_shared_paths.contains(&snapshot.path) {
                    continue;
                }
                if let Err(error) = snapshot.restore_if_present() {
                    failed.get_or_insert(error);
                }
            }
            // A deny baseline is restored only onto the same object still
            // carrying exactly the DACL the broker left (see acl.rs): a file
            // the user replaced or edited keeps its DACL, so a stale deny
            // never blocks recovery.
            let deny_expected = lease
                .shared_acl_grants
                .iter()
                .filter(|grant| is_deny_grant_key(&grant.key))
                .map(|grant| (grant.path.to_ascii_lowercase(), &grant.expected))
                .collect::<BTreeMap<_, _>>();
            for snapshot in lease.acl_snapshots.iter().rev() {
                if active_shared_paths.contains(&snapshot.path) {
                    continue;
                }
                let result = match deny_expected.get(&snapshot.path.to_ascii_lowercase()) {
                    Some(expected) if expected.verify_current_descriptor().is_err() => Ok(false),
                    _ => snapshot.restore_if_present(),
                };
                if let Err(error) = result {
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
        self.update_journal(path, |registry| registry.upsert(lease))
    }

    /// Applies `change` to the journal and returns once a write containing it
    /// is durable. Sessions journal concurrently, and each write flushes the
    /// whole file twice (data, then the atomic rename), so changes that
    /// arrive while a write is in flight are committed together by the next
    /// write instead of each waiting for its own. The registry is kept in
    /// memory after the first load: the broker is its only writer, and
    /// startup recovery reads the file before any session journals.
    fn update_journal(
        &self,
        path: &Path,
        change: impl FnOnce(&mut RecoveryRegistry) -> Result<(), SandboxError>,
    ) -> Result<(), SandboxError> {
        let poisoned = || backend_error(ErrorStage::Setup, "recovery journal lock poisoned");
        let mut journal = self.recovery_io.lock().map_err(|_| poisoned())?;
        if journal.registry.is_none() {
            journal.registry = Some(RecoveryRegistry::load_trusted(path)?);
        }
        change(journal.registry.as_mut().expect("registry loaded above"))?;
        journal.version += 1;
        let mine = journal.version;
        loop {
            if journal.durable >= mine {
                return Ok(());
            }
            if let Some((through, error)) = &journal.failed {
                if *through >= mine {
                    return Err(error.clone());
                }
            }
            if journal.writing {
                journal = self.journal_written.wait(journal).map_err(|_| poisoned())?;
                continue;
            }
            journal.writing = true;
            let version = journal.version;
            let snapshot = journal.registry.clone().expect("registry loaded above");
            drop(journal);
            let result = snapshot.write_atomic(path);
            journal = self.recovery_io.lock().map_err(|_| poisoned())?;
            journal.writing = false;
            match result {
                Ok(()) => journal.durable = journal.durable.max(version),
                // Callers whose change this write carried get the error. The
                // change stays in memory, so the next write retries it.
                Err(error) => journal.failed = Some((version, error)),
            }
            self.journal_written.notify_all();
        }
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

    fn remove_recovery_record(&self, session_id: SessionId) -> Result<(), SandboxError> {
        let Some(path) = &self.config.recovery_registry else {
            return Ok(());
        };
        self.update_journal(path, |registry| {
            registry.remove(session_id);
            Ok(())
        })
    }

    pub fn send_spawn(&self, request: SpawnRequest) -> Result<(), SandboxError> {
        crate::phase_timing::measure("spawn.total", || self.send_spawn_inner(request))
    }

    fn send_spawn_inner(&self, mut request: SpawnRequest) -> Result<(), SandboxError> {
        let requested = Instant::now();
        crate::phase_timing::measure("spawn.reacquire_sentinels", || {
            self.reacquire_idle_sentinels(request.session_id)
        })?;
        crate::phase_timing::measure("spawn.profile_health", || {
            self.account_token.profile_health()
        })?;
        let session_id = request.session_id;
        let materializer_config = self.config.read_materializer.clone();
        // Serialize dynamic ACL refreshes. Besides preventing concurrent
        // DACL writers, this keeps the write-ahead intent and the subsequent
        // refresh as one coordinator-owned critical section. Only the
        // AppContainer backend refreshes DACLs per spawn; other sessions
        // spawn without waiting on each other.
        let _acl_guard =
            if self.config.read_isolation_backend == ReadIsolationBackendKind::AppContainer {
                Some(
                    self.acl_mutation.lock().map_err(|_| {
                        backend_error(ErrorStage::Acl, "ACL mutation lock poisoned")
                    })?,
                )
            } else {
                None
            };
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
            // The shared account profile is read-only for workloads, so tools
            // that keep state under HOME or AppData get a private one.
            for (name, value) in session_home(temp.path()) {
                request.env.values.insert(name.into(), value);
            }
            for name in SYSTEM_ENVIRONMENT {
                if let Some(value) = std::env::var_os(name).and_then(|value| value.into_string().ok()) {
                    set_variable(&mut request.env.values, name, value);
                }
            }
            set_variable(
                &mut request.env.values,
                "USERNAME",
                self.account_token.account.username.clone(),
            );
            if let Some(plan) = &lease.firewall_plan {
                crate::phase_timing::measure("spawn.firewall_verify", || self.verify_firewall_since(plan, requested))?;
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
                let current = crate::phase_timing::measure("spawn.deny_read", || materialize_deny_read(policy, &materializer_config))?;
                if current.deny_paths != initial.deny_paths {
                    return Err(backend_error(
                        ErrorStage::PolicyResolve,
                        "deny-read materialization changed; recreate the session",
                    ));
                }
            }
            if let Some(initial) = &lease.deny_write_materialization {
                let current = crate::phase_timing::measure("spawn.deny_write", || self.deny_index.materialize(policy, &materializer_config))?;
                if current.deny_paths != initial.deny_paths {
                    return Err(backend_error(
                        ErrorStage::PolicyResolve,
                        "deny-write materialization changed; recreate the session",
                    ));
                }
                lease.deny_write_identities = object_identities(&current.deny_paths);
            }
            lease.last_activity = Some(Instant::now());
            // A session reused for another workload may have sat idle while
            // the user replaced a denied file with a new object.
            crate::phase_timing::measure("spawn.verify_denies", || {
                verify_shared_denies(&lease.shared_acl_grants)
                    .and_then(|()| verify_shared_denies(&lease.placeholder_grants))
            })?;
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
            // What runs in the Job now is the runner's own; the end of this
            // workload is checked against it (`read_one_event`).
            let runner_processes = lease
                .runner
                .as_ref()
                .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner process is missing"))?
                .job_members()?
                .iter()
                .map(JobMember::identity)
                .collect();
            lease.runner_processes = runner_processes;
            // The runner uses the same limit; it reports the end itself when
            // nothing is wrong, and the broker steps in only past the grace.
            let policy_timeout = lease
                .policy
                .as_ref()
                .ok_or_else(|| {
                    backend_error(ErrorStage::ProcessCreate, "session policy is missing")
                })?
                .policy
                .process
                .timeout_ms;
            let timeout = request
                .timeout_ms
                .map_or(policy_timeout, |value| value.min(policy_timeout));
            lease.workload_deadline = Instant::now()
                .checked_add(Duration::from_millis(timeout))
                .and_then(|deadline| deadline.checked_add(WORKLOAD_END_GRACE));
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

    /// The session's next event, with the output frames of one stream that
    /// already wait in the runner pipe joined into it.
    ///
    /// Each event the client reads is one request and reply on the control
    /// pipe, and a command's output comes in frames of at most 16 KB, so
    /// large output used to cost hundreds of round trips: 2.4 MB took twice
    /// as long as outside the sandbox. Joining needs nothing new from the
    /// client, which takes any size of output. Every frame is still read and
    /// handled one by one; the first one that cannot be joined is kept for
    /// the next read.
    fn read_event_inner(
        &self,
        session_id: SessionId,
        poll: bool,
    ) -> Result<Option<IpcFrame>, SandboxError> {
        if let Some(frame) =
            self.with_lease_mut(session_id, |lease| Ok(lease.pending_event.take()))?
        {
            return Ok(Some(frame));
        }
        let Some(mut frame) = self.read_one_event(session_id, poll)? else {
            return Ok(None);
        };
        while output_len(&frame).is_some_and(|len| len < JOINED_OUTPUT_LIMIT) {
            // A failure here belongs to the next read: the frame in hand is
            // good, and the session already failed closed if the pipe broke.
            let Ok(Some(next)) = self.read_one_event(session_id, true) else {
                break;
            };
            if let Err(next) = join_output(&mut frame, next) {
                self.with_lease_mut(session_id, |lease| {
                    lease.pending_event = Some(next);
                    Ok(())
                })?;
                break;
            }
        }
        Ok(Some(frame))
    }

    fn read_one_event(
        &self,
        session_id: SessionId,
        poll: bool,
    ) -> Result<Option<IpcFrame>, SandboxError> {
        let result = self.with_lease_mut(session_id, |lease| {
            // The broker's own deadline goes before anything the runner may
            // still send.
            if let Some(frame) = self.enforce_workload_deadline(session_id, lease)? {
                return Ok(Some((frame, true, true)));
            }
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
            lease.last_activity = Some(Instant::now());
            // The runner reports a workload's end after its whole process tree
            // exited. Matches that appeared during this workload are moved now,
            // before the client sees the end, so the session can run another
            // workload. Matches that appear while the session is idle are the
            // user's: the next spawn finds the changed set and refuses, and a
            // new session denies them instead.
            let ended = matches!(
                frame.message,
                IpcMessage::Exit { .. } | IpcMessage::Error(_)
            );
            if !ended {
                return Ok(Some((frame, false, false)));
            }
            lease.workload_deadline = None;
            // The runner's word that the workload ended is not enough to act
            // on. Releasing the placeholders and running the next command in
            // this session are safe only once nothing of the workload runs,
            // and the runner shares its account, logon and Job with the
            // workload: a runner that was taken over, or a frame it was made
            // to send, could report an end while a process lives on, then
            // create a denied file once its placeholder is gone and run
            // beside the session's next command. The Job is the broker's own
            // record of what still runs, so the end is checked against it.
            let remaining = crate::phase_timing::measure("workload.job_check", || {
                Self::workload_processes_remain(lease, WORKLOAD_END_SETTLE)
            });
            if !matches!(remaining, Ok(false)) {
                eprintln!(
                    "sandbox-broker: session {session_id} reported a workload's end while a process of it still ran; ending the session{}",
                    remaining
                        .err()
                        .map_or_else(String::new, |error| format!(": {}", error.message))
                );
                self.end_workload_in_broker(session_id, lease)?;
                let frame = broker_end(
                    lease,
                    session_id,
                    "sandbox-broker",
                    "a process of the workload outlived its reported end; the session was ended",
                );
                return Ok(Some((frame, true, true)));
            }
            if let (Some(policy), Some(start)) =
                (&lease.deny_write_policy, &lease.deny_write_materialization)
            {
                crate::phase_timing::measure("workload.quarantine", || {
                    self.quarantine_new_deny_write(
                        session_id,
                        policy,
                        start,
                        &lease.deny_write_identities,
                    )
                });
            }
            Ok(Some((frame, true, false)))
        });
        // Also before the client sees the end, so the placeholders are gone
        // when the command's result arrives. A failure keeps them; the
        // session releases them when it ends.
        let result = result.map(|event| {
            event.map(|(frame, ended, session_ended)| {
                if ended {
                    self.after_workload_end(session_id, session_ended);
                }
                frame
            })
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
        let _ = self.with_lease_mut(session_id, end_runner);
    }

    /// Whether a process other than the runner's own
    /// (`WindowsLease::runner_processes`) runs in the session's Job. Processes
    /// that are still exiting get up to `settle` to finish; the Job is listed
    /// again after each one exits, in case it started another.
    fn workload_processes_remain(
        lease: &WindowsLease,
        settle: Duration,
    ) -> Result<bool, SandboxError> {
        let runner = lease
            .runner
            .as_ref()
            .ok_or_else(|| backend_error(ErrorStage::Terminate, "runner process is missing"))?;
        let until = Instant::now() + settle;
        loop {
            let members = runner.job_members()?;
            let Some(member) = members
                .iter()
                .find(|member| !lease.runner_processes.contains(&member.identity()))
            else {
                return Ok(false);
            };
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || !member.wait_exit(left) {
                return Ok(true);
            }
        }
    }

    /// Ends the session's current workload when it ran past its deadline and
    /// returns the end to report, a timeout; `None` while it may still run.
    ///
    /// The runner enforces the same timeout and reports it, so the broker
    /// acts only after [`WORKLOAD_END_GRACE`] more, and then only while a
    /// process of the workload still runs: once they are all gone the end is
    /// on its way, perhaps behind output the client has not read yet, and
    /// gets one more grace before the session is ended regardless.
    fn enforce_workload_deadline(
        &self,
        session_id: SessionId,
        lease: &mut WindowsLease,
    ) -> Result<Option<IpcFrame>, SandboxError> {
        let Some(deadline) = lease.workload_deadline else {
            return Ok(None);
        };
        let now = Instant::now();
        // A session that is not ready is being ended by whoever changed that.
        if now < deadline || lease.lifecycle != LeaseLifecycle::Ready {
            return Ok(None);
        }
        let overdue = deadline
            .checked_add(WORKLOAD_END_GRACE)
            .is_none_or(|last| now >= last);
        if !overdue
            && matches!(
                Self::workload_processes_remain(lease, Duration::ZERO),
                Ok(false)
            )
        {
            return Ok(None);
        }
        eprintln!(
            "sandbox-broker: a workload of session {session_id} ran past its timeout without the runner ending it; ending the session"
        );
        self.end_workload_in_broker(session_id, lease)?;
        // The same API as the runner's own timeout, so a client reports a
        // timeout rather than a failure.
        Ok(Some(broker_end(
            lease,
            session_id,
            crate::host_client::WORKLOAD_TIMEOUT_API,
            "workload exceeded its timeout; the session was ended",
        )))
    }

    /// Ends the session's workload, and with it the session, from the broker:
    /// kills everything in the session's Job, runner included, and waits for
    /// it, so the session is never used again. Then nothing writes any more,
    /// and the denied objects the workload left are moved away, as after an
    /// end the runner reports. If the Job does not empty, the session keeps
    /// its runner and placeholders, and cleanup tries again.
    fn end_workload_in_broker(
        &self,
        session_id: SessionId,
        lease: &mut WindowsLease,
    ) -> Result<(), SandboxError> {
        lease.workload_deadline = None;
        lease.pending_event = None;
        end_runner(lease)?;
        if let (Some(policy), Some(start)) =
            (&lease.deny_write_policy, &lease.deny_write_materialization)
        {
            self.quarantine_new_deny_write(session_id, policy, start, &lease.deny_write_identities);
        }
        Ok(())
    }

    /// What follows a workload's end before the client sees it: releasing
    /// the placeholders, and recording a session the broker ended.
    fn after_workload_end(&self, session_id: SessionId, session_ended: bool) {
        if let Err(error) = crate::phase_timing::measure("workload.release_sentinels", || {
            self.release_idle_sentinels(session_id)
        }) {
            eprintln!(
                "sandbox-broker: releasing placeholders after a workload of session {session_id} failed: {}",
                error.message
            );
        }
        if session_ended {
            let _ = self.persist_recovery(session_id);
        }
    }

    /// The broker's backstop for a workload whose events nobody reads: a
    /// client that stopped polling would otherwise leave it running past its
    /// deadline. Run from the health check, so it never waits for a session
    /// that is busy; that session is checked on the next round, and a read
    /// checks the deadline too. The end is left for the client's next read.
    fn enforce_workload_deadlines(&self) {
        let Ok(leases) = self.leases.lock() else {
            return;
        };
        let cells = leases
            .iter()
            .map(|(id, cell)| (*id, Arc::clone(cell)))
            .collect::<Vec<_>>();
        drop(leases);
        let now = Instant::now();
        for (session_id, cell) in cells {
            let Ok(mut lease) = cell.try_lock() else {
                continue;
            };
            if !lease
                .workload_deadline
                .is_some_and(|deadline| now >= deadline)
            {
                continue;
            }
            let ended = match self.enforce_workload_deadline(session_id, &mut lease) {
                Ok(Some(frame)) => {
                    lease.pending_event = Some(frame);
                    true
                }
                Ok(None) => false,
                Err(error) => {
                    eprintln!(
                        "sandbox-broker: ending session {session_id} past its deadline failed: {}",
                        error.message
                    );
                    drop(lease);
                    let _ = self.persist_recovery(session_id);
                    continue;
                }
            };
            drop(lease);
            if ended {
                self.after_workload_end(session_id, true);
            }
        }
    }
}

/// Kills everything in the session's Job, the runner included, and waits for
/// it. On failure the runner, and with it the Job, stays in the lease.
fn end_runner(lease: &mut WindowsLease) -> Result<(), SandboxError> {
    lease.pipe.take();
    lease.lifecycle = LeaseLifecycle::Terminating;
    if let Some(process) = lease.runner.as_ref() {
        process.terminate_tree_and_wait(10_000)?;
    }
    lease.runner.take();
    lease.lifecycle = LeaseLifecycle::Exited;
    Ok(())
}

/// The end of a workload the broker ended itself, reported in the runner's
/// place. The session has no running workload afterwards.
fn broker_end(
    lease: &mut WindowsLease,
    session_id: SessionId,
    api: &'static str,
    message: &'static str,
) -> IpcFrame {
    let sequence = lease
        .event_validator
        .as_mut()
        .map_or(0, IpcEventValidator::abandon_workload);
    IpcFrame::new(
        sequence,
        session_id,
        IpcMessage::Error(SandboxError::new(ErrorStage::Terminate, api, message)),
    )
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
    if request
        .timeout_ms
        .is_some_and(|value| value == 0 || value > policy.policy.process.timeout_ms)
    {
        return Err(backend_error(
            ErrorStage::ProcessCreate,
            "workload timeout must be positive and may only lower the session timeout",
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
    /// Releases a session's resources; see [`CoordinatorBackend::cleanup`].
    fn cleanup_session(&self, id: SessionId) -> Result<(), SandboxError> {
        let Some(cell) = self
            .leases
            .lock()
            .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?
            .get(&id)
            .cloned()
        else {
            return Ok(());
        };
        // A workload whose end the client never read was cut off here; one
        // that ended normally already had its matches quarantined.
        let workload_active = {
            let mut lease = lock_lease(&cell)?;
            lease.lifecycle = LeaseLifecycle::Terminating;
            lease
                .event_validator
                .as_ref()
                .is_some_and(|validator| validator.ensure_idle().is_err())
        };
        // Make the terminating state durable before touching the runner or
        // any ACL.  A broker crash during cleanup must be recoverable as a
        // termination, rather than looking like a still-ready session.
        let _ = self.persist_recovery(id);
        if let Some(runner) = lock_lease(&cell)?.runner.as_ref() {
            // Keep every grant/deny and the lease alive if quiescence fails.
            crate::phase_timing::measure("cleanup.terminate", || {
                runner.terminate_tree_and_wait(10_000)
            })?;
        }
        // No new request can find the lease now; a request that already
        // holds its lock finishes before cleanup takes it.
        self.leases
            .lock()
            .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?
            .remove(&id);
        let mut owned = lock_lease(&cell)?;
        drop(owned.runner.take());
        drop(owned.pipe.take());
        let mut first_error = None;
        // The process tree is gone, so nothing can still be writing. Without
        // a running workload, anything new appeared while the session was
        // idle and belongs to the user.
        if let (true, Some(policy), Some(start)) = (
            workload_active,
            owned.deny_write_policy.take(),
            owned.deny_write_materialization.as_ref(),
        ) {
            self.quarantine_new_deny_write(id, &policy, start, &owned.deny_write_identities);
        }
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
            // Filters are account-scoped and shared by every session with
            // this plan. A plan that was never counted failed to apply and
            // was already rolled back.
            if owned.firewall_counted {
                self.release_firewall_user(&plan);
                owned.firewall_counted = false;
            }
        }
        let shared_acl_ok =
            match release_shared_writable_root(&owned.placeholder_grants).and_then(|()| {
                owned.placeholder_grants.clear();
                release_shared_writable_root(&owned.shared_acl_grants)
            }) {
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
            // Placeholders go after their deny ACEs are released.
            match self.deny_sentinels.release(&owned.deny_sentinels) {
                Ok(()) => owned.deny_sentinels.clear(),
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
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
                let revoked = crate::phase_timing::measure("desktop.revoke", || {
                    self.capabilities.revoke_desktop(
                        &desktop,
                        self.account_token.sid(),
                        &owned.bindings.session_sid,
                    )
                });
                if let Err(error) = revoked {
                    first_error.get_or_insert(error);
                    owned.desktop = Some(desktop);
                } else {
                    crate::phase_timing::measure("desktop.close", || drop(desktop));
                }
            }
            if first_error.is_none() {
                if let Err(error) = self.capabilities.revoke(&owned.bindings) {
                    first_error.get_or_insert(error);
                }
            }
        }
        if first_error.is_none() {
            let _ = self.remove_recovery_record(id);
        } else {
            // Keep a retryable lease in the broker as well as in the journal.
            // This prevents a failed release from becoming an orphaned
            // shared-ledger entry while the service remains alive.
            owned.lifecycle = LeaseLifecycle::Exited;
            drop(owned);
            self.leases
                .lock()
                .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?
                .insert(id, Arc::clone(&cell));
            let _ = self.persist_recovery(id);
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Runs `operation` under this session's lock only. The lease map is
    /// released first, so other sessions proceed while `operation` blocks.
    fn with_lease_mut<T>(
        &self,
        session_id: SessionId,
        operation: impl FnOnce(&mut WindowsLease) -> Result<T, SandboxError>,
    ) -> Result<T, SandboxError> {
        let cell = self
            .leases
            .lock()
            .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?
            .get(&session_id)
            .cloned()
            .ok_or_else(|| Self::lease_error("session capability lease is missing"))?;
        operation(&mut *lock_lease(&cell)?)
    }
}

/// NT AUTHORITY\RESTRICTED, the SID Windows grants to restricted code.
pub(super) const RESTRICTED_CODE_SID: &str = "S-1-5-12";
pub(super) const EVERYONE_SID: &str = "S-1-1-0";

/// The restricting SIDs of a session's write-restricted token.
///
/// A write passes only if one of these is granted it. The write roots grant
/// their writes to the workspace capability alone
/// (`ensure_persistent_workspace_grant`), so a read-only session is a session
/// whose token does not list that capability: the roots stay readable, because
/// a read is checked against the token's normal SIDs only, and the account is
/// a member of the workspace group. The session's temp folder stays writable
/// through the temp capability.
///
/// Nothing else changes for a read-only session. It keeps the denyWrite
/// entries, placeholders and quarantine of a writable one, which still matter
/// for what the remaining SIDs can write: an object that grants Everyone, or
/// one the account owns, whose DACL the owner may rewrite.
pub fn session_restricting_sids(
    account_sid: &str,
    bindings: &CapabilityBindings,
    read_only: bool,
) -> Vec<String> {
    let mut sids = vec![account_sid.to_owned()];
    if !read_only {
        sids.push(bindings.workspace_sid.clone());
    }
    sids.extend([
        bindings.session_sid.clone(),
        bindings.temp_sid.clone(),
        bindings.network_sid.clone(),
        RESTRICTED_CODE_SID.to_owned(),
        EVERYONE_SID.to_owned(),
    ]);
    sids
}

/// How many output bytes `read_event_inner` joins into one event. A frame
/// carries output as a JSON array of numbers, up to four characters a byte,
/// so this keeps a joined frame well under `MAX_FRAME_LEN`.
const JOINED_OUTPUT_LIMIT: usize = 192 * 1024;

/// The size of `frame`'s output, when it carries output.
fn output_len(frame: &IpcFrame) -> Option<usize> {
    match &frame.message {
        IpcMessage::Stdout(bytes) | IpcMessage::Stderr(bytes) => Some(bytes.len()),
        _ => None,
    }
}

/// Appends `next`'s output to `frame`'s when both carry output of the same
/// stream and the result stays within [`JOINED_OUTPUT_LIMIT`]; otherwise
/// hands `next` back.
fn join_output(frame: &mut IpcFrame, next: IpcFrame) -> Result<(), IpcFrame> {
    if next.session_id != frame.session_id {
        return Err(next);
    }
    match (&mut frame.message, next.message) {
        (IpcMessage::Stdout(bytes), IpcMessage::Stdout(more))
        | (IpcMessage::Stderr(bytes), IpcMessage::Stderr(more))
            if bytes.len() + more.len() <= JOINED_OUTPUT_LIMIT =>
        {
            bytes.extend_from_slice(&more);
            Ok(())
        }
        (_, message) => Err(IpcFrame { message, ..next }),
    }
}

/// How often `wait_event` peeks at a runner pipe while waiting.
const EVENT_POLL_INTERVAL: Duration = Duration::from_millis(5);
/// How often `wait_event` peeks within [`EVENT_POLL_FAST_FOR`] of the
/// session's last activity.
const EVENT_POLL_FAST_INTERVAL: Duration = Duration::from_millis(1);
const EVENT_POLL_FAST_FOR: Duration = Duration::from_millis(250);
/// How long past its timeout a workload may run before the broker ends it,
/// for the runner to end it and report that first.
const WORKLOAD_END_GRACE: Duration = Duration::from_secs(5);
/// How long the processes still in a session's Job when the runner reports
/// an end may take to finish exiting, such as a ConPTY host that was just
/// told to stop.
const WORKLOAD_END_SETTLE: Duration = Duration::from_secs(1);

fn lock_lease(cell: &LeaseCell) -> Result<std::sync::MutexGuard<'_, WindowsLease>, SandboxError> {
    cell.lock()
        .map_err(|_| WindowsCoordinatorBackend::lease_error("session lease is poisoned"))
}

/// Creates `<temp>\home` with its AppData folders and returns the variables
/// that point a workload's home and application data there.
/// Machine-wide variables Windows gives every process. Without them Windows
/// code falls back to unexpanded paths: one workload expanded
/// `%SystemDrive%\ProgramData` relative to its directory and created
/// `%SystemDrive%\ProgramData\Microsoft\Windows\Caches` in the workspace. The
/// broker copies them from its own environment, which the service control
/// manager builds from the machine configuration; clients cannot set them.
const SYSTEM_ENVIRONMENT: [&str; 18] = [
    "SystemDrive",
    "windir",
    "ProgramData",
    "ALLUSERSPROFILE",
    "PUBLIC",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "OS",
    "COMPUTERNAME",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
];

/// Sets `name`, replacing an entry that differs only in case: Windows
/// environment names are case-insensitive and the runner rejects duplicates.
fn set_variable(values: &mut BTreeMap<String, String>, name: &str, value: String) {
    values.retain(|existing, _| !existing.eq_ignore_ascii_case(name));
    values.insert(name.to_owned(), value);
}

/// The folders that hold an exact denyWrite path of `policy` inside one of
/// its write roots: each a write root or a folder below one, existing and no
/// reparse point. Globs have no single folder; the quarantine covers them.
fn deny_write_folders(policy: &PolicySnapshot) -> BTreeSet<String> {
    let roots = &policy.policy.write_roots;
    policy
        .policy
        .deny_write
        .iter()
        .filter(|deny| !deny.contains(['*', '?']))
        .filter_map(|deny| normalize_windows_path(deny).ok())
        .filter_map(|deny| {
            let folder = Path::new(&deny).parent()?.to_str()?.to_owned();
            roots
                .iter()
                .any(|root| is_same_or_child(&folder, root))
                .then_some(folder)
        })
        .filter(|folder| {
            std::fs::symlink_metadata(folder).is_ok_and(|metadata| {
                use std::os::windows::fs::MetadataExt;
                metadata.is_dir()
                    && metadata.file_attributes()
                        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                        == 0
            })
        })
        .collect()
}

/// The `HOME` of a session's workloads.
fn session_home_path(temp: &Path) -> PathBuf {
    temp.join("home")
}

/// `APPDATA` and `LOCALAPPDATA` below a session's `HOME`.
fn session_app_data(home: &Path) -> [PathBuf; 2] {
    let app_data = home.join("AppData");
    [app_data.join("Roaming"), app_data.join("Local")]
}

/// Creates the folders [`session_home`] names. The broker runs as
/// LocalSystem and `create_dir_all` follows junctions, so call it only while
/// no workload of the session has run: the sandbox can write its temp.
pub(super) fn create_session_home(temp: &Path) -> Result<(), SandboxError> {
    for folder in session_app_data(&session_home_path(temp)) {
        std::fs::create_dir_all(&folder).map_err(|error| {
            backend_error(
                ErrorStage::SessionCreate,
                format!("cannot create the session home: {error}"),
            )
        })?;
    }
    Ok(())
}

/// The profile variables of a session's workloads. A spawn only names the
/// folders [`create_session_home`] made at session setup; a workload that
/// removed them sees them missing.
pub(super) fn session_home(temp: &Path) -> [(&'static str, String); 4] {
    let home = session_home_path(temp);
    let [roaming, local] = session_app_data(&home);
    let text = |path: &Path| path.to_string_lossy().into_owned();
    [
        ("HOME", text(&home)),
        ("USERPROFILE", text(&home)),
        ("APPDATA", text(&roaming)),
        ("LOCALAPPDATA", text(&local)),
    ]
}

fn backend_error(stage: ErrorStage, message: impl Into<String>) -> SandboxError {
    SandboxError::new(stage, "WindowsCoordinatorBackend", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_of_one_stream_is_joined_and_anything_else_is_handed_back() {
        let session = SessionId::new_v4();
        let frame = |sequence, message| IpcFrame {
            version: 1,
            sequence,
            session_id: session,
            message,
        };
        let mut first = frame(1, IpcMessage::Stdout(b"one ".to_vec()));
        assert!(join_output(&mut first, frame(2, IpcMessage::Stdout(b"two".to_vec()))).is_ok());
        assert_eq!(first.message, IpcMessage::Stdout(b"one two".to_vec()));
        assert_eq!(first.sequence, 1);
        assert_eq!(output_len(&first), Some(7));

        // Another stream, the end, or too much output stay separate events.
        let other = join_output(&mut first, frame(3, IpcMessage::Stderr(b"err".to_vec())));
        assert_eq!(
            other.unwrap_err().message,
            IpcMessage::Stderr(b"err".to_vec())
        );
        let end = join_output(&mut first, frame(4, IpcMessage::Exit { code: Some(0) }));
        assert_eq!(end.unwrap_err().sequence, 4);
        let large = vec![b'x'; JOINED_OUTPUT_LIMIT];
        assert!(join_output(&mut first, frame(5, IpcMessage::Stdout(large))).is_err());
        assert_eq!(first.message, IpcMessage::Stdout(b"one two".to_vec()));
        assert_eq!(output_len(&frame(6, IpcMessage::Exit { code: None })), None);
    }

    #[test]
    fn system_variables_replace_entries_that_differ_only_in_case() {
        let mut values = BTreeMap::from([("PROGRAMDATA".to_owned(), "client".to_owned())]);
        set_variable(&mut values, "ProgramData", "broker".into());
        assert_eq!(values.len(), 1);
        assert_eq!(values["ProgramData"], "broker");
    }

    #[test]
    fn a_read_only_token_lacks_only_the_workspace_capability() {
        let bindings = CapabilityBindings::new(
            "S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1002",
            "S-1-5-21-1-2-3-1003",
            "S-1-5-21-1-2-3-1004",
        )
        .unwrap();
        let account = "S-1-5-21-9-9-9-1000";
        let writable = session_restricting_sids(account, &bindings, false);
        let read_only = session_restricting_sids(account, &bindings, true);
        assert!(writable.contains(&bindings.workspace_sid));
        assert!(!read_only.contains(&bindings.workspace_sid));
        // Everything else is what a writable session has: its temp folder,
        // its own objects, and what programs need to start at all.
        let rest = writable
            .iter()
            .filter(|sid| **sid != bindings.workspace_sid)
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(read_only, rest);
        assert!(read_only.contains(&bindings.temp_sid));
    }

    #[test]
    fn session_home_is_created_inside_the_session_temp() {
        let temp = std::env::temp_dir().join(format!("session-home-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp).unwrap();
        create_session_home(&temp).unwrap();
        let variables = session_home(&temp);
        let home = temp.join("home");
        for (name, value) in &variables {
            assert!(Path::new(value).is_dir(), "{name} points at a directory");
            assert!(
                Path::new(value).starts_with(&home),
                "{name} stays in the session temp"
            );
        }
        let names = variables.iter().map(|(name, _)| *name).collect::<Vec<_>>();
        assert_eq!(names, ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"]);
        // A spawn only names the folders: after a workload removed them, the
        // next spawn still gets the same values and creates nothing.
        std::fs::remove_dir_all(&home).unwrap();
        assert_eq!(session_home(&temp), variables);
        assert!(!home.exists());
        std::fs::remove_dir_all(temp).unwrap();
    }

    /// A workload of a reused session can replace its home, or a folder in
    /// it, with a junction. The broker runs as LocalSystem, so a spawn that
    /// created the folders would create them wherever the junction points.
    #[test]
    fn a_spawn_creates_nothing_through_a_junction_in_the_session_home() {
        let root = std::env::temp_dir().join(format!("session-home-{}", uuid::Uuid::new_v4()));
        let temp = root.join("temp");
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        for planted in [temp.join("home"), temp.join("home").join("AppData")] {
            std::fs::create_dir_all(&temp).unwrap();
            create_session_home(&temp).unwrap();
            let variables = session_home(&temp);
            std::fs::remove_dir_all(&planted).unwrap();
            let status = std::process::Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&planted)
                .arg(&outside)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J {}", planted.display());
            assert_eq!(session_home(&temp), variables);
            assert_eq!(
                std::fs::read_dir(&outside).unwrap().count(),
                0,
                "nothing is created through {}",
                planted.display()
            );
            // Removes the junction, not the folder it points at.
            std::fs::remove_dir_all(&temp).unwrap();
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
