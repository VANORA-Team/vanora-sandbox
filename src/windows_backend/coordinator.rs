use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::api::SessionId;
use crate::api::SpawnRequest;
use crate::capability::{CapabilityBindings, CapabilitySet, SessionTemp};
use crate::coordinator::{CoordinatorBackend, ResourceLease};
use crate::error::{ErrorStage, SandboxError};
use crate::firewall::{FirewallBackend, FirewallPlan};
use crate::ipc::{IpcFrame, IpcMessage};
use crate::policy::{PolicySnapshot, is_same_or_child, normalize_windows_path};
use crate::provisioning::ProvisioningState;
use crate::read_isolation::ReadMaterializerConfig;

use super::JobLimits;
use super::account::AccountToken;
use super::acl::{AclSnapshot, apply_writable_root, writable_root_acl_paths};
use super::desktop::PrivateDesktop;
use super::firewall::NetFwBackend;
use super::pipe::{NamedPipeServer, NamedPipeSpec};
use super::process::{ProcessSpec, SpawnedProcess};
use super::token::{RestrictedToken, RestrictedTokenSpec};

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
}

#[derive(Debug, Clone)]
pub struct WindowsCoordinatorConfig {
    pub desktop_prefix: String,
    pub read_materializer: ReadMaterializerConfig,
}

impl Default for WindowsCoordinatorConfig {
    fn default() -> Self {
        Self {
            desktop_prefix: "AgentSandbox".into(),
            read_materializer: ReadMaterializerConfig::default(),
        }
    }
}

struct WindowsLease {
    bindings: CapabilityBindings,
    temp: Option<SessionTemp>,
    acl_snapshots: Vec<AclSnapshot>,
    firewall_plan: Option<FirewallPlan>,
    token: Option<RestrictedToken>,
    desktop: Option<PrivateDesktop>,
    pipe: Option<NamedPipeServer>,
    runner: Option<SpawnedProcess>,
    policy: Option<PolicySnapshot>,
    next_sequence: AtomicU64,
    last_inbound_sequence: u64,
}

pub struct WindowsCoordinatorBackend {
    account_token: AccountToken,
    firewall: NetFwBackend,
    capabilities: Arc<dyn CapabilityProvisioner>,
    config: WindowsCoordinatorConfig,
    setup: Mutex<Option<ProvisioningState>>,
    leases: Mutex<BTreeMap<SessionId, WindowsLease>>,
}

impl WindowsCoordinatorBackend {
    pub fn new(
        account_token: AccountToken,
        firewall: NetFwBackend,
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
}

impl CoordinatorBackend for WindowsCoordinatorBackend {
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
                    firewall_plan: None,
                    token: None,
                    desktop: None,
                    pipe: None,
                    runner: None,
                    policy: None,
                    next_sequence: AtomicU64::new(1),
                    last_inbound_sequence: 0,
                },
            );
        Ok(bindings)
    }

    fn create_temp(
        &self,
        session_id: SessionId,
        root: Option<&Path>,
        _capabilities: &CapabilitySet,
        _bindings: &CapabilityBindings,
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
        if let Err(error) = apply_writable_root(&path, &_bindings.temp_sid) {
            for snapshot in snapshots.iter().rev() {
                let _ = snapshot.restore();
            }
            let _ = temp.cleanup();
            return Err(error);
        }
        self.with_lease_mut(session_id, |lease| {
            lease.temp = Some(temp);
            lease.acl_snapshots.extend(snapshots);
            Ok(())
        })?;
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
            if let Err(error) = apply_writable_root(root, &bindings.workspace_sid) {
                for snapshot in snapshots.iter().rev() {
                    let _ = snapshot.restore();
                }
                return Err(error);
            }
            self.with_lease_mut(session_id, |lease| {
                lease.acl_snapshots.extend(snapshots);
                Ok(())
            })?;
        }
        let (_, read_snapshots) = super::acl::materialize_and_apply_deny_read(
            policy,
            &self.config.read_materializer,
            self.account_token.sid(),
        )?;
        self.with_lease_mut(session_id, |lease| {
            lease.acl_snapshots.extend(read_snapshots);
            Ok(())
        })?;
        Ok(())
    }

    fn apply_firewall(
        &self,
        session_id: SessionId,
        plan: &FirewallPlan,
    ) -> Result<(), SandboxError> {
        self.firewall.apply(plan)?;
        if let Err(error) = self.firewall.verify(plan) {
            let _ = self.firewall.remove(plan);
            return Err(error);
        }
        if plan.account_sid != self.account_token.sid() {
            let _ = self.firewall.remove(plan);
            return Err(backend_error(
                ErrorStage::Firewall,
                "firewall plan account SID does not match account token",
            ));
        }
        self.with_lease_mut(session_id, |lease| {
            lease.firewall_plan = Some(plan.clone());
            Ok(())
        })
    }

    fn create_runtime(
        &self,
        session_id: SessionId,
        policy: &PolicySnapshot,
        _capabilities: &CapabilitySet,
        bindings: &CapabilityBindings,
    ) -> Result<(), SandboxError> {
        let spec = RestrictedTokenSpec {
            restricting_sids: vec![
                self.account_token.sid().to_owned(),
                bindings.workspace_sid.clone(),
                bindings.session_sid.clone(),
                bindings.temp_sid.clone(),
                bindings.network_sid.clone(),
            ],
        };
        let token = RestrictedToken::from_account_token(&self.account_token, &spec)?;
        let desktop_name = format!("{}-{}", self.config.desktop_prefix, session_id);
        let desktop = PrivateDesktop::create(&desktop_name)?;
        self.capabilities.grant_desktop(
            &desktop,
            self.account_token.sid(),
            &bindings.session_sid,
        )?;
        self.with_lease_mut(session_id, |lease| {
            lease.token = Some(token);
            lease.desktop = Some(desktop);
            lease.policy = Some(policy.clone());
            Ok(())
        })?;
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
        let pipe = match NamedPipeServer::create(&NamedPipeSpec {
            allowed_sids: vec![
                self.account_token.sid().to_owned(),
                bindings.session_sid.clone(),
            ],
        }) {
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
            job_limits: JobLimits {
                max_processes: Some(policy.policy.process.max_processes),
                ..JobLimits::default()
            },
        };
        let runner = match SpawnedProcess::spawn(&token, &process_spec) {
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
        let connection = match pipe.accept(Some(runner.process_id())) {
            Ok(connection) => connection,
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
            process_id: connection.client_pid,
            policy_hash: policy_hash.to_owned(),
            image_hash: setup.runner.sha256,
        };
        if let Err(error) = pipe.runner_handshake(&expected) {
            let _ = self.capabilities.revoke_desktop(
                &desktop,
                self.account_token.sid(),
                &bindings.session_sid,
            );
            return Err(error);
        }
        self.with_lease_mut(session_id, |lease| {
            lease.token = Some(token);
            lease.desktop = Some(desktop);
            lease.pipe = Some(pipe);
            lease.runner = Some(runner);
            Ok(())
        })
    }

    fn cleanup(&self, lease: &ResourceLease) -> Result<(), SandboxError> {
        let mut state = self
            .leases
            .lock()
            .map_err(|_| Self::lease_error("coordinator lease store poisoned"))?;
        let Some(mut owned) = state.remove(&lease.session_id.unwrap_or(SessionId::nil())) else {
            return Ok(());
        };
        drop(owned.runner.take());
        drop(owned.pipe.take());
        let mut first_error = None;
        if let Some(plan) = owned.firewall_plan.take() {
            if let Err(error) = self.firewall.remove(&plan) {
                first_error.get_or_insert(error);
            }
        }
        for snapshot in owned.acl_snapshots.iter().rev() {
            if let Err(error) = snapshot.restore() {
                first_error.get_or_insert(error);
            }
        }
        if let Some(temp) = owned.temp.take() {
            if let Err(error) = temp.cleanup() {
                first_error.get_or_insert(error);
            }
        }
        if let Some(desktop) = owned.desktop.take() {
            if let Err(error) = self.capabilities.revoke_desktop(
                &desktop,
                self.account_token.sid(),
                &owned.bindings.session_sid,
            ) {
                first_error.get_or_insert(error);
            }
        }
        if let Err(error) = self.capabilities.revoke(&owned.bindings) {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl WindowsCoordinatorBackend {
    pub fn send_spawn(&self, request: SpawnRequest) -> Result<(), SandboxError> {
        self.with_lease_mut(request.session_id, |lease| {
            let policy = lease.policy.as_ref().ok_or_else(|| {
                backend_error(ErrorStage::ProcessCreate, "session policy is missing")
            })?;
            validate_spawn_request(policy, &request)?;
            let pipe = lease
                .pipe
                .as_ref()
                .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner pipe is missing"))?;
            let sequence = lease.next_sequence.fetch_add(1, Ordering::Relaxed);
            pipe.write_frame(&IpcFrame::new(
                sequence,
                request.session_id,
                IpcMessage::SpawnRequest(request),
            ))
        })
    }

    pub fn read_event(&self, session_id: SessionId) -> Result<IpcFrame, SandboxError> {
        self.with_lease_mut(session_id, |lease| {
            let frame = lease
                .pipe
                .as_ref()
                .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner pipe is missing"))?
                .read_frame()?;
            validate_inbound_event(&frame, session_id, lease.last_inbound_sequence)?;
            lease.last_inbound_sequence = frame.sequence;
            Ok(frame)
        })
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

    fn send_control(&self, session_id: SessionId, message: IpcMessage) -> Result<(), SandboxError> {
        self.with_lease_mut(session_id, |lease| {
            let pipe = lease
                .pipe
                .as_ref()
                .ok_or_else(|| backend_error(ErrorStage::Ipc, "runner pipe is missing"))?;
            let sequence = lease.next_sequence.fetch_add(1, Ordering::Relaxed);
            pipe.write_frame(&IpcFrame::new(sequence, session_id, message))
        })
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

fn validate_inbound_event(
    frame: &IpcFrame,
    session_id: SessionId,
    previous_sequence: u64,
) -> Result<(), SandboxError> {
    if frame.session_id != session_id {
        return Err(backend_error(
            ErrorStage::Ipc,
            "runner event session id mismatch",
        ));
    }
    if frame.sequence <= previous_sequence {
        return Err(backend_error(
            ErrorStage::Ipc,
            "runner event sequence is duplicated or out of order",
        ));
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
