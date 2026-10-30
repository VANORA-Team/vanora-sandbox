use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use uuid::Uuid;

use crate::capability::CapabilityBindings;
use crate::error::{ErrorStage, SandboxError};
use crate::firewall::FirewallPlan;
use crate::windows_backend::AclSnapshot;

pub const RECOVERY_REGISTRY_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedAclRecord {
    pub path: String,
    pub key: String,
    pub expected: AclSnapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseLifecycle {
    Provisioning,
    Ready,
    Terminating,
    Exited,
}

fn default_lifecycle() -> LeaseLifecycle {
    LeaseLifecycle::Ready
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryLease {
    pub session_id: Uuid,
    pub policy_hash: String,
    pub bindings: CapabilityBindings,
    pub temp_path: Option<String>,
    pub acl_snapshots: Vec<AclSnapshot>,
    /// Write-ahead ACL snapshots captured immediately before a dynamic
    /// mutation. They remain recoverable if the broker dies before the
    /// mutation can be folded into `acl_snapshots`.
    #[serde(default)]
    pub pending_acl_snapshots: Vec<AclSnapshot>,
    /// Paths whose ACL snapshots represent shared grants. Startup recovery
    /// must not restore these baselines while an active lease still references
    /// the same path.
    #[serde(default)]
    pub shared_acl_paths: Vec<String>,
    #[serde(default)]
    pub shared_acl_grants: Vec<SharedAclRecord>,
    pub firewall_plan: Option<FirewallPlan>,
    pub desktop_name: Option<String>,
    #[serde(default)]
    pub desktop_descriptor: Option<Vec<u8>>,
    #[serde(default)]
    pub window_station_name: Option<String>,
    #[serde(default)]
    pub window_station_descriptor: Option<Vec<u8>>,
    #[serde(default)]
    pub app_container_name: Option<String>,
    #[serde(default)]
    pub pending_app_container_name: Option<String>,
    #[serde(default)]
    pub app_container_sid: Option<String>,
    #[serde(default)]
    pub loopback_exemption_owned: bool,
    #[serde(default)]
    pub runner_pid: Option<u32>,
    #[serde(default)]
    pub runner_creation_time_100ns: Option<u64>,
    #[serde(default)]
    pub pipe_name: Option<String>,
    pub created_unix_ms: u128,
    #[serde(default = "default_lifecycle")]
    pub lifecycle: LeaseLifecycle,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryRegistry {
    pub schema_version: u32,
    pub leases: Vec<RecoveryLease>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryAuditSummary {
    pub schema_version: u32,
    pub lease_count: usize,
    pub pending_acl_count: usize,
    pub pending_profile_count: usize,
    pub shared_grant_count: usize,
    pub runner_count: usize,
    pub legacy_acl_snapshot_count: usize,
    pub leases: Vec<RecoveryAuditLease>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryAuditLease {
    pub session_id: Uuid,
    pub policy_hash: String,
    pub lifecycle: LeaseLifecycle,
    pub has_runner_identity: bool,
    pub pending_acl: bool,
    pub pending_profile: bool,
    pub shared_grant_count: usize,
}

impl RecoveryRegistry {
    pub fn empty() -> Self {
        Self {
            schema_version: RECOVERY_REGISTRY_SCHEMA,
            leases: Vec::new(),
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::empty());
        }
        let bytes = fs::read(path).map_err(|error| recovery_io("read recovery registry", error))?;
        let registry: Self = serde_json::from_slice(&bytes)
            .map_err(|error| recovery_error(format!("invalid recovery registry: {error}")))?;
        registry.validate()?;
        Ok(registry)
    }

    /// Load a registry through the Windows authority-file gate. The ordinary
    /// `load` method remains available for platform-neutral migration/tests;
    /// service startup and administrative audit must use this variant.
    pub fn load_trusted(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        if !path.as_ref().exists() {
            return Ok(Self::empty());
        }
        #[cfg(windows)]
        let bytes = crate::windows_backend::read_trusted_file(path.as_ref(), 16 * 1024 * 1024)?;
        #[cfg(not(windows))]
        let bytes = fs::read(path.as_ref())
            .map_err(|error| recovery_io("read recovery registry", error))?;
        let registry: Self = serde_json::from_slice(&bytes)
            .map_err(|error| recovery_error(format!("invalid recovery registry: {error}")))?;
        registry.validate()?;
        Ok(registry)
    }

    pub fn upsert(&mut self, lease: RecoveryLease) -> Result<(), SandboxError> {
        self.validate()?;
        validate_lease_identity(&lease)?;
        if lease.policy_hash.is_empty()
            || lease.acl_snapshots.is_empty()
                && lease.pending_acl_snapshots.is_empty()
                && lease.firewall_plan.is_none()
                && lease.temp_path.is_none()
        {
            return Err(recovery_error("recovery lease lacks policy/resource state"));
        }
        self.leases
            .retain(|item| item.session_id != lease.session_id);
        self.leases.push(lease);
        self.leases.sort_by_key(|item| item.session_id);
        Ok(())
    }

    pub fn remove(&mut self, session_id: Uuid) -> bool {
        let before = self.leases.len();
        self.leases.retain(|item| item.session_id != session_id);
        before != self.leases.len()
    }

    pub fn stale(&self, active_sessions: &BTreeSet<Uuid>) -> Vec<RecoveryLease> {
        self.leases
            .iter()
            .filter(|lease| !active_sessions.contains(&lease.session_id))
            .cloned()
            .collect()
    }

    pub fn has_legacy_acl_snapshots(&self) -> bool {
        self.leases.iter().any(|lease| {
            lease
                .acl_snapshots
                .iter()
                .chain(lease.pending_acl_snapshots.iter())
                .any(|snapshot| !snapshot.has_object_identity())
                || lease
                    .shared_acl_grants
                    .iter()
                    .any(|grant| !grant.expected.has_object_identity())
        })
    }

    pub fn audit_summary(&self) -> RecoveryAuditSummary {
        let leases = self
            .leases
            .iter()
            .map(|lease| RecoveryAuditLease {
                session_id: lease.session_id,
                policy_hash: lease.policy_hash.clone(),
                lifecycle: lease.lifecycle,
                has_runner_identity: lease.runner_pid.is_some(),
                pending_acl: !lease.pending_acl_snapshots.is_empty(),
                pending_profile: lease.pending_app_container_name.is_some(),
                shared_grant_count: lease.shared_acl_grants.len(),
            })
            .collect::<Vec<_>>();
        RecoveryAuditSummary {
            schema_version: self.schema_version,
            lease_count: self.leases.len(),
            pending_acl_count: self
                .leases
                .iter()
                .filter(|lease| !lease.pending_acl_snapshots.is_empty())
                .count(),
            pending_profile_count: self
                .leases
                .iter()
                .filter(|lease| lease.pending_app_container_name.is_some())
                .count(),
            shared_grant_count: self
                .leases
                .iter()
                .map(|lease| lease.shared_acl_grants.len())
                .sum(),
            runner_count: self
                .leases
                .iter()
                .filter(|lease| lease.runner_pid.is_some())
                .count(),
            legacy_acl_snapshot_count: self
                .leases
                .iter()
                .flat_map(|lease| {
                    lease
                        .acl_snapshots
                        .iter()
                        .chain(lease.pending_acl_snapshots.iter())
                })
                .filter(|snapshot| !snapshot.has_object_identity())
                .count(),
            leases,
        }
    }

    pub fn write_atomic(&self, path: impl AsRef<Path>) -> Result<(), SandboxError> {
        self.validate()?;
        let path = path.as_ref();
        let parent = path
            .parent()
            .ok_or_else(|| recovery_error("recovery registry has no parent"))?;
        fs::create_dir_all(parent)
            .map_err(|error| recovery_io("create recovery registry directory", error))?;
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| recovery_error("recovery registry filename is invalid"))?;
        let temp = parent.join(format!(".{name}.{}.tmp", Uuid::new_v4()));
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| recovery_error(format!("serialize recovery registry: {error}")))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| recovery_io("create recovery registry temp", error))?;
        if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(&temp);
            return Err(recovery_io("flush recovery registry temp", error));
        }
        if let Err(error) = atomic_replace(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(recovery_io("replace recovery registry", error));
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), SandboxError> {
        if self.schema_version != RECOVERY_REGISTRY_SCHEMA {
            return Err(recovery_error("unsupported recovery registry schema"));
        }
        let mut sessions = BTreeSet::new();
        for lease in &self.leases {
            validate_lease_identity(lease)?;
            if lease.policy_hash.is_empty() || !sessions.insert(lease.session_id) {
                return Err(recovery_error("recovery registry contains invalid lease"));
            }
        }
        Ok(())
    }
}

/// Persist successful cleanup while retaining failed leases. A failed batch
/// must never become a successful startup merely because retry state was saved.
pub(crate) struct RecoveryProgress {
    registry: RecoveryRegistry,
    recovered: Vec<Uuid>,
    failure: Option<SandboxError>,
}
impl RecoveryProgress {
    pub(crate) fn new(registry: RecoveryRegistry) -> Self {
        Self {
            registry,
            recovered: Vec::new(),
            failure: None,
        }
    }
    pub(crate) fn record(&mut self, lease: &RecoveryLease, error: Option<SandboxError>) {
        if let Some(error) = error {
            self.failure.get_or_insert(
                error
                    .with_session(lease.session_id)
                    .with_policy_hash(&lease.policy_hash),
            );
        } else {
            self.registry.remove(lease.session_id);
            self.recovered.push(lease.session_id);
        }
    }
    pub(crate) fn finish(self, path: &Path) -> Result<Vec<Uuid>, SandboxError> {
        self.registry.write_atomic(path)?;
        if let Some(error) = self.failure {
            return Err(error);
        }
        Ok(self.recovered)
    }
}

fn validate_lease_identity(lease: &RecoveryLease) -> Result<(), SandboxError> {
    for name in [
        lease.app_container_name.as_deref(),
        lease.pending_app_container_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !name.starts_with("AgentSandbox-AC-")
            || name.len() != 48
            || !name[16..].bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(recovery_error("invalid AppContainer profile binding"));
        }
    }
    if lease
        .shared_acl_paths
        .iter()
        .any(|path| path.is_empty() || path.contains('\0') || !Path::new(path).is_absolute())
    {
        return Err(recovery_error("invalid shared ACL path binding"));
    }
    if lease.shared_acl_grants.iter().any(|grant| {
        grant.path.is_empty()
            || grant.path.contains('\0')
            || !Path::new(&grant.path).is_absolute()
            || grant.key.is_empty()
            || grant.key.contains('\0')
            || grant.expected.path != grant.path
            || !grant.expected.has_object_identity()
    }) {
        return Err(recovery_error("invalid shared ACL grant binding"));
    }
    if lease.loopback_exemption_owned
        && !lease
            .app_container_sid
            .as_ref()
            .is_some_and(|sid| sid.starts_with("S-1-15-2-"))
    {
        return Err(recovery_error("loopback intent lacks package identity"));
    }
    if let Some(station) = &lease.window_station_name {
        if !station
            .strip_prefix("AgentSandbox-Ws-")
            .is_some_and(|suffix| Uuid::parse_str(suffix).is_ok())
            || !lease
                .desktop_name
                .as_ref()
                .is_some_and(|name| name.starts_with(&format!("{station}\\")))
        {
            return Err(recovery_error("invalid owned window station binding"));
        }
    } else if lease.window_station_descriptor.is_some() {
        return Err(recovery_error("station descriptor has no owner name"));
    }
    if lease.runner_pid == Some(0)
        || lease.runner_creation_time_100ns == Some(0)
        || (lease.runner_creation_time_100ns.is_some() && lease.runner_pid.is_none())
    {
        return Err(recovery_error("invalid recovery runner identity binding"));
    }
    Ok(())
}

fn atomic_replace(source: &Path, destination: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let source = source
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let destination = destination
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let ok = unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(source, destination)
    }
}

fn recovery_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "RecoveryRegistry", message)
}

fn recovery_io(api: &'static str, error: io::Error) -> SandboxError {
    recovery_error(format!("{api}: {error}"))
        .with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilityBindings;
    use crate::firewall::{FirewallAction, FirewallDirection, FirewallRuleSpec};
    use crate::policy::NetworkMode;

    fn lease(id: Uuid) -> RecoveryLease {
        RecoveryLease {
            session_id: id,
            policy_hash: "policy".into(),
            bindings: CapabilityBindings::new(
                "S-1-5-21-1",
                "S-1-5-21-2",
                "S-1-5-21-3",
                "S-1-5-21-4",
            )
            .expect("bindings"),
            temp_path: Some(r"C:\Temp\session".into()),
            acl_snapshots: vec![],
            pending_acl_snapshots: vec![],
            shared_acl_paths: vec![],
            shared_acl_grants: vec![],
            firewall_plan: Some(crate::firewall::FirewallPlan {
                schema_version: 1,
                loopback_ports: vec![],
                rule_prefix: "AgentSandbox-test".into(),
                account_sid: "S-1-5-21-1".into(),
                mode: NetworkMode::Offline,
                allow_local_binding: false,
                rules: vec![FirewallRuleSpec {
                    name: "AgentSandbox-test-0".into(),
                    direction: FirewallDirection::Outbound,
                    action: FirewallAction::Block,
                    account_sid: "S-1-5-21-1".into(),
                    local_addresses: "*".into(),
                    remote_addresses: "*".into(),
                    local_ports: vec![],
                    remote_ports: vec![],
                    protocol: "ANY".into(),
                }],
            }),
            desktop_name: Some("winsta0\\AgentSandbox-test".into()),
            desktop_descriptor: None,
            window_station_name: None,
            window_station_descriptor: None,
            app_container_name: None,
            pending_app_container_name: None,
            app_container_sid: None,
            loopback_exemption_owned: false,
            runner_pid: None,
            runner_creation_time_100ns: None,
            pipe_name: None,
            created_unix_ms: 0,
            lifecycle: LeaseLifecycle::Ready,
        }
    }

    #[test]
    fn partial_cleanup_persists_retry_state_and_fails_the_readiness_gate() {
        let dir = std::env::temp_dir().join(format!("recovery-batch-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("recovery.json");
        let successful = lease(Uuid::new_v4());
        let failed = lease(Uuid::new_v4());
        let mut registry = RecoveryRegistry::empty();
        registry.upsert(successful.clone()).unwrap();
        registry.upsert(failed.clone()).unwrap();
        let mut progress = RecoveryProgress::new(registry);
        progress.record(&successful, None);
        progress.record(
            &failed,
            Some(
                SandboxError::new(ErrorStage::Acl, "SetFileSecurityW", "injected failure")
                    .with_win32_error(5),
            ),
        );
        let error = progress.finish(&path).unwrap_err();
        assert_eq!(error.session_id, Some(failed.session_id));
        assert_eq!(error.win32_error, Some(5));
        let saved = RecoveryRegistry::load(&path).unwrap();
        assert_eq!(saved.leases.len(), 1);
        assert_eq!(saved.leases[0].session_id, failed.session_id);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn accepts_legacy_identity_but_rejects_invalid_new_bindings() {
        let mut old = lease(Uuid::new_v4());
        old.runner_pid = Some(1234);
        let mut encoded = serde_json::to_value(&old).unwrap();
        encoded
            .as_object_mut()
            .unwrap()
            .remove("runner_creation_time_100ns");
        let decoded: RecoveryLease = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.runner_creation_time_100ns, None);
        RecoveryRegistry::empty().upsert(decoded).unwrap();
        old.runner_creation_time_100ns = Some(0);
        assert!(RecoveryRegistry::empty().upsert(old.clone()).is_err());
        old.runner_creation_time_100ns = Some(123);
        old.runner_pid = None;
        assert!(RecoveryRegistry::empty().upsert(old).is_err());
    }

    #[test]
    fn pending_acl_intent_round_trips_and_counts_as_recovery_state() {
        let id = Uuid::new_v4();
        let mut lease = lease(id);
        lease.firewall_plan = None;
        lease.acl_snapshots.clear();
        lease.pending_acl_snapshots = vec![
            serde_json::from_value(serde_json::json!({
                "path": r"C:\Temp\new-secret.txt",
                "descriptor": [1, 2, 3]
            }))
            .expect("acl intent"),
        ];
        let mut registry = RecoveryRegistry::empty();
        registry
            .upsert(lease)
            .expect("pending intent is durable state");
        assert!(registry.has_legacy_acl_snapshots());
        assert_eq!(registry.leases[0].pending_acl_snapshots.len(), 1);
        let bytes = serde_json::to_vec(&registry).expect("serialize");
        let restored: RecoveryRegistry = serde_json::from_slice(&bytes).expect("deserialize");
        assert_eq!(
            restored.leases[0].pending_acl_snapshots[0].path,
            r"C:\Temp\new-secret.txt"
        );
    }

    #[test]
    fn pending_appcontainer_profile_binding_is_owned_and_validated() {
        let mut lease = lease(Uuid::new_v4());
        lease.pending_app_container_name =
            Some(format!("AgentSandbox-AC-{}", lease.session_id.simple()));
        RecoveryRegistry::empty()
            .upsert(lease.clone())
            .expect("owned pending profile");
        lease.pending_app_container_name = Some("foreign-profile".into());
        assert!(RecoveryRegistry::empty().upsert(lease).is_err());
    }

    #[test]
    fn shared_acl_paths_round_trip_and_validate_absolute_paths() {
        let mut valid_lease = lease(Uuid::new_v4());
        valid_lease.shared_acl_paths = vec![r"C:\Sandbox\workspace".into()];
        valid_lease.shared_acl_grants = vec![SharedAclRecord {
            path: r"C:\Sandbox\workspace".into(),
            key: "owner:S-1-5-21-1:00000001".into(),
            expected: serde_json::from_value(serde_json::json!({
                "path": r"C:\Sandbox\workspace",
                "descriptor": [1, 2, 3],
                "identity": {"volume_serial_number": 1, "file_index": 2}
            }))
            .expect("expected baseline"),
        }];
        let mut registry = RecoveryRegistry::empty();
        registry
            .upsert(valid_lease)
            .expect("absolute shared ACL path");
        assert_eq!(registry.leases[0].shared_acl_paths.len(), 1);
        assert_eq!(registry.leases[0].shared_acl_grants.len(), 1);
        let mut invalid = lease(Uuid::new_v4());
        invalid.shared_acl_paths = vec!["relative\u{0}".into()];
        assert!(RecoveryRegistry::empty().upsert(invalid).is_err());
    }

    #[test]
    fn audit_summary_reports_pending_and_shared_state_without_paths() {
        let mut lease = lease(Uuid::new_v4());
        lease.pending_app_container_name =
            Some(format!("AgentSandbox-AC-{}", lease.session_id.simple()));
        lease.shared_acl_grants = vec![SharedAclRecord {
            path: r"C:\Sandbox\workspace".into(),
            key: "owner:S-1-5-21-1:00000001".into(),
            expected: serde_json::from_value(serde_json::json!({
                "path": r"C:\Sandbox\workspace",
                "descriptor": [1],
                "identity": {"volume_serial_number": 1, "file_index": 2}
            }))
            .unwrap(),
        }];
        let mut registry = RecoveryRegistry::empty();
        registry.upsert(lease).unwrap();
        let summary = registry.audit_summary();
        assert_eq!(summary.lease_count, 1);
        assert_eq!(summary.pending_profile_count, 1);
        assert_eq!(summary.shared_grant_count, 1);
        assert_eq!(summary.leases[0].session_id, registry.leases[0].session_id);
    }

    #[test]
    fn persists_and_lists_stale_resource_leases() {
        let directory = std::env::temp_dir().join(format!("recovery-{}", Uuid::new_v4()));
        let path = directory.join("recovery.json");
        let stale_id = Uuid::new_v4();
        let active_id = Uuid::new_v4();
        let mut registry = RecoveryRegistry::empty();
        registry.upsert(lease(stale_id)).expect("stale");
        registry.upsert(lease(active_id)).expect("active");
        registry.write_atomic(&path).expect("write");
        let loaded = RecoveryRegistry::load(&path).expect("load");
        let stale = loaded.stale(&BTreeSet::from([active_id]));
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].session_id, stale_id);
        let _ = fs::remove_dir_all(directory);
    }
}
