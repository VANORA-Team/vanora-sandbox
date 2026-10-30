use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::error::{ErrorStage, SandboxError};
use crate::policy::PolicySnapshot;
use crate::read_isolation::{
    ReadIsolationBackendKind, ReadMaterialization, ReadMaterializerConfig, materialize_deny_read,
};
use uuid::Uuid;

use super::AppContainerProfile;
use super::acl::{
    AclSnapshot, SharedAclGrant, acquire_shared_acl, apply_app_container_write_root,
    apply_materialized_deny_read, apply_read_root, apply_runtime_traverse_root, release_shared_acl,
    shared_acl_snapshot,
};
use super::token::parse_broker_sid;

/// A per-session AppContainer identity whose ACL changes can be refreshed as
/// deny-read objects appear or disappear. The coordinator launches a matching
/// ordinary low-box token. Platform AppContainer grants and deny-glob snapshots
/// remain explicit limitations; this is not arbitrary path-complete confinement.
#[derive(Debug)]
pub struct AppContainerReadIsolation {
    profile: AppContainerProfile,
    owner: Uuid,
    enforcement_sid: String,
    root_grants: Vec<SharedAclGrant>,
    deny_snapshots: BTreeMap<String, Vec<AclSnapshot>>,
    materialization: ReadMaterialization,
    released: bool,
}

impl AppContainerReadIsolation {
    pub fn new(
        session_id: Uuid,
        snapshot: &PolicySnapshot,
        config: &ReadMaterializerConfig,
        enforcement_sid: &str,
    ) -> Result<(Self, ReadMaterialization), SandboxError> {
        // Validate the broker-owned SID before making any persistent profile
        // or ACL changes.
        parse_broker_sid(enforcement_sid)?;
        let profile = AppContainerProfile::create(session_id)?;
        Self::with_profile(profile, session_id, snapshot, config, enforcement_sid)
    }
    pub(crate) fn for_account(
        session_id: Uuid,
        snapshot: &PolicySnapshot,
        config: &ReadMaterializerConfig,
        account: &super::AccountToken,
    ) -> Result<(Self, ReadMaterialization), SandboxError> {
        let profile = AppContainerProfile::create_for_account(session_id, account)?;
        Self::with_profile(profile, session_id, snapshot, config, account.sid())
    }
    fn with_profile(
        profile: AppContainerProfile,
        owner: Uuid,
        snapshot: &PolicySnapshot,
        config: &ReadMaterializerConfig,
        enforcement_sid: &str,
    ) -> Result<(Self, ReadMaterialization), SandboxError> {
        let mut isolation = Self {
            profile,
            owner,
            enforcement_sid: enforcement_sid.to_owned(),
            root_grants: Vec::new(),
            deny_snapshots: BTreeMap::new(),
            materialization: ReadMaterialization {
                policy_hash: snapshot.policy_hash.clone(),
                scan_roots: snapshot.policy.read_roots.clone(),
                max_depth: config.max_depth,
                max_entries: config.max_entries,
                scan_unix_ms: 0,
                deny_paths: Vec::new(),
            },
            released: false,
        };
        let setup = isolation.initialize(snapshot, config);
        if let Err(error) = setup {
            let _ = isolation.release();
            return Err(error);
        }
        let materialization = isolation.materialization.clone();
        Ok((isolation, materialization))
    }

    pub fn backend_kind(&self) -> ReadIsolationBackendKind {
        ReadIsolationBackendKind::AppContainer
    }

    pub fn profile_name(&self) -> &str {
        self.profile.name()
    }

    pub fn app_container_sid(&self) -> &str {
        self.profile.sid()
    }

    pub(crate) fn delete_profile(
        profile_name: &str,
        account: &super::AccountToken,
    ) -> Result<(), SandboxError> {
        super::impersonation::run_as(account.raw(), || {
            AppContainerProfile::delete_named(profile_name)
        })
    }

    pub fn process_spec(&self) -> super::AppContainerProcessSpec {
        // This backend selects ordinary AC explicitly. LPAC process launch is
        // available as a primitive; LPAC runner child creation is still failing
        // with Access Denied on the current host. Never downgrade an LPAC request.
        super::AppContainerProcessSpec {
            sid: self.profile.sid().to_owned(),
            less_privileged: false,
        }
    }

    pub fn grant_runtime_path(&mut self, path: &str, writable: bool) -> Result<(), SandboxError> {
        for parent in runtime_parent_paths(path) {
            let first = acquire_shared_acl(
                &parent,
                self.owner,
                &self.enforcement_sid,
                crate::windows_backend::acl::RUNTIME_TRAVERSE_PERMISSIONS,
                || apply_runtime_traverse_root(&parent, &self.enforcement_sid),
            )?;
            let second = match acquire_shared_acl(
                &parent,
                self.owner,
                self.profile.sid(),
                crate::windows_backend::acl::RUNTIME_TRAVERSE_PERMISSIONS,
                || apply_runtime_traverse_root(&parent, self.profile.sid()),
            ) {
                Ok(grant) => grant,
                Err(error) => {
                    let _ = release_shared_acl(&first);
                    return Err(error);
                }
            };
            self.root_grants.extend([first, second]);
        }
        let permissions = if writable {
            crate::windows_backend::acl::WORKSPACE_WRITE_PERMISSIONS
        } else {
            crate::windows_backend::acl::READ_ROOT_PERMISSIONS
        };
        let apply = |sid: &str| {
            if writable {
                apply_app_container_write_root(path, sid)
            } else {
                apply_read_root(path, sid)
            }
        };
        let first =
            acquire_shared_acl(path, self.owner, &self.enforcement_sid, permissions, || {
                apply(&self.enforcement_sid)
            })?;
        let second =
            match acquire_shared_acl(path, self.owner, self.profile.sid(), permissions, || {
                apply(self.profile.sid())
            }) {
                Ok(grant) => grant,
                Err(error) => {
                    let _ = release_shared_acl(&first);
                    return Err(error);
                }
            };
        self.root_grants.extend([first, second]);
        Ok(())
    }

    pub fn materialization(&self) -> &ReadMaterialization {
        &self.materialization
    }

    /// Refresh ACLs to cover the current concrete deny-read object set.
    /// Existing objects retain their original snapshots; removed objects are
    /// restored before their entries leave the lease.
    pub fn refresh(
        &mut self,
        snapshot: &PolicySnapshot,
        config: &ReadMaterializerConfig,
    ) -> Result<ReadMaterialization, SandboxError> {
        let current = materialize_deny_read(snapshot, config)?;
        self.refresh_materialization(current)
    }

    /// Apply a previously materialized deny set. The coordinator uses this
    /// form after journaling snapshots for newly touched objects, so the ACL
    /// mutation has a durable write-ahead recovery point.
    pub(crate) fn refresh_materialization(
        &mut self,
        current: ReadMaterialization,
    ) -> Result<ReadMaterialization, SandboxError> {
        let current_paths = current.deny_paths.iter().cloned().collect::<BTreeSet<_>>();
        let old_paths = self.deny_snapshots.keys().cloned().collect::<BTreeSet<_>>();
        for path in old_paths.difference(&current_paths) {
            if let Some(snapshots) = self.deny_snapshots.remove(path) {
                restore_snapshots(&snapshots)?;
            }
        }
        for path in current_paths.difference(&old_paths) {
            let snapshots = self.apply_deny_path(path, &current)?;
            self.deny_snapshots.insert(path.clone(), snapshots);
        }
        self.materialization = current.clone();
        Ok(current)
    }

    pub fn snapshots(&self) -> Vec<AclSnapshot> {
        let mut snapshots = Vec::new();
        let mut paths = std::collections::BTreeSet::new();
        for grant in &self.root_grants {
            if paths.insert(grant.path.clone()) {
                if let Some(snapshot) = shared_acl_snapshot(&grant.path) {
                    snapshots.push(snapshot);
                }
            }
        }
        for values in self.deny_snapshots.values() {
            snapshots.extend(values.iter().cloned());
        }
        snapshots
    }

    pub(crate) fn shared_paths(&self) -> Vec<String> {
        let mut paths = self
            .root_grants
            .iter()
            .map(|grant| grant.path.clone())
            .collect::<Vec<_>>();
        paths.sort_unstable();
        paths.dedup();
        paths
    }

    pub(crate) fn shared_grants(&self) -> Vec<(String, String)> {
        self.root_grants
            .iter()
            .map(|grant| (grant.path.clone(), grant.key.clone()))
            .collect()
    }

    /// Restore all ACLs and remove the profile. This operation is idempotent.
    pub fn release(&mut self) -> Result<(), SandboxError> {
        if self.released {
            return Ok(());
        }
        let mut first_error = None;
        for grant in self.root_grants.iter().rev() {
            if let Err(error) = release_shared_acl(grant) {
                first_error.get_or_insert(error);
            }
        }
        self.root_grants.clear();
        let mut snapshots = self.snapshots();
        snapshots.reverse();
        for snapshot in snapshots {
            if let Err(error) = snapshot.restore() {
                first_error.get_or_insert(error);
            }
        }
        if first_error.is_none() {
            if let Err(error) = self.profile.delete() {
                first_error.get_or_insert(error);
            }
        }
        self.released = first_error.is_none();
        first_error.map_or(Ok(()), Err)
    }

    fn initialize(
        &mut self,
        snapshot: &PolicySnapshot,
        config: &ReadMaterializerConfig,
    ) -> Result<(), SandboxError> {
        for root in &snapshot.policy.read_roots {
            self.grant_runtime_path(root, false)?;
        }
        for root in &snapshot.policy.write_roots {
            self.grant_runtime_path(root, true)?;
        }
        let materialization = materialize_deny_read(snapshot, config)?;
        for path in &materialization.deny_paths {
            let snapshots = self.apply_deny_path(path, &materialization)?;
            self.deny_snapshots.insert(path.clone(), snapshots);
        }
        self.materialization = materialization;
        Ok(())
    }

    fn apply_deny_path(
        &self,
        path: &str,
        materialization: &ReadMaterialization,
    ) -> Result<Vec<AclSnapshot>, SandboxError> {
        let selected = ReadMaterialization {
            policy_hash: materialization.policy_hash.clone(),
            scan_roots: materialization.scan_roots.clone(),
            max_depth: materialization.max_depth,
            max_entries: materialization.max_entries,
            scan_unix_ms: materialization.scan_unix_ms,
            deny_paths: vec![path.to_owned()],
        };
        let mut snapshots = apply_materialized_deny_read(&selected, &self.enforcement_sid)?;
        if self.profile.sid() != self.enforcement_sid {
            match apply_materialized_deny_read(&selected, self.profile.sid()) {
                Ok(mut extra) => snapshots.append(&mut extra),
                Err(error) => {
                    let _ = restore_snapshots(&snapshots);
                    return Err(error);
                }
            }
        }
        Ok(snapshots)
    }
}

fn runtime_parent_paths(path: &str) -> Vec<String> {
    let mut parents = Vec::new();
    let mut current = path.trim_end_matches('\\').to_owned();
    while let Some(index) = current.rfind('\\') {
        let parent = if index == 2 && current.as_bytes().get(1) == Some(&b':') {
            current[..3].to_owned()
        } else {
            current[..index].to_owned()
        };
        if parent.len() == 3 && parent.as_bytes().get(1) == Some(&b':') {
            break;
        }
        if parent.starts_with("\\\\") && parent.trim_start_matches('\\').split('\\').count() <= 2 {
            break;
        }
        parents.push(parent.clone());
        current = parent;
    }
    parents.reverse();
    parents
}

impl Drop for AppContainerReadIsolation {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Polls a dynamic AppContainer ACL lease without mutating DACLs from the
/// worker. A path-set change is handed to the coordinator's foreground
/// refresh; a scan failure marks the monitor failed and blocks the next
/// workload.
#[derive(Debug)]
pub struct AppContainerReadMonitor {
    stop: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    changed: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl AppContainerReadMonitor {
    pub fn start(
        snapshot: PolicySnapshot,
        config: ReadMaterializerConfig,
        interval: Duration,
    ) -> Result<Self, SandboxError> {
        if interval.is_zero() {
            return Err(read_backend_error(
                "AppContainerReadMonitor",
                "dynamic read isolation interval must be non-zero",
            ));
        }
        let baseline = materialize_deny_read(&snapshot, &config)?;
        let stop = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let changed = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker_failed = Arc::clone(&failed);
        let worker_changed = Arc::clone(&changed);
        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                thread::sleep(interval);
                if worker_stop.load(Ordering::Acquire) {
                    break;
                }
                match materialize_deny_read(&snapshot, &config) {
                    Ok(current) if current.deny_paths == baseline.deny_paths => {}
                    Ok(_) => {
                        // Do not mutate ACLs from the worker. The coordinator
                        // applies the foreground refresh and persists it in
                        // recovery.json before allowing the Spawn.
                        worker_changed.store(true, Ordering::Release);
                        break;
                    }
                    Err(_) => {
                        worker_failed.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        });
        Ok(Self {
            stop,
            failed,
            changed,
            worker: Some(worker),
        })
    }

    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn changed(&self) -> bool {
        self.changed.load(Ordering::Acquire)
    }

    /// Stop a monitor that reported a change and establish a new baseline
    /// after the coordinator has applied that change. Without this reset the
    /// worker would terminate after the first refresh and later mutations
    /// would only be observed synchronously by Spawn.
    pub fn restart(
        &mut self,
        snapshot: PolicySnapshot,
        config: ReadMaterializerConfig,
        interval: Duration,
    ) -> Result<(), SandboxError> {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        *self = Self::start(snapshot, config, interval)?;
        Ok(())
    }
}

impl Drop for AppContainerReadMonitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// MXC is deliberately represented as a backend boundary even when the host
/// has no isolated-container provider installed. Selecting it never silently
/// falls back to the ambient account or snapshot ACL implementation.
#[derive(Debug, Clone, Copy, Default)]
pub struct MxcReadIsolation;

impl MxcReadIsolation {
    pub fn new() -> Result<Self, SandboxError> {
        Err(read_backend_error(
            "MxcReadIsolation",
            "MXC dynamic read-isolation provider is not installed on this host",
        ))
    }
}

fn restore_snapshots(snapshots: &[AclSnapshot]) -> Result<(), SandboxError> {
    let mut first_error = None;
    for snapshot in snapshots.iter().rev() {
        if let Err(error) = snapshot.restore() {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn read_backend_error(api: &'static str, message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::PolicyResolve, api, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mxc_backend_never_falls_back_when_provider_is_missing() {
        let error = MxcReadIsolation::new().expect_err("MXC must be explicit");
        assert_eq!(error.stage, ErrorStage::PolicyResolve);
        assert!(error.message.contains("not installed"));
    }

    #[test]
    fn appcontainer_monitor_restarts_after_foreground_refresh() {
        use crate::policy::{EnvironmentPolicy, NetworkMode, NetworkPolicy, Policy, ProcessPolicy};
        let root = std::env::temp_dir().join(format!("sandbox-monitor-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("root");
        let root_text = root.to_string_lossy().into_owned();
        let snapshot = Policy {
            workspace: root_text.clone(),
            read_roots: vec![root_text.clone()],
            write_roots: vec![root_text.clone()],
            deny_read: vec![format!(r"{}\*.secret", root_text)],
            deny_write: vec![],
            network: NetworkPolicy {
                mode: NetworkMode::Offline,
                proxy_ports: vec![],
                allow_local_binding: false,
            },
            process: ProcessPolicy {
                tty: false,
                preserve_descendants: false,
                max_processes: 2,
                max_output_bytes: 1024,
                timeout_ms: 1000,
            },
            environment: EnvironmentPolicy { allow: vec![] },
        }
        .resolve()
        .expect("policy");
        let config = ReadMaterializerConfig {
            max_depth: 4,
            max_entries: 32,
        };
        let mut monitor = AppContainerReadMonitor::start(
            snapshot.clone(),
            config.clone(),
            Duration::from_millis(10),
        )
        .expect("monitor");
        std::fs::write(root.join("new.secret"), b"secret").expect("new deny object");
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while !monitor.changed() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(monitor.changed(), "monitor must report the new object");
        monitor
            .restart(snapshot, config, Duration::from_millis(10))
            .expect("restart");
        assert!(!monitor.changed(), "restart must establish a new baseline");
        drop(monitor);
        std::fs::remove_dir_all(root).expect("cleanup");
    }
}
