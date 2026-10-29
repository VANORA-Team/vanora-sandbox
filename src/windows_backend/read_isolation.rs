use std::collections::{BTreeMap, BTreeSet};
use std::ptr::null_mut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use uuid::Uuid;
use windows_sys::Win32::Foundation::{GetLastError, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::PSID;

use crate::error::{ErrorStage, SandboxError};
use crate::policy::PolicySnapshot;
use crate::read_isolation::{
    ReadIsolationBackendKind, ReadMaterialization, ReadMaterializerConfig, materialize_deny_read,
};

use super::acl::{AclSnapshot, apply_materialized_deny_read, apply_read_root};
use super::token::parse_broker_sid;
use super::wide;

const APP_CONTAINER_ALREADY_EXISTS: i32 = 0x8007_00B7u32 as i32;

/// A per-session AppContainer identity whose ACL changes can be refreshed as
/// deny-read objects appear or disappear. The runner must be launched with a
/// matching low-box token before this backend can be advertised as complete
/// read confinement; the current coordinator still keeps the normal account
/// SID deny entries as a compatibility bridge.
#[derive(Debug)]
pub struct AppContainerReadIsolation {
    profile_name: String,
    app_container_sid: String,
    enforcement_sid: String,
    created_profile: bool,
    root_snapshots: Vec<AclSnapshot>,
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
        let profile_name = profile_name_for(session_id);
        let (app_container_sid, created_profile) = create_profile(&profile_name)?;
        let mut isolation = Self {
            profile_name,
            app_container_sid,
            enforcement_sid: enforcement_sid.to_owned(),
            created_profile,
            root_snapshots: Vec::new(),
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
        &self.profile_name
    }

    pub fn app_container_sid(&self) -> &str {
        &self.app_container_sid
    }

    pub(crate) fn delete_profile(profile_name: &str) -> Result<(), SandboxError> {
        let status = unsafe { DeleteAppContainerProfile(wide(profile_name).as_ptr()) };
        if status < 0 {
            // A profile may already have been removed by an administrator or
            // a previous recovery attempt; treat that as an idempotent state.
            if status as u32 == 0x8007_0002u32 {
                return Ok(());
            }
            return Err(profile_error("DeleteAppContainerProfile", status));
        }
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
        let mut snapshots = self.root_snapshots.clone();
        for values in self.deny_snapshots.values() {
            snapshots.extend(values.iter().cloned());
        }
        snapshots
    }

    /// Restore all ACLs and remove the profile. This operation is idempotent.
    pub fn release(&mut self) -> Result<(), SandboxError> {
        if self.released {
            return Ok(());
        }
        self.released = true;
        let mut first_error = None;
        let mut snapshots = self.snapshots();
        snapshots.reverse();
        for snapshot in snapshots {
            if let Err(error) = snapshot.restore() {
                first_error.get_or_insert(error);
            }
        }
        if self.created_profile {
            if let Err(error) = Self::delete_profile(&self.profile_name) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn initialize(
        &mut self,
        snapshot: &PolicySnapshot,
        config: &ReadMaterializerConfig,
    ) -> Result<(), SandboxError> {
        for root in &snapshot.policy.read_roots {
            let acl = AclSnapshot::capture(root)?;
            apply_read_root(root, &self.app_container_sid)?;
            self.root_snapshots.push(acl);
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
        if self.app_container_sid != self.enforcement_sid {
            match apply_materialized_deny_read(&selected, &self.app_container_sid) {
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

impl Drop for AppContainerReadIsolation {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Polls a dynamic AppContainer ACL lease and applies new deny-read objects
/// instead of converting every file creation into a false positive. Any scan
/// or ACL failure marks the monitor failed, after which the coordinator must
/// reject the next workload.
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

fn create_profile(name: &str) -> Result<(String, bool), SandboxError> {
    let name_wide = wide(name);
    let mut sid: PSID = null_mut();
    let derived =
        unsafe { DeriveAppContainerSidFromAppContainerName(name_wide.as_ptr(), &mut sid) };
    let (sid, created) = if derived >= 0 {
        (sid, false)
    } else {
        sid = null_mut();
        let display = wide("Windows Agent Sandbox");
        let description = wide("Per-session dynamic read isolation");
        let status = unsafe {
            CreateAppContainerProfile(
                name_wide.as_ptr(),
                display.as_ptr(),
                description.as_ptr(),
                null_mut(),
                0,
                &mut sid,
            )
        };
        if status == APP_CONTAINER_ALREADY_EXISTS {
            let retry =
                unsafe { DeriveAppContainerSidFromAppContainerName(name_wide.as_ptr(), &mut sid) };
            if retry < 0 {
                return Err(profile_error(
                    "DeriveAppContainerSidFromAppContainerName",
                    retry,
                ));
            }
            (sid, false)
        } else if status < 0 {
            return Err(profile_error("CreateAppContainerProfile", status));
        } else {
            (sid, true)
        }
    };
    let string_sid = sid_to_string(sid)?;
    unsafe {
        let _ = LocalFree(sid as HLOCAL);
    }
    Ok((string_sid, created))
}

fn profile_name_for(session_id: Uuid) -> String {
    format!("AgentSandbox-AC-{}", session_id.simple())
}

fn sid_to_string(sid: PSID) -> Result<String, SandboxError> {
    let mut value = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut value) } == 0 {
        return Err(SandboxError::new(
            ErrorStage::Acl,
            "ConvertSidToStringSidW",
            "failed to convert AppContainer SID",
        )
        .with_win32_error(unsafe { GetLastError() }));
    }
    let string = unsafe {
        let mut length = 0usize;
        while *value.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(value, length))
    };
    unsafe {
        let _ = LocalFree(value as HLOCAL);
    }
    Ok(string)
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

fn profile_error(api: &'static str, status: i32) -> SandboxError {
    SandboxError::new(
        ErrorStage::Acl,
        api,
        "AppContainer profile operation failed",
    )
    .with_win32_error(status as u32)
}

fn read_backend_error(api: &'static str, message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::PolicyResolve, api, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_name_is_broker_owned_and_bounded() {
        let name = profile_name_for(Uuid::new_v4());
        assert!(name.starts_with("AgentSandbox-AC-"));
        assert!(name.len() <= 50);
        assert!(
            name.bytes()
                .all(|byte| { byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' })
        );
    }

    #[test]
    fn mxc_backend_never_falls_back_when_provider_is_missing() {
        let error = MxcReadIsolation::new().expect_err("MXC must be explicit");
        assert_eq!(error.stage, ErrorStage::PolicyResolve);
        assert!(error.message.contains("not installed"));
    }
}
