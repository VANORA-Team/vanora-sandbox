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
    pub firewall_plan: Option<FirewallPlan>,
    pub desktop_name: Option<String>,
    #[serde(default)]
    pub desktop_descriptor: Option<Vec<u8>>,
    #[serde(default)]
    pub app_container_name: Option<String>,
    #[serde(default)]
    pub app_container_sid: Option<String>,
    #[serde(default)]
    pub runner_pid: Option<u32>,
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

    pub fn upsert(&mut self, lease: RecoveryLease) -> Result<(), SandboxError> {
        self.validate()?;
        if lease.policy_hash.is_empty()
            || lease.acl_snapshots.is_empty() && lease.firewall_plan.is_none()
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
            if lease.policy_hash.is_empty() || !sessions.insert(lease.session_id) {
                return Err(recovery_error("recovery registry contains invalid lease"));
            }
        }
        Ok(())
    }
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
            firewall_plan: Some(crate::firewall::FirewallPlan {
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
                    protocol: "ANY".into(),
                }],
            }),
            desktop_name: Some("winsta0\\AgentSandbox-test".into()),
            desktop_descriptor: None,
            app_container_name: None,
            app_container_sid: None,
            runner_pid: None,
            pipe_name: None,
            created_unix_ms: 0,
            lifecycle: LeaseLifecycle::Ready,
        }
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
