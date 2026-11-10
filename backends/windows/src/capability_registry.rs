use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use uuid::Uuid;

use crate::capability::{CapabilityBindings, CapabilitySet};
use crate::error::{ErrorStage, SandboxError};

pub const CAPABILITY_REGISTRY_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityLeaseRecord {
    pub session_id: Uuid,
    pub keys: CapabilitySet,
    pub bindings: CapabilityBindings,
    pub workspace_group: String,
    pub temporary_groups: Vec<String>,
    pub created_unix_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityAuditSummary {
    pub schema_version: u32,
    pub lease_count: usize,
    pub standing_workspace_groups: Vec<String>,
    pub temporary_group_count: usize,
    pub leases: Vec<CapabilityAuditLease>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityAuditLease {
    pub session_id: Uuid,
    pub workspace_group: String,
    pub temporary_groups: Vec<String>,
    pub created_unix_ms: u128,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRegistry {
    pub schema_version: u32,
    pub leases: Vec<CapabilityLeaseRecord>,
}

impl CapabilityRegistry {
    pub fn empty() -> Self {
        Self {
            schema_version: CAPABILITY_REGISTRY_SCHEMA,
            leases: Vec::new(),
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::empty());
        }
        let bytes =
            fs::read(path).map_err(|error| registry_io("read capability registry", error))?;
        let registry: Self = serde_json::from_slice(&bytes).map_err(|error| {
            registry_error(format!("capability registry is invalid JSON: {error}"))
        })?;
        registry.validate()?;
        Ok(registry)
    }

    /// Load the registry through the authority-file gate used by the Windows
    /// service. The ordinary loader remains available to platform-neutral
    /// tests and migration tooling.
    pub fn load_trusted(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::empty());
        }
        #[cfg(windows)]
        let bytes = crate::windows_backend::read_trusted_file(path, 4 * 1024 * 1024)?;
        #[cfg(not(windows))]
        let bytes =
            fs::read(path).map_err(|error| registry_io("read capability registry", error))?;
        let registry: Self = serde_json::from_slice(&bytes).map_err(|error| {
            registry_error(format!("capability registry is invalid JSON: {error}"))
        })?;
        registry.validate()?;
        Ok(registry)
    }

    pub fn upsert(&mut self, mut record: CapabilityLeaseRecord) -> Result<(), SandboxError> {
        self.validate()?;
        record.temporary_groups.sort_unstable();
        record.temporary_groups.dedup();
        self.leases
            .retain(|item| item.session_id != record.session_id);
        self.leases.push(record);
        self.leases.sort_by_key(|item| item.session_id);
        Ok(())
    }

    pub fn remove(&mut self, session_id: Uuid) -> bool {
        let before = self.leases.len();
        self.leases.retain(|item| item.session_id != session_id);
        before != self.leases.len()
    }

    pub fn stale(&self, active_sessions: &BTreeSet<Uuid>) -> Vec<CapabilityLeaseRecord> {
        self.leases
            .iter()
            .filter(|lease| !active_sessions.contains(&lease.session_id))
            .cloned()
            .collect()
    }

    /// Produce a read-only inventory that makes the standing workspace group
    /// explicit. Workspace groups are intentionally retained across sessions;
    /// only the temporary groups in each lease are eligible for stale cleanup.
    pub fn audit_summary(&self) -> CapabilityAuditSummary {
        let mut standing_workspace_groups = self
            .leases
            .iter()
            .map(|lease| lease.workspace_group.clone())
            .collect::<Vec<_>>();
        standing_workspace_groups.sort_unstable();
        standing_workspace_groups.dedup();
        CapabilityAuditSummary {
            schema_version: self.schema_version,
            lease_count: self.leases.len(),
            standing_workspace_groups,
            temporary_group_count: self
                .leases
                .iter()
                .map(|lease| lease.temporary_groups.len())
                .sum(),
            leases: self
                .leases
                .iter()
                .map(|lease| CapabilityAuditLease {
                    session_id: lease.session_id,
                    workspace_group: lease.workspace_group.clone(),
                    temporary_groups: lease.temporary_groups.clone(),
                    created_unix_ms: lease.created_unix_ms,
                })
                .collect(),
        }
    }

    pub fn write_atomic(&self, path: impl AsRef<Path>) -> Result<(), SandboxError> {
        self.validate()?;
        let path = path.as_ref();
        let parent = path
            .parent()
            .ok_or_else(|| registry_error("capability registry has no parent"))?;
        fs::create_dir_all(parent)
            .map_err(|error| registry_io("create capability registry directory", error))?;
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| registry_error("capability registry filename is invalid"))?;
        let temp = parent.join(format!(".{name}.{}.tmp", Uuid::new_v4()));
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| registry_error(format!("serialize capability registry: {error}")))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| registry_io("create capability registry temp", error))?;
        if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(&temp);
            return Err(registry_io("flush capability registry temp", error));
        }
        if let Err(error) = atomic_replace(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(registry_io("replace capability registry", error));
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), SandboxError> {
        if self.schema_version != CAPABILITY_REGISTRY_SCHEMA {
            return Err(registry_error("unsupported capability registry schema"));
        }
        let mut sessions = BTreeSet::new();
        // A lease may have no temporary groups: current sessions get random
        // capability SIDs instead of local groups.
        for lease in &self.leases {
            if !sessions.insert(lease.session_id) || lease.workspace_group.is_empty() {
                return Err(registry_error(
                    "capability registry contains duplicate/incomplete lease",
                ));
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

fn registry_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "CapabilityRegistry", message)
}

fn registry_io(api: &'static str, error: io::Error) -> SandboxError {
    registry_error(format!("{api}: {error}"))
        .with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{CapabilityBindings, CapabilitySet};

    fn record(id: Uuid) -> CapabilityLeaseRecord {
        CapabilityLeaseRecord {
            session_id: id,
            keys: CapabilitySet::for_workspace(r"C:\Repo").expect("keys"),
            bindings: CapabilityBindings::new(
                "S-1-5-21-1",
                "S-1-5-21-2",
                "S-1-5-21-3",
                "S-1-5-21-4",
            )
            .expect("bindings"),
            workspace_group: "AgentSandbox-workspace".into(),
            temporary_groups: vec!["AgentSandbox-session".into()],
            created_unix_ms: 0,
        }
    }

    #[test]
    fn persists_and_lists_stale_sessions() {
        let dir = std::env::temp_dir().join(format!("cap-reg-{}", Uuid::new_v4()));
        let path = dir.join("capabilities.json");
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let mut registry = CapabilityRegistry::empty();
        registry.upsert(record(first)).expect("first");
        registry.upsert(record(second)).expect("second");
        registry.write_atomic(&path).expect("write");
        let loaded = CapabilityRegistry::load(&path).expect("load");
        let active = BTreeSet::from([first]);
        assert_eq!(loaded.stale(&active).len(), 1);
        assert_eq!(loaded.stale(&active)[0].session_id, second);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_lease_without_temporary_groups_is_valid() {
        let dir = std::env::temp_dir().join(format!("cap-reg-{}", Uuid::new_v4()));
        let path = dir.join("capabilities.json");
        let mut registry = CapabilityRegistry::empty();
        registry
            .upsert(CapabilityLeaseRecord {
                temporary_groups: Vec::new(),
                ..record(Uuid::new_v4())
            })
            .expect("upsert");
        registry.write_atomic(&path).expect("write");
        assert_eq!(
            CapabilityRegistry::load(&path).expect("load").leases.len(),
            1
        );
        let _ = fs::remove_dir_all(dir);
    }
}
