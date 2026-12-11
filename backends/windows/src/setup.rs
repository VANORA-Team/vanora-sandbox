//! Versioned provisioning state shared by the broker and its Windows service.
//!
//! The marker is an assertion about completed setup, not a permission grant.
//! A Windows backend must still validate the actual accounts, ACLs, firewall
//! rules and runner image before accepting a workload.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use uuid::Uuid;

use crate::error::{ErrorStage, SandboxError};

pub const SETUP_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetupMarker {
    pub schema_version: u32,
    pub runtime_version: String,
    pub offline_account: String,
    pub online_account: String,
    pub firewall_rule_version: String,
    #[serde(default)]
    pub proxy_ports: Vec<u16>,
    #[serde(default)]
    pub allow_local_binding: bool,
    pub installed_runner_hash: String,
    /// SHA-256 of the broker binary the provisioner installed, a record for
    /// administrators. Left out of the JSON when absent, so a marker written
    /// before this field existed keeps its hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_broker_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupSnapshot {
    pub marker: SetupMarker,
    pub marker_hash: String,
}

impl SetupMarker {
    pub fn resolve(mut self) -> Result<SetupSnapshot, SandboxError> {
        validate_schema(self.schema_version)?;
        validate_text("runtimeVersion", &self.runtime_version)?;
        validate_account_name(&self.offline_account)?;
        validate_account_name(&self.online_account)?;
        if self
            .offline_account
            .eq_ignore_ascii_case(&self.online_account)
        {
            return Err(setup_error("offline and online accounts must be different"));
        }
        validate_text("firewallRuleVersion", &self.firewall_rule_version)?;
        self.proxy_ports.sort_unstable();
        let mut ports = HashSet::new();
        for port in &self.proxy_ports {
            if *port == 0 || !ports.insert(*port) {
                return Err(setup_error("proxyPorts must contain unique non-zero ports"));
            }
        }
        let runner_hash = self.installed_runner_hash.to_ascii_lowercase();
        if !is_sha256_hex(&runner_hash) {
            return Err(setup_error(
                "installedRunnerHash must be a SHA-256 hex digest",
            ));
        }
        self.installed_runner_hash = runner_hash;
        if let Some(broker_hash) = &mut self.installed_broker_hash {
            broker_hash.make_ascii_lowercase();
            if !is_sha256_hex(broker_hash) {
                return Err(setup_error(
                    "installedBrokerHash must be a SHA-256 hex digest",
                ));
            }
        }
        let canonical = serde_json::to_vec(&self)
            .map_err(|error| setup_error(format!("failed to serialize setup marker: {error}")))?;
        Ok(SetupSnapshot {
            marker: self,
            marker_hash: hex_digest(&canonical),
        })
    }
}

impl SetupSnapshot {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let path = path.as_ref();
        let bytes = fs::read(path)
            .map_err(|error| io_error(ErrorStage::Setup, "read setup marker", error))?;
        let marker: SetupMarker = serde_json::from_slice(&bytes)
            .map_err(|error| setup_error(format!("setup marker is not valid JSON: {error}")))?;
        marker.resolve()
    }

    pub fn load_trusted(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        #[cfg(windows)]
        let bytes = crate::windows_backend::read_trusted_file(path.as_ref(), 64 * 1024)?;
        #[cfg(not(windows))]
        let bytes = fs::read(path.as_ref())
            .map_err(|error| io_error(ErrorStage::Setup, "read setup marker", error))?;
        let marker: SetupMarker = serde_json::from_slice(&bytes)
            .map_err(|error| setup_error(format!("setup marker is not valid JSON: {error}")))?;
        marker.resolve()
    }

    pub fn write_atomic(&self, path: impl AsRef<Path>) -> Result<(), SandboxError> {
        // Re-resolve before writing so a caller cannot persist a snapshot that
        // was manually mutated after loading.
        let snapshot = self.marker.clone().resolve()?;
        if snapshot.marker_hash != self.marker_hash {
            return Err(setup_error("setup marker hash does not match its contents"));
        }
        let path = path.as_ref();
        let parent = path
            .parent()
            .ok_or_else(|| setup_error("setup marker has no parent directory"))?;
        fs::create_dir_all(parent)
            .map_err(|error| io_error(ErrorStage::Setup, "create setup marker directory", error))?;
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| setup_error("setup marker filename is invalid"))?;
        let temp = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));
        let bytes = serde_json::to_vec_pretty(&snapshot.marker)
            .map_err(|error| setup_error(format!("failed to serialize setup marker: {error}")))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| io_error(ErrorStage::Setup, "create temporary setup marker", error))?;
        if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(&temp);
            return Err(io_error(
                ErrorStage::Setup,
                "flush temporary setup marker",
                error,
            ));
        }
        if let Err(error) = atomic_replace(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(io_error(ErrorStage::Setup, "replace setup marker", error));
        }
        Ok(())
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Moves `source` over `destination` in one step, flushed to disk.
pub(crate) fn atomic_replace(source: &Path, destination: &Path) -> io::Result<()> {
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

fn validate_schema(version: u32) -> Result<(), SandboxError> {
    if version != SETUP_SCHEMA_VERSION {
        return Err(setup_error(format!(
            "unsupported setup schema version {version}"
        )));
    }
    Ok(())
}

fn validate_text(field: &str, value: &str) -> Result<(), SandboxError> {
    if value.trim().is_empty() || value.contains('\0') || value.contains(['\r', '\n']) {
        return Err(setup_error(format!(
            "{field} is empty or contains control characters"
        )));
    }
    Ok(())
}

fn validate_account_name(value: &str) -> Result<(), SandboxError> {
    validate_text("accountName", value)?;
    if value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(setup_error("account names contain unsupported characters"));
    }
    Ok(())
}

fn setup_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "SetupMarker", message)
}

fn io_error(stage: ErrorStage, api: &'static str, error: io::Error) -> SandboxError {
    SandboxError::new(stage, api, error.to_string())
        .with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker() -> SetupMarker {
        SetupMarker {
            schema_version: SETUP_SCHEMA_VERSION,
            runtime_version: "0.1.0".into(),
            offline_account: "SandboxOffline".into(),
            online_account: "SandboxOnline".into(),
            firewall_rule_version: "fw-1".into(),
            proxy_ports: vec![18081, 18080],
            allow_local_binding: false,
            installed_runner_hash: "A".repeat(64),
            installed_broker_hash: None,
        }
    }

    #[test]
    fn resolves_to_stable_snapshot() {
        let snapshot = marker().resolve().expect("valid marker");
        assert_eq!(snapshot.marker.proxy_ports, vec![18080, 18081]);
        assert_eq!(snapshot.marker.installed_runner_hash, "a".repeat(64));
    }

    #[test]
    fn rejects_unknown_fields_and_invalid_accounts() {
        let error = SetupMarker {
            offline_account: "Sandbox\\Offline".into(),
            ..marker()
        }
        .resolve()
        .expect_err("must reject account injection");
        assert_eq!(error.stage, ErrorStage::Setup);
        assert!(serde_json::from_str::<SetupMarker>(
            r#"{"schemaVersion":1,"runtimeVersion":"0.1.0","offlineAccount":"a","onlineAccount":"b","firewallRuleVersion":"1","proxyPorts":[],"allowLocalBinding":false,"installedRunnerHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","unknown":true}"#
        )
        .is_err());
    }

    #[test]
    fn writes_and_loads_atomically() {
        let directory = std::env::temp_dir().join(format!("agent-sandbox-{}", Uuid::new_v4()));
        let path = directory.join("setup.json");
        fs::create_dir_all(&directory).unwrap();
        // A literal marker written by the installer: loading it must not
        // depend on this process having produced the file.
        let written = r#"{
            "schemaVersion": 1,
            "runtimeVersion": "0.1.0",
            "offlineAccount": "SandboxOffline",
            "onlineAccount": "SandboxOnline",
            "firewallRuleVersion": "fw-1",
            "proxyPorts": [18081, 18080],
            "allowLocalBinding": false,
            "installedRunnerHash": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        }"#;
        fs::write(&path, written).unwrap();
        let loaded = SetupSnapshot::load(&path).expect("load marker");
        assert_eq!(loaded.marker.proxy_ports, vec![18080, 18081]);
        assert_eq!(loaded.marker.installed_runner_hash, "a".repeat(64));
        assert!(loaded.marker.installed_broker_hash.is_none());
        // A refused write leaves the old file untouched.
        let mut refused = loaded.clone();
        refused.marker.offline_account = "Sandbox\\Offline".into();
        assert!(refused.write_atomic(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), written);
        let _ = fs::remove_dir_all(directory);
    }
}
