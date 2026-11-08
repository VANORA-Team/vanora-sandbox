//! Capability identities and per-session private temporary storage.
//!
//! These identifiers are inputs to the Windows provisioning/ACL layer. They
//! are not SIDs by themselves and are never accepted as SID strings from an
//! Agent. The broker maps them to provisioned capability SIDs.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::error::{ErrorStage, SandboxError};
use crate::policy::normalize_windows_path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    pub workspace_key: String,
    pub session_key: String,
    pub temp_key: String,
    pub network_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityBindings {
    pub workspace_sid: String,
    pub session_sid: String,
    pub temp_sid: String,
    pub network_sid: String,
}

impl CapabilityBindings {
    pub fn new(
        workspace_sid: impl Into<String>,
        session_sid: impl Into<String>,
        temp_sid: impl Into<String>,
        network_sid: impl Into<String>,
    ) -> Result<Self, SandboxError> {
        let value = Self {
            workspace_sid: workspace_sid.into(),
            session_sid: session_sid.into(),
            temp_sid: temp_sid.into(),
            network_sid: network_sid.into(),
        };
        for sid in [
            &value.workspace_sid,
            &value.session_sid,
            &value.temp_sid,
            &value.network_sid,
        ] {
            if sid.is_empty() || !sid.starts_with("S-") || sid.contains('\0') {
                return Err(SandboxError::new(
                    ErrorStage::SessionCreate,
                    "CapabilityBindings",
                    "capability binding must be a broker SID",
                ));
            }
        }
        Ok(value)
    }
}

impl CapabilitySet {
    pub fn for_workspace(workspace: &str) -> Result<Self, SandboxError> {
        let workspace = normalize_windows_path(workspace)?;
        Ok(Self {
            workspace_key: stable_capability_key("workspace", &workspace),
            session_key: random_capability_key("session"),
            temp_key: random_capability_key("temp"),
            network_key: random_capability_key("network"),
        })
    }
}

#[derive(Debug)]
pub struct SessionTemp {
    root: PathBuf,
    session_id: Uuid,
    cleanup_on_drop: bool,
}

impl SessionTemp {
    pub fn create(base: impl AsRef<Path>, session_id: Uuid) -> Result<Self, SandboxError> {
        let base = base.as_ref();
        if !base.is_absolute() {
            return Err(temp_error("temp base must be an absolute path"));
        }
        if base.exists()
            && fs::symlink_metadata(base)
                .map_err(|error| io_error("inspect temp base", error))?
                .file_type()
                .is_symlink()
        {
            return Err(temp_error("temp base must not be a symlink"));
        }
        fs::create_dir_all(base).map_err(|error| io_error("create temp base", error))?;
        let root = base.join(session_id.to_string());
        fs::create_dir(&root).map_err(|error| io_error("create session temp", error))?;
        if fs::symlink_metadata(&root)
            .map_err(|error| io_error("inspect session temp", error))?
            .file_type()
            .is_symlink()
        {
            let _ = fs::remove_dir(&root);
            return Err(temp_error("created session temp is a symlink"));
        }
        Ok(Self {
            root,
            session_id,
            cleanup_on_drop: true,
        })
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    pub fn environment(&self) -> BTreeMap<String, String> {
        let value = self.root.to_string_lossy().into_owned();
        BTreeMap::from([("TEMP".into(), value.clone()), ("TMP".into(), value)])
    }

    /// Remove the directory explicitly.  Once cleanup has started, a failed
    /// remove must leave the path available to recovery rather than allowing
    /// `Drop` to make the journal point at a path that no longer exists.
    pub fn cleanup(&mut self) -> Result<(), SandboxError> {
        self.cleanup_on_drop = false;
        fs::remove_dir_all(&self.root).map_err(|error| io_error("remove session temp", error))
    }

    /// Keep the directory and let the recovery journal own the next cleanup
    /// attempt.  This is used when an earlier resource cleanup step failed.
    pub fn retain_on_drop(&mut self) {
        self.cleanup_on_drop = false;
    }
}

impl Drop for SessionTemp {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

pub fn stable_capability_key(kind: &str, canonical_value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(kind.as_bytes());
    hasher.update([0]);
    hasher.update(canonical_value.as_bytes());
    format!("{kind}-{}", hex_digest(&hasher.finalize()))
}

pub fn random_capability_key(kind: &str) -> String {
    format!("{kind}-{}", Uuid::new_v4())
}

fn temp_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::SessionCreate, "SessionTemp", message)
}

fn io_error(api: &'static str, error: io::Error) -> SandboxError {
    temp_error(format!("{api}: {error}")).with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_key_is_stable_but_session_keys_are_fresh() {
        let first = CapabilitySet::for_workspace(r"C:\Repo").expect("path");
        let second = CapabilitySet::for_workspace(r"c:/repo").expect("path");
        assert_eq!(first.workspace_key, second.workspace_key);
        assert_ne!(first.session_key, second.session_key);
        assert_ne!(first.temp_key, second.temp_key);
        assert_ne!(first.network_key, second.network_key);
    }

    #[test]
    fn session_temp_is_private_and_cleaned() {
        let base = std::env::temp_dir().join(format!("agent-temp-{}", Uuid::new_v4()));
        let session = Uuid::new_v4();
        let mut temp = SessionTemp::create(&base, session).expect("temp");
        assert_eq!(
            temp.path().file_name().unwrap().to_string_lossy(),
            session.to_string()
        );
        assert_eq!(temp.environment().len(), 2);
        let path = temp.path().to_owned();
        temp.cleanup().expect("cleanup");
        assert!(!path.exists());
        let _ = fs::remove_dir_all(base);
    }
}
