use std::path::Path;

use crate::error::{ErrorStage, SandboxError};
use crate::runner::RunnerImage;
use crate::setup::{SETUP_SCHEMA_VERSION, SetupSnapshot};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisioningState {
    pub setup: SetupSnapshot,
    pub runner: RunnerImage,
}

impl ProvisioningState {
    /// Load and verify all state required before a broker can create a session.
    /// This does not alter ACLs, accounts or Firewall rules; the Windows
    /// provisioning service must perform those checks before calling this.
    pub fn load(
        marker_path: impl AsRef<Path>,
        runner_path: impl AsRef<Path>,
    ) -> Result<Self, SandboxError> {
        let setup = SetupSnapshot::load(marker_path)?;
        if setup.marker.schema_version != SETUP_SCHEMA_VERSION {
            return Err(SandboxError::new(
                ErrorStage::Setup,
                "ProvisioningState::load",
                "setup marker schema version is not supported",
            ));
        }
        let runner = RunnerImage::verify_against_setup(runner_path, &setup)?;
        Ok(Self { setup, runner })
    }

    pub fn load_trusted(
        marker_path: impl AsRef<Path>,
        runner_path: impl AsRef<Path>,
    ) -> Result<Self, SandboxError> {
        let setup = SetupSnapshot::load_trusted(marker_path)?;
        if setup.marker.schema_version != SETUP_SCHEMA_VERSION {
            return Err(SandboxError::new(
                ErrorStage::Setup,
                "ProvisioningState::load_trusted",
                "setup marker schema version is not supported",
            ));
        }
        let runner = RunnerImage::verify_against_setup(runner_path, &setup)?;
        Ok(Self { setup, runner })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::{SETUP_SCHEMA_VERSION, SetupMarker};
    use sha2::{Digest, Sha256};
    use std::fs::{self, File};
    use std::io::Write;
    use uuid::Uuid;

    #[test]
    fn binds_setup_marker_to_runner_image() {
        let directory = std::env::temp_dir().join(format!("provisioning-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).expect("directory");
        let runner_path = directory.join("runner.bin");
        File::create(&runner_path)
            .expect("runner")
            .write_all(b"runner")
            .expect("write");
        let hash = Sha256::digest(b"runner")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let marker = SetupMarker {
            schema_version: SETUP_SCHEMA_VERSION,
            runtime_version: "0.1.0".into(),
            offline_account: "SandboxOffline".into(),
            online_account: "SandboxOnline".into(),
            firewall_rule_version: "fw-1".into(),
            proxy_ports: vec![],
            allow_local_binding: false,
            installed_runner_hash: hash,
            installed_broker_hash: None,
        };
        let marker_path = directory.join("setup.json");
        marker
            .resolve()
            .expect("marker")
            .write_atomic(&marker_path)
            .expect("write marker");
        let state = ProvisioningState::load(&marker_path, &runner_path).expect("verified");
        assert_eq!(
            state.runner.sha256,
            state.setup.marker.installed_runner_hash
        );
        let _ = fs::remove_dir_all(directory);
    }
}
