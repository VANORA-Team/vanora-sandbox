use serde::{Deserialize, Serialize};
#[cfg(not(windows))]
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{ErrorStage, SandboxError};
use crate::policy_catalog::RegisteredTool;
use crate::read_isolation::ReadIsolationBackendKind;
use agent_sandbox_core::{RuntimeBundleManifest, RuntimeProfile};

pub const PROVISIONING_CONFIG_SCHEMA: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningConfig {
    pub schema_version: u32,
    pub runtime_version: String,
    pub marker_path: PathBuf,
    pub runner_path: PathBuf,
    pub protected_password_path: PathBuf,
    pub account_name: String,
    #[serde(default)]
    pub account_domain: Option<String>,
    pub temp_root: PathBuf,
    pub recovery_registry: PathBuf,
    pub capability_registry: PathBuf,
    pub service_state: PathBuf,
    pub firewall_group: String,
    pub policy_catalog_path: PathBuf,
    /// Administrator-owned runtime/tool registry. Agent requests can only
    /// resolve entries from this list.
    #[serde(default)]
    pub registered_tools: Vec<RegisteredTool>,
    /// Administrator-staged, hash-bound runtime bundles.
    #[serde(default)]
    pub runtime_profiles: Vec<RuntimeProfile>,
    /// Full staged bundle manifests. Their file identities are verified at
    /// service startup before discovery is enabled.
    #[serde(default)]
    pub runtime_bundles: Vec<RuntimeBundleManifest>,
    #[serde(default)]
    pub control_pipe_name: Option<String>,
    #[serde(default)]
    pub control_user_sid: Option<String>,
    #[serde(default = "default_control_integrity_level")]
    pub control_min_integrity_level: u32,
    #[serde(default)]
    pub read_isolation_backend: ReadIsolationBackendKind,
    #[serde(default = "default_read_isolation_interval_ms")]
    pub read_isolation_interval_ms: u64,
    /// Explicit administrator-owned roots containing staged LPAC runtime
    /// binaries and their DLL dependency closure. Ordinary AppContainer mode
    /// does not require this field; enabling LPAC without it is rejected.
    #[serde(default)]
    pub lpac_runtime_roots: Vec<PathBuf>,
    #[serde(default)]
    pub app_container_less_privileged: bool,
    /// Exact authority file loaded by the broker; omitted from JSON.
    #[serde(skip)]
    pub(crate) source_path: Option<PathBuf>,
}

impl ProvisioningConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        #[cfg(windows)]
        let bytes = crate::windows_backend::read_trusted_file(path.as_ref(), 65536)?;
        #[cfg(not(windows))]
        let bytes = fs::read(path.as_ref()).map_err(|error| {
            config_error("read provisioning config failed")
                .with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
        })?;
        let mut config: Self = serde_json::from_slice(&bytes)
            .map_err(|error| config_error(format!("invalid provisioning config: {error}")))?;
        config.validate()?;
        config.source_path = Some(path.as_ref().to_path_buf());
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.schema_version != PROVISIONING_CONFIG_SCHEMA {
            return Err(config_error("unsupported provisioning config schema"));
        }
        if self.runtime_version.trim().is_empty()
            || self.account_name.trim().is_empty()
            || self.firewall_group.trim().is_empty()
        {
            return Err(config_error(
                "runtime/account/firewall fields must be non-empty",
            ));
        }
        if self.account_name.contains('\0') || self.firewall_group.contains('\0') {
            return Err(config_error("provisioning config contains NUL"));
        }
        if self.read_isolation_interval_ms == 0 {
            return Err(config_error(
                "readIsolationIntervalMs must be greater than zero",
            ));
        }
        if self.app_container_less_privileged
            && self.read_isolation_backend != ReadIsolationBackendKind::AppContainer
        {
            return Err(config_error(
                "LPAC mode requires the app-container read-isolation backend",
            ));
        }
        if self.app_container_less_privileged && self.lpac_runtime_roots.is_empty() {
            return Err(config_error(
                "LPAC requires at least one explicit staged runtime read root",
            ));
        }
        if self.control_min_integrity_level == 0 {
            return Err(config_error(
                "controlMinIntegrityLevel must be greater than zero",
            ));
        }
        if self.control_pipe_name.is_some() != self.control_user_sid.is_some() {
            return Err(config_error(
                "controlPipeName and controlUserSid must be configured together",
            ));
        }
        if let Some(pipe) = &self.control_pipe_name {
            let leaf = pipe.strip_prefix(r"\\.\pipe\").unwrap_or("");
            if !pipe.starts_with(r"\\.\pipe\")
                || leaf.is_empty()
                || pipe.len() > 240
                || pipe.contains(['\0', '\r', '\n', '*', '?'])
                || leaf.ends_with('\\')
            {
                return Err(config_error(
                    "controlPipeName must use the Windows named-pipe namespace",
                ));
            }
        }
        if let Some(sid) = &self.control_user_sid {
            if sid.is_empty() || !sid.starts_with("S-") || sid.contains('\0') {
                return Err(config_error(
                    "controlUserSid must be a broker-validated SID",
                ));
            }
        }
        for (name, path) in [
            ("markerPath", &self.marker_path),
            ("runnerPath", &self.runner_path),
            ("protectedPasswordPath", &self.protected_password_path),
            ("tempRoot", &self.temp_root),
            ("recoveryRegistry", &self.recovery_registry),
            ("capabilityRegistry", &self.capability_registry),
            ("serviceState", &self.service_state),
            ("policyCatalogPath", &self.policy_catalog_path),
        ] {
            if !path.is_absolute() {
                return Err(config_error(format!("{name} must be absolute")));
            }
        }
        for root in &self.lpac_runtime_roots {
            if !root.is_absolute() {
                return Err(config_error(
                    "lpacRuntimeRoots entries must be absolute paths",
                ));
            }
        }
        if self.registered_tools.len() > 512 {
            return Err(config_error("registered tool catalog is oversized"));
        }
        if self.runtime_profiles.len() > 128 {
            return Err(config_error("runtime profile catalog is oversized"));
        }
        for profile in &self.runtime_profiles {
            profile
                .validate()
                .map_err(|_| config_error("invalid runtime profile manifest"))?;
        }
        if self.runtime_bundles.len() > 128 {
            return Err(config_error("runtime bundle catalog is oversized"));
        }
        for bundle in &self.runtime_bundles {
            bundle
                .validate()
                .map_err(|_| config_error("invalid runtime bundle manifest"))?;
        }
        for tool in &self.registered_tools {
            tool.validate()
                .map_err(|_| config_error("invalid registered tool"))?;
        }
        Ok(())
    }
}

fn default_read_isolation_interval_ms() -> u64 {
    1_000
}

fn default_control_integrity_level() -> u32 {
    8_192
}

fn config_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "ProvisioningConfig", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abs(suffix: &str) -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(format!(r"C:\{suffix}"))
        } else {
            PathBuf::from(format!("/{}", suffix.replace('\\', "/")))
        }
    }

    fn config() -> ProvisioningConfig {
        ProvisioningConfig {
            schema_version: PROVISIONING_CONFIG_SCHEMA,
            runtime_version: "0.1.0".into(),
            marker_path: abs(r"ProgramData\Sandbox\setup.json"),
            runner_path: abs(r"ProgramData\Sandbox\runner.exe"),
            protected_password_path: abs(r"ProgramData\Sandbox\password.dpapi"),
            account_name: "SandboxOffline".into(),
            account_domain: None,
            temp_root: abs("SandboxTemp"),
            recovery_registry: abs(r"ProgramData\Sandbox\recovery.json"),
            capability_registry: abs(r"ProgramData\Sandbox\capabilities.json"),
            service_state: abs(r"ProgramData\Sandbox\service-state.json"),
            firewall_group: "WindowsAgentSandbox".into(),
            policy_catalog_path: abs(r"ProgramData\Sandbox\policies.json"),
            registered_tools: vec![],
            runtime_profiles: vec![],
            runtime_bundles: vec![],
            read_isolation_backend: ReadIsolationBackendKind::SnapshotAcl,
            read_isolation_interval_ms: 1_000,
            lpac_runtime_roots: vec![],
            app_container_less_privileged: false,
            control_pipe_name: None,
            control_user_sid: None,
            control_min_integrity_level: 8_192,
            source_path: None,
        }
    }

    #[test]
    fn validates_absolute_secret_free_config() {
        config().validate().expect("valid config");
        let mut invalid = config();
        invalid.runner_path = "runner.exe".into();
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn control_pipe_identity_is_all_or_nothing() {
        let mut invalid = config();
        invalid.control_pipe_name = Some(r"\\.\pipe\sandbox-control".into());
        assert!(invalid.validate().is_err());

        let mut valid = config();
        valid.control_pipe_name = Some(r"\\.\pipe\sandbox-control".into());
        valid.control_user_sid = Some("S-1-5-21-1".into());
        valid.validate().expect("complete control identity");

        valid.control_pipe_name = Some(r"C:\not-a-pipe".into());
        assert!(valid.validate().is_err());

        valid.control_pipe_name = Some(r"\\.\pipe\bad*name".into());
        assert!(valid.validate().is_err());

        valid.control_pipe_name = Some(r"\\.\pipe\".into());
        assert!(valid.validate().is_err());
    }

    #[test]
    fn lpac_requires_explicit_staged_runtime_roots() {
        let mut invalid = config();
        invalid.read_isolation_backend = ReadIsolationBackendKind::AppContainer;
        invalid.app_container_less_privileged = true;
        assert!(invalid.validate().is_err());

        invalid
            .lpac_runtime_roots
            .push(abs(r"ProgramData\Sandbox\lpac"));
        invalid.validate().expect("absolute staged root is valid");

        invalid.lpac_runtime_roots[0] = "lpac".into();
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn registered_tools_require_absolute_executables_and_roots() {
        let mut config = config();
        config
            .registered_tools
            .push(crate::policy_catalog::RegisteredTool {
                tool_id: "cargo".into(),
                command_name: "cargo".into(),
                absolute_executable: abs(r"tooling\cargo.exe").to_string_lossy().into_owned(),
                version: None,
                runtime_roots: vec![abs("tooling").to_string_lossy().into_owned()],
                policy_compatible: true,
                prefix_args: vec![],
                runtime_profile_id: None,
                launcher_kind: agent_sandbox_core::LauncherKind::Direct,
            });
        config
            .validate()
            .expect("absolute registered tool is valid");
        config.registered_tools[0].absolute_executable = "cargo.exe".into();
        assert!(config.validate().is_err());
    }
}
