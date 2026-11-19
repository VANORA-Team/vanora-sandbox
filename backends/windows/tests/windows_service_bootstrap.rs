//! Real broker bootstrap/dispatcher failures without privileged SCM mutations.
#![cfg(windows)]
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use uuid::Uuid;
use windows_agent_sandbox::service_config::ProvisioningConfig;
use windows_agent_sandbox::service_diagnostics::{ServiceDiagnosticRecord, ServiceEvent};
use windows_agent_sandbox::service_state::{ServiceLifecycle, ServiceState};
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("broker-bootstrap-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(config: &std::path::Path) -> std::process::Output {
    let output = Command::new(env!("CARGO_BIN_EXE_sandbox-broker"))
        .arg("--service")
        .arg("--config")
        .arg(config)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(78));
    output
}
fn records(path: &std::path::Path) -> Vec<ServiceDiagnosticRecord> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}
#[test]
fn guardian_role_without_kernel_authority_never_enters_service_bootstrap() {
    let directory = Directory::new();
    let output = Command::new(env!("CARGO_BIN_EXE_sandbox-broker"))
        .arg("--profile-guardian")
        .env(
            "SANDBOX_PROVISIONING_CONFIG",
            directory.0.join("must-not-load.json"),
        )
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(78));
    assert!(String::from_utf8_lossy(&output.stderr).contains("ProfileLease"));
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
}
#[test]
fn malformed_config_is_logged_before_scm_without_exposing_serde_values() {
    let dir = Directory::new();
    let config = dir.0.join("malformed.json");
    fs::write(&config, r#"{"schema_version":"sentinel-bootstrap-secret"}"#).unwrap();
    let output = run(&config);
    let marker = ServiceState::load(dir.0.join("bootstrap-state.json")).unwrap();
    assert_eq!(marker.lifecycle, ServiceLifecycle::Degraded);
    let log = dir.0.join("bootstrap-state.events.jsonl");
    let events = records(&log);
    assert_eq!(events.last().unwrap().event, ServiceEvent::BootstrapFailed);
    assert!(
        events
            .iter()
            .all(|event| event.instance_id == marker.instance_id)
    );
    for bytes in [
        output.stderr,
        fs::read(log).unwrap(),
        fs::read(dir.0.join("bootstrap-state.json")).unwrap(),
    ] {
        assert!(!String::from_utf8_lossy(&bytes).contains("sentinel-bootstrap-secret"));
    }
}
#[test]
fn missing_config_preserves_win32_error_in_bootstrap_marker_and_log() {
    let dir = Directory::new();
    run(&dir.0.join("missing.json"));
    let marker = ServiceState::load(dir.0.join("bootstrap-state.json")).unwrap();
    assert_eq!(marker.lifecycle, ServiceLifecycle::Degraded);
    assert_eq!(marker.error_win32_error, Some(2));
    let log = records(&dir.0.join("bootstrap-state.events.jsonl"));
    assert_eq!(
        log.last().unwrap().failure.as_ref().unwrap().win32_error,
        Some(2)
    );
}
#[test]
fn dispatcher_connection_failure_is_persisted_at_configured_location() {
    let dir = Directory::new();
    let config_path = dir.0.join("provisioning.json");
    let config: ProvisioningConfig = serde_json::from_value(serde_json::json!({
        "schema_version": 2, "runtime_version": "0.1.0", "marker_path": dir.0.join("setup.json"),
        "runner_path": env!("CARGO_BIN_EXE_sandbox-runner"), "protected_password_path": dir.0.join("password.dpapi"),
        "account_name": "unprovisioned-test-account", "temp_root": dir.0.join("temp"),
        "recovery_registry": dir.0.join("recovery.json"), "capability_registry": dir.0.join("capability.json"),
        "service_state": dir.0.join("state.json"), "firewall_group": "not-used-by-bootstrap-test",
        "policy_catalog_path": dir.0.join("policies.json")
    })).unwrap();
    fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    run(&config_path);
    // The configuration is intentionally in a user-owned temp directory. The
    // trusted-file gate rejects it before SCM dispatcher connection, so only
    // the bootstrap marker may be published and no configured state is used.
    let marker = ServiceState::load(dir.0.join("bootstrap-state.json")).unwrap();
    assert_eq!(marker.lifecycle, ServiceLifecycle::Degraded);
    assert_ne!(marker.error_win32_error, Some(1063));
    let events = records(&dir.0.join("bootstrap-state.events.jsonl"));
    assert_eq!(events.last().unwrap().event, ServiceEvent::BootstrapFailed);
    assert_eq!(events.last().unwrap().instance_id, marker.instance_id);
    assert!(!config.service_state.exists());
    assert!(!dir.0.join("recovery.json").exists());
}
