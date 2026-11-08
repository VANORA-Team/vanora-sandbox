//! Durable, bounded service lifecycle diagnostics. No command/environment/error
//! message text is serialized; failures contain only structured metadata.
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

use crate::error::{ErrorStage, ResourceDiagnostic, SandboxError};
use crate::service_state::{ServiceLifecycle, ServiceState, service_instance_id};

static PERSISTENCE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
const MAX_LOG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceEvent {
    BootstrapStarting,
    BootstrapConfigLoaded,
    BootstrapFailed,
    DispatcherFailed,
    HandlerRegistrationFailed,
    ServiceStarting,
    ApplicationStarted,
    ControlEndpointPrepared,
    ControlListenerFailed,
    ServiceReady,
    StartupFailed,
    ScmStatusFailed,
    ServiceStopping,
    ServiceStopped,
    ShutdownFailed,
    CleanupFailed,
    SessionDegraded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureSummary {
    pub stage: ErrorStage,
    pub api: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub win32_error: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    pub backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceDiagnostic>,
}

impl From<&SandboxError> for FailureSummary {
    fn from(error: &SandboxError) -> Self {
        Self {
            stage: error.stage,
            api: safe_api_label(&error.api),
            win32_error: error.win32_error,
            session_id: error.session_id,
            policy_hash: error
                .policy_hash
                .as_ref()
                .filter(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
                .cloned(),
            backend: if error.backend == "windows-elevated" {
                error.backend.clone()
            } else {
                "unknown".into()
            },
            resource: error.resource.clone(),
        }
    }
}

pub(crate) fn safe_api_label(value: &str) -> String {
    if value.len() > 160
        || value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:.()/ -".contains(&b))
    {
        "redacted-api-label".into()
    } else {
        value.to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDiagnosticRecord {
    pub schema_version: u32,
    pub instance_id: Uuid,
    pub process_id: u32,
    pub timestamp_unix_ms: u128,
    pub event: ServiceEvent,
    pub lifecycle: ServiceLifecycle,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<FailureSummary>,
}

#[derive(Debug, Clone)]
pub struct ServiceDiagnostics {
    state_path: PathBuf,
    log_path: PathBuf,
    runtime_version: String,
    max_log_bytes: u64,
}

impl ServiceDiagnostics {
    pub fn new(
        state_path: PathBuf,
        runtime_version: impl Into<String>,
    ) -> Result<Self, SandboxError> {
        if !state_path.is_absolute() || state_path.file_name().is_none() {
            return Err(diagnostic_error(
                "diagnostic state path must be an absolute file path",
            ));
        }
        let runtime_version = runtime_version.into();
        if runtime_version.trim().is_empty() {
            return Err(diagnostic_error("runtime version is empty"));
        }
        let log_path = state_path.with_extension("events.jsonl");
        if log_path == state_path {
            return Err(diagnostic_error(
                "state marker and event log must use distinct paths",
            ));
        }
        Ok(Self {
            log_path,
            state_path,
            runtime_version,
            max_log_bytes: MAX_LOG_BYTES,
        })
    }

    /// Before a valid config exists, diagnostics use only the admin-selected
    /// absolute config parent. Paths inside malformed JSON are never trusted.
    pub fn bootstrap(config_path: &Path) -> Result<Self, SandboxError> {
        if !config_path.is_absolute() {
            return Err(diagnostic_error(
                "provisioning config path must be absolute",
            ));
        }
        let parent = config_path
            .parent()
            .ok_or_else(|| diagnostic_error("config has no parent"))?;
        Self::new(
            parent.join("bootstrap-state.json"),
            env!("CARGO_PKG_VERSION"),
        )
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// A successful transition requires both the event and marker to be durable.
    /// In particular, log failure must never publish a ready marker.
    pub fn transition(
        &self,
        lifecycle: ServiceLifecycle,
        event: ServiceEvent,
    ) -> Result<(), SandboxError> {
        let _guard = persistence_lock()?;
        self.append_unlocked(lifecycle, event, None)?;
        self.write_marker(lifecycle, None)
    }

    pub fn event(
        &self,
        lifecycle: ServiceLifecycle,
        event: ServiceEvent,
    ) -> Result<(), SandboxError> {
        let _guard = persistence_lock()?;
        self.append_unlocked(lifecycle, event, None)
    }

    /// Attempt the two independent failure sinks even if one is unavailable.
    /// Report persistence failures to stderr using metadata only.
    pub fn failure(&self, event: ServiceEvent, error: &SandboxError) -> Result<(), SandboxError> {
        let _guard = persistence_lock()?;
        let event_result = self.append_unlocked(ServiceLifecycle::Degraded, event, Some(error));
        let marker_result = self.write_marker(ServiceLifecycle::Degraded, Some(error));
        match (event_result, marker_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(_), Err(_)) => Err(diagnostic_error(
                "both event log and state marker persistence failed",
            )),
        }
    }

    pub fn report_failure(&self, event: ServiceEvent, error: &SandboxError) {
        eprintln!(
            "sandbox-broker {event:?}: {:?}",
            FailureSummary::from(error)
        );
        if let Err(persistence) = self.failure(event, error) {
            eprintln!(
                "sandbox-broker diagnostic persistence failed: {:?}",
                FailureSummary::from(&persistence)
            );
        }
    }

    fn write_marker(
        &self,
        lifecycle: ServiceLifecycle,
        error: Option<&SandboxError>,
    ) -> Result<(), SandboxError> {
        let parent = self
            .state_path
            .parent()
            .ok_or_else(|| diagnostic_error("marker has no parent"))?;
        reject_reparse_parents(parent)?;
        let mut state = ServiceState::new(&self.runtime_version, lifecycle);
        if let Some(error) = error {
            state = state.with_error(error);
        }
        state.write_atomic(&self.state_path)
    }

    fn append_unlocked(
        &self,
        lifecycle: ServiceLifecycle,
        event: ServiceEvent,
        error: Option<&SandboxError>,
    ) -> Result<(), SandboxError> {
        let record = ServiceDiagnosticRecord {
            schema_version: 1,
            instance_id: service_instance_id(),
            process_id: std::process::id(),
            timestamp_unix_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            event,
            lifecycle,
            failure: error.map(FailureSummary::from),
        };
        let mut bytes =
            serde_json::to_vec(&record).map_err(|_| diagnostic_error("cannot encode event"))?;
        bytes.push(b'\n');
        let parent = self
            .log_path
            .parent()
            .ok_or_else(|| diagnostic_error("log has no parent"))?;
        reject_reparse_parents(parent)?;
        fs::create_dir_all(parent).map_err(|e| diagnostic_io("create diagnostics directory", e))?;
        if let Ok(metadata) = fs::symlink_metadata(&self.log_path) {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(diagnostic_error("event log is not a regular file"));
            }
            if metadata.len().saturating_add(bytes.len() as u64) > self.max_log_bytes {
                let backup = self.log_path.with_extension("jsonl.1");
                match fs::remove_file(&backup) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(diagnostic_io("remove previous log backup", e)),
                }
                fs::rename(&self.log_path, backup)
                    .map_err(|e| diagnostic_io("rotate event log", e))?;
            }
        }
        let mut options = OpenOptions::new();
        options.append(true).create(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options
                .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
                .custom_flags(
                    windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
                );
        }
        let mut file = options
            .open(&self.log_path)
            .map_err(|e| diagnostic_io("open event log", e))?;
        reject_linked_log(&file)?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| diagnostic_io("persist event log", e))
    }
}

fn persistence_lock() -> Result<std::sync::MutexGuard<'static, ()>, SandboxError> {
    PERSISTENCE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|_| diagnostic_error("diagnostics lock poisoned"))
}
fn reject_reparse_parents(parent: &Path) -> Result<(), SandboxError> {
    for path in parent.ancestors() {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if metadata.file_attributes()
                        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                        != 0
                    {
                        return Err(diagnostic_error("diagnostics parent is a reparse point"));
                    }
                }
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(diagnostic_error(
                        "diagnostics parent is not a regular directory",
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(diagnostic_io("inspect diagnostics parent", error)),
        }
    }
    Ok(())
}
fn reject_linked_log(file: &fs::File) -> Result<(), SandboxError> {
    if !file
        .metadata()
        .map_err(|e| diagnostic_io("inspect event log", e))?
        .is_file()
    {
        return Err(diagnostic_error("event log is not a file"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(diagnostic_io(
                "inspect event log identity",
                std::io::Error::last_os_error(),
            ));
        }
        if info.nNumberOfLinks != 1 || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(diagnostic_error("event log is linked or a reparse point"));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file
            .metadata()
            .map_err(|e| diagnostic_io("inspect event log links", e))?
            .nlink()
            != 1
        {
            return Err(diagnostic_error("event log has multiple links"));
        }
    }
    Ok(())
}
fn diagnostic_error(message: &str) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "ServiceDiagnostics", message)
}
fn diagnostic_io(api: &str, error: std::io::Error) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, api, "diagnostic I/O failed")
        .with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("service-diagnostics-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn failure_records_preserve_identity_and_codes_without_sensitive_text() {
        let dir = Directory::new();
        let state = dir.0.join("state.json");
        let diagnostics = ServiceDiagnostics::new(state.clone(), "0.1.0").unwrap();
        diagnostics
            .transition(ServiceLifecycle::Starting, ServiceEvent::ServiceStarting)
            .unwrap();
        let initial = ServiceState::load(&state).unwrap();
        let session = Uuid::new_v4();
        let error = SandboxError::new(
            ErrorStage::TokenCreate,
            "LogonUserW",
            "password=sentinel-secret env=private-arguments",
        )
        .with_win32_error(1326)
        .with_session(session)
        .with_policy_hash("a".repeat(64));
        diagnostics
            .failure(ServiceEvent::StartupFailed, &error)
            .unwrap();
        let marker = ServiceState::load(&state).unwrap();
        assert_eq!(marker.instance_id, initial.instance_id);
        assert_eq!(marker.lifecycle, ServiceLifecycle::Degraded);
        assert_eq!(marker.error_win32_error, Some(1326));
        assert_eq!(marker.error_session_id, Some(session));
        let encoded = fs::read_to_string(diagnostics.log_path()).unwrap();
        let records = encoded
            .lines()
            .map(|line| serde_json::from_str::<ServiceDiagnosticRecord>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].instance_id, marker.instance_id);
        assert_eq!(
            records[1].failure.as_ref().unwrap().policy_hash.as_deref(),
            Some("a".repeat(64).as_str())
        );
        for text in [encoded, fs::read_to_string(&state).unwrap()] {
            assert!(!text.contains("sentinel-secret"));
            assert!(!text.contains("private-arguments"));
        }
    }
    #[test]
    fn failed_log_cannot_publish_ready_but_failure_marker_is_attempted() {
        let dir = Directory::new();
        let state = dir.0.join("state.json");
        let diagnostics = ServiceDiagnostics::new(state.clone(), "0.1.0").unwrap();
        fs::create_dir(diagnostics.log_path()).unwrap();
        let error = diagnostics
            .transition(ServiceLifecycle::Ready, ServiceEvent::ServiceReady)
            .unwrap_err();
        assert!(!state.exists());
        assert!(
            diagnostics
                .failure(ServiceEvent::StartupFailed, &error)
                .is_err()
        );
        assert_eq!(
            ServiceState::load(&state).unwrap().lifecycle,
            ServiceLifecycle::Degraded
        );
    }
    #[test]
    fn failure_event_survives_unwritable_marker() {
        let dir = Directory::new();
        let state = dir.0.join("state.json");
        fs::create_dir(&state).unwrap();
        let diagnostics = ServiceDiagnostics::new(state, "0.1.0").unwrap();
        assert!(
            diagnostics
                .failure(ServiceEvent::StartupFailed, &diagnostic_error("test"))
                .is_err()
        );
        let record: ServiceDiagnosticRecord =
            serde_json::from_str(fs::read_to_string(diagnostics.log_path()).unwrap().trim())
                .unwrap();
        assert_eq!(record.event, ServiceEvent::StartupFailed);
    }
    #[test]
    fn log_rotation_keeps_one_bounded_backup() {
        let dir = Directory::new();
        let mut diagnostics = ServiceDiagnostics::new(dir.0.join("state.json"), "0.1.0").unwrap();
        diagnostics.max_log_bytes = 512;
        for _ in 0..12 {
            diagnostics
                .event(ServiceLifecycle::Starting, ServiceEvent::ApplicationStarted)
                .unwrap();
        }
        for path in [
            diagnostics.log_path.clone(),
            diagnostics.log_path.with_extension("jsonl.1"),
        ] {
            assert!(fs::metadata(&path).unwrap().len() <= 512);
            for line in fs::read_to_string(path).unwrap().lines() {
                serde_json::from_str::<ServiceDiagnosticRecord>(line).unwrap();
            }
        }
    }
    #[test]
    fn linked_log_is_rejected_without_modifying_its_target() {
        let dir = Directory::new();
        let target = dir.0.join("unrelated.txt");
        fs::write(&target, "unrelated-content").unwrap();
        let diagnostics = ServiceDiagnostics::new(dir.0.join("state.json"), "0.1.0").unwrap();
        fs::hard_link(&target, diagnostics.log_path()).unwrap();
        assert!(
            diagnostics
                .event(ServiceLifecycle::Starting, ServiceEvent::ServiceStarting)
                .is_err()
        );
        assert_eq!(fs::read_to_string(target).unwrap(), "unrelated-content");
    }
}
