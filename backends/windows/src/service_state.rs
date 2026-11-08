use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use crate::error::{ErrorStage, ResourceDiagnostic, SandboxError};

pub const SERVICE_STATE_SCHEMA: u32 = 1;

pub(crate) fn service_instance_id() -> Uuid {
    static INSTANCE: OnceLock<Uuid> = OnceLock::new();
    *INSTANCE.get_or_init(Uuid::new_v4)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceLifecycle {
    Starting,
    Ready,
    Degraded,
    Stopping,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadyGate {
    Starting,
    Ready,
    Degraded,
    BlockedByRecovery,
    Stopping,
    Stopped,
    StoppedWithRecoveryPending,
}

fn default_ready_gate() -> ReadyGate {
    ReadyGate::Starting
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceState {
    pub schema_version: u32,
    pub runtime_version: String,
    pub instance_id: Uuid,
    pub lifecycle: ServiceLifecycle,
    #[serde(default = "default_ready_gate")]
    pub ready_gate: ReadyGate,
    pub updated_unix_ms: u128,
    #[serde(default)]
    pub recovery_pending_count: usize,
    #[serde(default)]
    pub degraded_session_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_stage: Option<ErrorStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_api: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_win32_error: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_session_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_policy_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_resource: Option<ResourceDiagnostic>,
}

impl ServiceState {
    pub fn new(runtime_version: impl Into<String>, lifecycle: ServiceLifecycle) -> Self {
        Self {
            schema_version: SERVICE_STATE_SCHEMA,
            runtime_version: runtime_version.into(),
            instance_id: service_instance_id(),
            lifecycle,
            ready_gate: match lifecycle {
                ServiceLifecycle::Starting => ReadyGate::Starting,
                ServiceLifecycle::Ready => ReadyGate::Ready,
                ServiceLifecycle::Degraded => ReadyGate::Degraded,
                ServiceLifecycle::Stopping => ReadyGate::Stopping,
                ServiceLifecycle::Stopped => ReadyGate::Stopped,
            },
            updated_unix_ms: now_ms(),
            recovery_pending_count: 0,
            degraded_session_count: 0,
            error_stage: None,
            error_api: None,
            error_message: None,
            error_win32_error: None,
            error_session_id: None,
            error_policy_hash: None,
            error_backend: None,
            error_resource: None,
        }
    }

    pub fn with_error(mut self, error: &SandboxError) -> Self {
        let summary = crate::service_diagnostics::FailureSummary::from(error);
        self.error_stage = Some(summary.stage);
        self.error_api = Some(summary.api);
        self.error_message =
            Some("operation failed; inspect structured diagnostic metadata".into());
        self.error_win32_error = summary.win32_error;
        self.error_session_id = summary.session_id;
        self.error_policy_hash = summary.policy_hash;
        self.error_backend = Some(summary.backend);
        self.error_resource = summary.resource;
        self.ready_gate = if matches!(summary.stage, ErrorStage::Acl) {
            ReadyGate::BlockedByRecovery
        } else {
            ReadyGate::Degraded
        };
        self.updated_unix_ms = now_ms();
        self
    }

    pub fn with_recovery_counts(
        mut self,
        recovery_pending_count: usize,
        degraded_session_count: usize,
    ) -> Self {
        self.recovery_pending_count = recovery_pending_count;
        self.degraded_session_count = degraded_session_count;
        if recovery_pending_count > 0 {
            self.ready_gate = match self.lifecycle {
                ServiceLifecycle::Stopped => ReadyGate::StoppedWithRecoveryPending,
                ServiceLifecycle::Stopping => ReadyGate::Stopping,
                _ => ReadyGate::BlockedByRecovery,
            };
        }
        self
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let bytes =
            fs::read(path.as_ref()).map_err(|error| state_io("read service state", error))?;
        let state: Self = serde_json::from_slice(&bytes)
            .map_err(|error| state_error(format!("invalid service state: {error}")))?;
        state.validate()?;
        Ok(state)
    }

    pub fn write_atomic(&self, path: impl AsRef<Path>) -> Result<(), SandboxError> {
        self.validate()?;
        let path = path.as_ref();
        let parent = path
            .parent()
            .ok_or_else(|| state_error("service state has no parent directory"))?;
        fs::create_dir_all(parent)
            .map_err(|error| state_io("create service state directory", error))?;
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| state_error("service state filename is invalid"))?;
        let temp = parent.join(format!(".{name}.{}.tmp", Uuid::new_v4()));
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| state_error(format!("serialize service state: {error}")))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| state_io("create service state temp", error))?;
        if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(&temp);
            return Err(state_io("flush service state temp", error));
        }
        let replace = {
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                use windows_sys::Win32::Storage::FileSystem::{
                    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
                };
                let source = temp
                    .as_os_str()
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect::<Vec<_>>();
                let destination = path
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
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            }
            #[cfg(not(windows))]
            {
                fs::rename(&temp, path)
            }
        };
        if let Err(error) = replace {
            let _ = fs::remove_file(&temp);
            return Err(state_io("replace service state", error));
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), SandboxError> {
        if self.schema_version != SERVICE_STATE_SCHEMA || self.runtime_version.trim().is_empty() {
            return Err(state_error(
                "service state schema or runtime version is invalid",
            ));
        }
        if self
            .error_api
            .as_deref()
            .is_some_and(|value| value.contains('\0'))
            || self
                .error_message
                .as_deref()
                .is_some_and(|value| value.contains('\0'))
        {
            return Err(state_error("service state error contains NUL"));
        }
        Ok(())
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis())
        .unwrap_or(0)
}

fn state_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "ServiceState", message)
}

fn state_io(api: &'static str, error: io::Error) -> SandboxError {
    state_error(format!("{api}: {error}"))
        .with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trips_without_sensitive_fields() {
        let directory = std::env::temp_dir().join(format!("service-state-{}", Uuid::new_v4()));
        let path = directory.join("state.json");
        let state = ServiceState::new("0.1.0", ServiceLifecycle::Ready);
        state.write_atomic(&path).expect("write");
        let loaded = ServiceState::load(&path).expect("load");
        assert_eq!(loaded.lifecycle, ServiceLifecycle::Ready);
        assert!(loaded.error_message.is_none());
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn stopped_state_is_a_valid_terminal_marker() {
        let directory =
            std::env::temp_dir().join(format!("service-state-stopped-{}", Uuid::new_v4()));
        let path = directory.join("state.json");
        ServiceState::new("0.1.0", ServiceLifecycle::Stopped)
            .write_atomic(&path)
            .expect("write stopped state");
        assert_eq!(
            ServiceState::load(&path)
                .expect("load stopped state")
                .lifecycle,
            ServiceLifecycle::Stopped
        );
        let _ = fs::remove_dir_all(directory);
    }
}
