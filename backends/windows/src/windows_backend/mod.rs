//! Windows-only enforcement primitives for the second implementation phase.
//!
//! These wrappers are intentionally kept below the policy/broker layer. They
//! accept broker-produced values and never parse agent-provided account names,
//! ACL masks, or executable paths as authority. Every failure is returned as a
//! structured error; callers must not retry with the ambient token.

mod account;
mod acl;
mod app_container;
mod control;
mod coordinator;
mod deny_write;
mod desktop;
mod firewall;
mod handles;
mod impersonation;
mod job;
mod local_group;
mod loopback;
mod pipe;
mod process;
mod profile;
mod pty;
mod read_isolation;
mod secret;
mod service_application;
mod token;
mod trusted_file;
mod ui_language;
mod user_sandbox;
mod wfp;
mod workspace_access;

pub use account::{AccountPassword, AccountToken, SandboxAccount};
pub use acl::{
    AclSnapshot, AclTransaction, DENY_WRITE_PERMISSIONS, READ_ROOT_PERMISSIONS,
    WORKSPACE_CHILD_PERMISSIONS, WORKSPACE_ROOT_PERMISSIONS, WORKSPACE_WRITE_PERMISSIONS,
    apply_app_container_write_root, apply_materialized_deny_read, apply_materialized_deny_write,
    apply_read_root, apply_writable_root, ensure_account_profile_guard,
    ensure_attribute_read_grant, ensure_delete_child_guard, ensure_git_metadata_guard,
    ensure_parent_delete_guard, ensure_persistent_workspace_grant, has_inheritable_allow_ace,
    materialize_and_apply_deny_read, materialize_and_apply_deny_write,
    parent_delete_guard_is_current, remove_attribute_read_grant, workspace_grant_is_current,
    writable_root_acl_paths,
};
pub use app_container::{AppContainerIdentity, AppContainerProcessSpec, AppContainerProfile};
pub use control::{
    ControlConnection, ControlPeerAuthenticator, ControlPipeServer, MAX_CONTROL_CONNECTIONS,
};
pub use coordinator::{
    CapabilityProvisioner, StartupReport, StaticCapabilityProvisioner, WindowsCoordinatorBackend,
    WindowsCoordinatorConfig, session_restricting_sids,
};
pub(crate) use deny_write::is_deny_write_placeholder;
pub use desktop::PrivateDesktop;
pub use firewall::{FirewallRuleInventory, NetFwBackend};
pub use handles::{OwnedHandle, OwnedSid};
pub use job::{JobLimits, JobObject};
pub use local_group::{LocalGroupCapabilityProvisioner, lookup_local_account_sid};
pub use pipe::{NamedPipeClient, NamedPipeServer, NamedPipeSpec, PipeConnection};
pub use process::{ProcessSpec, SpawnedProcess, reap_recorded_process};
pub use profile::run_profile_guardian;
pub use pty::{ConPty, ConPtyStreams};
pub use read_isolation::{AppContainerReadIsolation, AppContainerReadMonitor, MxcReadIsolation};
pub use secret::{SecretBytes, protect_machine, unprotect_machine};
pub use service_application::ProvisionedServiceApplication;
pub use token::{AppContainerToken, RestrictedToken, RestrictedTokenSpec};
pub(crate) use trusted_file::{canonical_directory, open_trusted_file, read_trusted_file};
pub use user_sandbox::WindowsUserSandbox;
pub use wfp::{WfpBackend, WfpLayerFacts};
pub(crate) use workspace_access::check_workspace_request;

use crate::error::{ErrorStage, SandboxError};
use windows_sys::Win32::Foundation::GetLastError;

pub(crate) fn win32_error(stage: ErrorStage, api: &'static str) -> SandboxError {
    SandboxError::new(stage, api, "Windows API call failed")
        .with_win32_error(unsafe { GetLastError() })
}

pub(crate) fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}
