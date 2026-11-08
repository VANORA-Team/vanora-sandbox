use serde::{Deserialize, Serialize};
use std::fmt;

use crate::api::SessionId;

/// The operation stage that produced a structured sandbox failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorStage {
    Setup,
    PolicyResolve,
    PolicyAuthorize,
    SessionCreate,
    Ipc,
    RunnerVerify,
    TokenCreate,
    ProcessCreate,
    JobCreate,
    StdioCreate,
    Firewall,
    Acl,
    Desktop,
    Terminate,
}

/// A failure that is safe to return to an Agent or write to structured logs.
///
/// Sensitive command arguments, passwords and complete environment blocks are
/// deliberately absent.  `win32_error` is optional because policy and IPC
/// errors do not always originate in a Win32 API call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxError {
    pub stage: ErrorStage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub win32_error: Option<u32>,
    pub api: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    pub backend: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceDiagnostic {
    pub kind: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_descriptor_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_descriptor_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_semantic_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_semantic_hash: Option<String>,
}

impl SandboxError {
    pub fn new(stage: ErrorStage, api: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            stage,
            win32_error: None,
            api: api.into(),
            session_id: None,
            policy_hash: None,
            backend: "windows-elevated".to_owned(),
            message: message.into(),
            resource: None,
        }
    }

    pub fn with_session(mut self, session_id: SessionId) -> Self {
        self.session_id = Some(session_id);
        self
    }

    pub fn with_policy_hash(mut self, policy_hash: impl Into<String>) -> Self {
        self.policy_hash = Some(policy_hash.into());
        self
    }

    pub fn with_win32_error(mut self, code: u32) -> Self {
        self.win32_error = Some(code);
        self
    }

    pub fn with_backend(mut self, backend: impl Into<String>) -> Self {
        self.backend = backend.into();
        self
    }

    pub fn with_resource(mut self, resource: ResourceDiagnostic) -> Self {
        self.resource = Some(resource);
        self
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}: {}", self.stage, self.api, self.message)?;
        if let Some(code) = self.win32_error {
            write!(f, " (Win32 error {code})")?;
        }
        if let Some(session) = self.session_id {
            write!(f, " [session {session}]")?;
        }
        Ok(())
    }
}

impl std::error::Error for SandboxError {}

impl fmt::Display for ErrorStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Setup => "setup",
            Self::PolicyResolve => "policy_resolve",
            Self::PolicyAuthorize => "policy_authorize",
            Self::SessionCreate => "session_create",
            Self::Ipc => "ipc",
            Self::RunnerVerify => "runner_verify",
            Self::TokenCreate => "token_create",
            Self::ProcessCreate => "process_create",
            Self::JobCreate => "job_create",
            Self::StdioCreate => "stdio_create",
            Self::Firewall => "firewall",
            Self::Acl => "acl",
            Self::Desktop => "desktop",
            Self::Terminate => "terminate",
        })
    }
}
