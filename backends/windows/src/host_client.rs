//! Windows adapter for the stable host client.
//!
//! This module only translates high-level requests to the existing
//! authenticated control-pipe messages.  Token, ACL, WFP, desktop and runner
//! authority remain in the broker/service.

use agent_sandbox_core::SpawnContext;
use agent_sandbox_core::host_client::{
    HostError, HostErrorStage, HostTransport, ResolvedProfile, RunOptions, SandboxHost,
    SandboxHostConfig, ToolDescriptor,
};
use agent_sandbox_core::{BackendCapabilities, SandboxEvent, SessionId, WorkloadId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::api::{Environment, SpawnRequest};
use crate::control::{ControlMessage, ControlReply};
use crate::frontend_adapter::{WindowsControlPipeTransport, WindowsControlTransport};
use crate::ipc::{IpcFrame, IpcMessage};
use crate::policy_catalog::{
    PolicyReference, RegisteredTool, SessionConstraints, WorkspaceDescriptor,
};

#[derive(Debug)]
pub struct WindowsHostTransport<T> {
    transport: T,
    active: BTreeMap<SessionId, WorkloadId>,
    profile_cache: BTreeMap<String, ResolvedProfile>,
    session_policy_hash: BTreeMap<SessionId, String>,
    sidecar_child: Option<std::process::Child>,
    read_only: bool,
}

impl WindowsHostTransport<WindowsControlPipeTransport> {
    pub fn connect_service_host(
        profile: impl Into<String>,
        pipe_name: &str,
    ) -> Result<SandboxHost, HostError> {
        let config = SandboxHostConfig::service(profile, pipe_name)?;
        let transport = Self::connect_service(pipe_name)?;
        SandboxHost::connect_with_transport(config, Box::new(transport))
    }

    pub fn connect_sidecar_host(
        profile: impl Into<String>,
        broker_path: &Path,
        trusted_config: &Path,
        parent_pid: Option<u32>,
    ) -> Result<SandboxHost, HostError> {
        let config = SandboxHostConfig::sidecar(profile, broker_path, trusted_config)?;
        let transport = Self::connect_sidecar(broker_path, trusted_config, parent_pid)?;
        SandboxHost::connect_with_transport(config, Box::new(transport))
    }

    pub fn connect_service(pipe_name: &str) -> Result<Self, HostError> {
        let transport = WindowsControlPipeTransport::connect(pipe_name).map_err(map_error)?;
        Ok(Self::new(transport))
    }

    /// Start a broker sidecar on a random private pipe.  The broker is passed
    /// only a trusted configuration path and a parent PID; it remains the
    /// authority for ACLs, policy and workload cleanup.
    pub fn connect_sidecar(
        broker_path: &Path,
        trusted_config: &Path,
        parent_pid: Option<u32>,
    ) -> Result<Self, HostError> {
        if !broker_path.is_absolute() || !trusted_config.is_absolute() {
            return Err(HostError::configuration(
                "sidecar broker and trusted config paths must be absolute",
            ));
        }
        let pipe_name = format!(r"\\.\pipe\agent-sandbox-sidecar-{}", uuid::Uuid::new_v4());
        let parent_pid = parent_pid.unwrap_or_else(std::process::id);
        let mut command = std::process::Command::new(broker_path);
        command
            .arg("--sidecar")
            .arg("--config")
            .arg(trusted_config)
            .arg("--control-pipe")
            .arg(&pipe_name)
            .arg("--parent-pid")
            .arg(parent_pid.to_string());
        let child = command.spawn().map_err(|_| {
            HostError::new(
                HostErrorStage::BrokerUnavailable,
                "failed to start sandbox broker sidecar",
            )
        })?;
        let transport = match WindowsControlPipeTransport::connect(&pipe_name) {
            Ok(transport) => transport,
            Err(error) => {
                let mut child = child;
                let _ = child.kill();
                let _ = child.wait();
                return Err(map_error(error));
            }
        };
        let mut result = Self::new(transport);
        result.sidecar_child = Some(child);
        Ok(result)
    }
}

impl<T> WindowsHostTransport<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            active: BTreeMap::new(),
            profile_cache: BTreeMap::new(),
            session_policy_hash: BTreeMap::new(),
            sidecar_child: None,
            read_only: false,
        }
    }

    /// Makes every session of this transport read-only: the workspace and the
    /// policy's other write roots are readable but not writable, and only the
    /// session's temp folder can be written.
    ///
    /// The mode belongs to the transport, not to a command, because the host
    /// client reuses a session by policy and network mode alone. A host that
    /// changes mode opens a new transport, which releases the old session.
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn into_inner(mut self) -> T {
        if let Some(mut child) = self.sidecar_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.transport
    }
}

impl<T: WindowsControlTransport + Send> WindowsHostTransport<T> {
    /// Whether both this client and the connected broker support read-only sessions.
    pub fn supports_read_only(&self) -> bool {
        use crate::control::{CONTROL_FEATURES, FEATURE_READ_ONLY};
        CONTROL_FEATURES.contains(&FEATURE_READ_ONLY)
            && self
                .transport
                .features()
                .iter()
                .any(|feature| feature == FEATURE_READ_ONLY)
    }

    /// Whether both this client and the connected broker carry output in hex.
    pub fn supports_hex_output(&self) -> bool {
        use crate::control::{CONTROL_FEATURES, FEATURE_HEX_OUTPUT};
        CONTROL_FEATURES.contains(&FEATURE_HEX_OUTPUT)
            && self
                .transport
                .features()
                .iter()
                .any(|feature| feature == FEATURE_HEX_OUTPUT)
    }

    /// Asks the broker for the workspace of a command in `cwd` under the
    /// published policy `profile`: the one that contains `cwd`, or else
    /// `root`, or `cwd` itself, opened as a new one. The returned policy id is
    /// the profile to run the command under.
    pub fn open_workspace(
        &mut self,
        profile: &str,
        cwd: &str,
        root: &str,
    ) -> Result<WorkspaceDescriptor, HostError> {
        match self.request(ControlMessage::OpenWorkspace {
            profile: profile.into(),
            cwd: cwd.into(),
            root: root.into(),
        })? {
            ControlReply::Workspace(workspace) => Ok(workspace),
            other => Err(protocol_error(format!(
                "expected workspace reply, received {other:?}"
            ))),
        }
    }
}

impl<T: WindowsControlTransport + Send> HostTransport for WindowsHostTransport<T> {
    fn capabilities(&mut self) -> Result<BackendCapabilities, HostError> {
        Ok(BackendCapabilities {
            backend: agent_sandbox_core::BackendKind::Windows,
            // The same claim the frontend adapter makes: the account-based
            // isolation does not confine every read at object level, which
            // callers deciding what to trust should know.
            enforcement: agent_sandbox_core::Enforcement::Partial,
            capabilities: vec![
                agent_sandbox_core::Capability::FilesystemWriteIsolation,
                agent_sandbox_core::Capability::ReadIsolation,
                agent_sandbox_core::Capability::NetworkIsolation,
                agent_sandbox_core::Capability::ProcessTreeIsolation,
                agent_sandbox_core::Capability::InteractiveDesktop,
                agent_sandbox_core::Capability::Pseudoconsole,
                agent_sandbox_core::Capability::AuthenticatedControl,
                agent_sandbox_core::Capability::CrashRecovery,
            ],
            limitations: crate::frontend_adapter::windows_limitations(),
            protocol_version: agent_sandbox_core::host_client::HOST_CLIENT_PROTOCOL_VERSION,
            security: agent_sandbox_core::SecurityModel::unavailable(
                "broker supplied security details are intentionally opaque",
            ),
        })
    }

    fn resolve_profile(&mut self, profile: &str) -> Result<ResolvedProfile, HostError> {
        if let Some(value) = self.profile_cache.get(profile) {
            return Ok(value.clone());
        }
        let reply = self.request(ControlMessage::ListPolicies)?;
        let policies = match reply {
            ControlReply::Policies(values) => values,
            other => {
                return Err(protocol_error(format!(
                    "expected policy list, received {other:?}"
                )));
            }
        };
        let policy = policies
            .into_iter()
            .find(|value| value.id == profile)
            .ok_or_else(|| {
                HostError::new(
                    HostErrorStage::Authorization,
                    "profile is not registered for this caller",
                )
            })?;
        let mut runtime_path = vec![PathBuf::from(r"C:\Windows\System32")];
        if let ControlReply::Tools(tools) = self.request(ControlMessage::ListTools {
            profile: profile.into(),
        })? {
            for tool in tools {
                runtime_path.extend(tool.runtime_roots.into_iter().map(PathBuf::from));
            }
        }
        runtime_path.sort();
        runtime_path.dedup();
        let resolved = ResolvedProfile {
            profile: profile.into(),
            policy_id: policy.id,
            policy_hash: policy.hash,
            // The broker policy still performs the final environment check.
            // This adapter exposes only the fixed set of runtime variables
            // that the host client may synthesize or explicitly override;
            // arbitrary host secrets never enter the allowlist.
            allowed_environment: [
                "PATH",
                "PATHEXT",
                "SYSTEMROOT",
                "COMSPEC",
                "TEMP",
                "TMP",
                "NPM_CONFIG_CACHE",
                "NPM_CONFIG_USERCONFIG",
                "NPM_CONFIG_GLOBALCONFIG",
                "NPM_CONFIG_PREFIX",
                "NPM_CONFIG_UPDATE_NOTIFIER",
                "NPM_CONFIG_FUND",
                "NPM_CONFIG_AUDIT",
                "NPM_CONFIG_OFFLINE",
                "NPM_CONFIG_LOGLEVEL",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "CARGO_TARGET_DIR",
                "CARGO_NET_OFFLINE",
                "GIT_CONFIG_NOSYSTEM",
                "GIT_CONFIG_GLOBAL",
                // `safe.directory` for folders the user trusted; see sandbox-bridge.
                "GIT_CONFIG_COUNT",
                "GIT_CONFIG_KEY_0",
                "GIT_CONFIG_VALUE_0",
                "GIT_CONFIG_KEY_1",
                "GIT_CONFIG_VALUE_1",
                "GIT_TERMINAL_PROMPT",
                "GIT_PAGER",
                "PAGER",
                "CI",
                "PIP_CACHE_DIR",
                "PYTHONUSERBASE",
                "PYTHONNOUSERSITE",
                "PYTHONUNBUFFERED",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            environment_defaults: BTreeMap::new(),
            runtime_path,
        };
        self.profile_cache.insert(profile.into(), resolved.clone());
        Ok(resolved)
    }

    fn resolve_tool(
        &mut self,
        profile: &str,
        command_name: &str,
    ) -> Result<ToolDescriptor, HostError> {
        let reply = self.request(ControlMessage::ResolveTool {
            profile: profile.into(),
            command_name: command_name.into(),
        })?;
        let ControlReply::Tool(tool) = reply else {
            return Err(protocol_error("expected registered tool reply"));
        };
        map_registered_tool(tool)
    }

    fn create_session(
        &mut self,
        profile: &ResolvedProfile,
        options: &RunOptions,
    ) -> Result<SessionId, HostError> {
        // A broker that does not list the feature would refuse the request
        // with a decoding error; say what to do instead. Nothing here may
        // fall back to a writable session.
        if self.read_only && !self.supports_read_only() {
            return Err(HostError::new(
                HostErrorStage::Configuration,
                "the installed sandbox service does not support read-only sessions; upgrade it",
            ));
        }
        let reply = self.request(ControlMessage::CreateSession {
            agent_id: "host-client".into(),
            policy_ref: PolicyReference {
                id: profile.policy_id.clone(),
                hash: profile.policy_hash.clone(),
            },
            constraints: SessionConstraints {
                max_processes: None,
                max_output_bytes: None,
                // The host reuses the session for later commands with other
                // timeouts, so each spawn carries its own (see `spawn`).
                timeout_ms: None,
                // A session can only switch the published policy's network
                // off. A proxy-only request asks for less than the policy may
                // allow (it may be unrestricted), and offline is the only
                // mode certain to stay within it. A caller that wants an
                // administrator's proxy-only policy asks for no restriction
                // (unrestricted), which keeps the policy's own mode.
                offline: matches!(
                    options.network,
                    Some(
                        agent_sandbox_core::NetworkMode::Offline
                            | agent_sandbox_core::NetworkMode::ProxyOnly
                    )
                ),
                disable_local_binding: false,
                read_roots: None,
                write_roots: None,
                environment_allow: None,
                read_only: self.read_only,
            },
        })?;
        match reply {
            ControlReply::Session(session) => {
                self.session_policy_hash
                    .insert(session.session_id, profile.policy_hash.clone());
                Ok(session.session_id)
            }
            other => Err(protocol_error(format!(
                "expected session reply, received {other:?}"
            ))),
        }
    }

    fn spawn(
        &mut self,
        session_id: SessionId,
        executable: &ToolDescriptor,
        argv: &[String],
        cwd: &Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<std::time::Duration>,
    ) -> Result<WorkloadId, HostError> {
        let workload_id = WorkloadId::new_v4();
        if argv.is_empty() {
            return Err(HostError::new(
                HostErrorStage::Configuration,
                "registered tool spawn received an empty argv",
            ));
        }
        if !argv[0].eq_ignore_ascii_case(&executable.command_name) {
            return Err(protocol_error("command does not match resolved tool"));
        }
        let resolved_argv = executable
            .launcher_kind
            .prepare_argv(
                &executable.absolute_executable,
                &executable.prefix_args,
                argv,
            )
            .map_err(HostError::configuration)?;
        let context = SpawnContext {
            command: argv[0].clone(),
            executable: executable.absolute_executable.clone(),
            argv_prefix: executable.prefix_args.clone(),
            cwd: cwd.to_path_buf(),
            environment: environment.clone(),
            runtime_profile_id: executable
                .runtime_profile_id
                .clone()
                .unwrap_or_else(|| "legacy-registered-tool".into()),
            policy_hash: self
                .session_policy_hash
                .get(&session_id)
                .cloned()
                .unwrap_or_default(),
            timeout,
            tty,
            stdin_open: true,
        };
        if context.policy_hash.is_empty() {
            return Err(protocol_error("spawn session has no policy hash"));
        }
        let reply = self.request(ControlMessage::Spawn(SpawnRequest {
            session_id,
            argv: resolved_argv,
            cwd: cwd.to_string_lossy().into_owned(),
            env: Environment {
                values: environment.clone(),
            },
            tty,
            // Whole milliseconds, at least one: the broker rejects zero.
            timeout_ms: timeout
                .map(|value| (value.as_millis().min(u64::MAX as u128) as u64).max(1)),
        }))?;
        if !matches!(reply, ControlReply::Accepted) {
            return Err(protocol_error(format!(
                "expected spawn acceptance, received {reply:?}"
            )));
        }
        self.active.insert(session_id, workload_id);
        Ok(workload_id)
    }

    fn read_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, HostError> {
        let hex_output = self.supports_hex_output();
        let reply = self.request(ControlMessage::ReadEvent {
            session_id,
            hex_output,
        })?;
        match reply {
            ControlReply::NoEvent => Ok(SandboxEvent::NoEvent),
            ControlReply::Event(mut frame) => {
                frame.message = frame
                    .message
                    .from_wire()
                    .map_err(|error| protocol_error(error.message))?;
                self.map_event(session_id, frame)
            }
            other => Err(protocol_error(format!(
                "expected event reply, received {other:?}"
            ))),
        }
    }

    fn write_stdin(&mut self, session_id: SessionId, bytes: &[u8]) -> Result<(), HostError> {
        expect_accepted(self.request(ControlMessage::WriteStdin {
            session_id,
            bytes: bytes.to_vec(),
        })?)
    }

    fn close_stdin(&mut self, session_id: SessionId) -> Result<(), HostError> {
        expect_accepted(self.request(ControlMessage::CloseStdin { session_id })?)
    }

    fn resize(&mut self, session_id: SessionId, rows: u16, cols: u16) -> Result<(), HostError> {
        expect_accepted(self.request(ControlMessage::Resize {
            session_id,
            rows,
            cols,
        })?)
    }

    fn terminate(&mut self, session_id: SessionId, reason: &str) -> Result<(), HostError> {
        expect_accepted(self.request(ControlMessage::Terminate {
            session_id,
            reason: reason.into(),
        })?)
    }

    fn release_session(&mut self, session_id: SessionId) -> Result<(), HostError> {
        let result = expect_accepted(self.request_with_context(
            ControlMessage::ReleaseSession { session_id },
            ErrorContext::Cleanup,
        )?);
        self.active.remove(&session_id);
        self.session_policy_hash.remove(&session_id);
        result
    }

    fn close(&mut self) -> Result<(), HostError> {
        if let Some(mut child) = self.sidecar_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }
}

fn map_registered_tool(tool: RegisteredTool) -> Result<ToolDescriptor, HostError> {
    if !std::path::Path::new(&tool.absolute_executable).is_absolute() {
        return Err(HostError::new(
            HostErrorStage::Protocol,
            "broker returned a non-absolute registered executable",
        ));
    }
    Ok(ToolDescriptor {
        tool_id: tool.tool_id,
        command_name: tool.command_name,
        absolute_executable: PathBuf::from(tool.absolute_executable),
        version: tool.version,
        runtime_roots: tool.runtime_roots.into_iter().map(PathBuf::from).collect(),
        policy_compatible: tool.policy_compatible,
        prefix_args: tool.prefix_args,
        runtime_profile_id: tool.runtime_profile_id,
        launcher_kind: tool.launcher_kind,
    })
}

impl<T: WindowsControlTransport + Send> WindowsHostTransport<T> {
    fn request(&mut self, message: ControlMessage) -> Result<ControlReply, HostError> {
        self.request_with_context(message, ErrorContext::Default)
    }

    fn request_with_context(
        &mut self,
        message: ControlMessage,
        context: ErrorContext,
    ) -> Result<ControlReply, HostError> {
        self.transport
            .request(message)
            .map_err(|error| map_error_for_context(error, context))
            .and_then(|reply| {
                if let ControlReply::Error(error) = reply {
                    Err(map_error_for_context(error, context))
                } else {
                    Ok(reply)
                }
            })
    }

    fn map_event(
        &mut self,
        session_id: SessionId,
        frame: IpcFrame,
    ) -> Result<SandboxEvent, HostError> {
        if frame.session_id != session_id {
            return Err(protocol_error("runner event session id mismatch"));
        }
        let workload_id = *self
            .active
            .get(&session_id)
            .ok_or_else(|| protocol_error("runner event arrived without an active workload"))?;
        let event = match frame.message {
            IpcMessage::SpawnStarted { process_id } => SandboxEvent::Started {
                workload_id,
                process_id,
            },
            IpcMessage::Stdout(bytes) => SandboxEvent::Stdout { workload_id, bytes },
            IpcMessage::Stderr(bytes) => SandboxEvent::Stderr { workload_id, bytes },
            IpcMessage::Exit { code } => {
                self.active.remove(&session_id);
                SandboxEvent::Exited {
                    workload_id,
                    // The runner carries the DWORD exit code as i32; reinterpret the bits
                    // so NTSTATUS failures such as 0xC0000142 stay visible.
                    code: code.map(|value| value as u32),
                }
            }
            IpcMessage::Error(error) => {
                self.active.remove(&session_id);
                // The runner, or the broker's watchdog, ended the workload at
                // its timeout. Say so as a stage: with no timeout of its own
                // the command ran under the policy's, which this client
                // cannot see to tell a timeout from a failure.
                let stage = if error.api == WORKLOAD_TIMEOUT_API {
                    agent_sandbox_core::ErrorStage::Timeout
                } else {
                    agent_sandbox_core::ErrorStage::Workload
                };
                SandboxEvent::Failed {
                    workload_id,
                    error: agent_sandbox_core::SandboxError {
                        stage,
                        message: error.message,
                        backend: Some(agent_sandbox_core::BackendKind::Windows),
                        retryable: false,
                    },
                }
            }
            other => {
                return Err(protocol_error(format!(
                    "unexpected runner event: {other:?}"
                )));
            }
        };
        Ok(event)
    }
}

fn expect_accepted(reply: ControlReply) -> Result<(), HostError> {
    match reply {
        ControlReply::Accepted => Ok(()),
        other => Err(protocol_error(format!(
            "expected accepted reply, received {other:?}"
        ))),
    }
}

fn protocol_error(message: impl Into<String>) -> HostError {
    HostError::new(HostErrorStage::Protocol, message)
}

#[derive(Debug, Clone, Copy)]
enum ErrorContext {
    Default,
    Cleanup,
}

/// `error`'s message with the call that failed and its Windows error code,
/// when the service reported them: "Windows API call failed" alone cannot be
/// acted on or reported.
fn described(error: &crate::error::SandboxError) -> String {
    match error.win32_error {
        Some(code) => format!("{}: {} (Windows error {code})", error.api, error.message),
        None if error.message == "Windows API call failed" => {
            format!("{}: {}", error.api, error.message)
        }
        None => error.message.clone(),
    }
}

/// The `api` of the service's error for a tool it never registered. The
/// stage alone (`PolicyResolve`) also covers policy lookups, and a new stage
/// would not decode in an older client.
pub(crate) const REGISTERED_TOOL_API: &str = "RegisteredTool";

/// The `api` of the error that ends a workload at its timeout, from the
/// runner or the broker's watchdog. An `api` rather than a new stage, so an
/// older client still decodes it.
pub(crate) const WORKLOAD_TIMEOUT_API: &str = "WorkloadTimeout";

fn map_error(error: crate::error::SandboxError) -> HostError {
    map_error_for_context(error, ErrorContext::Default)
}

fn map_error_for_context(error: crate::error::SandboxError, context: ErrorContext) -> HostError {
    let cleanup = matches!(context, ErrorContext::Cleanup);
    HostError {
        stage: match (cleanup, error.stage) {
            (true, crate::error::ErrorStage::Acl)
            | (true, crate::error::ErrorStage::Firewall)
            | (true, crate::error::ErrorStage::Desktop)
            | (true, crate::error::ErrorStage::Terminate)
            | (true, crate::error::ErrorStage::SessionCreate) => HostErrorStage::CleanupFailed,
            // A tool the service never registered: the client names the fix
            // (provisioning finds the tool), not a broken service.
            (_, crate::error::ErrorStage::PolicyResolve) if error.api == REGISTERED_TOOL_API => {
                HostErrorStage::ToolNotFound
            }
            (_, crate::error::ErrorStage::PolicyAuthorize)
            | (_, crate::error::ErrorStage::PolicyResolve) => HostErrorStage::Authorization,
            (_, crate::error::ErrorStage::SessionCreate) => HostErrorStage::Configuration,
            (_, crate::error::ErrorStage::Ipc) => {
                if cleanup {
                    HostErrorStage::CleanupFailed
                } else {
                    HostErrorStage::Transport
                }
            }
            (_, crate::error::ErrorStage::Terminate) => HostErrorStage::Terminated,
            (_, crate::error::ErrorStage::ProcessCreate) => HostErrorStage::WorkloadStartFailed,
            // Building the session's runtime failed while the service itself
            // answered. Reporting the service as unavailable made the facade
            // reconnect and drop warm sessions, and told users to reinstall.
            (_, crate::error::ErrorStage::Acl)
            | (_, crate::error::ErrorStage::Firewall)
            | (_, crate::error::ErrorStage::Desktop)
            | (_, crate::error::ErrorStage::RunnerVerify)
            | (_, crate::error::ErrorStage::TokenCreate)
            | (_, crate::error::ErrorStage::JobCreate)
            | (_, crate::error::ErrorStage::StdioCreate) => HostErrorStage::WorkloadStartFailed,
            _ => HostErrorStage::BrokerUnavailable,
        },
        message: described(&error),
        retryable: cleanup || matches!(error.stage, crate::error::ErrorStage::Ipc),
        backend: Some("windows".into()),
        cleanup_error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Backend, Enforcement, Session};
    use crate::capability::CapabilitySet;

    /// A broker that records the constraints of each session and each
    /// workspace request it is asked for.
    struct FakeBroker {
        features: Vec<String>,
        created: Vec<SessionConstraints>,
        workspaces: Vec<(String, String, String)>,
        /// Whether each event read asked for hex output.
        reads: Vec<bool>,
    }

    impl WindowsControlTransport for FakeBroker {
        fn request(
            &mut self,
            message: ControlMessage,
        ) -> Result<ControlReply, crate::error::SandboxError> {
            match message {
                ControlMessage::CreateSession { constraints, .. } => {
                    self.created.push(constraints);
                    Ok(ControlReply::Session(Session {
                        session_id: SessionId::new_v4(),
                        policy_hash: "a".repeat(64),
                        backend: Backend::WindowsElevated,
                        enforcement: Enforcement::Partial,
                        limitations: vec![],
                        capabilities: CapabilitySet::for_workspace(r"C:\Repo").unwrap(),
                        temp_path: None,
                    }))
                }
                ControlMessage::OpenWorkspace { profile, cwd, root } => {
                    self.workspaces.push((profile, cwd, root));
                    Ok(ControlReply::Workspace(WorkspaceDescriptor {
                        id: "workspace.0123456789abcdef".into(),
                        hash: "b".repeat(64),
                        workspace: r"C:\OTHER".into(),
                    }))
                }
                ControlMessage::ReadEvent { hex_output, .. } => {
                    self.reads.push(hex_output);
                    Ok(ControlReply::NoEvent)
                }
                other => panic!("unexpected request: {other:?}"),
            }
        }

        fn features(&self) -> &[String] {
            &self.features
        }
    }

    fn transport(features: &[&str]) -> WindowsHostTransport<FakeBroker> {
        WindowsHostTransport::new(FakeBroker {
            features: features.iter().map(|name| (*name).to_owned()).collect(),
            created: Vec::new(),
            workspaces: Vec::new(),
            reads: Vec::new(),
        })
    }

    #[test]
    fn hex_output_is_asked_only_of_a_broker_that_lists_it() {
        use crate::control::{FEATURE_HEX_OUTPUT, FEATURE_READ_ONLY};
        let session = SessionId::new_v4();
        let mut older = transport(&[FEATURE_READ_ONLY]);
        assert!(!older.supports_hex_output());
        assert_eq!(older.read_event(session).unwrap(), SandboxEvent::NoEvent);
        assert_eq!(older.transport.reads, [false]);

        let mut current = transport(&[FEATURE_READ_ONLY, FEATURE_HEX_OUTPUT]);
        assert!(current.supports_hex_output());
        assert_eq!(current.read_event(session).unwrap(), SandboxEvent::NoEvent);
        assert_eq!(current.transport.reads, [true]);
    }

    #[test]
    fn a_workspace_request_names_the_profile_folder_and_root() {
        let mut broker = transport(&[]);
        let opened = broker
            .open_workspace("workspace", r"C:\Other\app", r"C:\Other")
            .unwrap();
        assert_eq!(opened.id, "workspace.0123456789abcdef");
        assert_eq!(
            broker.into_inner().workspaces,
            [(
                "workspace".to_owned(),
                r"C:\Other\app".to_owned(),
                r"C:\Other".to_owned()
            )]
        );
    }

    fn create(transport: &mut WindowsHostTransport<FakeBroker>) -> Result<SessionId, HostError> {
        let profile = ResolvedProfile {
            profile: "workspace".into(),
            policy_id: "workspace".into(),
            policy_hash: "a".repeat(64),
            allowed_environment: Default::default(),
            environment_defaults: BTreeMap::new(),
            runtime_path: vec![],
        };
        transport.create_session(&profile, &RunOptions::new(r"C:\Repo"))
    }

    #[test]
    fn sessions_are_writable_unless_the_transport_is_read_only() {
        let mut writable = transport(&[crate::control::FEATURE_READ_ONLY]);
        create(&mut writable).unwrap();
        assert!(!writable.into_inner().created[0].read_only);

        let mut read_only = transport(&[crate::control::FEATURE_READ_ONLY]).read_only(true);
        create(&mut read_only).unwrap();
        create(&mut read_only).unwrap();
        let created = read_only.into_inner().created;
        assert!(created.iter().all(|constraints| constraints.read_only));
    }

    #[test]
    fn a_broker_without_the_feature_gets_no_read_only_request() {
        // An older broker: it lists no features. Asking it would at best be
        // refused; nothing may be created, and nothing writable instead.
        let mut read_only = transport(&[]).read_only(true);
        let error = create(&mut read_only).unwrap_err();
        assert_eq!(error.stage, HostErrorStage::Configuration);
        assert!(error.message.contains("read-only"), "{}", error.message);
        assert!(read_only.into_inner().created.is_empty());

        // The same broker still serves writable sessions.
        let mut writable = transport(&[]);
        create(&mut writable).unwrap();
        assert_eq!(writable.into_inner().created.len(), 1);
    }
}
