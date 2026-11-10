//! Windows adapter for the stable host client.
//!
//! This module only translates high-level requests to the existing
//! authenticated control-pipe messages.  Token, ACL, WFP, desktop and runner
//! authority remain in the broker/service.

use agent_sandbox_frontend::SpawnContext;
use agent_sandbox_frontend::host_client::{
    HostError, HostErrorStage, HostTransport, ResolvedProfile, RunOptions, SandboxHost,
    SandboxHostConfig, ToolDescriptor,
};
use agent_sandbox_frontend::{BackendCapabilities, SandboxEvent, SessionId, WorkloadId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::api::{Environment, SpawnRequest};
use crate::control::{ControlMessage, ControlReply};
use crate::frontend_adapter::{WindowsControlPipeTransport, WindowsControlTransport};
use crate::ipc::{IpcFrame, IpcMessage};
use crate::policy_catalog::{PolicyReference, RegisteredTool, SessionConstraints};

#[derive(Debug)]
pub struct WindowsHostTransport<T> {
    transport: T,
    active: BTreeMap<SessionId, WorkloadId>,
    profile_cache: BTreeMap<String, ResolvedProfile>,
    session_policy_hash: BTreeMap<SessionId, String>,
    sidecar_child: Option<std::process::Child>,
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
        }
    }

    pub fn into_inner(mut self) -> T {
        if let Some(mut child) = self.sidecar_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.transport
    }
}

impl<T: WindowsControlTransport + Send> HostTransport for WindowsHostTransport<T> {
    fn capabilities(&mut self) -> Result<BackendCapabilities, HostError> {
        Ok(BackendCapabilities {
            backend: agent_sandbox_frontend::BackendKind::Windows,
            enforcement: agent_sandbox_frontend::Enforcement::Strong,
            capabilities: vec![
                agent_sandbox_frontend::Capability::FilesystemWriteIsolation,
                agent_sandbox_frontend::Capability::ReadIsolation,
                agent_sandbox_frontend::Capability::NetworkIsolation,
                agent_sandbox_frontend::Capability::ProcessTreeIsolation,
                agent_sandbox_frontend::Capability::InteractiveDesktop,
                agent_sandbox_frontend::Capability::Pseudoconsole,
                agent_sandbox_frontend::Capability::AuthenticatedControl,
                agent_sandbox_frontend::Capability::CrashRecovery,
            ],
            limitations: vec![],
            protocol_version: agent_sandbox_frontend::host_client::HOST_CLIENT_PROTOCOL_VERSION,
            security: agent_sandbox_frontend::SecurityModel::unavailable(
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
                offline: matches!(
                    options.network,
                    Some(agent_sandbox_frontend::NetworkMode::Offline)
                ),
                disable_local_binding: false,
                read_roots: None,
                write_roots: None,
                environment_allow: None,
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
        let reply = self.request(ControlMessage::ReadEvent { session_id })?;
        match reply {
            ControlReply::NoEvent => Ok(SandboxEvent::NoEvent),
            ControlReply::Event(frame) => self.map_event(session_id, frame),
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
                SandboxEvent::Failed {
                    workload_id,
                    error: agent_sandbox_frontend::SandboxError {
                        stage: agent_sandbox_frontend::ErrorStage::Workload,
                        message: error.message,
                        backend: Some(agent_sandbox_frontend::BackendKind::Windows),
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
            (_, crate::error::ErrorStage::Acl)
            | (_, crate::error::ErrorStage::Firewall)
            | (_, crate::error::ErrorStage::Desktop) => HostErrorStage::WorkloadStartFailed,
            _ => HostErrorStage::BrokerUnavailable,
        },
        message: error.message,
        retryable: cleanup || matches!(error.stage, crate::error::ErrorStage::Ipc),
        backend: Some("windows".into()),
        cleanup_error: None,
    }
}
