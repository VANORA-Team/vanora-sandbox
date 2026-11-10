//! High-level host client for authenticated local sandbox execution.
//!
//! The client deliberately contains no Windows authority.  It owns the
//! agent-facing lifecycle and delegates all privileged work to a transport
//! supplied by the broker adapter.  This keeps SID, ACL, token, WFP, runner
//! pipe and recovery details outside the stable API.

use crate::{
    BackendCapabilities, EnvironmentPolicy, EnvironmentSnapshot, LauncherKind, SandboxEvent,
    SessionId, WorkloadId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const HOST_CLIENT_PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportMode {
    Service {
        pipe_name: String,
    },
    Sidecar {
        broker_path: PathBuf,
        trusted_config: PathBuf,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrokerLaunchOptions {
    pub parent_pid: Option<u32>,
    pub extra_args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxHostConfig {
    pub profile: String,
    pub transport: TransportMode,
    pub broker: BrokerLaunchOptions,
}

impl SandboxHostConfig {
    pub fn service(
        profile: impl Into<String>,
        pipe_name: impl Into<String>,
    ) -> Result<Self, HostError> {
        let pipe_name = pipe_name.into();
        validate_pipe_name(&pipe_name)?;
        Ok(Self {
            profile: validate_profile(profile.into())?,
            transport: TransportMode::Service { pipe_name },
            broker: BrokerLaunchOptions::default(),
        })
    }

    pub fn sidecar(
        profile: impl Into<String>,
        broker_path: impl Into<PathBuf>,
        trusted_config: impl Into<PathBuf>,
    ) -> Result<Self, HostError> {
        let broker_path = broker_path.into();
        let trusted_config = trusted_config.into();
        if !broker_path.is_absolute() || !trusted_config.is_absolute() {
            return Err(HostError::configuration(
                "sidecar broker and trusted config paths must be absolute",
            ));
        }
        Ok(Self {
            profile: validate_profile(profile.into())?,
            transport: TransportMode::Sidecar {
                broker_path,
                trusted_config,
            },
            broker: BrokerLaunchOptions::default(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    pub cwd: PathBuf,
    pub tty: bool,
    pub network: Option<crate::NetworkMode>,
    pub environment: BTreeMap<String, String>,
    pub timeout: Option<Duration>,
    pub stdin: Option<Vec<u8>>,
}

impl RunOptions {
    pub fn new(cwd: impl Into<PathBuf>) -> Self {
        Self {
            cwd: cwd.into(),
            tty: false,
            network: None,
            environment: BTreeMap::new(),
            timeout: None,
            stdin: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDescriptor {
    pub tool_id: String,
    pub command_name: String,
    pub absolute_executable: PathBuf,
    pub version: Option<String>,
    pub runtime_roots: Vec<PathBuf>,
    pub policy_compatible: bool,
    pub prefix_args: Vec<String>,
    pub runtime_profile_id: Option<String>,
    pub launcher_kind: LauncherKind,
}

/// Administrator-owned tool registry. Agent input can only select a command
/// already present in this registry; it cannot add roots or turn PATH into an
/// authority.
#[derive(Debug, Clone, Default)]
pub struct RegisteredToolRegistry {
    roots: Vec<PathBuf>,
    tools: BTreeMap<String, ToolDescriptor>,
}

impl RegisteredToolRegistry {
    pub fn new(roots: impl IntoIterator<Item = PathBuf>) -> Result<Self, HostError> {
        let mut registered = Self::default();
        for root in roots {
            if !root.is_absolute() {
                return Err(HostError::configuration(
                    "registered tool roots must be absolute",
                ));
            }
            validate_text(&root.to_string_lossy())?;
            if !registered.roots.contains(&root) {
                registered.roots.push(root);
            }
        }
        Ok(registered)
    }

    /// Add an administrator-authored tool entry. This method is intended for
    /// provisioning code, never for Agent request handling.
    pub fn add_tool(&mut self, descriptor: ToolDescriptor) -> Result<(), HostError> {
        if !descriptor.absolute_executable.is_absolute()
            || !self
                .roots
                .iter()
                .any(|root| is_same_or_child_path(&descriptor.absolute_executable, root))
        {
            return Err(HostError::new(
                HostErrorStage::PolicyDenied,
                "tool executable is outside registered roots",
            ));
        }
        validate_text(&descriptor.command_name)?;
        self.tools
            .insert(descriptor.command_name.clone(), descriptor);
        Ok(())
    }

    pub fn resolve(&self, command_name: &str) -> Result<ToolDescriptor, HostError> {
        validate_text(command_name)?;
        let descriptor = self.tools.get(command_name).ok_or_else(|| {
            HostError::new(HostErrorStage::ToolNotFound, "tool is not registered")
        })?;
        if !descriptor.policy_compatible
            || !self
                .roots
                .iter()
                .any(|root| is_same_or_child_path(&descriptor.absolute_executable, root))
        {
            return Err(HostError::new(
                HostErrorStage::PolicyDenied,
                "registered tool root is not authorized",
            ));
        }
        Ok(descriptor.clone())
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProfile {
    pub profile: String,
    pub policy_id: String,
    pub policy_hash: String,
    pub allowed_environment: BTreeSet<String>,
    pub environment_defaults: BTreeMap<String, String>,
    pub runtime_path: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostErrorStage {
    Authorization,
    Configuration,
    BrokerUnavailable,
    Transport,
    Protocol,
    PolicyDenied,
    ToolNotFound,
    DependencyUnreadable,
    WorkloadStartFailed,
    Timeout,
    Terminated,
    CleanupFailed,
    RecoveryRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostError {
    pub stage: HostErrorStage,
    pub message: String,
    pub retryable: bool,
    pub backend: Option<String>,
    pub cleanup_error: Option<Box<HostError>>,
}

impl HostError {
    pub fn new(stage: HostErrorStage, message: impl Into<String>) -> Self {
        Self {
            stage,
            message: message.into(),
            retryable: false,
            backend: None,
            cleanup_error: None,
        }
    }

    pub fn configuration(message: impl Into<String>) -> Self {
        Self::new(HostErrorStage::Configuration, message)
    }

    fn with_cleanup(mut self, cleanup: HostError) -> Self {
        self.cleanup_error = Some(Box::new(cleanup));
        self
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.stage, self.message)?;
        if let Some(cleanup) = &self.cleanup_error {
            write!(f, "; cleanup: {cleanup}")?;
        }
        Ok(())
    }
}

impl std::error::Error for HostError {}

/// Broker-facing operations required by [`SandboxHost`].  Implementations
/// must authenticate the local peer before exposing this trait to an Agent.
pub trait HostTransport: Send {
    fn capabilities(&mut self) -> Result<BackendCapabilities, HostError>;
    fn resolve_profile(&mut self, profile: &str) -> Result<ResolvedProfile, HostError>;
    fn resolve_tool(
        &mut self,
        profile: &str,
        command_name: &str,
    ) -> Result<ToolDescriptor, HostError>;
    fn create_session(
        &mut self,
        profile: &ResolvedProfile,
        options: &RunOptions,
    ) -> Result<SessionId, HostError>;
    fn spawn(
        &mut self,
        session_id: SessionId,
        executable: &ToolDescriptor,
        argv: &[String],
        cwd: &std::path::Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
    ) -> Result<WorkloadId, HostError>;
    fn read_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, HostError>;
    fn write_stdin(&mut self, session_id: SessionId, bytes: &[u8]) -> Result<(), HostError>;
    fn close_stdin(&mut self, session_id: SessionId) -> Result<(), HostError>;
    fn resize(&mut self, session_id: SessionId, rows: u16, cols: u16) -> Result<(), HostError>;
    fn terminate(&mut self, session_id: SessionId, reason: &str) -> Result<(), HostError>;
    fn release_session(&mut self, session_id: SessionId) -> Result<(), HostError>;
    fn close(&mut self) -> Result<(), HostError>;
}

struct HostInner {
    config: SandboxHostConfig,
    transport: Box<dyn HostTransport>,
    capabilities: BackendCapabilities,
    sessions: BTreeMap<SessionId, SessionState>,
    closed: bool,
}

#[derive(Debug)]
struct SessionState {
    policy_hash: String,
    workload: Option<WorkloadState>,
}

#[derive(Debug)]
struct WorkloadState {
    workload_id: WorkloadId,
    started: Instant,
    timeout: Option<Duration>,
    terminal: bool,
}

#[derive(Clone)]
pub struct SandboxHost {
    inner: Arc<Mutex<HostInner>>,
}

impl fmt::Debug for SandboxHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxHost").finish_non_exhaustive()
    }
}

impl SandboxHost {
    /// Construct a host with a platform transport.  `connect` is the common
    /// entry point for adapters; the root crate intentionally does not spawn
    /// privileged processes or open unauthenticated sockets itself.
    pub fn connect_with_transport(
        config: SandboxHostConfig,
        mut transport: Box<dyn HostTransport>,
    ) -> Result<Self, HostError> {
        let capabilities = transport.capabilities()?;
        if capabilities.protocol_version != HOST_CLIENT_PROTOCOL_VERSION {
            return Err(HostError::new(
                HostErrorStage::Protocol,
                "host and broker protocol versions do not match",
            ));
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(HostInner {
                config,
                transport,
                capabilities,
                sessions: BTreeMap::new(),
                closed: false,
            })),
        })
    }

    /// The platform-specific adapter supplies the authenticated transport.
    /// This method is intentionally fail-closed until such an adapter is
    /// linked; it never falls back to the current user's token or TCP.
    pub fn connect(_config: SandboxHostConfig) -> Result<Self, HostError> {
        Err(HostError::new(
            HostErrorStage::BrokerUnavailable,
            "no authenticated local broker transport is linked for this platform",
        ))
    }

    pub fn capabilities(&self) -> Result<BackendCapabilities, HostError> {
        let inner = self.lock()?;
        Ok(inner.capabilities.clone())
    }

    pub fn run(
        &self,
        command: &[String],
        options: RunOptions,
    ) -> Result<WorkloadHandle, HostError> {
        validate_command(command)?;
        validate_cwd(&options.cwd)?;
        let mut inner = self.lock()?;
        if inner.closed {
            return Err(HostError::new(HostErrorStage::Transport, "host is closed"));
        }
        let profile = inner.config.profile.clone();
        let resolved_profile = inner.transport.resolve_profile(&profile)?;
        let tool = inner.transport.resolve_tool(&profile, &command[0])?;
        if !tool.policy_compatible {
            return Err(HostError::new(
                HostErrorStage::PolicyDenied,
                "tool is not compatible with the selected profile",
            ));
        }
        let environment = build_environment(&resolved_profile, &options)?;
        let (session_id, new_session) = if let Some((session_id, state)) = inner
            .sessions
            .iter()
            .find(|(_, state)| state.policy_hash == resolved_profile.policy_hash)
        {
            if state
                .workload
                .as_ref()
                .is_some_and(|workload| !workload.terminal)
            {
                return Err(HostError::new(
                    HostErrorStage::WorkloadStartFailed,
                    "session already has an active workload",
                ));
            }
            (*session_id, false)
        } else {
            (
                inner
                    .transport
                    .create_session(&resolved_profile, &options)?,
                true,
            )
        };
        let workload_id = match inner.transport.spawn(
            session_id,
            &tool,
            command,
            &options.cwd,
            &environment,
            options.tty,
        ) {
            Ok(id) => id,
            Err(error) => {
                return Err(if new_session {
                    cleanup_session(&mut inner, session_id, error)
                } else {
                    error
                });
            }
        };
        if let Some(stdin) = &options.stdin {
            if let Err(error) = inner.transport.write_stdin(session_id, stdin) {
                return Err(if new_session {
                    cleanup_session(&mut inner, session_id, error)
                } else {
                    error
                });
            }
            if let Err(error) = inner.transport.close_stdin(session_id) {
                return Err(if new_session {
                    cleanup_session(&mut inner, session_id, error)
                } else {
                    error
                });
            }
        }
        inner.sessions.insert(
            session_id,
            SessionState {
                policy_hash: resolved_profile.policy_hash,
                workload: Some(WorkloadState {
                    workload_id,
                    started: Instant::now(),
                    timeout: options.timeout,
                    terminal: false,
                }),
            },
        );
        Ok(WorkloadHandle {
            host: self.clone(),
            session_id,
            workload_id,
        })
    }

    pub fn close(&self) -> Result<(), HostError> {
        let mut inner = self.lock()?;
        if inner.closed {
            return Ok(());
        }
        let ids: Vec<_> = inner.sessions.keys().copied().collect();
        let mut first_error = None;
        for session_id in ids {
            let active = inner
                .sessions
                .get(&session_id)
                .and_then(|state| state.workload.as_ref())
                .is_some_and(|workload| !workload.terminal);
            if active {
                if let Err(error) = inner.transport.terminate(session_id, "host closed") {
                    first_error.get_or_insert(error);
                }
            }
            if let Err(error) = inner.transport.release_session(session_id) {
                first_error.get_or_insert(error);
            }
        }
        inner.sessions.clear();
        inner.closed = true;
        if let Err(error) = inner.transport.close() {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(()), Err)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HostInner>, HostError> {
        self.inner
            .lock()
            .map_err(|_| HostError::new(HostErrorStage::RecoveryRequired, "host state is poisoned"))
    }
}

#[derive(Clone)]
pub struct WorkloadHandle {
    host: SandboxHost,
    pub session_id: SessionId,
    pub workload_id: WorkloadId,
}

impl fmt::Debug for WorkloadHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkloadHandle")
            .field("session_id", &self.session_id)
            .field("workload_id", &self.workload_id)
            .finish()
    }
}

impl WorkloadHandle {
    pub fn next_event(&mut self) -> Result<SandboxEvent, HostError> {
        let mut inner = self.host.lock()?;
        let (workload_id, started, timeout, terminal) = {
            let state = inner.sessions.get(&self.session_id).ok_or_else(|| {
                HostError::new(HostErrorStage::Transport, "session is no longer available")
            })?;
            let workload = state.workload.as_ref().ok_or_else(|| {
                HostError::new(HostErrorStage::Transport, "workload is no longer available")
            })?;
            (
                workload.workload_id,
                workload.started,
                workload.timeout,
                workload.terminal,
            )
        };
        if workload_id != self.workload_id {
            return Err(HostError::new(
                HostErrorStage::Protocol,
                "workload identity mismatch",
            ));
        }
        if let Some(timeout) = timeout {
            if started.elapsed() >= timeout && !terminal {
                let _ = inner.transport.terminate(self.session_id, "timeout");
                if let Some(workload) = inner
                    .sessions
                    .get_mut(&self.session_id)
                    .and_then(|state| state.workload.as_mut())
                {
                    workload.terminal = true;
                }
                return Err(HostError::new(
                    HostErrorStage::Timeout,
                    "workload timed out",
                ));
            }
        }
        let event = inner.transport.read_event(self.session_id)?;
        if matches!(
            event,
            SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }
        ) {
            if let Some(workload) = inner
                .sessions
                .get_mut(&self.session_id)
                .and_then(|state| state.workload.as_mut())
            {
                workload.terminal = true;
            }
        }
        Ok(event)
    }

    pub fn events(&mut self) -> WorkloadEvents<'_> {
        WorkloadEvents {
            handle: self,
            done: false,
        }
    }

    pub fn write_stdin(&mut self, bytes: &[u8]) -> Result<(), HostError> {
        self.host
            .lock()?
            .transport
            .write_stdin(self.session_id, bytes)
    }

    pub fn close_stdin(&mut self) -> Result<(), HostError> {
        self.host.lock()?.transport.close_stdin(self.session_id)
    }

    pub fn resize(&mut self, rows: u16, cols: u16) -> Result<(), HostError> {
        if rows == 0 || cols == 0 {
            return Err(HostError::configuration(
                "terminal dimensions must be non-zero",
            ));
        }
        self.host
            .lock()?
            .transport
            .resize(self.session_id, rows, cols)
    }

    pub fn cancel(&mut self, reason: &str) -> Result<(), HostError> {
        let mut inner = self.host.lock()?;
        let result = inner.transport.terminate(self.session_id, reason);
        if let Some(state) = inner.sessions.get_mut(&self.session_id) {
            if let Some(workload) = &mut state.workload {
                workload.terminal = true;
            }
        }
        result
    }

    pub fn release(self) -> Result<(), HostError> {
        let mut inner = self.host.lock()?;
        let active = inner
            .sessions
            .get(&self.session_id)
            .and_then(|state| state.workload.as_ref())
            .is_some_and(|workload| !workload.terminal);
        let terminate_error = if active {
            inner
                .transport
                .terminate(self.session_id, "workload released")
                .err()
        } else {
            None
        };
        let release_error = inner.transport.release_session(self.session_id).err();
        inner.sessions.remove(&self.session_id);
        match (terminate_error, release_error) {
            (None, None) => Ok(()),
            (Some(error), None) | (None, Some(error)) => Err(error),
            (Some(error), Some(cleanup)) => Err(error.with_cleanup(cleanup)),
        }
    }
}

pub struct WorkloadEvents<'a> {
    handle: &'a mut WorkloadHandle,
    done: bool,
}

impl Iterator for WorkloadEvents<'_> {
    type Item = Result<SandboxEvent, HostError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let event = self.handle.next_event();
        if matches!(
            event,
            Ok(SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }) | Err(_)
        ) {
            self.done = true;
        }
        Some(event)
    }
}

pub fn run_command(
    config: SandboxHostConfig,
    command: &[String],
    options: RunOptions,
) -> Result<RunResult, HostError> {
    let host = SandboxHost::connect(config)?;
    run_command_on_host(host, command, options)
}

/// Convenience API for a platform binding that has already connected an
/// authenticated transport.
pub fn run_command_with_transport(
    config: SandboxHostConfig,
    transport: Box<dyn HostTransport>,
    command: &[String],
    options: RunOptions,
) -> Result<RunResult, HostError> {
    let host = SandboxHost::connect_with_transport(config, transport)?;
    run_command_on_host(host, command, options)
}

fn run_command_on_host(
    host: SandboxHost,
    command: &[String],
    options: RunOptions,
) -> Result<RunResult, HostError> {
    let result = (|| {
        let mut workload = host.run(command, options)?;
        let mut events = Vec::new();
        for event in workload.events() {
            let event = event?;
            let terminal = matches!(
                event,
                SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }
            );
            events.push(event);
            if terminal {
                break;
            }
        }
        Ok(RunResult {
            workload_id: workload.workload_id,
            events,
            cleanup_error: None,
        })
    })();
    let cleanup = host.close().err();
    match (result, cleanup) {
        (Ok(mut result), cleanup_error) => {
            result.cleanup_error = cleanup_error;
            Ok(result)
        }
        (Err(error), None) => Err(error),
        (Err(error), Some(cleanup)) => Err(error.with_cleanup(cleanup)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    pub workload_id: WorkloadId,
    pub events: Vec<SandboxEvent>,
    /// Cleanup is a second lifecycle phase.  A workload may have produced a
    /// valid terminal event even when releasing the session later failed.
    /// Keep that failure attached to the result instead of replacing the
    /// workload's stdout/stderr/exit status.
    pub cleanup_error: Option<HostError>,
}

fn cleanup_session(inner: &mut HostInner, session_id: SessionId, error: HostError) -> HostError {
    let cleanup = inner.transport.release_session(session_id).err();
    inner.sessions.remove(&session_id);
    if let Some(cleanup) = cleanup {
        error.with_cleanup(cleanup)
    } else {
        error
    }
}

fn build_environment(
    profile: &ResolvedProfile,
    options: &RunOptions,
) -> Result<BTreeMap<String, String>, HostError> {
    let policy = EnvironmentPolicy::new(
        profile.allowed_environment.iter().map(String::as_str),
        [
            "PASSWORD",
            "SECRET",
            "TOKEN",
            "PRIVATE_KEY",
            "CREDENTIAL",
            "API_KEY",
        ],
    );
    for name in options.environment.keys() {
        if !policy.allows(name) {
            return Err(HostError::new(
                HostErrorStage::PolicyDenied,
                format!("environment variable is not allowed: {name}"),
            ));
        }
    }
    let shell = EnvironmentSnapshot::capture(&policy);
    let mut private = crate::environment::private_session_paths(&options.cwd);
    // rustup proxies such as `cargo.exe` only find toolchains through
    // RUSTUP_HOME. A host may point it at a toolchain root that provisioning
    // granted read access to; the OS ACL, not this value, decides access.
    // Without an explicit override the workspace-local home stays in force.
    if let Some(home) = options
        .environment
        .iter()
        .find_map(|(name, value)| name.eq_ignore_ascii_case("RUSTUP_HOME").then_some(value))
    {
        private.insert("RUSTUP_HOME".into(), home.clone());
    }
    private.extend([
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
        ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
        ("GIT_PAGER".into(), "cat".into()),
        ("PAGER".into(), "cat".into()),
        ("CI".into(), "1".into()),
        ("PYTHONNOUSERSITE".into(), "1".into()),
        ("PYTHONUNBUFFERED".into(), "1".into()),
        ("NPM_CONFIG_UPDATE_NOTIFIER".into(), "false".into()),
        ("NPM_CONFIG_FUND".into(), "false".into()),
        ("NPM_CONFIG_AUDIT".into(), "false".into()),
        ("NPM_CONFIG_LOGLEVEL".into(), "error".into()),
    ]);
    if matches!(options.network, Some(crate::NetworkMode::Offline)) {
        private.insert("CARGO_NET_OFFLINE".into(), "true".into());
        private.insert("NPM_CONFIG_OFFLINE".into(), "true".into());
    }
    let path_entries = profile
        .runtime_path
        .iter()
        .map(|value| value.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    EnvironmentSnapshot::compose(
        &policy,
        &profile.environment_defaults,
        &shell,
        &options.environment,
        &private,
        &path_entries,
    )
    .map(EnvironmentSnapshot::into_values)
    .map_err(|message| HostError::new(HostErrorStage::PolicyDenied, message))
}

fn validate_profile(profile: String) -> Result<String, HostError> {
    validate_text(&profile)?;
    if profile.trim().is_empty() {
        return Err(HostError::configuration("profile must not be empty"));
    }
    Ok(profile)
}

fn validate_pipe_name(pipe: &str) -> Result<(), HostError> {
    if !pipe.starts_with(r"\\.\pipe\") || pipe.len() > 240 {
        return Err(HostError::configuration(
            "pipe name must be a trusted local named-pipe path",
        ));
    }
    validate_text(pipe)
}

fn validate_command(command: &[String]) -> Result<(), HostError> {
    if command.is_empty() {
        return Err(HostError::configuration("command must not be empty"));
    }
    for argument in command {
        validate_text(argument)?;
    }
    Ok(())
}

fn validate_cwd(cwd: &std::path::Path) -> Result<(), HostError> {
    if !cwd.is_absolute() {
        return Err(HostError::configuration("cwd must be absolute"));
    }
    validate_text(&cwd.to_string_lossy())
}

fn validate_text(value: &str) -> Result<(), HostError> {
    if value.contains(['\0', '\r', '\n']) {
        return Err(HostError::configuration("input contains NUL or newline"));
    }
    Ok(())
}

fn is_same_or_child_path(path: &std::path::Path, root: &std::path::Path) -> bool {
    let path = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let root = root
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    path == root
        || path
            .strip_prefix(&root)
            .is_some_and(|rest| rest.starts_with('\\'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BackendKind, Enforcement, SecurityModel};
    use std::collections::VecDeque;

    #[derive(Debug)]
    struct MockTransport {
        events: VecDeque<SandboxEvent>,
        sessions: usize,
        spawns: usize,
        releases: usize,
        terminated: usize,
        release_error: Option<HostError>,
        last_environment: BTreeMap<String, String>,
    }

    impl MockTransport {
        fn new() -> Self {
            Self {
                events: VecDeque::from([SandboxEvent::Exited {
                    workload_id: WorkloadId::nil(),
                    code: Some(0),
                }]),
                sessions: 0,
                spawns: 0,
                releases: 0,
                terminated: 0,
                release_error: None,
                last_environment: BTreeMap::new(),
            }
        }
    }

    impl HostTransport for MockTransport {
        fn capabilities(&mut self) -> Result<BackendCapabilities, HostError> {
            Ok(BackendCapabilities {
                backend: BackendKind::Windows,
                enforcement: Enforcement::Strong,
                capabilities: vec![],
                limitations: vec![],
                protocol_version: HOST_CLIENT_PROTOCOL_VERSION,
                security: SecurityModel::unavailable("test"),
            })
        }

        fn resolve_profile(&mut self, profile: &str) -> Result<ResolvedProfile, HostError> {
            Ok(ResolvedProfile {
                profile: profile.into(),
                policy_id: "workspace-policy".into(),
                policy_hash: "hash".into(),
                allowed_environment: ["FOO".into()].into_iter().collect(),
                environment_defaults: BTreeMap::new(),
                runtime_path: vec![PathBuf::from(r"C:\runtime")],
            })
        }

        fn resolve_tool(
            &mut self,
            _profile: &str,
            command_name: &str,
        ) -> Result<ToolDescriptor, HostError> {
            if command_name == "missing" {
                return Err(HostError::new(
                    HostErrorStage::ToolNotFound,
                    "tool not registered",
                ));
            }
            Ok(ToolDescriptor {
                tool_id: "tool".into(),
                command_name: command_name.into(),
                absolute_executable: PathBuf::from(r"C:\tools\tool.exe"),
                version: None,
                runtime_roots: vec![PathBuf::from(r"C:\runtime")],
                policy_compatible: true,
                prefix_args: vec![],
                runtime_profile_id: None,
                launcher_kind: LauncherKind::Direct,
            })
        }

        fn create_session(
            &mut self,
            _profile: &ResolvedProfile,
            _options: &RunOptions,
        ) -> Result<SessionId, HostError> {
            self.sessions += 1;
            Ok(SessionId::new_v4())
        }

        fn spawn(
            &mut self,
            _session_id: SessionId,
            _executable: &ToolDescriptor,
            _argv: &[String],
            _cwd: &std::path::Path,
            environment: &BTreeMap<String, String>,
            _tty: bool,
        ) -> Result<WorkloadId, HostError> {
            self.spawns += 1;
            self.last_environment = environment.clone();
            Ok(WorkloadId::new_v4())
        }

        fn read_event(&mut self, _session_id: SessionId) -> Result<SandboxEvent, HostError> {
            Ok(self.events.pop_front().unwrap_or(SandboxEvent::NoEvent))
        }

        fn write_stdin(&mut self, _session_id: SessionId, _bytes: &[u8]) -> Result<(), HostError> {
            Ok(())
        }
        fn close_stdin(&mut self, _session_id: SessionId) -> Result<(), HostError> {
            Ok(())
        }
        fn resize(
            &mut self,
            _session_id: SessionId,
            _rows: u16,
            _cols: u16,
        ) -> Result<(), HostError> {
            Ok(())
        }

        fn terminate(&mut self, _session_id: SessionId, _reason: &str) -> Result<(), HostError> {
            self.terminated += 1;
            Ok(())
        }

        fn release_session(&mut self, _session_id: SessionId) -> Result<(), HostError> {
            self.releases += 1;
            self.release_error.take().map_or(Ok(()), Err)
        }

        fn close(&mut self) -> Result<(), HostError> {
            Ok(())
        }
    }

    fn host(transport: MockTransport) -> SandboxHost {
        SandboxHost::connect_with_transport(
            SandboxHostConfig::service("workspace", r"\\.\pipe\agent-sandbox-control").unwrap(),
            Box::new(transport),
        )
        .unwrap()
    }

    #[test]
    fn rejects_invalid_command_and_relative_cwd() {
        let host = host(MockTransport::new());
        assert_eq!(
            host.run(&[], RunOptions::new(r"C:\workspace"))
                .unwrap_err()
                .stage,
            HostErrorStage::Configuration
        );
        assert_eq!(
            host.run(&["tool\n".into()], RunOptions::new(r"C:\workspace"))
                .unwrap_err()
                .stage,
            HostErrorStage::Configuration
        );
        assert_eq!(
            host.run(&["tool".into()], RunOptions::new("relative"))
                .unwrap_err()
                .stage,
            HostErrorStage::Configuration
        );
    }

    #[test]
    fn environment_is_allowlisted_and_tool_lookup_is_registered() {
        let host = host(MockTransport::new());
        let mut options = RunOptions::new(r"C:\workspace");
        options.environment.insert("NOPE".into(), "x".into());
        assert_eq!(
            host.run(&["tool".into()], options).unwrap_err().stage,
            HostErrorStage::PolicyDenied
        );
        assert_eq!(
            host.run(&["missing".into()], RunOptions::new(r"C:\workspace"))
                .unwrap_err()
                .stage,
            HostErrorStage::ToolNotFound
        );
    }

    #[test]
    fn explicit_rustup_home_replaces_workspace_default_but_cargo_home_does_not() {
        let profile = ResolvedProfile {
            profile: "workspace".into(),
            policy_id: "workspace-policy".into(),
            policy_hash: "hash".into(),
            allowed_environment: ["RUSTUP_HOME".into(), "CARGO_HOME".into()]
                .into_iter()
                .collect(),
            environment_defaults: BTreeMap::new(),
            runtime_path: vec![],
        };
        let mut options = RunOptions::new(r"C:\workspace");
        let defaults = build_environment(&profile, &options).unwrap();
        assert_eq!(defaults["RUSTUP_HOME"], r"C:\workspace\.rustup-home");
        options
            .environment
            .insert("RUSTUP_HOME".into(), r"C:\Users\a\.rustup".into());
        options
            .environment
            .insert("CARGO_HOME".into(), r"C:\Users\a\.cargo".into());
        let overridden = build_environment(&profile, &options).unwrap();
        assert_eq!(overridden["RUSTUP_HOME"], r"C:\Users\a\.rustup");
        // Cargo writes its registry cache and lock under CARGO_HOME.
        assert_eq!(overridden["CARGO_HOME"], r"C:\workspace\.cargo-home");
    }

    #[test]
    fn session_reuse_rejects_duplicate_workload_and_preserves_cleanup() {
        let host = host(MockTransport::new());
        let mut first = host
            .run(&["tool".into()], RunOptions::new(r"C:\workspace"))
            .unwrap();
        let duplicate = host.run(&["tool".into()], RunOptions::new(r"C:\workspace"));
        assert_eq!(
            duplicate.unwrap_err().stage,
            HostErrorStage::WorkloadStartFailed
        );
        let _ = first.next_event().unwrap();
        let second = host.run(&["tool".into()], RunOptions::new(r"C:\workspace"));
        assert!(second.is_ok());
        host.close().unwrap();
    }

    #[test]
    fn completed_workload_preserves_cleanup_error_separately() {
        let mut transport = MockTransport::new();
        transport.release_error = Some(HostError::new(
            HostErrorStage::CleanupFailed,
            "ACL cleanup failed",
        ));
        let host = host(transport);
        let result = run_command_on_host(host, &["tool".into()], RunOptions::new(r"C:\workspace"))
            .expect("workload result must remain available");
        assert!(
            result
                .events
                .iter()
                .any(|event| matches!(event, SandboxEvent::Exited { code: Some(0), .. }))
        );
        assert_eq!(
            result.cleanup_error.as_ref().map(|error| error.stage),
            Some(HostErrorStage::CleanupFailed)
        );
    }

    #[test]
    fn resize_and_cancel_validate_lifecycle() {
        let host = host(MockTransport::new());
        let mut workload = host
            .run(&["tool".into()], RunOptions::new(r"C:\workspace"))
            .unwrap();
        assert_eq!(
            workload.resize(0, 80).unwrap_err().stage,
            HostErrorStage::Configuration
        );
        workload.resize(24, 80).unwrap();
        workload.cancel("test").unwrap();
        host.close().unwrap();
    }

    #[test]
    fn registered_registry_rejects_arbitrary_path_and_accepts_managed_root() {
        let mut registry = RegisteredToolRegistry::new([PathBuf::from(r"C:\tools")]).unwrap();
        let descriptor = ToolDescriptor {
            tool_id: "git".into(),
            command_name: "git".into(),
            absolute_executable: PathBuf::from(r"C:\tools\git.exe"),
            version: Some("2".into()),
            runtime_roots: vec![],
            policy_compatible: true,
            prefix_args: vec![],
            runtime_profile_id: None,
            launcher_kind: LauncherKind::Direct,
        };
        registry.add_tool(descriptor).unwrap();
        assert!(registry.resolve("git").is_ok());
        assert_eq!(
            registry
                .resolve(r"C:\Windows\System32\cmd.exe")
                .unwrap_err()
                .stage,
            HostErrorStage::ToolNotFound
        );
        assert_eq!(
            RegisteredToolRegistry::new([PathBuf::from("relative")])
                .unwrap_err()
                .stage,
            HostErrorStage::Configuration
        );
    }
}
