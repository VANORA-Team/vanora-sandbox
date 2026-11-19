//! High-level host client for authenticated local sandbox execution.
//!
//! The client deliberately contains no platform authority. It owns the
//! agent-facing lifecycle and delegates all sandboxing to a transport supplied
//! by the platform backend: the Windows broker adapter, or the Linux backend's
//! in-process engine. This keeps platform details (SIDs, ACLs, tokens and WFP
//! filters on Windows; namespaces and mounts on Linux), runner pipes and
//! recovery outside the stable API.
//!
//! This crate cannot pick a transport, because backends depend on it and not
//! the other way round. `agent_sandbox::Sandbox` picks the one for the build
//! target; a backend's own binaries call
//! [`SandboxHost::connect_with_transport`] directly.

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
    /// Windows: an installed broker service on a named pipe.
    Service { pipe_name: String },
    /// Windows: a broker started for this host on a private pipe.
    Sidecar {
        broker_path: PathBuf,
        trusted_config: PathBuf,
    },
    /// Linux: no broker; the engine runs in this process, bound to one
    /// workspace.
    InProcess { workspace: PathBuf },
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

    pub fn in_process(
        profile: impl Into<String>,
        workspace: impl Into<PathBuf>,
    ) -> Result<Self, HostError> {
        let workspace = workspace.into();
        if !workspace.is_absolute() {
            return Err(HostError::configuration("workspace must be absolute"));
        }
        validate_text(&workspace.to_string_lossy())?;
        Ok(Self {
            profile: validate_profile(profile.into())?,
            transport: TransportMode::InProcess { workspace },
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
    /// Starts a workload in an idle session. `timeout` ends this workload
    /// only; sessions are reused across workloads with different timeouts.
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        &mut self,
        session_id: SessionId,
        executable: &ToolDescriptor,
        argv: &[String],
        cwd: &std::path::Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
    ) -> Result<WorkloadId, HostError>;
    /// Like [`spawn`](Self::spawn), but asks `cancelled` at the last point
    /// before the workload starts, and returns `Ok(None)` without starting
    /// it when the answer is yes. The session stays idle and usable.
    ///
    /// A transport that does long work in `spawn` before the workload starts
    /// (the Linux backend builds the sandbox there) asks after that work.
    #[allow(clippy::too_many_arguments)]
    fn spawn_unless(
        &mut self,
        session_id: SessionId,
        executable: &ToolDescriptor,
        argv: &[String],
        cwd: &std::path::Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<WorkloadId>, HostError> {
        if cancelled() {
            return Ok(None);
        }
        self.spawn(session_id, executable, argv, cwd, environment, tty, timeout)
            .map(Some)
    }
    fn read_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, HostError>;
    fn write_stdin(&mut self, session_id: SessionId, bytes: &[u8]) -> Result<(), HostError>;
    fn close_stdin(&mut self, session_id: SessionId) -> Result<(), HostError>;
    fn resize(&mut self, session_id: SessionId, rows: u16, cols: u16) -> Result<(), HostError>;
    fn terminate(&mut self, session_id: SessionId, reason: &str) -> Result<(), HostError>;
    fn release_session(&mut self, session_id: SessionId) -> Result<(), HostError>;
    fn close(&mut self) -> Result<(), HostError>;
}

/// How long a terminated workload may take to report its end before its
/// session is given up. The Windows runner waits up to 10 s for the process
/// tree itself; the bridges wait as long.
const END_WAIT: Duration = Duration::from_secs(20);

struct HostInner {
    config: SandboxHostConfig,
    transport: Box<dyn HostTransport>,
    capabilities: BackendCapabilities,
    sessions: BTreeMap<SessionId, SessionState>,
    closed: bool,
    end_wait: Duration,
}

#[derive(Debug)]
struct SessionState {
    policy_hash: String,
    network: Option<crate::NetworkMode>,
    workload: Option<WorkloadState>,
}

#[derive(Debug)]
struct WorkloadState {
    workload_id: WorkloadId,
    started: Instant,
    timeout: Option<Duration>,
    /// Its end (`Exited` or `Failed`) was read.
    ended: bool,
    /// When the host asked the backend to end it: on a cancel, a timeout, or
    /// when its last handle was dropped. Its end may still be unread, and a
    /// backend keeps the session busy until it is: the Windows broker refuses
    /// the next spawn, and the end would otherwise be read as the next
    /// workload's.
    ending: Option<Instant>,
}

impl WorkloadState {
    fn running(&self) -> bool {
        !self.ended && self.ending.is_none()
    }
}

impl Drop for HostInner {
    /// A host nobody can reach any more is closed, so its sessions and a
    /// sidecar broker do not outlive it. Every workload handle holds the
    /// host, so this runs only after the last of them was dropped.
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl HostInner {
    fn close(&mut self) -> Result<(), HostError> {
        if self.closed {
            return Ok(());
        }
        let ids: Vec<_> = self.sessions.keys().copied().collect();
        let mut first_error = None;
        for session_id in ids {
            let active = self
                .sessions
                .get(&session_id)
                .and_then(|state| state.workload.as_ref())
                .is_some_and(WorkloadState::running);
            if active {
                if let Err(error) = self.transport.terminate(session_id, "host closed") {
                    first_error.get_or_insert(error);
                }
            }
            if let Err(error) = self.transport.release_session(session_id) {
                first_error.get_or_insert(error);
            }
        }
        self.sessions.clear();
        self.closed = true;
        if let Err(error) = self.transport.close() {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(()), Err)
    }

    /// The state of workload `workload_id` while it is still its session's
    /// current workload.
    fn workload_mut(
        &mut self,
        session_id: SessionId,
        workload_id: WorkloadId,
    ) -> Option<&mut WorkloadState> {
        self.sessions
            .get_mut(&session_id)
            .and_then(|state| state.workload.as_mut())
            .filter(|workload| workload.workload_id == workload_id)
    }

    /// Reads the rest of a terminated workload's events up to its end, so
    /// its session can run another workload. Queued events are read however
    /// many there are; the wait for new ones ends `end_wait` after the
    /// workload was terminated. Returns whether the end arrived.
    fn finish(&mut self, session_id: SessionId, terminated: Instant) -> bool {
        let deadline = terminated + self.end_wait;
        loop {
            match self.transport.read_event(session_id) {
                Ok(SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }) => {
                    if let Some(workload) = self
                        .sessions
                        .get_mut(&session_id)
                        .and_then(|state| state.workload.as_mut())
                    {
                        workload.ended = true;
                    }
                    return true;
                }
                Ok(SandboxEvent::NoEvent) if Instant::now() >= deadline => return false,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    }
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
    /// Construct a host with a platform transport. This crate never spawns
    /// privileged processes or opens sockets itself; the transport comes from
    /// a backend, chosen by `agent_sandbox::Sandbox` or by the caller.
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
                end_wait: END_WAIT,
            })),
        })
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
        self.run_unless(command, options, || false)
    }

    /// Like [`run`](Self::run), but asks `cancelled` right before the workload
    /// would start, and starts nothing when the answer is yes.
    ///
    /// A workload can be cancelled only once it exists, and getting there can
    /// take long: the first session of a workspace on Windows writes the
    /// workspace grant to every file. A caller whose command was cancelled
    /// during that wait had no way to say so, so the command started and was
    /// terminated a moment later, after it may already have changed something.
    ///
    /// The error for a cancelled start has the stage
    /// [`HostErrorStage::Terminated`]. A session created for the command is
    /// kept, idle, for the next one.
    pub fn run_unless(
        &self,
        command: &[String],
        options: RunOptions,
        mut cancelled: impl FnMut() -> bool,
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
        // A session is reused only with the same policy and network mode: the
        // broker fixes both when it creates the session. Everything else
        // (cwd, environment, timeout) travels with each spawn.
        let candidate = inner
            .sessions
            .iter()
            .find(|(_, state)| {
                state.policy_hash == resolved_profile.policy_hash
                    && state.network == options.network
            })
            .map(|(session_id, state)| {
                let previous = state.workload.as_ref().map(|workload| {
                    (
                        workload.running(),
                        workload.ending.filter(|_| !workload.ended),
                    )
                });
                (*session_id, previous)
            });
        let mut reused = match candidate {
            Some((_, Some((true, _)))) => {
                return Err(HostError::new(
                    HostErrorStage::WorkloadStartFailed,
                    "session already has an active workload",
                ));
            }
            // The previous workload was terminated but its end is unread.
            // Read it first; a session whose workload never ends is replaced.
            Some((session_id, Some((false, Some(terminated))))) => {
                if inner.finish(session_id, terminated) {
                    Some(session_id)
                } else {
                    let _ = cleanup_session(
                        &mut inner,
                        session_id,
                        HostError::new(
                            HostErrorStage::CleanupFailed,
                            "terminated workload did not end",
                        ),
                    );
                    None
                }
            }
            Some((session_id, _)) => Some(session_id),
            None => None,
        };
        // Set once the workload was sent to the backend. From then on a broken
        // connection leaves open whether it started.
        let mut sent = false;
        let unsure = |sent: bool, error: HostError| if sent { sent_error(error) } else { error };
        let (session_id, workload_id) = loop {
            let (session_id, new_session) = match reused.take() {
                Some(session_id) => (session_id, false),
                None => (
                    inner
                        .transport
                        .create_session(&resolved_profile, &options)
                        .map_err(|error| unsure(sent, error))?,
                    true,
                ),
            };
            sent = true;
            // The transport asks at the last point at which nothing has run:
            // after the session exists, because creating it is the long wait
            // on Windows, and after the sandbox is built on Linux.
            match inner.transport.spawn_unless(
                session_id,
                &tool,
                command,
                &options.cwd,
                &environment,
                options.tty,
                options.timeout,
                &mut cancelled,
            ) {
                Ok(Some(workload_id)) => break (session_id, workload_id),
                Ok(None) => {
                    if new_session {
                        inner.sessions.insert(
                            session_id,
                            SessionState {
                                policy_hash: resolved_profile.policy_hash.clone(),
                                network: options.network,
                                workload: None,
                            },
                        );
                    }
                    return Err(HostError::new(
                        HostErrorStage::Terminated,
                        "cancelled before the workload started",
                    ));
                }
                // The broker re-checks a reused session before each spawn and
                // refuses it when something the session relied on changed
                // while it was idle: a denied file was replaced, a denyWrite
                // match appeared, the runner died. Nothing ran, so a new
                // session, which applies the current state, may try once more.
                Err(_) if !new_session => {
                    let _ = cleanup_session(
                        &mut inner,
                        session_id,
                        HostError::new(HostErrorStage::WorkloadStartFailed, "stale session"),
                    );
                }
                Err(error) => {
                    return Err(cleanup_session(&mut inner, session_id, sent_error(error)));
                }
            }
        };
        if let Some(stdin) = &options.stdin {
            // The workload is running, so the session's state is unknown
            // after a failure here: release it whether it was new or reused.
            if let Err(error) = inner
                .transport
                .write_stdin(session_id, stdin)
                .and_then(|()| inner.transport.close_stdin(session_id))
            {
                let _ = inner.transport.terminate(session_id, "stdin failed");
                return Err(cleanup_session(&mut inner, session_id, sent_error(error)));
            }
        }
        inner.sessions.insert(
            session_id,
            SessionState {
                policy_hash: resolved_profile.policy_hash,
                network: options.network,
                workload: Some(WorkloadState {
                    workload_id,
                    started: Instant::now(),
                    timeout: options.timeout,
                    ended: false,
                    ending: None,
                }),
            },
        );
        Ok(WorkloadHandle {
            host: self.clone(),
            session_id,
            workload_id,
            _guard: Arc::new(WorkloadGuard {
                host: self.clone(),
                session_id,
                workload_id,
            }),
        })
    }

    /// Terminates running workloads, releases every session and closes the
    /// transport. Dropping the last clone of a host, and of its workload
    /// handles, closes it too, ignoring failures.
    pub fn close(&self) -> Result<(), HostError> {
        self.lock()?.close()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HostInner>, HostError> {
        self.inner
            .lock()
            .map_err(|_| HostError::new(HostErrorStage::RecoveryRequired, "host state is poisoned"))
    }
}

/// A running workload. Clones share it, so one thread can read events while
/// another cancels.
///
/// When the last clone is dropped before the workload's end was read, the
/// workload is terminated: an abandoned command, such as a dev server, does
/// not run on without an owner. Its remaining events are read before its
/// session runs another workload.
#[derive(Clone)]
pub struct WorkloadHandle {
    host: SandboxHost,
    pub session_id: SessionId,
    pub workload_id: WorkloadId,
    _guard: Arc<WorkloadGuard>,
}

/// Terminates its workload when the last [`WorkloadHandle`] clone is dropped
/// while the workload still runs.
struct WorkloadGuard {
    host: SandboxHost,
    session_id: SessionId,
    workload_id: WorkloadId,
}

impl Drop for WorkloadGuard {
    fn drop(&mut self) {
        let Ok(mut inner) = self.host.inner.lock() else {
            return;
        };
        if inner.closed {
            return;
        }
        match inner.workload_mut(self.session_id, self.workload_id) {
            Some(workload) if workload.running() => workload.ending = Some(Instant::now()),
            _ => return,
        }
        let _ = inner
            .transport
            .terminate(self.session_id, "workload handle dropped");
    }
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
        let (workload_id, started, timeout, running) = {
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
                workload.running(),
            )
        };
        if workload_id != self.workload_id {
            return Err(HostError::new(
                HostErrorStage::Protocol,
                "workload identity mismatch",
            ));
        }
        if let Some(timeout) = timeout {
            if started.elapsed() >= timeout && running {
                let _ = inner.transport.terminate(self.session_id, "timeout");
                if let Some(workload) = inner.workload_mut(self.session_id, self.workload_id) {
                    workload.ending = Some(Instant::now());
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
            if let Some(workload) = inner.workload_mut(self.session_id, self.workload_id) {
                workload.ended = true;
            }
        }
        Ok(event)
    }

    /// The host, locked, while this handle's workload is its session's
    /// current one and its end was not read.
    fn lock_unended(&self) -> Result<std::sync::MutexGuard<'_, HostInner>, HostError> {
        let mut inner = self.host.lock()?;
        if inner
            .workload_mut(self.session_id, self.workload_id)
            .is_none_or(|workload| workload.ended)
        {
            return Err(HostError::new(
                HostErrorStage::Transport,
                "workload is no longer running",
            ));
        }
        Ok(inner)
    }

    pub fn events(&mut self) -> WorkloadEvents<'_> {
        WorkloadEvents {
            handle: self,
            done: false,
        }
    }

    pub fn write_stdin(&mut self, bytes: &[u8]) -> Result<(), HostError> {
        self.lock_unended()?
            .transport
            .write_stdin(self.session_id, bytes)
    }

    pub fn close_stdin(&mut self) -> Result<(), HostError> {
        self.lock_unended()?.transport.close_stdin(self.session_id)
    }

    pub fn resize(&mut self, rows: u16, cols: u16) -> Result<(), HostError> {
        if rows == 0 || cols == 0 {
            return Err(HostError::configuration(
                "terminal dimensions must be non-zero",
            ));
        }
        self.lock_unended()?
            .transport
            .resize(self.session_id, rows, cols)
    }

    /// Terminates the workload. Its end still arrives as an event; a caller
    /// may read it, or leave it, and it is read before the session runs
    /// another workload. Cancelling a workload that already ended does
    /// nothing.
    pub fn cancel(&mut self, reason: &str) -> Result<(), HostError> {
        let mut inner = self.host.lock()?;
        match inner.workload_mut(self.session_id, self.workload_id) {
            Some(workload) if !workload.ended => {
                workload.ending.get_or_insert_with(Instant::now);
            }
            _ => return Ok(()),
        }
        inner.transport.terminate(self.session_id, reason)
    }

    /// Terminates the workload if it still runs and releases its session.
    /// A handle whose session already serves a newer workload releases
    /// nothing.
    pub fn release(self) -> Result<(), HostError> {
        let mut inner = self.host.lock()?;
        let Some(workload) = inner.workload_mut(self.session_id, self.workload_id) else {
            return Ok(());
        };
        let active = workload.running();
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

/// Runs one command to completion on an authenticated transport and closes
/// the host.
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

/// An error that arrived after the workload was sent to the backend.
///
/// A broken connection then leaves open whether the workload started: the
/// broker may have received the spawn and started it before the reply was
/// lost. Callers reconnect and try again on [`HostErrorStage::Transport`] and
/// [`HostErrorStage::BrokerUnavailable`] (the bridges and `agent_sandbox`
/// do), which could run the command twice, so such an error is reported as
/// [`HostErrorStage::WorkloadStartFailed`] instead. Whatever started was
/// ended: the broker releases a connection's sessions when it closes.
fn sent_error(mut error: HostError) -> HostError {
    if matches!(
        error.stage,
        HostErrorStage::Transport | HostErrorStage::BrokerUnavailable
    ) {
        error.stage = HostErrorStage::WorkloadStartFailed;
        error.retryable = false;
        error.message = format!(
            "the connection failed after the workload was sent, so it may have started: {}",
            error.message
        );
    }
    error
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
    let Some((tool, arguments)) = command.split_first() else {
        return Err(HostError::configuration("command must not be empty"));
    };
    validate_text(tool)?;
    // Arguments may span lines: a shell receives a multi-line script (a
    // here-document, several statements) as one argument, and the Windows
    // command line keeps newlines inside a quoted argument.
    if arguments.iter().any(|argument| argument.contains('\0')) {
        return Err(HostError::configuration("argument contains NUL"));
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
        last_timeout: Option<Duration>,
        /// Sessions whose next spawn the broker refuses, as it does a stale one.
        refuse_spawn_in: BTreeSet<SessionId>,
        spawned_in: Vec<SessionId>,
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
                last_timeout: None,
                refuse_spawn_in: BTreeSet::new(),
                spawned_in: Vec::new(),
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
            session_id: SessionId,
            _executable: &ToolDescriptor,
            _argv: &[String],
            _cwd: &std::path::Path,
            environment: &BTreeMap<String, String>,
            _tty: bool,
            timeout: Option<Duration>,
        ) -> Result<WorkloadId, HostError> {
            self.spawns += 1;
            self.last_environment = environment.clone();
            self.last_timeout = timeout;
            if self.refuse_spawn_in.remove(&session_id) {
                return Err(HostError::new(
                    HostErrorStage::Authorization,
                    "deny-write materialization changed; recreate the session",
                ));
            }
            self.spawned_in.push(session_id);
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
        assert_eq!(
            host.run(
                &["tool".into(), "-c".into(), "a\0b".into()],
                RunOptions::new(r"C:\workspace")
            )
            .unwrap_err()
            .stage,
            HostErrorStage::Configuration
        );
    }

    #[test]
    fn in_process_config_needs_an_absolute_workspace() {
        assert_eq!(
            SandboxHostConfig::in_process("workspace", "relative")
                .unwrap_err()
                .stage,
            HostErrorStage::Configuration
        );
        let workspace = std::env::temp_dir();
        let config = SandboxHostConfig::in_process("workspace", workspace.clone()).unwrap();
        assert_eq!(config.transport, TransportMode::InProcess { workspace });
    }

    #[test]
    fn multi_line_scripts_are_accepted_as_arguments() {
        let host = host(MockTransport::new());
        let script = "cat <<'EOF'\r\nline one\nline two\nEOF".to_owned();
        assert!(
            host.run(
                &["tool".into(), "-c".into(), script],
                RunOptions::new(r"C:\workspace")
            )
            .is_ok()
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

    /// A transport whose counters the test can read after the host owns it.
    struct Shared(Arc<Mutex<MockTransport>>);

    impl HostTransport for Shared {
        fn capabilities(&mut self) -> Result<BackendCapabilities, HostError> {
            self.0.lock().unwrap().capabilities()
        }
        fn resolve_profile(&mut self, profile: &str) -> Result<ResolvedProfile, HostError> {
            self.0.lock().unwrap().resolve_profile(profile)
        }
        fn resolve_tool(&mut self, profile: &str, name: &str) -> Result<ToolDescriptor, HostError> {
            self.0.lock().unwrap().resolve_tool(profile, name)
        }
        fn create_session(
            &mut self,
            profile: &ResolvedProfile,
            options: &RunOptions,
        ) -> Result<SessionId, HostError> {
            self.0.lock().unwrap().create_session(profile, options)
        }
        fn spawn(
            &mut self,
            session_id: SessionId,
            executable: &ToolDescriptor,
            argv: &[String],
            cwd: &std::path::Path,
            environment: &BTreeMap<String, String>,
            tty: bool,
            timeout: Option<Duration>,
        ) -> Result<WorkloadId, HostError> {
            self.0.lock().unwrap().spawn(
                session_id,
                executable,
                argv,
                cwd,
                environment,
                tty,
                timeout,
            )
        }
        /// Every workload exits at once, so a session can run many.
        fn read_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, HostError> {
            self.0
                .lock()
                .unwrap()
                .read_event(session_id)
                .map(|event| match event {
                    SandboxEvent::NoEvent => SandboxEvent::Exited {
                        workload_id: WorkloadId::nil(),
                        code: Some(0),
                    },
                    event => event,
                })
        }
        fn write_stdin(&mut self, session_id: SessionId, bytes: &[u8]) -> Result<(), HostError> {
            self.0.lock().unwrap().write_stdin(session_id, bytes)
        }
        fn close_stdin(&mut self, session_id: SessionId) -> Result<(), HostError> {
            self.0.lock().unwrap().close_stdin(session_id)
        }
        fn resize(&mut self, session_id: SessionId, rows: u16, cols: u16) -> Result<(), HostError> {
            self.0.lock().unwrap().resize(session_id, rows, cols)
        }
        fn terminate(&mut self, session_id: SessionId, reason: &str) -> Result<(), HostError> {
            self.0.lock().unwrap().terminate(session_id, reason)
        }
        fn release_session(&mut self, session_id: SessionId) -> Result<(), HostError> {
            self.0.lock().unwrap().release_session(session_id)
        }
        fn close(&mut self) -> Result<(), HostError> {
            self.0.lock().unwrap().close()
        }
    }

    fn shared_host() -> (SandboxHost, Arc<Mutex<MockTransport>>) {
        let transport = Arc::new(Mutex::new(MockTransport::new()));
        let host = SandboxHost::connect_with_transport(
            SandboxHostConfig::service("workspace", r"\\.\pipe\agent-sandbox-control").unwrap(),
            Box::new(Shared(Arc::clone(&transport))),
        )
        .unwrap();
        (host, transport)
    }

    fn finish(host: &SandboxHost, options: RunOptions) -> SessionId {
        let mut workload = host.run(&["tool".into()], options).unwrap();
        while !matches!(
            workload.next_event().unwrap(),
            SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }
        ) {}
        workload.session_id
    }

    #[test]
    fn reused_session_carries_each_workload_timeout_and_network_mode_splits_sessions() {
        let (host, transport) = shared_host();
        let mut first = RunOptions::new(r"C:\workspace");
        first.timeout = Some(Duration::from_secs(5));
        let session = finish(&host, first);
        let mut second = RunOptions::new(r"C:\workspace\sub");
        second.timeout = Some(Duration::from_secs(600));
        assert_eq!(finish(&host, second), session);
        assert_eq!(
            transport.lock().unwrap().last_timeout,
            Some(Duration::from_secs(600))
        );
        assert_eq!(transport.lock().unwrap().sessions, 1);
        let mut online = RunOptions::new(r"C:\workspace");
        online.network = Some(crate::NetworkMode::Unrestricted);
        assert_ne!(finish(&host, online), session);
        assert_eq!(transport.lock().unwrap().sessions, 2);
        host.close().unwrap();
        assert_eq!(transport.lock().unwrap().releases, 2);
    }

    #[test]
    fn refused_reuse_releases_the_session_and_starts_once_in_a_new_one() {
        let (host, transport) = shared_host();
        let stale = finish(&host, RunOptions::new(r"C:\workspace"));
        transport.lock().unwrap().refuse_spawn_in.insert(stale);
        let fresh = finish(&host, RunOptions::new(r"C:\workspace"));
        assert_ne!(fresh, stale);
        let transport_state = transport.lock().unwrap();
        assert_eq!(transport_state.sessions, 2);
        assert_eq!(transport_state.releases, 1);
        assert_eq!(transport_state.spawned_in, vec![stale, fresh]);
        drop(transport_state);
        // A new session that is refused is not retried.
        let (host, transport) = shared_host();
        let _ = finish(&host, RunOptions::new(r"C:\workspace"));
        let next = transport.lock().unwrap().sessions;
        assert_eq!(next, 1);
    }

    #[test]
    fn a_start_cancelled_while_the_session_was_created_spawns_nothing_and_keeps_the_session() {
        let (host, transport) = shared_host();
        let mut asked = 0;
        let error = host
            .run_unless(&["tool".into()], RunOptions::new(r"C:\workspace"), || {
                asked += 1;
                // Asked only once the session exists: that is the long wait.
                assert_eq!(transport.lock().unwrap().sessions, 1);
                true
            })
            .unwrap_err();
        assert_eq!(error.stage, HostErrorStage::Terminated);
        assert_eq!(asked, 1);
        assert_eq!(transport.lock().unwrap().spawns, 0);
        assert_eq!(transport.lock().unwrap().terminated, 0);
        assert_eq!(transport.lock().unwrap().releases, 0);

        // The session is idle, so the next command runs in it.
        finish(&host, RunOptions::new(r"C:\workspace"));
        assert_eq!(transport.lock().unwrap().sessions, 1);
        assert_eq!(transport.lock().unwrap().spawns, 1);
        host.close().unwrap();
        assert_eq!(transport.lock().unwrap().releases, 1);
    }

    #[test]
    fn a_start_cancelled_in_a_reused_session_spawns_nothing_and_leaves_it_usable() {
        let (host, transport) = shared_host();
        let session = finish(&host, RunOptions::new(r"C:\workspace"));
        let error = host
            .run_unless(&["tool".into()], RunOptions::new(r"C:\workspace"), || true)
            .unwrap_err();
        assert_eq!(error.stage, HostErrorStage::Terminated);
        assert_eq!(transport.lock().unwrap().spawns, 1);
        assert_eq!(finish(&host, RunOptions::new(r"C:\workspace")), session);
        assert_eq!(transport.lock().unwrap().sessions, 1);
        assert_eq!(transport.lock().unwrap().spawns, 2);
    }

    #[test]
    fn a_start_that_is_not_cancelled_asks_once_and_runs() {
        let (host, transport) = shared_host();
        let mut asked = 0;
        host.run_unless(&["tool".into()], RunOptions::new(r"C:\workspace"), || {
            asked += 1;
            false
        })
        .unwrap();
        assert_eq!(asked, 1);
        assert_eq!(transport.lock().unwrap().spawns, 1);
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

    /// Behaves like the Windows broker: a workload runs until it is
    /// terminated (or at once, with `exits`), and its session stays busy,
    /// refusing another spawn, until the workload's end was read.
    #[derive(Default)]
    struct Broker {
        sessions: usize,
        spawns: usize,
        releases: usize,
        terminated: usize,
        /// Sessions whose workload's end is unread, and whether it was
        /// terminated.
        busy: BTreeMap<SessionId, bool>,
        /// Workloads end by themselves.
        exits: bool,
        /// A terminated workload never reports its end.
        never_ends: bool,
        /// Output a terminated workload still reports before its end.
        queued: usize,
        /// The connection breaks right after the broker received a spawn,
        /// before its reply: the workload may run, the reply is lost.
        cut_after_spawn: bool,
        cut: bool,
    }

    impl Broker {
        fn connected(&self) -> Result<(), HostError> {
            if self.cut {
                return Err(HostError::new(
                    HostErrorStage::Transport,
                    "the pipe is broken",
                ));
            }
            Ok(())
        }
    }

    struct SharedBroker(Arc<Mutex<Broker>>);

    impl HostTransport for SharedBroker {
        fn capabilities(&mut self) -> Result<BackendCapabilities, HostError> {
            MockTransport::new().capabilities()
        }
        fn resolve_profile(&mut self, profile: &str) -> Result<ResolvedProfile, HostError> {
            MockTransport::new().resolve_profile(profile)
        }
        fn resolve_tool(&mut self, profile: &str, name: &str) -> Result<ToolDescriptor, HostError> {
            MockTransport::new().resolve_tool(profile, name)
        }
        fn create_session(
            &mut self,
            _profile: &ResolvedProfile,
            _options: &RunOptions,
        ) -> Result<SessionId, HostError> {
            let mut broker = self.0.lock().unwrap();
            broker.connected()?;
            broker.sessions += 1;
            Ok(SessionId::new_v4())
        }
        fn spawn(
            &mut self,
            session_id: SessionId,
            _executable: &ToolDescriptor,
            _argv: &[String],
            _cwd: &std::path::Path,
            _environment: &BTreeMap<String, String>,
            _tty: bool,
            _timeout: Option<Duration>,
        ) -> Result<WorkloadId, HostError> {
            let mut broker = self.0.lock().unwrap();
            broker.connected()?;
            if broker.busy.contains_key(&session_id) {
                return Err(HostError::new(
                    HostErrorStage::Transport,
                    "a workload is already active",
                ));
            }
            broker.busy.insert(session_id, false);
            broker.spawns += 1;
            if broker.cut_after_spawn {
                broker.cut = true;
                return Err(HostError::new(
                    HostErrorStage::Transport,
                    "the pipe is broken",
                ));
            }
            Ok(WorkloadId::new_v4())
        }
        fn read_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, HostError> {
            let mut broker = self.0.lock().unwrap();
            let exits = broker.exits;
            let never_ends = broker.never_ends;
            let Some(&terminated) = broker.busy.get(&session_id) else {
                return Ok(SandboxEvent::NoEvent);
            };
            if terminated && broker.queued > 0 {
                broker.queued -= 1;
                return Ok(SandboxEvent::Stdout {
                    workload_id: WorkloadId::nil(),
                    bytes: b"late".to_vec(),
                });
            }
            if (terminated && !never_ends) || (!terminated && exits) {
                broker.busy.remove(&session_id);
                return Ok(SandboxEvent::Exited {
                    workload_id: WorkloadId::nil(),
                    code: Some(u32::from(terminated)),
                });
            }
            Ok(SandboxEvent::NoEvent)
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
        fn terminate(&mut self, session_id: SessionId, _reason: &str) -> Result<(), HostError> {
            let mut broker = self.0.lock().unwrap();
            broker.terminated += 1;
            if let Some(terminated) = broker.busy.get_mut(&session_id) {
                *terminated = true;
            }
            Ok(())
        }
        fn release_session(&mut self, session_id: SessionId) -> Result<(), HostError> {
            let mut broker = self.0.lock().unwrap();
            broker.releases += 1;
            broker.busy.remove(&session_id);
            Ok(())
        }
        fn close(&mut self) -> Result<(), HostError> {
            Ok(())
        }
    }

    fn broker_host(broker: Broker) -> (SandboxHost, Arc<Mutex<Broker>>) {
        let broker = Arc::new(Mutex::new(broker));
        let host = SandboxHost::connect_with_transport(
            SandboxHostConfig::service("workspace", r"\\.\pipe\agent-sandbox-control").unwrap(),
            Box::new(SharedBroker(Arc::clone(&broker))),
        )
        .unwrap();
        (host, broker)
    }

    fn start(host: &SandboxHost) -> WorkloadHandle {
        host.run(&["tool".into()], RunOptions::new(std::env::temp_dir()))
            .unwrap()
    }

    /// Sessions created, spawns, releases and terminations so far.
    fn counts(broker: &Arc<Mutex<Broker>>) -> (usize, usize, usize, usize) {
        let broker = broker.lock().unwrap();
        (
            broker.sessions,
            broker.spawns,
            broker.releases,
            broker.terminated,
        )
    }

    #[test]
    fn a_cancelled_workload_is_finished_before_its_session_runs_the_next() {
        let (host, broker) = broker_host(Broker::default());
        let mut first = start(&host);
        first.cancel("test").unwrap();
        // The broker still counts the cancelled workload as running: without
        // reading its end, this spawn would be refused and cost a session.
        let second = start(&host);
        assert_eq!(second.session_id, first.session_id);
        assert_eq!(counts(&broker), (1, 2, 0, 1));
    }

    #[test]
    fn dropping_the_last_handle_terminates_a_running_workload() {
        let (host, broker) = broker_host(Broker::default());
        let first = start(&host);
        let session = first.session_id;
        let clone = first.clone();
        drop(first);
        assert_eq!(counts(&broker).3, 0, "a clone still holds the workload");
        drop(clone);
        assert_eq!(counts(&broker).3, 1);
        // The abandoned workload no longer blocks its session.
        assert_eq!(start(&host).session_id, session);
        assert_eq!(counts(&broker).0, 1);
    }

    #[test]
    fn dropping_a_handle_after_the_end_terminates_nothing() {
        let (host, broker) = broker_host(Broker {
            exits: true,
            ..Broker::default()
        });
        let mut workload = start(&host);
        while !matches!(workload.next_event().unwrap(), SandboxEvent::Exited { .. }) {}
        drop(workload);
        assert_eq!(counts(&broker).3, 0);
    }

    #[test]
    fn a_timed_out_workload_is_finished_before_its_session_runs_the_next() {
        let (host, broker) = broker_host(Broker::default());
        let mut options = RunOptions::new(std::env::temp_dir());
        options.timeout = Some(Duration::ZERO);
        let mut first = host.run(&["tool".into()], options).unwrap();
        assert_eq!(
            first.next_event().unwrap_err().stage,
            HostErrorStage::Timeout
        );
        let second = start(&host);
        assert_eq!(second.session_id, first.session_id);
        assert_eq!(counts(&broker), (1, 2, 0, 1));
    }

    #[test]
    fn queued_output_is_read_however_long_after_the_cancel() {
        let (host, broker) = broker_host(Broker {
            queued: 3,
            ..Broker::default()
        });
        host.inner.lock().unwrap().end_wait = Duration::ZERO;
        let mut first = start(&host);
        first.cancel("test").unwrap();
        assert_eq!(start(&host).session_id, first.session_id);
        assert_eq!(counts(&broker).0, 1);
    }

    #[test]
    fn a_session_whose_workload_never_ends_is_replaced() {
        let (host, broker) = broker_host(Broker {
            never_ends: true,
            ..Broker::default()
        });
        host.inner.lock().unwrap().end_wait = Duration::from_millis(20);
        let mut first = start(&host);
        first.cancel("test").unwrap();
        let second = start(&host);
        assert_ne!(second.session_id, first.session_id);
        // Two sessions, two spawns, the stuck session released.
        assert_eq!(counts(&broker), (2, 2, 1, 1));
    }

    #[test]
    fn a_stale_handle_cannot_touch_the_next_workload_of_its_session() {
        let (host, broker) = broker_host(Broker::default());
        let mut first = start(&host);
        first.cancel("test").unwrap();
        let mut second = start(&host);
        first.cancel("again").unwrap();
        assert!(first.write_stdin(b"x").is_err());
        assert!(first.resize(24, 80).is_err());
        first.release().unwrap();
        assert_eq!(counts(&broker), (1, 2, 0, 1));
        second.write_stdin(b"x").unwrap();
    }

    #[test]
    fn a_running_workload_still_blocks_a_second_one() {
        let (host, _) = broker_host(Broker::default());
        let _first = start(&host);
        assert_eq!(
            host.run(&["tool".into()], RunOptions::new(std::env::temp_dir()))
                .unwrap_err()
                .stage,
            HostErrorStage::WorkloadStartFailed
        );
    }

    #[test]
    fn a_connection_lost_after_the_spawn_is_not_reported_as_safe_to_retry() {
        let (host, broker) = broker_host(Broker {
            cut_after_spawn: true,
            ..Broker::default()
        });
        let error = host
            .run(&["tool".into()], RunOptions::new(std::env::temp_dir()))
            .unwrap_err();
        assert_eq!(error.stage, HostErrorStage::WorkloadStartFailed);
        assert!(!error.retryable);
        assert_eq!(counts(&broker).1, 1);
    }

    #[test]
    fn a_reused_session_lost_after_the_spawn_is_not_reported_as_safe_to_retry() {
        let (host, broker) = broker_host(Broker {
            exits: true,
            ..Broker::default()
        });
        let mut first = start(&host);
        while !matches!(first.next_event().unwrap(), SandboxEvent::Exited { .. }) {}
        broker.lock().unwrap().cut_after_spawn = true;
        // The spawn in the reused session is lost with the connection. The
        // retry in a new session fails to create it, and that failure must
        // not read as a broken connection either: the command may run.
        let error = host
            .run(&["tool".into()], RunOptions::new(std::env::temp_dir()))
            .unwrap_err();
        assert_eq!(error.stage, HostErrorStage::WorkloadStartFailed);
        assert_eq!(counts(&broker).1, 2);
    }

    #[test]
    fn dropping_the_last_reference_closes_the_host() {
        let (host, broker) = broker_host(Broker::default());
        let workload = start(&host);
        drop(host);
        assert_eq!(counts(&broker).2, 0, "the handle keeps the host open");
        drop(workload);
        // The handle terminated its workload, then the host released its
        // session.
        assert_eq!(counts(&broker), (1, 1, 1, 1));
    }
}
