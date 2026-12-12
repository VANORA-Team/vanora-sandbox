//! Sessions and workloads on Linux.
//!
//! [`LinuxSandbox`] is the engine. [`LinuxBackend`] exposes it through the
//! portable [`SandboxBackend`] contract and [`LinuxHostTransport`] through
//! the host client's [`HostTransport`], which the bridge uses.
//!
//! There is no privileged broker: unprivileged user namespaces need none, so
//! the engine runs inside the caller's process and starts one runner process
//! per command. A session is the state commands share: a policy, a network
//! mode and a private `/tmp` with `$HOME` inside it.

use crate::namespaces::{RootPins, namespaces_available, probe_network};
use crate::plan::{DenyScan, Roots, plan_mounts};
use crate::policy::{DEFAULT_PATH, HostContext, LinuxPolicyConfig, PROFILE, ResolvedPolicy};
use crate::proxy_transport::{receive_packet, send_packet, take_listener};
use crate::spec::{
    MAX_SPEC_BYTES, ProxyAck, RUNNER_CONTROL_FD, RUNNER_PROTOCOL_VERSION, RunnerMessage,
    RunnerNetwork, RunnerSpec,
};
use crate::state::{SessionDir, StateDir};
use agent_sandbox_core::host_client::{
    HostError, HostErrorStage, HostTransport, ResolvedProfile, RunOptions, ToolDescriptor,
};
use agent_sandbox_core::managed_proxy::{ProxyPolicy, serve};
use agent_sandbox_core::{
    BackendCapabilities, BackendKind, Capability, CreateSessionRequest, Enforcement, ErrorStage,
    LauncherKind, NetworkMode, PolicySource, ResourcePolicy, SandboxBackend, SandboxError,
    SandboxEvent, SecurityAssurance, SecurityDomain, SecurityGuarantee, SecurityModel, Session,
    SessionId, SpawnRequest, Workload, WorkloadId,
};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long one `poll_event` waits for something to happen.
const POLL_WAIT: Duration = Duration::from_millis(500);
/// How long a runner may take to build the sandbox and start the program.
const START_WAIT: Duration = Duration::from_secs(30);
/// After the sandbox ends, how long output may take to drain.
const DRAIN_WAIT: Duration = Duration::from_secs(5);
/// How long releasing a session waits for a killed sandbox to end.
const RELEASE_WAIT: Duration = Duration::from_secs(10);

/// Where the engine finds its runner, state and configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxSandboxConfig {
    /// Trusted host executable; it must be outside the sandbox's writable roots.
    pub runner: PathBuf,
    pub state_dir: PathBuf,
    /// The user's policy file; a missing file means the defaults.
    pub policy_file: PathBuf,
}

impl LinuxSandboxConfig {
    /// The host executable contains the launcher. Only policy and state
    /// locations come from the user's environment.
    pub fn from_environment() -> Result<Self, String> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|home| home.is_absolute())
            .ok_or("HOME must be an absolute path")?;
        let xdg = |name: &str, fallback: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .unwrap_or_else(|| home.join(fallback))
        };
        let runner = std::env::current_exe()
            .map_err(|error| format!("cannot locate the current executable: {error}"))?;
        Ok(Self {
            runner,
            state_dir: xdg("XDG_STATE_HOME", ".local/state").join("vanora/sandbox"),
            policy_file: xdg("XDG_CONFIG_HOME", ".config").join("vanora/sandbox/linux-policy.json"),
        })
    }

    fn host(&self) -> Result<HostContext, String> {
        HostContext::from_environment(self.state_dir.clone(), vec![self.policy_file.clone()])
    }

    /// Resolve the same roots as the actual transport without opening state.
    /// A multicall host uses the write roots to decide whether to stage itself.
    pub fn policy_and_roots(
        &self,
        workspace: &Path,
        read_only: bool,
        resources: &ResourcePolicy,
    ) -> Result<(ResolvedPolicy, Roots), HostError> {
        let host = self.host().map_err(HostError::configuration)?;
        self.resolve_for(&host, workspace, read_only, resources)
    }

    fn resolve_for(
        &self,
        host: &HostContext,
        workspace: &Path,
        read_only: bool,
        resources: &ResourcePolicy,
    ) -> Result<(ResolvedPolicy, Roots), HostError> {
        let config =
            LinuxPolicyConfig::load(&self.policy_file).map_err(HostError::configuration)?;
        let denied = |message: String| HostError::new(HostErrorStage::PolicyDenied, message);
        let policy = ResolvedPolicy::for_host(config, workspace, host, read_only, resources)
            .map_err(denied)?;
        let roots = Roots::resolve(&policy, host).map_err(denied)?;
        let expected = std::fs::canonicalize(workspace)
            .map_err(|error| HostError::configuration(format!("invalid workspace: {error}")))?;
        if expected != roots.workspace {
            return Err(denied(
                "workspace differs from the trusted Linux policy".into(),
            ));
        }
        for root in resources.tool_roots.iter().chain(&resources.read_roots) {
            if roots
                .write
                .iter()
                .any(|(_, write)| write.starts_with(root) || root.starts_with(write))
            {
                return Err(denied(format!(
                    "read-only grant {} overlaps a write root",
                    root.display()
                )));
            }
        }
        // A dynamic write grant cannot turn an existing Linux read root
        // into a writable directory by selecting it or one of its ancestors.
        for read in ResolvedPolicy::paths(&policy.policy.read_roots) {
            if let Ok(read) = std::fs::canonicalize(&read)
                && resources
                    .write_roots
                    .iter()
                    .any(|write| read.starts_with(write) || write.starts_with(&read))
            {
                return Err(denied(format!(
                    "write grant overlaps Linux read root {}",
                    read.display()
                )));
            }
        }
        plan_mounts(
            &policy,
            &roots,
            &DenyScan::default(),
            policy.network_ceiling,
        )
        .map_err(denied)?;
        probe_network(policy.network_ceiling.into())
            .map_err(|error| HostError::new(HostErrorStage::BackendUnavailable, error))?;
        Ok((policy, roots))
    }
}

fn sandbox_error(stage: ErrorStage, message: impl Into<String>) -> SandboxError {
    SandboxError {
        stage,
        message: message.into(),
        backend: Some(BackendKind::Linux),
        retryable: false,
    }
}

/// The sandbox engine. Not thread-safe by itself; the bridge drives it from
/// one thread and [`LinuxHostTransport`] wraps it for the host client.
pub struct LinuxSandbox {
    config: LinuxSandboxConfig,
    host: HostContext,
    state: StateDir,
    sessions: BTreeMap<SessionId, LiveSession>,
}

impl std::fmt::Debug for LinuxSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxSandbox")
            .field("sessions", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

struct LiveSession {
    policy: ResolvedPolicy,
    pins: RootPins,
    network: NetworkMode,
    dir: SessionDir,
    workload: Option<ActiveWorkload>,
}

impl LinuxSandbox {
    /// Opens the state folder (recovering what a crashed process left) and
    /// checks that the runner is executable. It does not yet create a namespace.
    pub fn open(config: LinuxSandboxConfig) -> Result<Self, SandboxError> {
        validate_runner(&config.runner)?;
        Self::open_checked(config)
    }

    fn open_checked(config: LinuxSandboxConfig) -> Result<Self, SandboxError> {
        let host = config
            .host()
            .map_err(|message| sandbox_error(ErrorStage::Configuration, message))?;
        let (state, _report) = StateDir::open(&config.state_dir)
            .map_err(|message| sandbox_error(ErrorStage::Recovery, message))?;
        Ok(Self {
            config,
            host,
            state,
            sessions: BTreeMap::new(),
        })
    }

    pub fn host(&self) -> &HostContext {
        &self.host
    }

    /// Read the trusted Linux policy for the next session. Application
    /// settings are already resolved by the caller into ResourcePolicy.
    pub fn load_config(&self) -> Result<LinuxPolicyConfig, SandboxError> {
        LinuxPolicyConfig::load(&self.config.policy_file)
            .map_err(|message| sandbox_error(ErrorStage::Configuration, message))
    }

    /// The policy for `workspace` under the user's configuration.
    pub fn resolve_policy(&self, workspace: &Path) -> Result<ResolvedPolicy, SandboxError> {
        let config = self.load_config()?;
        ResolvedPolicy::resolve(&config, workspace, &self.host)
            .map_err(|message| sandbox_error(ErrorStage::Configuration, message))
    }

    /// Checks that the effective policy's roots are usable and will not
    /// expose the trusted runner to writes, without allocating a session.
    pub fn validate_session_policy(&self, policy: &ResolvedPolicy) -> Result<(), SandboxError> {
        let roots = Roots::resolve(policy, &self.host)
            .map_err(|message| sandbox_error(ErrorStage::Configuration, message))?;
        trusted_runner_path(
            &self.config.runner,
            &roots,
            &self.state.root().join("sessions"),
            None,
        )?;
        Ok(())
    }

    pub fn create_session(
        &mut self,
        policy: ResolvedPolicy,
        network: NetworkMode,
    ) -> Result<SessionId, SandboxError> {
        self.validate_session_policy(&policy)?;
        if policy.effective_network(Some(network)) != network
            || (!policy.proxy_targets.is_empty() && network != NetworkMode::ProxyOnly)
        {
            return Err(sandbox_error(
                ErrorStage::Authorization,
                "the requested network mode is incompatible with the Linux sandbox policy",
            ));
        }
        let roots = Roots::resolve(&policy, &self.host)
            .map_err(|message| sandbox_error(ErrorStage::Configuration, message))?;
        let pins = plan_mounts(&policy, &roots, &DenyScan::default(), network)
            .and_then(|plan| RootPins::capture(&plan))
            .map_err(|message| sandbox_error(ErrorStage::Configuration, message))?;
        let session_id = SessionId::new_v4();
        let dir = self
            .state
            .create_session(session_id)
            .map_err(|message| sandbox_error(ErrorStage::Session, message))?;
        self.sessions.insert(
            session_id,
            LiveSession {
                network,
                policy,
                pins,
                dir,
                workload: None,
            },
        );
        Ok(session_id)
    }

    pub fn session_policy(&self, session_id: SessionId) -> Result<&ResolvedPolicy, SandboxError> {
        self.session(session_id).map(|session| &session.policy)
    }

    pub fn session_network(&self, session_id: SessionId) -> Result<NetworkMode, SandboxError> {
        self.session(session_id).map(|session| session.network)
    }

    fn session(&self, session_id: SessionId) -> Result<&LiveSession, SandboxError> {
        self.sessions
            .get(&session_id)
            .ok_or_else(|| sandbox_error(ErrorStage::Session, "unknown session"))
    }

    fn session_mut(&mut self, session_id: SessionId) -> Result<&mut LiveSession, SandboxError> {
        self.sessions
            .get_mut(&session_id)
            .ok_or_else(|| sandbox_error(ErrorStage::Session, "unknown session"))
    }

    /// Starts `argv` with `executable` in an idle session. `argv[0]` is the
    /// tool name the program sees. With `tty`, the command gets a
    /// pseudo-terminal instead of pipes, so its output arrives as stdout.
    /// Returns once the program runs, or with the reason the sandbox could
    /// not be built or the program not started.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        &mut self,
        session_id: SessionId,
        executable: &Path,
        argv: &[String],
        cwd: &Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
    ) -> Result<(WorkloadId, u32), SandboxError> {
        self.spawn_unless(
            session_id,
            executable,
            argv,
            cwd,
            environment,
            tty,
            timeout,
            &mut || false,
        )
        .map(|started| started.expect("never cancelled"))
    }

    /// Like [`spawn`](Self::spawn), but asks `cancelled` once the sandbox is
    /// planned, right before the runner starts, and returns `Ok(None)` with
    /// nothing started when the answer is yes. Planning walks the write
    /// roots when `denyWrite` has a pattern, which takes the longest.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_unless(
        &mut self,
        session_id: SessionId,
        executable: &Path,
        argv: &[String],
        cwd: &Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<(WorkloadId, u32)>, SandboxError> {
        let runner = self.config.runner.clone();
        let session_storage = self.state.root().join("sessions");
        let host = self.host.clone();
        let session = self.session_mut(session_id)?;
        if session
            .workload
            .as_ref()
            .is_some_and(|workload| !workload.finished)
        {
            return Err(sandbox_error(
                ErrorStage::Workload,
                "session already has an active workload",
            ));
        }
        session.workload = None;
        let workload = WorkloadId::new_v4();
        let prepared = prepare(session, &host, executable, argv, cwd, environment)
            .map_err(|message| sandbox_error(ErrorStage::Workload, message));
        let (spec, deny, roots) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                let _ = session.dir.release_placeholders();
                return Err(error);
            }
        };
        // Nothing has run, and a cancel must not turn into an error: the
        // host would retry in a new session.
        if cancelled() {
            let _ = session.dir.release_placeholders();
            return Ok(None);
        }
        let policy_timeout = Duration::from_millis(session.policy.policy.process.timeout_ms);
        let limit = timeout.map_or(policy_timeout, |requested| requested.min(policy_timeout));
        let proxy = (session.network == NetworkMode::ProxyOnly).then(|| ProxyPolicy {
            domains: session.policy.proxy_domains.clone(),
            allow_local_binding: session.policy.policy.network.allow_local_binding,
            targets: session.policy.proxy_targets.clone(),
            authorization: None,
        });
        // Pin the verified launcher before entering the private mount tree.
        let started =
            trusted_runner_path(&runner, &roots, &session_storage, Some(&spec.session_tmp))
                .and_then(|runner| {
                    start_runner(
                        &runner,
                        &spec,
                        &session.pins,
                        proxy,
                        workload,
                        session.policy.policy.process.max_output_bytes,
                        tty,
                    )
                    .map_err(|message| sandbox_error(ErrorStage::Workload, message))
                });
        match started {
            Ok(mut active) => {
                active.deadline = Some(Instant::now() + limit);
                active.deny = Some((deny, roots));
                let pid = active.process_id;
                session.workload = Some(active);
                Ok(Some((workload, pid)))
            }
            Err(error) => {
                let _ = session.dir.release_placeholders();
                Err(error)
            }
        }
    }

    /// The next event of the session's workload, waiting up to 500 ms.
    pub fn poll_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, SandboxError> {
        let session = self.session_mut(session_id)?;
        let Some(workload) = session.workload.as_mut() else {
            return Ok(SandboxEvent::NoEvent);
        };
        if let Some(event) = workload.pending.pop_front() {
            return Ok(event);
        }
        if workload.finished {
            return Ok(SandboxEvent::NoEvent);
        }
        let mut wait = POLL_WAIT;
        if let Some(deadline) = workload.deadline {
            let now = Instant::now();
            if now >= deadline && workload.ended_by.is_none() {
                workload.ended_by = Some(EndReason::Timeout);
                workload.killer.kill();
            }
            wait = wait.min(
                deadline
                    .saturating_duration_since(now)
                    .max(Duration::from_millis(10)),
            );
        }
        match workload.events.recv_timeout(wait) {
            Ok(Internal::Event(event)) => Ok(event),
            Ok(Internal::Finished(outcome)) => {
                let events = finish(session, outcome);
                let workload = session.workload.as_mut().expect("workload is active");
                workload.pending.extend(events);
                Ok(workload
                    .pending
                    .pop_front()
                    .unwrap_or(SandboxEvent::NoEvent))
            }
            Err(RecvTimeoutError::Timeout) => Ok(SandboxEvent::NoEvent),
            Err(RecvTimeoutError::Disconnected) => {
                let outcome = Outcome {
                    message: None,
                    error: Some((
                        "runner".into(),
                        "the sandbox runner's event stream ended".into(),
                    )),
                };
                let events = finish(session, outcome);
                let workload = session.workload.as_mut().expect("workload is active");
                workload.pending.extend(events);
                Ok(workload
                    .pending
                    .pop_front()
                    .unwrap_or(SandboxEvent::NoEvent))
            }
        }
    }

    pub fn write_stdin(&mut self, session_id: SessionId, bytes: &[u8]) -> Result<(), SandboxError> {
        let workload = self.active(session_id)?;
        let stdin = workload
            .stdin
            .as_ref()
            .ok_or_else(|| sandbox_error(ErrorStage::Workload, "stdin is closed"))?;
        stdin
            .send(bytes.to_vec())
            .map_err(|_| sandbox_error(ErrorStage::Workload, "the workload no longer reads stdin"))
    }

    pub fn close_stdin(&mut self, session_id: SessionId) -> Result<(), SandboxError> {
        self.active(session_id)?.stdin = None;
        Ok(())
    }

    /// Applies a terminal window size to the running pseudo-terminal. A
    /// workload without one ignores the request.
    pub fn resize(
        &mut self,
        session_id: SessionId,
        rows: u16,
        cols: u16,
    ) -> Result<(), SandboxError> {
        if rows == 0 || cols == 0 {
            return Err(sandbox_error(
                ErrorStage::Configuration,
                "terminal dimensions must be non-zero",
            ));
        }
        let workload = self.active(session_id)?;
        let Some(pty) = workload.pty.as_ref() else {
            return Ok(());
        };
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        if unsafe { libc::ioctl(pty.as_raw_fd(), libc::TIOCSWINSZ, &size) } != 0 {
            return Err(sandbox_error(
                ErrorStage::Workload,
                format!(
                    "cannot resize the pseudo-terminal: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(())
    }

    /// Ends the running workload and everything it started. Its end is
    /// still reported through [`Self::poll_event`].
    pub fn terminate(&mut self, session_id: SessionId, reason: &str) -> Result<(), SandboxError> {
        let session = self.session_mut(session_id)?;
        if let Some(workload) = session
            .workload
            .as_mut()
            .filter(|workload| !workload.finished)
        {
            workload
                .ended_by
                .get_or_insert_with(|| EndReason::Terminated(reason.to_owned()));
            workload.killer.kill();
        }
        Ok(())
    }

    /// Kills the session's workload, waits for its sandbox to end, removes
    /// its placeholders and deletes its temp folder.
    pub fn release_session(&mut self, session_id: SessionId) -> Result<(), SandboxError> {
        let mut session = self
            .sessions
            .remove(&session_id)
            .ok_or_else(|| sandbox_error(ErrorStage::Session, "unknown session"))?;
        let mut result = Ok(());
        if let Some(workload) = session.workload.take() {
            if !workload.finished {
                workload.killer.kill();
                let deadline = Instant::now() + RELEASE_WAIT;
                loop {
                    match workload
                        .events
                        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    {
                        Ok(Internal::Finished(_)) | Err(RecvTimeoutError::Disconnected) => break,
                        Ok(Internal::Event(_)) => {}
                        Err(RecvTimeoutError::Timeout) => {
                            result = Err(sandbox_error(
                                ErrorStage::Recovery,
                                "the sandbox did not end in time; its files are left for recovery",
                            ));
                            break;
                        }
                    }
                }
            }
        }
        if result.is_ok() {
            session
                .dir
                .release_placeholders()
                .map_err(|message| sandbox_error(ErrorStage::Recovery, message))?;
            drop(session);
        } else {
            // Keep the folder (and its lock) out of reach of deletion while a
            // process may still use it; recovery cleans it once it is free.
            std::mem::forget(session.dir);
        }
        result
    }

    pub fn release_all(&mut self) -> Result<(), SandboxError> {
        let mut first = Ok(());
        for session_id in self.sessions.keys().copied().collect::<Vec<_>>() {
            if let Err(error) = self.release_session(session_id) {
                if first.is_ok() {
                    first = Err(error);
                }
            }
        }
        first
    }

    fn active(&mut self, session_id: SessionId) -> Result<&mut ActiveWorkload, SandboxError> {
        self.session_mut(session_id)?
            .workload
            .as_mut()
            .filter(|workload| !workload.finished)
            .ok_or_else(|| sandbox_error(ErrorStage::Workload, "no workload is running"))
    }
}

fn validate_runner(runner: &Path) -> Result<(), SandboxError> {
    let invalid = |reason: &str| {
        sandbox_error(
            ErrorStage::Configuration,
            format!("sandbox runner {} {reason}", runner.display()),
        )
    };
    if !runner.is_absolute() {
        return Err(invalid("must be an absolute path"));
    }
    if !crate::embedded::registered() && std::env::current_exe().is_ok_and(|exe| exe == runner) {
        return Err(invalid("requires agent_sandbox::init() at program startup"));
    }
    let metadata =
        std::fs::metadata(runner).map_err(|error| invalid(&format!("is not usable: {error}")))?;
    if !metadata.is_file() {
        return Err(invalid("is not a file"));
    }
    let path = CString::new(runner.as_os_str().as_bytes())
        .map_err(|error| invalid(&format!("is not usable: {error}")))?;
    // Use the same credentials as exec so mount flags and ACLs count too.
    if unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), libc::X_OK, libc::AT_EACCESS) } != 0
    {
        return Err(invalid(&format!(
            "is not executable: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn trusted_runner_path(
    runner: &Path,
    roots: &Roots,
    session_storage: &Path,
    session_tmp: Option<&Path>,
) -> Result<PathBuf, SandboxError> {
    let canonicalize = |path: &Path| {
        std::fs::canonicalize(path).map_err(|error| {
            sandbox_error(
                ErrorStage::Configuration,
                format!("cannot resolve {}: {error}", path.display()),
            )
        })
    };
    let canonical = canonicalize(runner)?;
    // Check the configured name too: a launcher symlink must not be writable
    // even if its target is in a read-only package.
    let location = runner
        .parent()
        .zip(runner.file_name())
        .map(|(parent, name)| canonicalize(parent).map(|parent| parent.join(name)))
        .transpose()?;
    // /tmp and /var/tmp inside the sandbox are backed by private session
    // storage, not the host temp directories used by some CI builds. Keep
    // runners out of all session directories and check the actual temp bind
    // source as well, in case it resolves outside that tree.
    let storage = canonicalize(session_storage)?;
    for (lexical, root) in roots
        .write
        .iter()
        .map(|(lexical, root)| (lexical.as_path(), root.as_path()))
        .chain(std::iter::once((session_storage, storage.as_path())))
        .chain(session_tmp.map(|tmp| (tmp, tmp)))
    {
        if canonical.starts_with(root)
            || runner.starts_with(lexical)
            || location.as_ref().is_some_and(|path| path.starts_with(root))
        {
            return Err(sandbox_error(
                ErrorStage::Configuration,
                format!(
                    "sandbox runner {} must be outside sandbox-writable root {}",
                    runner.display(),
                    root.display()
                ),
            ));
        }
    }
    Ok(canonical)
}

impl Drop for LinuxSandbox {
    fn drop(&mut self) {
        let _ = self.release_all();
    }
}

/// Everything the runner needs, computed against the file system as it is
/// right before the command starts.
fn prepare(
    session: &mut LiveSession,
    host: &HostContext,
    executable: &Path,
    argv: &[String],
    cwd: &Path,
    environment: &BTreeMap<String, String>,
) -> Result<(RunnerSpec, DenyScan, Roots), String> {
    if argv.is_empty() || argv.iter().any(|value| value.contains('\0')) {
        return Err("argv is empty or contains NUL".into());
    }
    if !executable.is_absolute() {
        return Err("the executable must be an absolute path".into());
    }
    let roots = Roots::resolve(&session.policy, host)?;
    let cwd = roots.working_directory(&session.policy, cwd)?;
    session.pins.verify(&plan_mounts(
        &session.policy,
        &roots,
        &DenyScan::default(),
        session.network,
    )?)?;
    let deny = DenyScan::scan(&session.policy, &roots)?;
    // Existing exact paths go through the same step: a placeholder another
    // session placed is adopted (or replaced, if that session removed it in
    // the meantime), so it cannot vanish under this command's mount.
    let placeholders: Vec<PathBuf> = deny
        .placeable
        .iter()
        .chain(deny.existing_exact.iter())
        .cloned()
        .collect();
    session.dir.take_placeholders(&placeholders)?;
    let mounts = plan_mounts(&session.policy, &roots, &deny, session.network)?;
    let session_tmp = std::fs::canonicalize(session.dir.tmp())
        .map_err(|error| format!("session temp folder is not usable: {error}"))?;
    let mut values: BTreeMap<String, String> = environment
        .iter()
        .filter(|(name, value)| {
            !name.is_empty() && !name.contains(['=', '\0']) && !value.contains('\0')
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    rebase_workspace_environment(&mut values, &roots);
    // The private session folders take precedence over caller values.
    for (name, value) in [
        ("HOME", "/tmp/home"),
        ("TMPDIR", "/tmp"),
        ("TEMP", "/tmp"),
        ("TMP", "/tmp"),
    ] {
        values.insert(name.into(), value.into());
    }
    values
        .entry("PATH".into())
        .or_insert_with(|| DEFAULT_PATH.into());
    if let Some(user) = std::env::var("USER")
        .ok()
        .filter(|user| !user.contains(['\0', '=']))
    {
        values.entry("USER".into()).or_insert_with(|| user.clone());
        values.entry("LOGNAME".into()).or_insert(user);
    }
    let spec = RunnerSpec {
        version: RUNNER_PROTOCOL_VERSION,
        network: session.network.into(),
        session_tmp,
        mounts,
        executable: executable.to_path_buf(),
        argv: argv.to_vec(),
        environment: values.into_iter().collect(),
        cwd,
        max_processes: session.policy.policy.process.max_processes,
    };
    Ok((spec, deny, roots))
}

const REBASED_WORKSPACE_ENV_VARS: &[&str] = &[
    "CARGO_HOME",
    "RUSTUP_HOME",
    "CARGO_TARGET_DIR",
    "NPM_CONFIG_CACHE",
    "NPM_CONFIG_USERCONFIG",
    "NPM_CONFIG_GLOBALCONFIG",
    "NPM_CONFIG_PREFIX",
    "PIP_CACHE_DIR",
    "PYTHONUSERBASE",
];

fn rebase_workspace_environment(values: &mut BTreeMap<String, String>, roots: &Roots) {
    if roots.workspace == roots.workspace_lexical
        && roots
            .write
            .iter()
            .all(|(lexical, canonical)| lexical == canonical)
    {
        return;
    }
    for name in REBASED_WORKSPACE_ENV_VARS {
        if let Some(value) = values.get_mut(*name) {
            let path = Path::new(value.as_str());
            let rebased = roots.rebase(path);
            if rebased != path
                && let Some(text) = rebased.to_str()
            {
                *value = text.to_owned();
            }
        }
    }
    for (name, value) in values.iter_mut() {
        if !name.starts_with("GIT_CONFIG_VALUE_") {
            continue;
        }
        if let Some(prefix) = value.strip_suffix("/*") {
            let path = Path::new(prefix);
            let rebased = roots.rebase(path);
            if rebased != path
                && let Some(text) = rebased.to_str()
            {
                *value = format!("{text}/*");
            }
        } else {
            let path = Path::new(value.as_str());
            let rebased = roots.rebase(path);
            if rebased != path
                && let Some(text) = rebased.to_str()
            {
                *value = text.to_owned();
            }
        }
    }
}

// --- One running workload ------------------------------------------------

enum Internal {
    Event(SandboxEvent),
    Finished(Outcome),
}

/// What the runner reported before its control socket closed.
struct Outcome {
    message: Option<RunnerMessage>,
    error: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EndReason {
    Timeout,
    OutputLimit,
    Terminated(String),
}

/// Kills the Bubblewrap monitor, which takes the whole sandbox with it. The
/// monitor is reaped only under the same lock, so its pid cannot be reused
/// before a kill reaches it.
struct Killer {
    pid: libc::pid_t,
    reaped: Mutex<bool>,
    output_limit: AtomicBool,
}

impl Killer {
    fn kill(&self) {
        let reaped = self
            .reaped
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !*reaped {
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
        }
    }
}

struct ActiveWorkload {
    id: WorkloadId,
    process_id: u32,
    events: Receiver<Internal>,
    pending: VecDeque<SandboxEvent>,
    stdin: Option<Sender<Vec<u8>>>,
    pty: Option<File>,
    killer: Arc<Killer>,
    /// The caller's timeout or the policy's, whichever ends first.
    deadline: Option<Instant>,
    ended_by: Option<EndReason>,
    deny: Option<(DenyScan, Roots)>,
    finished: bool,
}

/// Opens a pseudo-terminal pair for a command whose host needs terminal
/// input and window-size changes. The master stays with the host; the slave
/// becomes the runner's standard input, output and error.
fn open_pty() -> Result<(File, OwnedFd), String> {
    let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master < 0 {
        return Err(format!(
            "cannot open a pseudo-terminal: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::grantpt(master) } != 0 || unsafe { libc::unlockpt(master) } != 0 {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(master) };
        return Err(format!("cannot configure a pseudo-terminal: {error}"));
    }
    let mut name = [0 as libc::c_char; 128];
    // `ptsname_r` returns the error number instead of setting errno.
    let named = unsafe { libc::ptsname_r(master, name.as_mut_ptr(), name.len()) };
    if named != 0 {
        unsafe { libc::close(master) };
        return Err(format!(
            "cannot name a pseudo-terminal: {}",
            std::io::Error::from_raw_os_error(named)
        ));
    }
    let slave = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave < 0 {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(master) };
        return Err(format!("cannot open the pseudo-terminal slave: {error}"));
    }
    let size = libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = libc::ioctl(slave, libc::TIOCSWINSZ, &size);
    }
    Ok((unsafe { File::from_raw_fd(master) }, unsafe {
        OwnedFd::from_raw_fd(slave)
    }))
}

/// The service owns the only listener copy after the acknowledgement. Stop
/// accepting and join its workers on both startup failure and workload end.
struct ProxyService {
    shutdown: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<io::Result<()>>>,
}

impl ProxyService {
    fn start(listener: TcpListener, policy: ProxyPolicy, killer: Arc<Killer>) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let token = Arc::clone(&shutdown);
        let thread = std::thread::Builder::new()
            .name("sandbox-proxy".into())
            .spawn(move || {
                let result = serve(listener, policy, token);
                if result.is_err() {
                    killer.kill();
                }
                result
            })?;
        Ok(Self {
            shutdown,
            thread: Some(thread),
        })
    }

    fn stop(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }

    fn finish(&mut self) -> io::Result<()> {
        self.stop();
        match self.thread.take() {
            Some(thread) => thread
                .join()
                .map_err(|_| io::Error::other("proxy thread panicked"))?,
            None => Ok(()),
        }
    }
}

impl Drop for ProxyService {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

fn start_runner(
    runner: &Path,
    spec: &RunnerSpec,
    pins: &RootPins,
    mut proxy_policy: Option<ProxyPolicy>,
    workload: WorkloadId,
    max_output_bytes: u64,
    tty: bool,
) -> Result<ActiveWorkload, String> {
    if (spec.network == RunnerNetwork::ProxyOnly) != proxy_policy.is_some() {
        return Err("the runner mode does not match the managed proxy policy".into());
    }
    if let Some(policy) = &proxy_policy {
        policy.validate()?;
    }
    let bytes =
        serde_json::to_vec(spec).map_err(|error| format!("cannot encode the spec: {error}"))?;
    if bytes.len() > MAX_SPEC_BYTES {
        return Err("the command, environment and mount plan are too large".into());
    }
    let mut fds: [libc::c_int; 2] = [0; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    } != 0
    {
        return Err(format!(
            "cannot create the runner socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: socketpair returned two new descriptors.
    let [host_fd, control_fd] = fds;
    let host_end = unsafe { OwnedFd::from_raw_fd(host_fd) };
    let runner_end = unsafe { OwnedFd::from_raw_fd(control_fd) };
    let runner_fd = runner_end.as_raw_fd();
    let (pty_master, pty_slave) = if tty {
        let (master, slave) = open_pty()?;
        (Some(master), Some(slave))
    } else {
        (None, None)
    };
    let mut command = crate::namespaces::launcher(runner, spec, pins)?;
    if let Some(slave) = pty_slave.as_ref() {
        let stdin = slave
            .try_clone()
            .map_err(|error| format!("cannot duplicate the pseudo-terminal: {error}"))?;
        let stdout = slave
            .try_clone()
            .map_err(|error| format!("cannot duplicate the pseudo-terminal: {error}"))?;
        let stderr = slave
            .try_clone()
            .map_err(|error| format!("cannot duplicate the pseudo-terminal: {error}"))?;
        command
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
    } else {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        command.pre_exec(move || {
            if runner_fd == RUNNER_CONTROL_FD {
                if libc::fcntl(runner_fd, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(runner_fd, RUNNER_CONTROL_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|error| {
        format!(
            "cannot start the sandbox runner {}: {error}",
            runner.display()
        )
    })?;
    drop(command);
    drop(runner_end);
    let killer = Arc::new(Killer {
        pid: child.id() as libc::pid_t,
        reaped: Mutex::new(false),
        output_limit: AtomicBool::new(false),
    });
    let fail = |child: &mut Child, mut message: String| {
        // A started proxy may also try to kill the monitor. Serialize kill
        // and reap so it cannot signal a reused PID after startup failure.
        let mut reaped = killer.reaped.lock().unwrap_or_else(|p| p.into_inner());
        let _ = child.kill();
        let result = child.wait();
        *reaped = true;
        // Bubblewrap itself cannot report failures on the launcher socket.
        // Surface its diagnostic without waiting on an inherited writer.
        if let Some(stderr) = child.stderr.take() {
            let mut detail = Vec::new();
            if unsafe { libc::fcntl(stderr.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } == 0 {
                let _ = stderr.take(4096).read_to_end(&mut detail);
                if !detail.is_empty() {
                    message.push_str(": ");
                    message.push_str(String::from_utf8_lossy(&detail).trim());
                }
            }
        }
        Err(match result {
            Ok(_) => message,
            Err(error) => format!("{message}; cannot reap the runner: {error}"),
        })
    };
    if let Err(error) = send_packet(&host_end, &bytes, None) {
        return fail(
            &mut child,
            format!("cannot send the spec to the runner: {error}"),
        );
    }
    let deadline = Instant::now() + START_WAIT;
    let mut proxy = None;
    loop {
        match receive(&host_end, Some(deadline)) {
            Ok(Some((RunnerMessage::ProxyListener { version }, Some(fd))))
                if version == RUNNER_PROTOCOL_VERSION && proxy_policy.is_some() =>
            {
                let policy = proxy_policy.take().expect("offer checked above");
                match take_listener(fd)
                    .and_then(|listener| ProxyService::start(listener, policy, Arc::clone(&killer)))
                {
                    Ok(service) => proxy = Some(service),
                    Err(error) => {
                        return fail(&mut child, format!("cannot start managed proxy: {error}"));
                    }
                }
                let ack = serde_json::to_vec(&ProxyAck {
                    proxy_ready: RUNNER_PROTOCOL_VERSION,
                })
                .expect("proxy acknowledgement serializes");
                if let Err(error) = send_packet(&host_end, &ack, None) {
                    return fail(
                        &mut child,
                        format!("cannot acknowledge proxy listener: {error}"),
                    );
                }
            }
            Ok(Some((RunnerMessage::Started { pid }, None)))
                if pid != 0 && proxy_policy.is_none() =>
            {
                break;
            }
            Ok(Some((RunnerMessage::Error { stage, message }, None))) => {
                return fail(&mut child, format!("sandbox {stage} failed: {message}"));
            }
            Ok(Some(_)) => {
                return fail(
                    &mut child,
                    "invalid runner startup message or proxy handoff".into(),
                );
            }
            Ok(None) => {
                return fail(
                    &mut child,
                    "the sandbox runner ended before starting the command".into(),
                );
            }
            Err(message) => return fail(&mut child, message),
        }
    }

    let (sender, events) = mpsc::channel();
    let _ = sender.send(Internal::Event(SandboxEvent::Started {
        workload_id: workload,
        process_id: child.id(),
    }));
    let output_bytes = Arc::new(AtomicU64::new(0));
    let (drained_sender, drained) = mpsc::channel::<()>();
    let mut pipes: Vec<(Box<dyn Read + Send>, bool)> = Vec::new();
    if let Some(master) = pty_master.as_ref() {
        // The child is running: a failure here must still end it.
        match master.try_clone() {
            Ok(reader) => pipes.push((Box::new(reader), true)),
            Err(error) => {
                return fail(
                    &mut child,
                    format!("cannot read the pseudo-terminal: {error}"),
                );
            }
        }
    } else {
        if let Some(stdout) = child.stdout.take() {
            pipes.push((Box::new(stdout), true));
        }
        if let Some(stderr) = child.stderr.take() {
            pipes.push((Box::new(stderr), false));
        }
    }
    let readers = pipes.len();
    for (mut pipe, is_stdout) in pipes {
        let sender = sender.clone();
        let drained = drained_sender.clone();
        let output_bytes = Arc::clone(&output_bytes);
        let killer = Arc::clone(&killer);
        std::thread::spawn(move || {
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let read = match pipe.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                let total = output_bytes.fetch_add(read as u64, Ordering::SeqCst) + read as u64;
                if total > max_output_bytes {
                    killer.output_limit.store(true, Ordering::SeqCst);
                    killer.kill();
                    // Keep draining so the sandbox is not blocked on a full pipe.
                    continue;
                }
                let bytes = buffer[..read].to_vec();
                let event = if is_stdout {
                    SandboxEvent::Stdout {
                        workload_id: workload,
                        bytes,
                    }
                } else {
                    SandboxEvent::Stderr {
                        workload_id: workload,
                        bytes,
                    }
                };
                if sender.send(Internal::Event(event)).is_err() {
                    break;
                }
            }
            let _ = drained.send(());
        });
    }
    drop(drained_sender);

    let (stdin_sender, stdin_receiver) = mpsc::channel::<Vec<u8>>();
    if let Some(master) = pty_master.as_ref() {
        let mut writer = match master.try_clone() {
            Ok(writer) => writer,
            Err(error) => {
                return fail(
                    &mut child,
                    format!("cannot write to the pseudo-terminal: {error}"),
                );
            }
        };
        std::thread::spawn(move || {
            while let Ok(bytes) = stdin_receiver.recv() {
                if writer
                    .write_all(&bytes)
                    .and_then(|()| writer.flush())
                    .is_err()
                {
                    break;
                }
            }
        });
    } else if let Some(mut stdin) = child.stdin.take() {
        std::thread::spawn(move || {
            while let Ok(bytes) = stdin_receiver.recv() {
                if stdin
                    .write_all(&bytes)
                    .and_then(|()| stdin.flush())
                    .is_err()
                {
                    break;
                }
            }
        });
    }

    let process_id = child.id();
    let waiter_killer = Arc::clone(&killer);
    std::thread::spawn(move || {
        let mut outcome = Outcome {
            message: None,
            error: None,
        };
        loop {
            let message = match receive(&host_end, None) {
                Ok(Some((
                    message @ (RunnerMessage::Exited { .. } | RunnerMessage::Error { .. }),
                    None,
                ))) if outcome.message.is_none() => {
                    if let Some(proxy) = &proxy {
                        proxy.stop();
                    }
                    outcome.message = Some(message);
                    continue;
                }
                Ok(Some(_)) => "unexpected runner message after start".into(),
                Ok(None) => break,
                Err(message) => message,
            };
            outcome.message = None;
            outcome.error = Some(("runner".into(), message));
            waiter_killer.kill();
            break;
        }
        if let Some(proxy) = proxy.as_mut() {
            if let Err(error) = proxy.finish() {
                outcome.message = None;
                outcome.error = Some(("proxy".into(), format!("managed proxy failed: {error}")));
            }
        }
        // The socket closes when init dies, and the namespace dies with it;
        // output still in the pipes is read before the end is reported.
        let deadline = Instant::now() + DRAIN_WAIT;
        for _ in 0..readers {
            if drained
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .is_err()
            {
                break;
            }
        }
        {
            let mut reaped = waiter_killer
                .reaped
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // The monitor exits right after init; a monitor that hangs is
            // killed rather than waited for forever.
            let result = match child.try_wait() {
                Ok(Some(_)) => Ok(()),
                Ok(None) => {
                    unsafe { libc::kill(waiter_killer.pid, libc::SIGKILL) };
                    child.wait().map(|_| ())
                }
                Err(error) => Err(error),
            };
            *reaped = true;
            if let Err(error) = result {
                outcome.message = None;
                outcome.error = Some(("runner".into(), format!("cannot reap the runner: {error}")));
            }
        }
        let _ = sender.send(Internal::Finished(outcome));
    });

    Ok(ActiveWorkload {
        id: workload,
        process_id,
        events,
        pending: VecDeque::new(),
        stdin: Some(stdin_sender),
        pty: pty_master,
        killer,
        deadline: None,
        ended_by: None,
        deny: None,
        finished: false,
    })
}

/// Reads one runner message. `None` means the socket closed.
fn receive(
    socket: &OwnedFd,
    deadline: Option<Instant>,
) -> Result<Option<(RunnerMessage, Option<OwnedFd>)>, String> {
    if let Some(deadline) = deadline {
        let mut poll = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err("the sandbox runner did not start the command in time".into());
            };
            let millis = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
            let ready = unsafe { libc::poll(&mut poll, 1, millis) };
            if ready > 0 {
                break;
            }
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(format!("cannot poll the runner: {error}"));
                }
            }
        }
    }
    let Some((bytes, fd)) = receive_packet(socket, 64 * 1024)
        .map_err(|error| format!("cannot read from the runner: {error}"))?
    else {
        return Ok(None);
    };
    let message = serde_json::from_slice(&bytes)
        .map_err(|error| format!("the runner sent an invalid message: {error}"))?;
    Ok(Some((message, fd)))
}

/// The workload's end: removes placeholders, quarantines what the command
/// created against `denyWrite`, and turns the outcome into events.
fn finish(session: &mut LiveSession, outcome: Outcome) -> Vec<SandboxEvent> {
    let workload = session.workload.as_mut().expect("workload is active");
    workload.finished = true;
    workload.stdin = None;
    let id = workload.id;
    let mut events = Vec::new();
    let mut cleanup_errors = Vec::new();
    if let Err(message) = session.dir.release_placeholders() {
        cleanup_errors.push(message);
    }
    if let Some((deny, roots)) = workload.deny.take() {
        match deny
            .created_since(&roots)
            .and_then(|created| session.dir.quarantine(&created))
        {
            Ok(moved) if !moved.is_empty() => {
                let names = moved
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                events.push(SandboxEvent::Stderr {
                    workload_id: id,
                    bytes: format!(
                        "vanora-sandbox: moved to quarantine because the policy denies writing them: {names}\n"
                    )
                    .into_bytes(),
                });
            }
            Ok(_) => {}
            Err(message) => cleanup_errors.push(message),
        }
    }
    let ended_by = if workload.killer.output_limit.load(Ordering::SeqCst) {
        Some(EndReason::OutputLimit)
    } else {
        workload.ended_by.clone()
    };
    let failed = |stage: ErrorStage, message: String| SandboxEvent::Failed {
        workload_id: id,
        error: sandbox_error(stage, message),
    };
    let terminal = match (ended_by, outcome.message, outcome.error) {
        (Some(EndReason::OutputLimit), _, _) => failed(
            ErrorStage::Workload,
            "workload exceeded policy maxOutputBytes".into(),
        ),
        // Its own stage, so a caller can tell a timeout from a failure even
        // when the timeout was the policy's and the caller set none.
        (Some(EndReason::Timeout), _, _) => {
            failed(ErrorStage::Timeout, "workload timed out".into())
        }
        // A bridge client sees `{"type":"exit","code":1}` after cancellation.
        (Some(EndReason::Terminated(_)), _, _) => SandboxEvent::Exited {
            workload_id: id,
            code: Some(1),
        },
        (None, Some(RunnerMessage::Exited { code }), _) => SandboxEvent::Exited {
            workload_id: id,
            code: Some(code),
        },
        (None, Some(RunnerMessage::Error { stage, message }), _) => failed(
            ErrorStage::Workload,
            format!("sandbox {stage} failed: {message}"),
        ),
        (None, _, Some((_, message))) => failed(ErrorStage::Transport, message),
        (None, _, None) => failed(
            ErrorStage::Workload,
            "the sandbox ended without reporting an exit status".into(),
        ),
    };
    if !cleanup_errors.is_empty() {
        events.push(SandboxEvent::Stderr {
            workload_id: id,
            bytes: format!(
                "vanora-sandbox: cleanup failed: {}\n",
                cleanup_errors.join("; ")
            )
            .into_bytes(),
        });
    }
    events.push(terminal);
    events
}

// --- Capabilities ----------------------------------------------------------

pub fn linux_capabilities() -> BackendCapabilities {
    if let Err(reason) = namespaces_available() {
        return BackendCapabilities::unavailable(BackendKind::Linux, reason);
    }
    let guarantee = |domain, assurance, mechanism: &str, limitations: &[&str]| SecurityGuarantee {
        domain,
        assurance,
        mechanism: mechanism.into(),
        limitations: limitations.iter().map(|value| (*value).into()).collect(),
    };
    let limitations = [
        "commands-run-as-the-user-uid-inside-a-user-namespace",
        "system-runtime-directories-remain-readable",
        "with-host-network-unix-sockets-outside-hidden-folders-stay-connectable",
        "max-processes-counts-threads",
        "a-pseudo-terminal-merges-stderr-into-stdout",
        "closing-stdin-does-not-end-a-pseudo-terminal",
    ];
    let mut capabilities = vec![
        Capability::ReadRoots,
        Capability::WriteRoots,
        Capability::FilesystemWriteIsolation,
        Capability::ReadIsolation,
        Capability::NetworkIsolation,
        Capability::ProcessTreeIsolation,
        Capability::Pseudoconsole,
        Capability::CrashRecovery,
    ];
    for (mode, capability) in [
        (RunnerNetwork::ProxyOnly, Capability::ProxyDomains),
        (RunnerNetwork::Unrestricted, Capability::DirectNetwork),
    ] {
        if probe_network(mode).is_ok() {
            capabilities.push(capability);
        }
    }
    BackendCapabilities {
        backend: BackendKind::Linux,
        enforcement: Enforcement::Strong,
        capabilities,
        limitations: limitations.iter().map(|value| (*value).into()).collect(),
        protocol_version: BackendCapabilities::PROTOCOL_VERSION,
        security: SecurityModel {
            model_version: SecurityModel::MODEL_VERSION,
            guarantees: vec![
                guarantee(
                    SecurityDomain::Identity,
                    SecurityAssurance::Partial,
                    "private user namespace mapping only the user's uid; no capabilities; no_new_privs",
                    &["the kernel sees the user's own uid; isolation comes from namespaces, not a separate account"],
                ),
                guarantee(
                    SecurityDomain::FilesystemWrite,
                    SecurityAssurance::Strong,
                    "Bubblewrap read-only runtime; workspace and write roots bound writable, or read-only in a read-only session; .git and denyWrite bound read-only",
                    &["new denyWrite pattern matches are quarantined after the command, not refused"],
                ),
                guarantee(
                    SecurityDomain::FilesystemRead,
                    SecurityAssurance::Partial,
                    "Bubblewrap empty root with explicit runtime and policy mounts; denyRead masked",
                    &["system binaries, libraries and /etc remain readable"],
                ),
                guarantee(
                    SecurityDomain::Network,
                    SecurityAssurance::Strong,
                    "private network namespace with loopback only; proxy-only egress through a host-side managed HTTP proxy",
                    &["the policy file can allow the host network", "HTTP CONNECT rules authorize the destination authority, not protocols inside the tunnel"],
                ),
                guarantee(
                    SecurityDomain::ProcessTree,
                    SecurityAssurance::Strong,
                    "PID namespace; init kills the tree when the command ends; RLIMIT_NPROC per user namespace",
                    &[],
                ),
                guarantee(
                    SecurityDomain::InteractiveDesktop,
                    SecurityAssurance::Partial,
                    "X11, Wayland and D-Bus sockets are hidden with /run and /tmp; abstract sockets need the network namespace",
                    &["with the host network, abstract Unix sockets such as X11's are reachable"],
                ),
                guarantee(
                    SecurityDomain::ControlTransport,
                    SecurityAssurance::Strong,
                    "in-process engine; runner control over a private socketpair; no listening control endpoint",
                    &[],
                ),
                guarantee(
                    SecurityDomain::CrashRecovery,
                    SecurityAssurance::Strong,
                    "the kernel ends namespaces with their processes; journalled placeholders and temp folders are recovered on the next start",
                    &[],
                ),
                guarantee(
                    SecurityDomain::RuntimeDependencies,
                    SecurityAssurance::Partial,
                    "tools resolved by name from system folders or the user's policy file",
                    &["tools under hidden folders need a read root"],
                ),
            ],
            fail_closed_boundaries: vec![
                "a failed namespace, mount or exec step refuses the command; nothing runs unsandboxed".into(),
                "symbolic links are never followed while mounting or placing placeholders".into(),
            ],
        },
    }
}

// --- SandboxBackend --------------------------------------------------------

/// The portable [`SandboxBackend`] for Linux. The engine is opened on first
/// use; until then, and if that fails, the backend reports itself
/// unavailable and refuses every operation.
#[derive(Default)]
pub struct LinuxBackend {
    config: Option<LinuxSandboxConfig>,
    engine: Option<LinuxSandbox>,
}

impl std::fmt::Debug for LinuxBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxBackend")
            .field("engine", &self.engine)
            .finish()
    }
}

impl LinuxBackend {
    pub fn new(config: LinuxSandboxConfig) -> Self {
        Self {
            config: Some(config),
            engine: None,
        }
    }

    fn engine(&mut self) -> Result<&mut LinuxSandbox, SandboxError> {
        if self.engine.is_none() {
            namespaces_available()
                .map_err(|message| SandboxError::unsupported(BackendKind::Linux, message))?;
            let config = match &self.config {
                Some(config) => config.clone(),
                None => LinuxSandboxConfig::from_environment()
                    .map_err(|message| sandbox_error(ErrorStage::Configuration, message))?,
            };
            self.engine = Some(LinuxSandbox::open(config)?);
        }
        Ok(self.engine.as_mut().expect("engine opened above"))
    }
}

impl SandboxBackend for LinuxBackend {
    fn capabilities(&self) -> BackendCapabilities {
        linux_capabilities()
    }

    fn create_session(&mut self, request: CreateSessionRequest) -> Result<Session, SandboxError> {
        if request.agent_id.contains(['\0', '\r', '\n']) {
            return Err(sandbox_error(
                ErrorStage::Configuration,
                "agent id contains a control character",
            ));
        }
        let engine = self.engine()?;
        let policy = match &request.policy {
            PolicySource::Inline(policy) => ResolvedPolicy::from_inline(policy, engine.host()),
            PolicySource::Registered { id, hash } => {
                let config = engine.load_config()?;
                let workspace = config.workspace.clone().ok_or_else(|| {
                    sandbox_error(
                        ErrorStage::Configuration,
                        "a registered policy needs `workspace` in the policy file",
                    )
                })?;
                if id != PROFILE {
                    return Err(sandbox_error(
                        ErrorStage::Authorization,
                        format!("unknown policy: {id}"),
                    ));
                }
                let resolved =
                    ResolvedPolicy::resolve(&config, Path::new(&workspace), engine.host());
                match resolved {
                    Ok(policy) if policy.hash.eq_ignore_ascii_case(hash) => Ok(policy),
                    Ok(_) => {
                        return Err(sandbox_error(
                            ErrorStage::Authorization,
                            "policy hash does not match",
                        ));
                    }
                    Err(message) => Err(message),
                }
            }
        }
        .map_err(|message| sandbox_error(ErrorStage::Configuration, message))?;
        let policy = policy
            .narrow(&request.constraints)
            .map_err(|message| sandbox_error(ErrorStage::Authorization, message))?;
        let network = policy.network_ceiling;
        let session_id = engine.create_session(policy, network)?;
        let policy = engine.session_policy(session_id)?;
        let network = engine.session_network(session_id)?;
        let capabilities = linux_capabilities();
        Ok(Session {
            session_id,
            policy_hash: policy.hash.clone(),
            backend: BackendKind::Linux,
            enforcement: capabilities.enforcement,
            limitations: capabilities.limitations,
            metadata: BTreeMap::from([
                ("isolation".into(), "bubblewrap-seccomp".into()),
                (
                    "network".into(),
                    match network {
                        NetworkMode::Unrestricted => "host",
                        NetworkMode::ProxyOnly => "proxy-only",
                        NetworkMode::Offline => "offline",
                    }
                    .into(),
                ),
            ]),
            security: capabilities.security,
        })
    }

    fn spawn(&mut self, request: SpawnRequest) -> Result<Workload, SandboxError> {
        let engine = self.engine()?;
        let policy = engine.session_policy(request.session_id)?;
        let name = request
            .argv
            .first()
            .ok_or_else(|| sandbox_error(ErrorStage::Workload, "argv is empty"))?;
        let executable = policy
            .resolve_tool(name)
            .map_err(|message| sandbox_error(ErrorStage::Authorization, message))?;
        if let Some(name) = request.environment.keys().find(|name| {
            !policy
                .policy
                .environment_allow
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(name))
        }) {
            return Err(sandbox_error(
                ErrorStage::Authorization,
                format!("environment variable is not allowed: {name}"),
            ));
        }
        let (workload_id, pid) = engine.spawn(
            request.session_id,
            &executable,
            &request.argv,
            Path::new(&request.cwd),
            &request.environment,
            request.tty,
            None,
        )?;
        Ok(Workload {
            workload_id,
            process_id: Some(pid),
        })
    }

    fn poll_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, SandboxError> {
        self.engine()?.poll_event(session_id)
    }

    fn write_stdin(&mut self, session_id: SessionId, bytes: Vec<u8>) -> Result<(), SandboxError> {
        self.engine()?.write_stdin(session_id, &bytes)
    }

    fn terminate(&mut self, session_id: SessionId, reason: &str) -> Result<(), SandboxError> {
        self.engine()?.terminate(session_id, reason)
    }

    fn release_session(&mut self, session_id: SessionId) -> Result<(), SandboxError> {
        self.engine()?.release_session(session_id)
    }
}

// --- HostTransport ---------------------------------------------------------

fn host_error(error: SandboxError) -> HostError {
    let stage = match error.stage {
        ErrorStage::Configuration => HostErrorStage::Configuration,
        ErrorStage::Authorization => HostErrorStage::PolicyDenied,
        ErrorStage::Session | ErrorStage::Workload => HostErrorStage::WorkloadStartFailed,
        ErrorStage::Transport => HostErrorStage::Transport,
        ErrorStage::Recovery => HostErrorStage::CleanupFailed,
        ErrorStage::Unsupported => HostErrorStage::BackendUnavailable,
        ErrorStage::Timeout => HostErrorStage::Timeout,
    };
    let mut host = HostError::new(stage, error.message);
    host.backend = Some("linux".into());
    host.retryable = error.retryable;
    host
}

/// The host client's transport on Linux: the engine runs in-process, bound
/// to one workspace. A different workspace needs a new transport.
pub struct LinuxHostTransport {
    engine: LinuxSandbox,
    workspace: PathBuf,
    read_only: bool,
    resources: ResourcePolicy,
}

impl LinuxHostTransport {
    pub fn new(engine: LinuxSandbox, workspace: impl Into<PathBuf>) -> Result<Self, HostError> {
        Self::check_namespaces()?;
        Self::with_engine(engine, workspace.into())
    }

    fn with_engine(engine: LinuxSandbox, workspace: PathBuf) -> Result<Self, HostError> {
        if !workspace.is_absolute() {
            return Err(HostError::configuration("workspace must be absolute"));
        }
        Ok(Self {
            engine,
            workspace,
            read_only: false,
            resources: ResourcePolicy::default(),
        })
    }

    fn check_namespaces() -> Result<(), HostError> {
        namespaces_available()
            .map_err(|message| HostError::new(HostErrorStage::BackendUnavailable, message))
    }

    /// Check the runner and kernel support without opening the engine's state directory.
    /// Workspace placement is checked at session creation, after any read-only narrowing.
    pub fn probe(config: &LinuxSandboxConfig) -> Result<(), HostError> {
        validate_runner(&config.runner).map_err(host_error)?;
        Self::check_namespaces()
    }

    pub fn open(workspace: impl Into<PathBuf>) -> Result<Self, HostError> {
        let config = LinuxSandboxConfig::from_environment().map_err(HostError::configuration)?;
        Self::open_with(config, workspace)
    }

    /// Like [`open`](Self::open), with the engine's locations given.
    pub fn open_with(
        config: LinuxSandboxConfig,
        workspace: impl Into<PathBuf>,
    ) -> Result<Self, HostError> {
        Self::probe(&config)?;
        let engine = LinuxSandbox::open_checked(config).map_err(host_error)?;
        Self::with_engine(engine, workspace.into())
    }

    /// Makes every session of this transport read-only: the workspace and
    /// the policy's write roots are visible but not writable.
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Bind resources to this transport. Validation is repeated at session
    /// creation so edits to the host policy invalidate a resolved profile.
    pub fn with_resources(mut self, resources: &ResourcePolicy) -> Result<Self, HostError> {
        self.resources = resources.clone();
        self.policy()?;
        Ok(self)
    }

    pub fn validate_resources(
        config: &LinuxSandboxConfig,
        workspace: &Path,
        read_only: bool,
        resources: &ResourcePolicy,
    ) -> Result<NetworkMode, HostError> {
        config
            .policy_and_roots(workspace, read_only, resources)
            .map(|(policy, _)| policy.network_ceiling)
    }

    fn policy(&self) -> Result<ResolvedPolicy, HostError> {
        self.engine
            .config
            .resolve_for(
                self.engine.host(),
                &self.workspace,
                self.read_only,
                &self.resources,
            )
            .map(|(policy, _)| policy)
    }
}

impl HostTransport for LinuxHostTransport {
    fn capabilities(&mut self) -> Result<BackendCapabilities, HostError> {
        Ok(linux_capabilities())
    }

    fn resolve_profile(&mut self, profile: &str) -> Result<ResolvedProfile, HostError> {
        if profile != PROFILE {
            return Err(HostError::new(
                HostErrorStage::PolicyDenied,
                format!("unknown sandbox profile {profile}; Linux has only `{PROFILE}`"),
            ));
        }
        let policy = self.policy()?;
        Ok(ResolvedProfile {
            profile: profile.into(),
            policy_id: PROFILE.into(),
            policy_hash: policy.hash.clone(),
            allowed_environment: policy.policy.environment_allow.iter().cloned().collect(),
            environment_defaults: BTreeMap::from([("PATH".into(), DEFAULT_PATH.into())]),
            runtime_path: Vec::new(),
        })
    }

    fn resolve_tool(
        &mut self,
        profile: &str,
        command_name: &str,
    ) -> Result<ToolDescriptor, HostError> {
        self.resolve_profile(profile)?;
        let executable = self
            .policy()?
            .resolve_tool(command_name)
            .map_err(|message| HostError::new(HostErrorStage::ToolNotFound, message))?;
        Ok(ToolDescriptor {
            tool_id: command_name.into(),
            command_name: command_name.into(),
            absolute_executable: executable,
            version: None,
            runtime_roots: Vec::new(),
            policy_compatible: true,
            prefix_args: Vec::new(),
            runtime_profile_id: None,
            launcher_kind: LauncherKind::Direct,
        })
    }

    fn create_session(
        &mut self,
        profile: &ResolvedProfile,
        options: &RunOptions,
    ) -> Result<SessionId, HostError> {
        let policy = self.policy()?;
        if policy.hash != profile.policy_hash {
            return Err(HostError::new(
                HostErrorStage::PolicyDenied,
                "the sandbox policy changed; retry the command",
            ));
        }
        let network = policy.effective_network(options.network);
        if options
            .network
            .is_some_and(|requested| requested != network)
            || (!policy.proxy_targets.is_empty() && network != NetworkMode::ProxyOnly)
        {
            return Err(HostError::new(
                HostErrorStage::PolicyDenied,
                "the requested network mode is incompatible with the trusted Linux policy or domain grant",
            ));
        }
        self.engine
            .create_session(policy, network)
            .map_err(host_error)
    }

    fn spawn(
        &mut self,
        session_id: SessionId,
        executable: &ToolDescriptor,
        argv: &[String],
        cwd: &Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
    ) -> Result<WorkloadId, HostError> {
        self.spawn_unless(
            session_id,
            executable,
            argv,
            cwd,
            environment,
            tty,
            timeout,
            &mut || false,
        )
        .map(|started| started.expect("never cancelled"))
    }

    fn spawn_unless(
        &mut self,
        session_id: SessionId,
        executable: &ToolDescriptor,
        argv: &[String],
        cwd: &Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<WorkloadId>, HostError> {
        let mut full = Vec::with_capacity(argv.len() + executable.prefix_args.len());
        full.push(executable.command_name.clone());
        full.extend(executable.prefix_args.iter().cloned());
        full.extend(argv.iter().skip(1).cloned());
        // Building the sandbox is the wait here, so the engine asks after it.
        self.engine
            .spawn_unless(
                session_id,
                &executable.absolute_executable,
                &full,
                cwd,
                environment,
                tty,
                timeout,
                cancelled,
            )
            .map(|started| started.map(|(workload, _)| workload))
            .map_err(host_error)
    }

    fn read_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, HostError> {
        self.engine.poll_event(session_id).map_err(host_error)
    }

    fn write_stdin(&mut self, session_id: SessionId, bytes: &[u8]) -> Result<(), HostError> {
        self.engine
            .write_stdin(session_id, bytes)
            .map_err(host_error)
    }

    fn close_stdin(&mut self, session_id: SessionId) -> Result<(), HostError> {
        self.engine.close_stdin(session_id).map_err(host_error)
    }

    fn resize(&mut self, session_id: SessionId, rows: u16, cols: u16) -> Result<(), HostError> {
        self.engine
            .resize(session_id, rows, cols)
            .map_err(host_error)
    }

    fn terminate(&mut self, session_id: SessionId, reason: &str) -> Result<(), HostError> {
        self.engine
            .terminate(session_id, reason)
            .map_err(host_error)
    }

    fn release_session(&mut self, session_id: SessionId) -> Result<(), HostError> {
        self.engine.release_session(session_id).map_err(host_error)
    }

    fn close(&mut self) -> Result<(), HostError> {
        self.engine.release_all().map_err(host_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    struct Temp(PathBuf);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn trusted_runner_must_be_outside_resolved_write_roots() {
        let temp =
            Temp(std::env::temp_dir().join(format!("vanora-runner-{}", uuid::Uuid::new_v4())));
        fs::create_dir(&temp.0).unwrap();
        let root = fs::canonicalize(&temp.0).unwrap();
        let package = root.join("package");
        let workspace = root.join("project");
        let home = root.join("home");
        let state = root.join("state");
        let sessions = state.join("sessions");
        for dir in [&package, &workspace, &home, &sessions] {
            fs::create_dir_all(dir).unwrap();
        }
        let runner = package.join("runner");
        fs::write(&runner, b"configuration fixture; never executed").unwrap();
        let runner_alias = root.join("runner");
        symlink(&runner, &runner_alias).unwrap();
        let package_alias = root.join("linked-package");
        symlink(&package, &package_alias).unwrap();
        let host = HostContext {
            home,
            runtime_dir: None,
            state_dir: state,
            protected_files: vec![],
        };
        let check = |policy: &ResolvedPolicy| {
            let roots = Roots::resolve(policy, &host).unwrap();
            trusted_runner_path(&runner_alias, &roots, &sessions, None)
        };

        let config = LinuxPolicyConfig::default();
        let separate = ResolvedPolicy::resolve(&config, &workspace, &host).unwrap();
        assert_eq!(check(&separate).unwrap(), runner);

        let as_workspace = ResolvedPolicy::resolve(&config, &package_alias, &host).unwrap();
        let as_write_root = ResolvedPolicy::resolve(
            &LinuxPolicyConfig {
                write_roots: vec![package_alias.to_str().unwrap().into()],
                ..config
            },
            &workspace,
            &host,
        )
        .unwrap();
        for policy in [as_workspace, as_write_root] {
            let error = check(&policy).unwrap_err();
            assert_eq!(error.stage, ErrorStage::Configuration);
            assert!(error.message.contains("sandbox-writable root"));
            assert!(error.message.contains(package.to_str().unwrap()));
            assert_eq!(check(&policy.read_only().unwrap()).unwrap(), runner);
        }

        let private_tmp = sessions.join("session/tmp");
        fs::create_dir_all(&private_tmp).unwrap();
        let temp_runner = private_tmp.join("runner");
        fs::write(&temp_runner, b"configuration fixture; never executed").unwrap();
        let read_only = Roots::resolve(&separate.read_only().unwrap(), &host).unwrap();
        let error = trusted_runner_path(&temp_runner, &read_only, &sessions, None).unwrap_err();
        assert_eq!(error.stage, ErrorStage::Configuration);
        assert!(error.message.contains("sandbox-writable root"));
        assert!(trusted_runner_path(&runner_alias, &read_only, &sessions, Some(&package)).is_err());
    }

    #[test]
    fn rebase_workspace_environment_rewrites_symlinked_toolchain_and_git_paths() {
        let temp =
            Temp(std::env::temp_dir().join(format!("vanora-rebase-env-{}", uuid::Uuid::new_v4())));
        fs::create_dir(&temp.0).unwrap();
        let root = fs::canonicalize(&temp.0).unwrap();
        let real_workspace = root.join("real-project");
        let link_workspace = root.join("link-project");
        let home = root.join("home");
        let state = root.join("state");
        for dir in [&real_workspace, &home, &state] {
            fs::create_dir_all(dir).unwrap();
        }
        symlink(&real_workspace, &link_workspace).unwrap();

        let host = HostContext {
            home,
            runtime_dir: None,
            state_dir: state,
            protected_files: vec![],
        };
        let policy =
            ResolvedPolicy::resolve(&LinuxPolicyConfig::default(), &link_workspace, &host).unwrap();
        let roots = Roots::resolve(&policy, &host).unwrap();

        let mut env = BTreeMap::from([
            (
                "CARGO_HOME".to_owned(),
                link_workspace.join(".cargo").to_string_lossy().into_owned(),
            ),
            (
                "NPM_CONFIG_CACHE".to_owned(),
                link_workspace
                    .join(".npm-cache")
                    .to_string_lossy()
                    .into_owned(),
            ),
            (
                "GIT_CONFIG_VALUE_0".to_owned(),
                link_workspace.to_string_lossy().into_owned(),
            ),
            (
                "GIT_CONFIG_VALUE_1".to_owned(),
                format!("{}/*", link_workspace.display()),
            ),
            (
                "UNRELATED".to_owned(),
                link_workspace.to_string_lossy().into_owned(),
            ),
        ]);

        rebase_workspace_environment(&mut env, &roots);

        assert_eq!(
            env["CARGO_HOME"],
            real_workspace.join(".cargo").to_string_lossy()
        );
        assert_eq!(
            env["NPM_CONFIG_CACHE"],
            real_workspace.join(".npm-cache").to_string_lossy()
        );
        assert_eq!(env["GIT_CONFIG_VALUE_0"], real_workspace.to_string_lossy());
        assert_eq!(
            env["GIT_CONFIG_VALUE_1"],
            format!("{}/*", real_workspace.display())
        );
        assert_eq!(
            env["UNRELATED"],
            link_workspace.to_string_lossy(),
            "unrelated environment variables must not be rewritten"
        );
    }

    #[test]
    fn rebase_workspace_environment_rewrites_symlinked_extra_write_root_when_workspace_is_canonical()
     {
        let temp = Temp(
            std::env::temp_dir().join(format!("vanora-rebase-extra-{}", uuid::Uuid::new_v4())),
        );
        fs::create_dir(&temp.0).unwrap();
        let root = fs::canonicalize(&temp.0).unwrap();
        let workspace = root.join("workspace");
        let real_extra = root.join("real-extra");
        let link_extra = root.join("link-extra");
        let home = root.join("home");
        let state = root.join("state");
        for dir in [&workspace, &real_extra, &home, &state] {
            fs::create_dir_all(dir).unwrap();
        }
        symlink(&real_extra, &link_extra).unwrap();

        let host = HostContext {
            home,
            runtime_dir: None,
            state_dir: state,
            protected_files: vec![],
        };
        let config = LinuxPolicyConfig {
            write_roots: vec![link_extra.to_string_lossy().into_owned()],
            ..LinuxPolicyConfig::default()
        };
        let policy = ResolvedPolicy::resolve(&config, &workspace, &host).unwrap();
        let roots = Roots::resolve(&policy, &host).unwrap();
        assert_eq!(roots.workspace, roots.workspace_lexical);

        let mut env = BTreeMap::from([
            (
                "CARGO_TARGET_DIR".to_owned(),
                link_extra.join("target").to_string_lossy().into_owned(),
            ),
            (
                "GIT_CONFIG_VALUE_0".to_owned(),
                link_extra.to_string_lossy().into_owned(),
            ),
        ]);
        rebase_workspace_environment(&mut env, &roots);

        assert_eq!(
            env["CARGO_TARGET_DIR"],
            real_extra.join("target").to_string_lossy()
        );
        assert_eq!(env["GIT_CONFIG_VALUE_0"], real_extra.to_string_lossy());
    }
}
