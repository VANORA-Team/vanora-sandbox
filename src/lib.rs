//! Cross-platform Agent sandbox.
//!
//! This is the only crate downstream code depends on, and its root API is the
//! same on every platform: open a [`Sandbox`] for a project folder, run
//! [`Command`]s in it, and read their [`SandboxEvent`]s.
//!
//! ```no_run
//! use agent_sandbox::{Command, NetworkMode, Sandbox, SandboxConfig};
//!
//! let sandbox = Sandbox::open(SandboxConfig::new("/path/to/project"))?;
//! let output = sandbox.output(&Command::shell("cargo test").network(NetworkMode::Offline))?;
//! println!("exit code {:?}", output.code);
//! # Ok::<(), agent_sandbox::HostError>(())
//! ```
//!
//! The crate links the backend for the build target and makes every platform
//! decision itself:
//!
//! | Target  | Backend                 | How a sandbox opens                                         |
//! | ------- | ----------------------- | ----------------------------------------------------------- |
//! | Windows | `windows-agent-sandbox` | opens the workspace through a user AppContainer or an installed broker |
//! | Linux   | `linux-agent-sandbox`   | starts the in-process engine for the folder (unprivileged namespaces) |
//! | macOS   | `macos-agent-sandbox`   | fails: no backend yet                                       |
//!
//! Opening is fail-closed: a platform that cannot sandbox returns an error, and
//! nothing ever falls back to running a command unsandboxed. What a platform
//! can enforce is data, not a platform check: ask
//! [`Sandbox::capabilities`]. Check whether the runtime is available before
//! opening a workspace with [`Sandbox::probe`].
//!
//! Two modules are deliberately not portable. [`platform`] is the selected
//! backend crate, for native entry points; [`contract`] is the contract the
//! backends implement, for a program that supplies its own transport.
//! Portable code needs neither.

use agent_sandbox_core::command::{git_safe_directory_environment, shell_argv};
use agent_sandbox_core::{RunOptions, SandboxHost};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

pub use agent_sandbox_core::command::DEFAULT_SHELL;
pub use agent_sandbox_core::{
    BackendCapabilities, BackendKind, Capability, Enforcement, ErrorStage, HostError,
    HostErrorStage, NetworkMode, SandboxError, SandboxEvent, SecurityAssurance, SecurityDomain,
    SecurityGuarantee, SecurityModel, SessionId, WorkloadEvents, WorkloadHandle, WorkloadId,
};

pub mod host_client_ffi;

/// The contract the backends implement: [`contract::SandboxBackend`],
/// [`contract::HostTransport`], [`contract::SandboxHost`] and the policy
/// types. Not portable; [`Sandbox`] covers what portable code needs.
pub use agent_sandbox_core as contract;

/// The selected backend crate. Not portable: its types differ per platform.
#[cfg(windows)]
pub use windows_agent_sandbox as platform;

/// The selected backend crate. Not portable: its types differ per platform.
#[cfg(target_os = "linux")]
pub use linux_agent_sandbox as platform;

/// The selected backend crate. Not portable: its types differ per platform.
#[cfg(target_os = "macos")]
pub use macos_agent_sandbox as platform;

/// The entry points of the sandbox's own executables, for a host that ships
/// them next to its own, built from this crate so their protocols match the
/// client it links. Each `main` is a whole program:
///
/// - Windows, feature `windows-programs`: [`broker`](programs::broker) (the
///   service), [`runner`](programs::runner) (one per workload, as the sandbox
///   account) and [`provisioner`](programs::provisioner) (install, upgrade,
///   removal and tool-root grants).
/// - Linux, feature `linux-programs`: [`runner`](programs::runner), the
///   `linux-sandbox-runner` that builds each command's namespaces.
///
/// A host enables each feature only for its platform, from a
/// `[target.'cfg(...)'.dependencies]` entry, and marks the binary that calls
/// it with `required-features`, so no platform builds another's programs.
#[cfg(any(
    all(windows, feature = "windows-programs"),
    all(target_os = "linux", feature = "linux-programs")
))]
pub mod programs {
    #[cfg(all(windows, feature = "windows-programs"))]
    pub use windows_agent_sandbox::entry::{broker, provisioner, runner};

    #[cfg(all(target_os = "linux", feature = "linux-programs"))]
    pub use linux_agent_sandbox::runner;
}

/// The backend this build links.
pub const PLATFORM_BACKEND: BackendKind = if cfg!(windows) {
    BackendKind::Windows
} else if cfg!(target_os = "linux") {
    BackendKind::Linux
} else if cfg!(target_os = "macos") {
    BackendKind::Macos
} else {
    BackendKind::Other
};

/// The control pipe of a default Windows installation.
const DEFAULT_BROKER_PIPE: &str = r"\\.\pipe\agent-sandbox-control";

/// What a [`Sandbox`] serves and how it reaches its backend.
///
/// Only the workspace is required. The settings named after a platform are
/// optional overrides with working defaults; other platforms ignore them, so
/// portable code may set them unconditionally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    workspace: PathBuf,
    profile: String,
    read_only: bool,
    windows_backend: WindowsBackend,
    runner: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WindowsBackend {
    UserAppContainer {
        tool_roots: Vec<PathBuf>,
        bash: Option<PathBuf>,
    },
    Service {
        pipe_name: String,
    },
    Sidecar {
        broker: PathBuf,
        trusted_config: PathBuf,
    },
}

impl SandboxConfig {
    /// A sandbox for the project folder `workspace`, which must be absolute.
    /// Commands may write inside it; the policy decides what else they see.
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            profile: "workspace".into(),
            read_only: false,
            windows_backend: WindowsBackend::Service {
                pipe_name: DEFAULT_BROKER_PIPE.into(),
            },
            runner: None,
        }
    }

    /// The administrator-published policy to run under. Default `workspace`.
    pub fn profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = profile.into();
        self
    }

    /// Makes every command read-only: the workspace stays readable but not
    /// writable, and only the session's temporary folder can be written.
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Windows: the pipe of the installed broker service, instead of the
    /// default installation's. Other platforms ignore it.
    pub fn broker_pipe(mut self, pipe_name: impl Into<String>) -> Self {
        self.windows_backend = WindowsBackend::Service {
            pipe_name: pipe_name.into(),
        };
        self
    }

    /// Windows: use the current user's AppContainer runtime without a broker.
    /// Tool roots and the Bash executable are selected by the host.
    pub fn windows_user_app_container(
        mut self,
        tool_roots: Vec<PathBuf>,
        bash: Option<PathBuf>,
    ) -> Self {
        self.windows_backend = WindowsBackend::UserAppContainer { tool_roots, bash };
        self
    }

    /// Windows: start `broker` for this sandbox, with the administrator's
    /// `trusted_config`, instead of using the installed service. Other
    /// platforms ignore it.
    pub fn sidecar_broker(
        mut self,
        broker: impl Into<PathBuf>,
        trusted_config: impl Into<PathBuf>,
    ) -> Self {
        self.windows_backend = WindowsBackend::Sidecar {
            broker: broker.into(),
            trusted_config: trusted_config.into(),
        };
        self
    }

    /// Linux: the `linux-sandbox-runner` to use, instead of the one next to
    /// the current executable or in `$VANORA_SANDBOX_RUNNER`. Other platforms
    /// ignore it.
    pub fn runner(mut self, runner: impl Into<PathBuf>) -> Self {
        self.runner = Some(runner.into());
        self
    }

    fn validate_workspace(&self) -> Result<(), HostError> {
        if !self.workspace.is_absolute() {
            return Err(HostError::configuration("workspace must be absolute"));
        }
        Ok(())
    }
}

/// The capabilities negotiated by a runtime availability probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxProbe {
    read_only_supported: bool,
}

impl SandboxProbe {
    /// Whether the available runtime supports read-only sessions.
    pub fn supports_read_only(&self) -> bool {
        self.read_only_supported
    }
}

/// A command to run in a [`Sandbox`].
///
/// The program is a registered tool name, never a path; the sandbox policy
/// decides which executable it means. Commands are offline unless
/// [`network`](Self::network) asks for more and the policy allows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    program: Program,
    cwd: Option<PathBuf>,
    environment: BTreeMap<String, String>,
    network: NetworkMode,
    timeout: Option<Duration>,
    stdin: Option<Vec<u8>>,
    tty: bool,
    git_safe_directories: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Program {
    Argv(Vec<String>),
    Shell {
        shell: Option<String>,
        script: String,
    },
}

impl Command {
    /// Runs a registered tool: `argv[0]` is its name, such as `git` or
    /// `node`, and the rest are literal arguments. No shell parses them.
    pub fn new<I, S>(argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::with_program(Program::Argv(argv.into_iter().map(Into::into).collect()))
    }

    /// Runs `script` in the platform's default shell, [`DEFAULT_SHELL`]:
    /// PowerShell on Windows, bash elsewhere. The script's syntax is the
    /// caller's: no library can make bash syntax run in PowerShell.
    pub fn shell(script: impl Into<String>) -> Self {
        Self::with_program(Program::Shell {
            shell: None,
            script: script.into(),
        })
    }

    /// Runs `script` in the shell named `shell`, such as `bash`, `sh`,
    /// `pwsh` or (on Windows) `cmd`. The shell must be a registered tool.
    pub fn shell_with(shell: impl Into<String>, script: impl Into<String>) -> Self {
        Self::with_program(Program::Shell {
            shell: Some(shell.into()),
            script: script.into(),
        })
    }

    fn with_program(program: Program) -> Self {
        Self {
            program,
            cwd: None,
            environment: BTreeMap::new(),
            network: NetworkMode::Offline,
            timeout: None,
            stdin: None,
            tty: false,
            git_safe_directories: Vec::new(),
        }
    }

    /// The folder to run in. A relative folder is inside the workspace; the
    /// default is the workspace itself.
    pub fn cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    /// Sets an environment variable. The policy decides which names may be
    /// set; another name fails the command with
    /// [`HostErrorStage::PolicyDenied`].
    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.environment.insert(name.into(), value.into());
        self
    }

    /// The network the command asks for. Default [`NetworkMode::Offline`];
    /// the policy may grant less than asked, never more.
    pub fn network(mut self, network: NetworkMode) -> Self {
        self.network = network;
        self
    }

    /// Ends the command after `timeout`, counted from when it starts.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Writes `stdin` to the command and then closes its input.
    pub fn stdin(mut self, stdin: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(stdin.into());
        self
    }

    /// Runs the command in a pseudo-terminal. A platform without one refuses
    /// the command; [`Capability::Pseudoconsole`] says which.
    pub fn tty(mut self, tty: bool) -> Self {
        self.tty = tty;
        self
    }

    /// Lets git use these repositories although the sandbox does not run as
    /// their owner. Each is an absolute folder, optionally ending in `/*` for
    /// the repositories under it; at most two. Name only repositories the
    /// user trusts: git then honors their configuration.
    pub fn git_safe_directories<I, S>(mut self, folders: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.git_safe_directories = folders.into_iter().map(Into::into).collect();
        self
    }
}

/// What a finished command wrote and how it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// The exit code, when the platform reports one.
    pub code: Option<u32>,
}

/// Opens the backend's transport for a sandbox: the host and the workspace
/// the backend serves.
type Opener = dyn Fn() -> Result<(SandboxHost, PathBuf), HostError> + Send + Sync;

/// The host a sandbox runs commands on, replaced when its connection breaks.
struct Connection {
    host: SandboxHost,
    /// Counts replacements, so clones that saw the same failure replace the
    /// connection once.
    generation: u64,
    closed: bool,
}

/// A sandbox for one workspace. Clones share it.
///
/// A sandbox keeps one session per [`NetworkMode`], and a session runs one
/// command at a time: a second [`run`](Self::run) with the network mode of a
/// command that is still running fails with
/// [`HostErrorStage::WorkloadStartFailed`], while one with another network
/// mode runs beside it in that mode's session. Open another sandbox to run
/// more commands in parallel.
///
/// A sandbox keeps its sessions between commands. A cancelled, timed-out or
/// abandoned command is finished before its session runs the next one, and
/// a connection that broke while the sandbox was idle, as when the Windows
/// broker restarts, is opened again once.
#[derive(Clone)]
pub struct Sandbox {
    connection: Arc<Mutex<Connection>>,
    workspace: PathBuf,
    reopen: Arc<Opener>,
}

impl fmt::Debug for Sandbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sandbox")
            .field("workspace", &self.workspace)
            .finish_non_exhaustive()
    }
}

impl Sandbox {
    /// Checks the runtime without opening a workspace or starting a workload.
    ///
    /// On Linux this checks the runner and namespace support without opening
    /// the state directory. On Windows it only handshakes with the configured
    /// service. Probing a sidecar would require starting it, so that returns
    /// an error. The probe does not validate workspace policy.
    pub fn probe(config: &SandboxConfig) -> Result<SandboxProbe, HostError> {
        config.validate_workspace()?;
        probe_platform(config)
    }

    /// Opens a sandbox through the build target's backend.
    ///
    /// The first sandbox of a workspace can take long: on Windows the broker
    /// grants the sandbox account access to every file of a new workspace.
    pub fn open(config: SandboxConfig) -> Result<Self, HostError> {
        config.validate_workspace()?;
        Self::with_opener(Arc::new(move || open_platform(&config)))
    }

    fn with_opener(reopen: Arc<Opener>) -> Result<Self, HostError> {
        let (host, workspace) = reopen()?;
        Ok(Self {
            connection: Arc::new(Mutex::new(Connection {
                host,
                generation: 0,
                closed: false,
            })),
            workspace,
            reopen,
        })
    }

    fn connection(&self) -> MutexGuard<'_, Connection> {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces the connection of generation `failed`, unless the sandbox
    /// was closed. When a clone already replaced it, its replacement is used.
    fn reconnect(&self, failed: u64) -> Option<Result<SandboxHost, HostError>> {
        let mut connection = self.connection();
        if connection.closed {
            return None;
        }
        if connection.generation != failed {
            return Some(Ok(connection.host.clone()));
        }
        let host = match (self.reopen)() {
            Ok((host, _)) => host,
            Err(error) => return Some(Err(error)),
        };
        // The old connection is not closed here: the failure may not have
        // been the connection's (a broker refusal can read as one), and a
        // workload of another clone may still run on it. It closes when its
        // last workload handle is dropped.
        connection.host = host.clone();
        connection.generation += 1;
        Some(Ok(host))
    }

    /// The workspace this sandbox serves: the folder given to
    /// [`open`](Self::open), or one the backend already serves that contains
    /// it, as the backend reports it.
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// What the backend enforces, as portable data.
    pub fn capabilities(&self) -> Result<BackendCapabilities, HostError> {
        self.connection().host.capabilities()
    }

    /// Starts `command` and returns its handle, which yields its events.
    pub fn run(&self, command: &Command) -> Result<WorkloadHandle, HostError> {
        self.run_unless(command, || false)
    }

    /// Like [`run`](Self::run), but asks `cancelled` right before the command
    /// would start, after the possibly long session setup, and starts nothing
    /// when the answer is yes. That error has the stage
    /// [`HostErrorStage::Terminated`].
    pub fn run_unless(
        &self,
        command: &Command,
        cancelled: impl FnMut() -> bool,
    ) -> Result<WorkloadHandle, HostError> {
        let (argv, options) = self.prepare(command)?;
        self.start(&argv, options, cancelled)
    }

    /// Starts a prepared command; see [`run_unless`](Self::run_unless).
    fn start(
        &self,
        argv: &[String],
        options: RunOptions,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<WorkloadHandle, HostError> {
        let (host, generation) = {
            let connection = self.connection();
            (connection.host.clone(), connection.generation)
        };
        match host.run_unless(argv, options.clone(), &mut cancelled) {
            // The connection broke while the sandbox was idle, as when the
            // Windows broker restarts, and its sessions are gone. Open the
            // workspace again and try once more, as the bridges do.
            Err(error)
                if matches!(
                    error.stage,
                    HostErrorStage::Transport | HostErrorStage::BrokerUnavailable
                ) =>
            {
                match self.reconnect(generation) {
                    Some(Ok(host)) => host.run_unless(argv, options, &mut cancelled),
                    Some(Err(reopen_error)) => Err(reopen_error),
                    None => Err(error),
                }
            }
            result => result,
        }
    }

    /// Runs `command` to its end and collects its output.
    ///
    /// Nothing can write to the command's input meanwhile, so a command
    /// without [`Command::stdin`] gets an empty, closed input instead of
    /// waiting for one until its timeout.
    ///
    /// A command that runs past its timeout fails with
    /// [`HostErrorStage::Timeout`], whether the host or the backend noticed
    /// first.
    pub fn output(&self, command: &Command) -> Result<Output, HostError> {
        let (argv, mut options) = self.prepare(command)?;
        options.stdin.get_or_insert_with(Vec::new);
        let mut workload = self.start(&argv, options, || false)?;
        let mut output = Output::default();
        loop {
            match workload.next_event()? {
                SandboxEvent::Stdout { bytes, .. } => output.stdout.extend(bytes),
                SandboxEvent::Stderr { bytes, .. } => output.stderr.extend(bytes),
                SandboxEvent::Exited { code, .. } => {
                    output.code = code;
                    return Ok(output);
                }
                SandboxEvent::Failed { error, .. } => {
                    // The Windows runner enforces the same timeout and may
                    // report it before the host does; the host then gives
                    // its failure the timeout's stage.
                    let stage = if error.stage == ErrorStage::Timeout {
                        HostErrorStage::Timeout
                    } else {
                        HostErrorStage::WorkloadStartFailed
                    };
                    let mut failure = HostError::new(stage, error.message);
                    failure.retryable = error.retryable;
                    return Err(failure);
                }
                SandboxEvent::Started { .. } | SandboxEvent::NoEvent => {}
            }
        }
    }

    /// Ends running commands and releases the sandbox's sessions. Dropping
    /// the last clone and the last command handle does the same.
    pub fn close(&self) -> Result<(), HostError> {
        let mut connection = self.connection();
        connection.closed = true;
        connection.host.close()
    }

    fn prepare(&self, command: &Command) -> Result<(Vec<String>, RunOptions), HostError> {
        let argv = match &command.program {
            Program::Argv(argv) => argv.clone(),
            Program::Shell { shell, script } => {
                shell_argv(shell.as_deref().unwrap_or(DEFAULT_SHELL), script.as_str())
                    .map_err(HostError::configuration)?
            }
        };
        let cwd = match &command.cwd {
            Some(cwd) if cwd.is_absolute() => cwd.clone(),
            Some(cwd) => self.workspace.join(cwd),
            None => self.workspace.clone(),
        };
        let mut options = RunOptions::new(cwd);
        options.tty = command.tty;
        options.network = Some(command.network);
        options.timeout = command.timeout;
        options.stdin = command.stdin.clone();
        options.environment = command.environment.clone();
        options.environment.extend(
            git_safe_directory_environment(&command.git_safe_directories)
                .map_err(HostError::configuration)?,
        );
        Ok((argv, options))
    }
}

#[cfg(windows)]
fn probe_platform(config: &SandboxConfig) -> Result<SandboxProbe, HostError> {
    if let WindowsBackend::UserAppContainer { tool_roots, bash } = &config.windows_backend {
        platform::WindowsUserSandbox::open(
            &config.workspace,
            tool_roots,
            bash.as_deref(),
            config.read_only,
        )?
        .probe()?;
        return Ok(SandboxProbe {
            read_only_supported: true,
        });
    }
    let WindowsBackend::Service { pipe_name } = &config.windows_backend else {
        return Err(HostError::new(
            HostErrorStage::BrokerUnavailable,
            "cannot probe a sandbox broker sidecar without starting it",
        ));
    };
    let transport = platform::WindowsHostTransport::connect_service(pipe_name)?;
    Ok(SandboxProbe {
        read_only_supported: transport.supports_read_only(),
    })
}

#[cfg(windows)]
fn open_platform(config: &SandboxConfig) -> Result<(SandboxHost, PathBuf), HostError> {
    use agent_sandbox_core::SandboxHostConfig;
    use platform::WindowsHostTransport;
    let transport = match &config.windows_backend {
        WindowsBackend::UserAppContainer { tool_roots, bash } => {
            let host_config =
                SandboxHostConfig::in_process(config.profile.clone(), &config.workspace)?;
            let transport = platform::WindowsUserSandbox::open(
                &config.workspace,
                tool_roots,
                bash.as_deref(),
                config.read_only,
            )?;
            let host = SandboxHost::connect_with_transport(host_config, Box::new(transport))?;
            return Ok((host, config.workspace.clone()));
        }
        WindowsBackend::Service { pipe_name } => WindowsHostTransport::connect_service(pipe_name)?,
        WindowsBackend::Sidecar {
            broker,
            trusted_config,
        } => WindowsHostTransport::connect_sidecar(broker, trusted_config, None)?,
    };
    let mut transport = transport.read_only(config.read_only);
    let folder = config
        .workspace
        .to_str()
        .ok_or_else(|| HostError::configuration("workspace is not valid Unicode"))?;
    // The broker returns the workspace that contains the folder, or opens the
    // folder as a new one, and names the policy to run under.
    let opened = transport.open_workspace(&config.profile, folder, folder)?;
    let host_config = match &config.windows_backend {
        WindowsBackend::UserAppContainer { .. } => {
            unreachable!("in-process transport returned above")
        }
        WindowsBackend::Service { pipe_name } => {
            SandboxHostConfig::service(opened.id, pipe_name.clone())
        }
        WindowsBackend::Sidecar {
            broker,
            trusted_config,
        } => SandboxHostConfig::sidecar(opened.id, broker, trusted_config),
    }?
    // Commands keep their tool state under the workspace root, whichever
    // folder they run in.
    .with_workspace(&opened.workspace)?;
    let host = SandboxHost::connect_with_transport(host_config, Box::new(transport))?;
    Ok((host, PathBuf::from(opened.workspace)))
}

#[cfg(target_os = "linux")]
fn linux_locations(config: &SandboxConfig) -> Result<platform::LinuxSandboxConfig, HostError> {
    let mut locations =
        platform::LinuxSandboxConfig::from_environment().map_err(HostError::configuration)?;
    if let Some(runner) = &config.runner {
        locations.runner = runner.clone();
    }
    Ok(locations)
}

#[cfg(target_os = "linux")]
fn probe_platform(config: &SandboxConfig) -> Result<SandboxProbe, HostError> {
    platform::LinuxHostTransport::probe(&linux_locations(config)?)?;
    Ok(SandboxProbe {
        read_only_supported: true,
    })
}

#[cfg(target_os = "linux")]
fn open_platform(config: &SandboxConfig) -> Result<(SandboxHost, PathBuf), HostError> {
    use agent_sandbox_core::SandboxHostConfig;
    let transport = platform::LinuxHostTransport::open_with(
        linux_locations(config)?,
        config.workspace.clone(),
    )?
    .read_only(config.read_only);
    let host_config = SandboxHostConfig::in_process(config.profile.clone(), &config.workspace)?;
    let host = SandboxHost::connect_with_transport(host_config, Box::new(transport))?;
    Ok((host, config.workspace.clone()))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn unavailable_backend() -> HostError {
    HostError::new(
        HostErrorStage::BrokerUnavailable,
        "no sandbox backend can run commands on this platform",
    )
}

#[cfg(not(any(windows, target_os = "linux")))]
fn probe_platform(_config: &SandboxConfig) -> Result<SandboxProbe, HostError> {
    Err(unavailable_backend())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn open_platform(_config: &SandboxConfig) -> Result<(SandboxHost, PathBuf), HostError> {
    Err(unavailable_backend())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_sandbox_core::{
        HostTransport, ResolvedProfile, SandboxHostConfig, ToolDescriptor, runtime::LauncherKind,
    };
    use std::collections::VecDeque;

    /// What the fake backend saw, and the events it will report. The C ABI
    /// tests share the fake.
    #[derive(Default)]
    pub(crate) struct Seen {
        argv: Vec<String>,
        cwd: PathBuf,
        environment: BTreeMap<String, String>,
        network: Option<NetworkMode>,
        timeout: Option<Duration>,
        pub(crate) events: VecDeque<SandboxEvent>,
        /// Connections opened.
        opens: usize,
        spawns: usize,
        terminated: usize,
        /// How long each event read takes.
        slow_reads: Duration,
        /// Bytes written to the last workload's stdin, and whether it was
        /// closed.
        stdin: Vec<u8>,
        stdin_closed: bool,
    }

    /// A backend whose connection is `broken` fails every request as a
    /// restarted broker does.
    #[derive(Default, Clone, Copy)]
    struct Behavior {
        /// Fails every request, as a connection to a restarted broker does.
        broken: bool,
        /// Breaks right after the broker received a spawn, before its reply.
        cut_after_spawn: bool,
        /// Refuses networked sessions with an error that reads like a broken
        /// connection although the connection is fine.
        refuse_online: bool,
    }

    struct FakeTransport {
        seen: Arc<Mutex<Seen>>,
        behavior: Behavior,
    }

    impl FakeTransport {
        fn connected(&self) -> Result<(), HostError> {
            if self.behavior.broken {
                return Err(HostError::new(
                    HostErrorStage::Transport,
                    "the broker closed the connection",
                ));
            }
            Ok(())
        }
    }

    impl HostTransport for FakeTransport {
        fn capabilities(&mut self) -> Result<BackendCapabilities, HostError> {
            let mut capabilities = BackendCapabilities::unavailable(PLATFORM_BACKEND, "fake");
            capabilities.protocol_version = contract::host_client::HOST_CLIENT_PROTOCOL_VERSION;
            Ok(capabilities)
        }
        fn resolve_profile(&mut self, profile: &str) -> Result<ResolvedProfile, HostError> {
            self.connected()?;
            Ok(ResolvedProfile {
                profile: profile.into(),
                policy_id: profile.into(),
                policy_hash: "hash".into(),
                allowed_environment: [
                    "CI",
                    "GIT_CONFIG_COUNT",
                    "GIT_CONFIG_KEY_0",
                    "GIT_CONFIG_VALUE_0",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
                environment_defaults: BTreeMap::new(),
                runtime_path: Vec::new(),
            })
        }
        fn resolve_tool(&mut self, _: &str, name: &str) -> Result<ToolDescriptor, HostError> {
            Ok(ToolDescriptor {
                tool_id: name.into(),
                command_name: name.into(),
                absolute_executable: std::env::temp_dir().join(name),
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
            _: &ResolvedProfile,
            options: &RunOptions,
        ) -> Result<SessionId, HostError> {
            self.connected()?;
            if self.behavior.refuse_online && options.network == Some(NetworkMode::Unrestricted) {
                return Err(HostError::new(
                    HostErrorStage::BrokerUnavailable,
                    "the broker refused the session",
                ));
            }
            self.seen.lock().unwrap().network = options.network;
            Ok(SessionId::new_v4())
        }
        fn spawn(
            &mut self,
            _: SessionId,
            _: &ToolDescriptor,
            argv: &[String],
            cwd: &Path,
            environment: &BTreeMap<String, String>,
            _: bool,
            timeout: Option<Duration>,
        ) -> Result<WorkloadId, HostError> {
            self.connected()?;
            let mut seen = self.seen.lock().unwrap();
            seen.spawns += 1;
            if self.behavior.cut_after_spawn {
                self.behavior.broken = true;
                return Err(HostError::new(
                    HostErrorStage::Transport,
                    "the pipe broke before the reply",
                ));
            }
            seen.argv = argv.to_vec();
            seen.cwd = cwd.to_path_buf();
            seen.environment = environment.clone();
            seen.timeout = timeout;
            seen.stdin.clear();
            seen.stdin_closed = false;
            Ok(WorkloadId::new_v4())
        }
        fn read_event(&mut self, _: SessionId) -> Result<SandboxEvent, HostError> {
            let slow = self.seen.lock().unwrap().slow_reads;
            std::thread::sleep(slow);
            Ok(self
                .seen
                .lock()
                .unwrap()
                .events
                .pop_front()
                .unwrap_or(SandboxEvent::NoEvent))
        }
        fn write_stdin(&mut self, _: SessionId, bytes: &[u8]) -> Result<(), HostError> {
            self.seen.lock().unwrap().stdin.extend_from_slice(bytes);
            Ok(())
        }
        fn close_stdin(&mut self, _: SessionId) -> Result<(), HostError> {
            self.seen.lock().unwrap().stdin_closed = true;
            Ok(())
        }
        fn resize(&mut self, _: SessionId, _: u16, _: u16) -> Result<(), HostError> {
            Ok(())
        }
        fn terminate(&mut self, _: SessionId, _: &str) -> Result<(), HostError> {
            self.connected()?;
            self.seen.lock().unwrap().terminated += 1;
            Ok(())
        }
        fn release_session(&mut self, _: SessionId) -> Result<(), HostError> {
            Ok(())
        }
        fn close(&mut self) -> Result<(), HostError> {
            Ok(())
        }
    }

    pub(crate) fn sandbox(
        events: impl IntoIterator<Item = SandboxEvent>,
    ) -> (Sandbox, Arc<Mutex<Seen>>) {
        sandbox_with(events, |_| Behavior::default())
    }

    /// A sandbox whose `n`th connection (from 0) is broken when `broken(n)`.
    fn sandbox_with(
        events: impl IntoIterator<Item = SandboxEvent>,
        behavior: impl Fn(usize) -> Behavior + Send + Sync + 'static,
    ) -> (Sandbox, Arc<Mutex<Seen>>) {
        let workspace = std::env::temp_dir().join("agent-sandbox-facade-test");
        let seen = Arc::new(Mutex::new(Seen {
            events: events.into_iter().collect(),
            ..Seen::default()
        }));
        let shared = Arc::clone(&seen);
        let sandbox = Sandbox::with_opener(Arc::new(move || {
            let opened = {
                let mut seen = shared.lock().unwrap();
                seen.opens += 1;
                seen.opens - 1
            };
            let transport = FakeTransport {
                seen: Arc::clone(&shared),
                behavior: behavior(opened),
            };
            let host = SandboxHost::connect_with_transport(
                SandboxHostConfig::in_process("workspace", &workspace)?,
                Box::new(transport),
            )?;
            Ok((host, workspace.clone()))
        }))
        .unwrap();
        (sandbox, seen)
    }

    pub(crate) fn exited(code: u32) -> SandboxEvent {
        SandboxEvent::Exited {
            workload_id: WorkloadId::nil(),
            code: Some(code),
        }
    }

    #[test]
    fn a_shell_command_uses_the_default_shell_in_the_workspace_offline() {
        let (sandbox, seen) = sandbox([exited(0)]);
        sandbox.output(&Command::shell("echo hi")).unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.argv, shell_argv(DEFAULT_SHELL, "echo hi").unwrap());
        assert_eq!(seen.cwd, sandbox.workspace());
        assert_eq!(seen.network, Some(NetworkMode::Offline));
        // Inherited git configuration is always reset.
        assert_eq!(seen.environment["GIT_CONFIG_COUNT"], "0");
    }

    #[test]
    fn a_command_carries_its_folder_environment_timeout_and_git_trust() {
        let (sandbox, seen) = sandbox([exited(0)]);
        let repo = sandbox.workspace().to_string_lossy().into_owned();
        let command = Command::new(["git", "status"])
            .cwd("src")
            .env("CI", "1")
            .network(NetworkMode::Unrestricted)
            .timeout(Duration::from_secs(5))
            .git_safe_directories([repo.clone()]);
        sandbox.output(&command).unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.argv, ["git", "status"]);
        assert_eq!(seen.cwd, sandbox.workspace().join("src"));
        assert_eq!(seen.environment["CI"], "1");
        assert_eq!(seen.environment["GIT_CONFIG_VALUE_0"], repo);
        assert_eq!(seen.network, Some(NetworkMode::Unrestricted));
        assert_eq!(seen.timeout, Some(Duration::from_secs(5)));
    }

    #[test]
    fn output_collects_both_streams_and_the_exit_code() {
        let (sandbox, _) = sandbox([
            SandboxEvent::Stdout {
                workload_id: WorkloadId::nil(),
                bytes: b"out ".to_vec(),
            },
            SandboxEvent::NoEvent,
            SandboxEvent::Stderr {
                workload_id: WorkloadId::nil(),
                bytes: b"err".to_vec(),
            },
            SandboxEvent::Stdout {
                workload_id: WorkloadId::nil(),
                bytes: b"more".to_vec(),
            },
            exited(3),
        ]);
        let output = sandbox.output(&Command::new(["tool"])).unwrap();
        assert_eq!(output.stdout, b"out more");
        assert_eq!(output.stderr, b"err");
        assert_eq!(output.code, Some(3));
    }

    #[test]
    fn output_closes_an_unset_stdin_and_run_leaves_it_open() {
        let (sandbox, seen) = sandbox([exited(0), exited(0)]);
        sandbox.output(&Command::new(["cat"])).unwrap();
        assert!(seen.lock().unwrap().stdin.is_empty());
        assert!(seen.lock().unwrap().stdin_closed);
        // Input given to the command is written before its stdin closes.
        sandbox.output(&Command::new(["cat"]).stdin("abc")).unwrap();
        assert_eq!(seen.lock().unwrap().stdin, b"abc");
        assert!(seen.lock().unwrap().stdin_closed);
        // The caller of `run` writes input through the handle.
        let _workload = sandbox.run(&Command::new(["cat"])).unwrap();
        assert!(!seen.lock().unwrap().stdin_closed);
    }

    #[test]
    fn commands_in_different_network_modes_run_side_by_side() {
        let (sandbox, _) = sandbox([]);
        let _offline = sandbox.run(&Command::new(["server"])).unwrap();
        let _online = sandbox
            .run(&Command::new(["fetch"]).network(NetworkMode::Unrestricted))
            .unwrap();
        assert_eq!(
            sandbox.run(&Command::new(["other"])).unwrap_err().stage,
            HostErrorStage::WorkloadStartFailed
        );
    }

    #[test]
    fn a_failed_workload_is_an_error() {
        let (sandbox, _) = sandbox([SandboxEvent::Failed {
            workload_id: WorkloadId::nil(),
            error: SandboxError::unsupported(PLATFORM_BACKEND, "no such tool"),
        }]);
        let error = sandbox.output(&Command::new(["tool"])).unwrap_err();
        assert_eq!(error.stage, HostErrorStage::WorkloadStartFailed);
        assert_eq!(error.message, "no such tool");
    }

    #[test]
    fn invalid_requests_fail_before_anything_runs() {
        let (sandbox, seen) = sandbox([exited(0)]);
        let too_many = Command::new(["git"]).git_safe_directories(["a", "b", "c"]);
        assert_eq!(
            sandbox.run(&too_many).unwrap_err().stage,
            HostErrorStage::Configuration
        );
        assert_eq!(
            sandbox
                .run(&Command::shell_with("", "x"))
                .unwrap_err()
                .stage,
            HostErrorStage::Configuration
        );
        assert!(seen.lock().unwrap().argv.is_empty());
    }

    #[test]
    fn opening_needs_an_absolute_workspace_and_fails_closed() {
        let error = Sandbox::open(SandboxConfig::new("relative")).unwrap_err();
        assert_eq!(error.stage, HostErrorStage::Configuration);
        assert_eq!(Sandbox::probe(&SandboxConfig::new("relative")), Err(error));
        // No broker answers on this pipe, and the Linux runner is missing:
        // opening fails on every platform instead of running unsandboxed.
        let config = SandboxConfig::new(std::env::temp_dir())
            .broker_pipe(format!(
                r"\\.\pipe\agent-sandbox-absent-{}",
                std::process::id()
            ))
            .runner(std::env::temp_dir().join("absent-linux-sandbox-runner"));
        assert!(Sandbox::probe(&config).is_err());
        assert!(Sandbox::open(config).is_err());
    }

    #[test]
    fn a_connection_that_broke_while_idle_is_opened_again_once() {
        let (sandbox, seen) = sandbox_with([exited(0)], |opened| Behavior {
            broken: opened == 0,
            ..Behavior::default()
        });
        let output = sandbox.output(&Command::new(["tool"])).unwrap();
        assert_eq!(output.code, Some(0));
        assert_eq!(seen.lock().unwrap().opens, 2);
        // The new connection serves the next command without opening again.
        seen.lock().unwrap().events.push_back(exited(0));
        sandbox.output(&Command::new(["tool"])).unwrap();
        assert_eq!(seen.lock().unwrap().opens, 2);
    }

    #[test]
    fn a_connection_that_stays_broken_fails_after_one_more_try() {
        let (sandbox, seen) = sandbox_with([exited(0)], |_| Behavior {
            broken: true,
            ..Behavior::default()
        });
        let error = sandbox.run(&Command::new(["tool"])).unwrap_err();
        assert_eq!(error.stage, HostErrorStage::Transport);
        assert_eq!(seen.lock().unwrap().opens, 2);
    }

    #[test]
    fn a_closed_sandbox_is_not_opened_again() {
        let (sandbox, seen) = sandbox([exited(0)]);
        sandbox.close().unwrap();
        assert_eq!(
            sandbox.run(&Command::new(["tool"])).unwrap_err().stage,
            HostErrorStage::Transport
        );
        assert_eq!(seen.lock().unwrap().opens, 1);
    }

    #[test]
    fn a_refused_command_is_not_a_broken_connection() {
        let (sandbox, seen) = sandbox([exited(0)]);
        let command = Command::new(["tool"]).env("NOT_ALLOWED", "x");
        assert_eq!(
            sandbox.run(&command).unwrap_err().stage,
            HostErrorStage::PolicyDenied
        );
        assert_eq!(seen.lock().unwrap().opens, 1);
    }

    #[test]
    fn a_command_whose_spawn_reply_was_lost_is_not_sent_again() {
        let (sandbox, seen) = sandbox_with([exited(0)], |opened| Behavior {
            cut_after_spawn: opened == 0,
            ..Behavior::default()
        });
        let error = sandbox.run(&Command::new(["tool"])).unwrap_err();
        assert_eq!(error.stage, HostErrorStage::WorkloadStartFailed);
        // The broker may have started it, so it is not sent on a new
        // connection.
        assert_eq!(seen.lock().unwrap().spawns, 1);
        assert_eq!(seen.lock().unwrap().opens, 1);
        // The next command finds the connection broken before sending
        // anything, so it reconnects and runs.
        assert_eq!(
            sandbox.output(&Command::new(["tool"])).unwrap().code,
            Some(0)
        );
        assert_eq!(seen.lock().unwrap().opens, 2);
        assert_eq!(seen.lock().unwrap().spawns, 2);
    }

    #[test]
    fn reconnecting_leaves_a_workload_on_the_old_connection_running() {
        let (sandbox, seen) = sandbox_with([], |opened| Behavior {
            refuse_online: opened == 0,
            ..Behavior::default()
        });
        let mut offline = sandbox.run(&Command::new(["server"])).unwrap();
        // This refusal reads like a broken connection, so the sandbox opens
        // a new one; the offline command on the first must keep running.
        let online = sandbox
            .run(&Command::new(["fetch"]).network(NetworkMode::Unrestricted))
            .unwrap();
        assert_eq!(seen.lock().unwrap().opens, 2);
        assert_eq!(seen.lock().unwrap().terminated, 0);
        offline.write_stdin(b"still here").unwrap();
        // Each handle still ends its own workload when dropped.
        drop(online);
        drop(offline);
        assert_eq!(seen.lock().unwrap().terminated, 2);
    }

    #[test]
    fn a_failure_the_backend_reports_after_the_timeout_is_a_timeout() {
        let failed = SandboxEvent::Failed {
            workload_id: WorkloadId::nil(),
            error: SandboxError::unsupported(PLATFORM_BACKEND, "runner timeout"),
        };
        let (sandbox, seen) = sandbox([failed]);
        // The host checks the timeout before each read; the read that brings
        // the backend's failure ends after the timeout.
        seen.lock().unwrap().slow_reads = Duration::from_millis(50);
        let command = Command::new(["tool"]).timeout(Duration::from_millis(20));
        let error = sandbox.output(&command).unwrap_err();
        assert_eq!(error.stage, HostErrorStage::Timeout);
        assert_eq!(error.message, "runner timeout");
    }
}
