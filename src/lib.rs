//! Cross-platform Agent sandbox.
//!
//! This is the only crate downstream code depends on, and its root API is the
//! same on every platform: open a [`Sandbox`] for a project folder, run
//! [`Command`]s in it, and read their [`SandboxEvent`]s.
//!
//! ```no_run
//! use agent_sandbox::{Command, NetworkMode, Sandbox, SandboxConfig};
//!
//! agent_sandbox::init();
//! let sandbox = Sandbox::open(SandboxConfig::new("/path/to/project"))?;
//! let output = sandbox.output(&Command::shell("cargo test").network(NetworkMode::Offline))?;
//! println!("exit code {:?}", output.code);
//! # Ok::<(), agent_sandbox::HostError>(())
//! ```
//!
//! Opening is fail-closed: a platform that cannot sandbox returns an error, and
//! nothing ever falls back to running a command unsandboxed. What a platform
//! can enforce is data, not a platform check: ask
//! [`Sandbox::capabilities`]. Check whether the runtime is available before
//! opening a workspace with [`Sandbox::probe`].

pub(crate) mod backend;
pub(crate) mod contract;

use crate::contract::command::{git_safe_directory_environment, shell_argv};
use crate::contract::{RunOptions, SandboxHost};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

pub use crate::contract::command::{DEFAULT_SHELL, POWERSHELL_UTF8_PREFIX};
pub use crate::contract::host_client::HOST_CLIENT_PROTOCOL_VERSION;
pub use crate::contract::{
    BackendCapabilities, BackendKind, Capability, Enforcement, ErrorStage, HostError,
    HostErrorStage, NetworkMode, NetworkTarget, ResourcePolicy, SandboxError, SandboxEvent,
    SecurityAssurance, SecurityDomain, SecurityGuarantee, SecurityModel, SessionId, WorkloadEvents,
    WorkloadHandle, WorkloadId,
};

pub mod host_client_ffi;

#[cfg(target_os = "linux")]
use backend::linux as platform;
#[cfg(target_os = "macos")]
use backend::macos as platform;
#[cfg(windows)]
use backend::windows as platform;

/// Register the current executable as the platform's sandbox host. Call
/// this at the beginning of `main`, before parsing arguments or starting
/// threads. A private backend invocation runs to completion and exits here.
pub fn init() {
    #[cfg(target_os = "linux")]
    platform::embedded::init();
    #[cfg(windows)]
    platform::run_mxc_pty_if_requested();
}

/// Whether the selected runtime can use this executable without a separate launcher.
pub fn runtime_builtin() -> bool {
    #[cfg(target_os = "linux")]
    {
        platform::embedded::registered()
    }
    #[cfg(not(target_os = "linux"))]
    {
        cfg!(any(windows, target_os = "macos"))
    }
}

/// Files owned by the embedding application. The SDK protects the project
/// directory under writable roots and uses the same layout for every probe,
/// policy fingerprint and launch of a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostLayout {
    project_dir: &'static str,
    xdg_dir: &'static str,
}

impl Default for HostLayout {
    fn default() -> Self {
        Self {
            project_dir: ".agent-sandbox",
            xdg_dir: "agent-sandbox",
        }
    }
}

impl HostLayout {
    /// Select a protected dot-directory and the relative directory below the
    /// Linux XDG config and state roots, for example `".editor"` and `"editor/sandbox"`.
    /// Use fixed application identifiers, never values from a workspace.
    pub fn new(project_dir: &'static str, xdg_dir: &'static str) -> Result<Self, HostError> {
        // A project name must be one literal component on every platform.
        // Backends also use it in case-insensitive policy patterns.
        let valid = |name: &str| {
            !name.is_empty()
                && name.len() <= 64
                && name.bytes().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_')
                })
        };
        if !project_dir.strip_prefix('.').is_some_and(valid)
            || matches!(
                project_dir,
                ".git" | ".env" | ".ssh" | ".aws" | ".gnupg" | ".kube"
            )
            || !xdg_dir.split('/').all(valid)
        {
            return Err(HostError::configuration("invalid sandbox host layout"));
        }
        Ok(Self {
            project_dir,
            xdg_dir,
        })
    }

    /// Whether an explicit backend file denial requires a confined executor.
    /// Built-in sandbox defaults alone do not forbid opting out.
    pub fn requires_file_confinement(self) -> Result<bool, HostError> {
        #[cfg(target_os = "linux")]
        {
            platform::embedded::requires_file_confinement(self)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(false)
        }
    }

    /// Fingerprint the backend policy used by this application.
    pub fn policy_version(self) -> Result<Option<String>, HostError> {
        #[cfg(target_os = "linux")]
        {
            platform::embedded::policy_version(self).map(Some)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(None)
        }
    }
}

/// Fingerprint the backend policy for the default layout.
pub fn policy_version() -> Result<Option<String>, HostError> {
    HostLayout::default().policy_version()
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

/// The isolation mechanism selected at build time.
pub const fn backend_name() -> &'static str {
    match PLATFORM_BACKEND {
        BackendKind::Linux => "bubblewrap-seccomp",
        BackendKind::Macos => "seatbelt",
        BackendKind::Windows => "mxc-process-container",
        BackendKind::Other => "unavailable",
    }
}

/// The runtime used to launch sandboxed workloads on this host.
pub fn runtime_description() -> &'static str {
    match PLATFORM_BACKEND {
        BackendKind::Linux if runtime_builtin() => "built-in launcher with /usr/bin/bwrap",
        BackendKind::Macos => "/usr/bin/sandbox-exec",
        BackendKind::Windows => "Microsoft MXC SDK",
        _ => "unavailable",
    }
}

/// Known constraints of the selected backend, also available before opening a session.
pub fn platform_limitations() -> &'static [&'static str] {
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    {
        platform::LIMITATIONS
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        &["No native sandbox is available on this platform."]
    }
}

/// Whether the drive of `folder` finds its entries by other names as well,
/// such as `.GIT` for `.git`, in a way that the backend cannot cover. It then
/// opens the folder only with [`SandboxConfig::read_only`]. Windows drives in
/// WSL are like that. The rules of Windows and macOS cover such names.
pub fn finds_other_spellings(folder: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        platform::finds_other_spellings(folder)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = folder;
        false
    }
}

/// Resolve the default command shell used by the backend.
pub fn default_shell_program() -> PathBuf {
    if cfg!(windows) {
        contract::command::windows_command_shell()
    } else {
        PathBuf::from(DEFAULT_SHELL)
    }
}

/// The sandbox distribution name of this platform, if supported.
pub fn distribution_target() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Some("win32-x64"),
        ("windows", "aarch64") => Some("win32-arm64"),
        ("macos", "x86_64") => Some("darwin-x64"),
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("linux", "x86_64") => Some("linux-x64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("linux", "loongarch64") => Some("linux-loongarch64"),
        ("linux", "powerpc64") if cfg!(target_endian = "little") => Some("linux-ppc64le"),
        ("linux", "riscv64") => Some("linux-riscv64"),
        _ => None,
    }
}

/// Network access the execution host permits after applying the backend's policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkLimits {
    pub ceiling: NetworkMode,
    pub has_proxy_destinations: bool,
}

/// The workspace and resources for a single execution policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    workspace: PathBuf,
    profile: String,
    read_only: bool,
    resources: ResourcePolicy,
}

impl SandboxConfig {
    /// A sandbox for the project folder `workspace`, which must be absolute.
    /// Commands may write inside it; the policy decides what else they see.
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            profile: "workspace".into(),
            read_only: false,
            resources: ResourcePolicy::default(),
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

    /// Bind the resolved host policy to every workload of this instance.
    pub fn resources(mut self, resources: ResourcePolicy) -> Self {
        self.resources = resources;
        self
    }

    /// Resolve the host's network limits without granting them to a command.
    /// An explicit request must be enforceable. If optional network access is
    /// unavailable an offline session may still start without network grants.
    pub fn network_limits(
        &self,
        limit: Option<NetworkMode>,
        destinations: &[NetworkTarget],
        requested: NetworkMode,
    ) -> Result<NetworkLimits, HostError> {
        self.validate_workspace()?;
        let limits = platform_network_limits(self, limit, destinations, requested)?;
        if requested != NetworkMode::Offline && requested != limits.ceiling {
            return Err(HostError::new(
                HostErrorStage::PolicyDenied,
                "requested network mode exceeds host policy",
            ));
        }
        Ok(limits)
    }

    fn validate_workspace(&self) -> Result<(), HostError> {
        if self.read_only && !self.resources.write_roots.is_empty() {
            return Err(HostError::new(
                HostErrorStage::PolicyDenied,
                "read-only sandbox cannot grant write roots",
            ));
        }
        for path in self
            .resources
            .tool_roots
            .iter()
            .chain(&self.resources.read_roots)
            .chain(&self.resources.write_roots)
            .chain(&self.resources.deny_read)
            .chain(&self.resources.deny_write)
        {
            if !path.is_absolute()
                || path.parent().is_none()
                || path
                    .components()
                    .any(|part| part == std::path::Component::ParentDir)
            {
                return Err(HostError::configuration(
                    "sandbox roots must be absolute, normalized, non-root paths",
                ));
            }
        }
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

/// How much of a command's output [`Sandbox::output`] holds in memory.
const MAX_COLLECTED_OUTPUT: usize = 64 * 1024 * 1024;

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
/// backend restarts, is opened again once.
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
    /// Checks the selected runtime before accepting commands.
    pub fn probe(config: &SandboxConfig) -> Result<SandboxProbe, HostError> {
        config.validate_workspace()?;
        probe_platform(config)
    }

    /// Report the same independent backend probes as an open sandbox without
    /// staging a runner or creating persistent session state.
    pub fn probe_capabilities(config: &SandboxConfig) -> Result<BackendCapabilities, HostError> {
        #[cfg(target_os = "linux")]
        {
            Self::probe(config)?;
            Ok(platform::engine::linux_capabilities())
        }
        #[cfg(any(windows, target_os = "macos"))]
        {
            use crate::contract::HostTransport;
            config.validate_workspace()?;
            NativeTransport::open(&config.workspace, config.read_only, &config.resources)?
                .capabilities()
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = config;
            Err(unavailable_backend())
        }
    }

    /// Opens a sandbox through the build target's backend.
    ///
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
        // been the connection's (a backend refusal can read as one), and a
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
            // backend restarts, and its sessions are gone. Open the
            // workspace again and try once more.
            Err(error)
                if matches!(
                    error.stage,
                    HostErrorStage::Transport | HostErrorStage::BackendUnavailable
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
    /// first. One that writes more than 64 MiB is ended and fails too, because
    /// all of its output is held in memory. [`run`](Self::run) has no such
    /// limit.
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
            // Dropping the handle ends the command.
            if output.stdout.len() + output.stderr.len() > MAX_COLLECTED_OUTPUT {
                return Err(HostError::new(
                    HostErrorStage::WorkloadStartFailed,
                    "the command wrote more output than can be collected (64 MiB)",
                ));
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

#[cfg(target_os = "linux")]
fn platform_network_limits(
    config: &SandboxConfig,
    limit: Option<NetworkMode>,
    destinations: &[NetworkTarget],
    requested: NetworkMode,
) -> Result<NetworkLimits, HostError> {
    if !destinations.is_empty() {
        return Err(HostError::configuration(
            "configure proxyDomains in linux-policy.json",
        ));
    }
    platform::embedded::network_limits(
        &config.workspace,
        config.read_only,
        &config.resources,
        limit,
        requested,
    )
}

#[cfg(not(target_os = "linux"))]
fn platform_network_limits(
    config: &SandboxConfig,
    limit: Option<NetworkMode>,
    destinations: &[NetworkTarget],
    requested: NetworkMode,
) -> Result<NetworkLimits, HostError> {
    let ceiling = limit.unwrap_or(NetworkMode::Offline);
    if ceiling != NetworkMode::ProxyOnly && !destinations.is_empty() {
        return Err(HostError::configuration("proxy domains require proxy-only"));
    }
    if ceiling == NetworkMode::Offline {
        return Ok(NetworkLimits {
            ceiling,
            has_proxy_destinations: false,
        });
    }

    #[cfg(target_os = "macos")]
    let probe = if ceiling == NetworkMode::ProxyOnly && destinations.is_empty() {
        // Seatbelt can probe a disposable proxy without any destinations,
        // but a real proxy session always requires explicit targets.
        Err(HostError::configuration(
            "proxy-only requires at least one approved destination",
        ))
    } else {
        let mut resources = config.resources.clone();
        resources.domains = destinations.to_vec();
        NativeTransport::open(&config.workspace, config.read_only, &resources)?
            .probe_network(ceiling)
    };
    #[cfg(windows)]
    let probe = NativeTransport::open(&config.workspace, config.read_only, &config.resources)
        .and_then(|transport| transport.probe_network(ceiling));
    #[cfg(not(any(windows, target_os = "macos")))]
    let probe = {
        let _ = config;
        if ceiling == NetworkMode::Unrestricted {
            Ok(())
        } else {
            Err(HostError::new(
                HostErrorStage::BackendUnavailable,
                "the current sandbox backend cannot enforce proxy-only networking",
            ))
        }
    };
    match probe {
        Ok(()) => Ok(NetworkLimits {
            ceiling,
            has_proxy_destinations: !destinations.is_empty(),
        }),
        Err(_) if requested == NetworkMode::Offline => Ok(NetworkLimits {
            ceiling: NetworkMode::Offline,
            has_proxy_destinations: false,
        }),
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "macos")]
use platform::MacosHostTransport as NativeTransport;
#[cfg(windows)]
use platform::WindowsHostTransport as NativeTransport;

#[cfg(any(windows, target_os = "macos"))]
fn probe_platform(config: &SandboxConfig) -> Result<SandboxProbe, HostError> {
    NativeTransport::open(&config.workspace, config.read_only, &config.resources)?.probe()?;
    Ok(SandboxProbe {
        read_only_supported: true,
    })
}

#[cfg(any(windows, target_os = "macos"))]
fn open_platform(config: &SandboxConfig) -> Result<(SandboxHost, PathBuf), HostError> {
    let transport = NativeTransport::open(&config.workspace, config.read_only, &config.resources)?;
    let host_config =
        contract::SandboxHostConfig::in_process(config.profile.clone(), &config.workspace)?;
    let host = SandboxHost::connect_with_transport(host_config, Box::new(transport))?;
    Ok((host, config.workspace.clone()))
}

#[cfg(target_os = "linux")]
fn linux_locations(config: &SandboxConfig) -> Result<platform::LinuxSandboxConfig, HostError> {
    let mut locations = platform::LinuxSandboxConfig::from_environment(config.resources.layout)
        .map_err(HostError::configuration)?;
    locations.runner =
        platform::embedded::builtin_runner(&config.workspace, config.read_only, &config.resources)?;
    Ok(locations)
}

#[cfg(target_os = "linux")]
fn probe_platform(config: &SandboxConfig) -> Result<SandboxProbe, HostError> {
    platform::embedded::probe_builtin(&config.workspace, config.read_only, &config.resources)?;
    Ok(SandboxProbe {
        read_only_supported: true,
    })
}

#[cfg(target_os = "linux")]
fn open_platform(config: &SandboxConfig) -> Result<(SandboxHost, PathBuf), HostError> {
    use crate::contract::SandboxHostConfig;
    let transport = platform::LinuxHostTransport::open_with(
        linux_locations(config)?,
        config.workspace.clone(),
    )?
    .read_only(config.read_only)
    .with_resources(&config.resources)?;
    let host_config = SandboxHostConfig::in_process(config.profile.clone(), &config.workspace)?;
    let host = SandboxHost::connect_with_transport(host_config, Box::new(transport))?;
    Ok((host, config.workspace.clone()))
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn unavailable_backend() -> HostError {
    HostError::new(
        HostErrorStage::BackendUnavailable,
        "no sandbox backend can run commands on this platform",
    )
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn probe_platform(_config: &SandboxConfig) -> Result<SandboxProbe, HostError> {
    Err(unavailable_backend())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn open_platform(_config: &SandboxConfig) -> Result<(SandboxHost, PathBuf), HostError> {
    Err(unavailable_backend())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::contract::{HostTransport, ResolvedProfile, SandboxHostConfig, ToolDescriptor};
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
        pub(crate) stdin_closed: bool,
    }

    /// A backend whose connection is `broken` fails every request as a
    /// restarted backend does.
    #[derive(Default, Clone, Copy)]
    struct Behavior {
        /// Fails every request, as a connection to a restarted backend does.
        broken: bool,
        /// Breaks right after the backend received a spawn, before its reply.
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
                    "the backend closed the connection",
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
                command_name: name.into(),
                absolute_executable: std::env::temp_dir().join(name),
                policy_compatible: true,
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
                    HostErrorStage::BackendUnavailable,
                    "the backend refused the session",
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
        assert_eq!(seen.argv[0], DEFAULT_SHELL);
        // The default shell runs the script through its command flag.
        let command_flag = if cfg!(windows) { "-Command" } else { "-c" };
        assert!(seen.argv.iter().any(|arg| arg.as_str() == command_flag));
        assert!(seen.argv.last().unwrap().ends_with("echo hi"));
        assert_eq!(seen.cwd, sandbox.workspace());
        assert_eq!(seen.network, Some(NetworkMode::Offline));
        // Inherited git configuration is always reset.
        assert_eq!(seen.environment["GIT_CONFIG_COUNT"], "0");
    }

    #[test]
    fn output_ends_a_command_that_writes_too_much_to_collect() {
        let chunk = |size| SandboxEvent::Stdout {
            workload_id: WorkloadId::nil(),
            bytes: vec![0; size],
        };
        let (sandbox, seen) = sandbox([chunk(MAX_COLLECTED_OUTPUT), chunk(1), exited(0)]);
        assert!(sandbox.output(&Command::new(["tool"])).is_err());
        assert_eq!(seen.lock().unwrap().terminated, 1);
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
        let config = SandboxConfig::new(std::env::temp_dir())
            .read_only(true)
            .resources(ResourcePolicy {
                write_roots: vec![std::env::temp_dir()],
                ..Default::default()
            });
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
        // The backend may have started it, so it is not sent on a new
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
}
