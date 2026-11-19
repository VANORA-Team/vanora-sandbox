//! JSON-lines bridge used by JavaScript hosts.
//!
//! The bridge keeps the authenticated Windows host-client in Rust. It never
//! accepts an executable path as authority: the shell executable is selected by
//! the registered tool policy and the submitted command is only an argument.
//!
//! One bridge serves one host process and runs one command at a time. It keeps
//! its broker connection and session between commands, so only the first
//! command pays for session creation. Input lines are requests or
//! `{"type":"cancel"}`, which ends the running command, or keeps a command
//! from starting when it arrives while its session is still being created.
//! The bridge answers a request with `{"type":"preparing"}` at once and with
//! `{"type":"started"}` when the command runs. Between the two it connects to
//! the broker and creates the session, which waits for the workspace grant
//! the first time a workspace is used and can take minutes; a command's
//! timeout counts from `started`. A request that fails before its command
//! runs gets no `started`. Each request ends with a `{"type":"done"}` line,
//! after which the bridge accepts the next one. When stdin closes, the bridge finishes the running
//! command, releases its session and exits, so a one-shot client can write
//! one request and close stdin. A host that keeps a bridge passes
//! `--parent-pid <its pid>`; when that process exits, the bridge cancels the
//! running command and exits. The broker also releases the session if the
//! bridge dies.
//!
//! `--probe [--pipe <name>]` runs no command: it connects to the broker and
//! prints one JSON line saying whether it answers and which optional features
//! (such as `read-only`) both sides support.
//!
//! The command's folder (`cwd`) decides its workspace. The broker returns
//! the workspace that contains the folder, or opens a new one: the root of
//! the git repository the folder is in, or else the folder itself.

#[cfg(windows)]
use agent_sandbox::host_client::WindowsHostTransport;
#[cfg(windows)]
use agent_sandbox::policy::{is_same_or_child, normalize_windows_path};
#[cfg(windows)]
use agent_sandbox_frontend::SandboxEvent;
#[cfg(windows)]
use agent_sandbox_frontend::host_client::{
    HostErrorStage, RunOptions, SandboxHost, SandboxHostConfig, WorkloadHandle,
};
#[cfg(windows)]
use serde::Deserialize;
#[cfg(windows)]
use std::collections::VecDeque;
#[cfg(windows)]
use std::io::{self, BufRead, Write};
#[cfg(windows)]
use std::sync::mpsc;
#[cfg(windows)]
use std::time::{Duration, Instant};

#[cfg(windows)]
#[derive(Debug, Deserialize)]
struct Request {
    command: String,
    cwd: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    network_access: bool,
    /// The workspace is readable but not writable; only the session's temp
    /// folder can be written. Needs a broker that lists the `read-only`
    /// feature, which `--probe` reports.
    #[serde(default)]
    read_only: bool,
    profile: Option<String>,
    pipe_name: Option<String>,
    broker_path: Option<String>,
    trusted_config: Option<String>,
    #[serde(default = "default_shell")]
    shell: String,
    /// `safe.directory` values for sandboxed git. The host sends them only for
    /// folders the user trusted.
    #[serde(default)]
    git_safe_directories: Vec<String>,
}

#[cfg(windows)]
fn default_shell() -> String {
    "powershell".into()
}

/// The broker policy allows `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n` only
/// for `n` below this limit: a repository root and the repositories under it.
#[cfg(windows)]
const MAX_GIT_SAFE_DIRECTORIES: usize = 2;

/// Returns git's command-scope configuration that marks `values` as
/// `safe.directory`.
///
/// Sandboxed commands run as the sandbox account, so git refuses a repository
/// that the user owns ("dubious ownership"). Git reads `safe.directory` only
/// from protected configuration, which includes `GIT_CONFIG_COUNT`,
/// `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n`, and never from the
/// repository's own config. `GIT_CONFIG_COUNT` is always set, so entries
/// inherited from the host environment are ignored.
#[cfg(windows)]
fn git_safe_directory_environment(
    values: &[String],
) -> Result<std::collections::BTreeMap<String, String>, String> {
    if values.len() > MAX_GIT_SAFE_DIRECTORIES {
        return Err(format!(
            "at most {MAX_GIT_SAFE_DIRECTORIES} git safe directories are supported"
        ));
    }
    let mut environment = std::collections::BTreeMap::new();
    for (index, value) in values.iter().enumerate() {
        let path = value.strip_suffix("/*").unwrap_or(value);
        if value.contains(['\0', '\r', '\n']) || !std::path::Path::new(path).is_absolute() {
            return Err(format!(
                "git safe directory must be an absolute path: {value}"
            ));
        }
        environment.insert(format!("GIT_CONFIG_KEY_{index}"), "safe.directory".into());
        environment.insert(format!("GIT_CONFIG_VALUE_{index}"), value.clone());
    }
    environment.insert("GIT_CONFIG_COUNT".into(), values.len().to_string());
    Ok(environment)
}

/// How long a cancelled or timed-out workload may take to report its end
/// before the bridge releases the session, which ends the process tree. The
/// runner waits up to 10 s for the tree itself.
#[cfg(windows)]
const END_WAIT: Duration = Duration::from_secs(20);

/// One line of input, or the end of input.
#[cfg(windows)]
enum Input {
    Request(Box<Request>),
    Cancel,
    Invalid(String),
    /// stdin closed: no more requests. A one-shot client closes stdin right
    /// after its request, so a running command still finishes.
    Closed,
    /// The process given by `--parent-pid` exited. Its stdin end may never
    /// close cleanly and nobody reads the output, so a running command is
    /// cancelled: a dev server would otherwise run on without an owner.
    HostGone,
}

#[cfg(windows)]
fn parse_input(line: &str) -> Input {
    let value = match serde_json::from_str::<serde_json::Value>(line) {
        Ok(value) => value,
        Err(error) => return Input::Invalid(format!("invalid bridge request: {error}")),
    };
    if value.get("type").and_then(serde_json::Value::as_str) == Some("cancel") {
        return Input::Cancel;
    }
    match serde_json::from_value::<Request>(value) {
        Ok(request) => Input::Request(Box::new(request)),
        Err(error) => Input::Invalid(format!("invalid bridge request: {error}")),
    }
}

/// Reads stdin on its own thread, so a cancel arrives while a command runs,
/// and with `parent` watches the host process on another.
#[cfg(windows)]
fn read_input(parent: Option<u32>) -> mpsc::Receiver<Input> {
    let (sender, receiver) = mpsc::channel();
    if let Some(pid) = parent {
        let sender = sender.clone();
        std::thread::spawn(move || {
            wait_for_exit(pid);
            let _ = sender.send(Input::HostGone);
        });
    }
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if !line.trim().is_empty() && sender.send(parse_input(&line)).is_err() {
                return;
            }
        }
        let _ = sender.send(Input::Closed);
    });
    receiver
}

/// Blocks until process `pid` exits. A process that cannot be opened has
/// already exited (or never was the host), so it counts as gone.
#[cfg(windows)]
fn wait_for_exit(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return;
    }
    unsafe {
        WaitForSingleObject(handle, INFINITE);
        CloseHandle(handle);
    }
}

/// `--parent-pid <pid>`: the host process the bridge serves.
#[cfg(windows)]
fn parent_pid(mut args: impl Iterator<Item = String>) -> Result<Option<u32>, String> {
    match (args.next().as_deref(), args.next(), args.next()) {
        (None, _, _) => Ok(None),
        (Some("--parent-pid"), Some(pid), None) => pid
            .parse()
            .map(Some)
            .map_err(|_| format!("invalid --parent-pid: {pid}")),
        _ => Err("usage: sandbox-bridge [--parent-pid <pid>] | --probe [--pipe <name>]".into()),
    }
}

/// The control pipe of a default installation.
#[cfg(windows)]
const DEFAULT_PIPE: &str = r"\\.\pipe\agent-sandbox-control";

/// Optional request fields this bridge implements. A field works only when
/// the broker lists the feature too, so `--probe` reports the intersection.
#[cfg(windows)]
const BRIDGE_FEATURES: [&str; 1] = [agent_sandbox::control::FEATURE_READ_ONLY];

/// `--probe [--pipe <name>]`: the pipe to ask.
#[cfg(windows)]
fn probe_pipe(args: &[String]) -> Result<String, String> {
    match args {
        [] => Ok(DEFAULT_PIPE.into()),
        [flag, pipe] if flag == "--pipe" => Ok(pipe.clone()),
        _ => Err("usage: sandbox-bridge --probe [--pipe <name>]".into()),
    }
}

/// What a host may send to this bridge, given what the broker listed.
#[cfg(windows)]
fn usable_features(broker: &[String]) -> Vec<&'static str> {
    BRIDGE_FEATURES
        .into_iter()
        .filter(|feature| broker.iter().any(|listed| listed == feature))
        .collect()
}

/// Asks the broker which features it supports, without creating a session.
///
/// A host must send `read_only` only when the answer lists `read-only`: a
/// bridge from before the field ignores it and runs the command with a
/// writable workspace. That bridge also rejects `--probe` as a usage error,
/// which a host reads as "no features".
#[cfg(windows)]
fn probe(pipe: &str) -> serde_json::Value {
    use agent_sandbox::{WindowsControlPipeTransport, WindowsControlTransport};
    match WindowsControlPipeTransport::connect(pipe) {
        Ok(transport) => serde_json::json!({
            "ok": true,
            "backend": "windows",
            "features": usable_features(transport.features()),
        }),
        // The service is stopped or not installed, or refuses this caller.
        Err(error) => serde_json::json!({
            "ok": false,
            "stage": "broker",
            "reason": error.to_string(),
        }),
    }
}

/// What the broker fixes when it creates a session. A request with another
/// key gets a new connection; closing the old one releases its session.
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnectionKey {
    profile: String,
    pipe_name: Option<String>,
    broker_path: Option<String>,
    trusted_config: Option<String>,
    network_access: bool,
    read_only: bool,
}

#[cfg(windows)]
struct Connection {
    key: ConnectionKey,
    host: SandboxHost,
    /// The workspace the broker chose for the connection's first command,
    /// normalized.
    workspace: String,
}

#[cfg(windows)]
impl Connection {
    /// Connects to the broker and asks it for the workspace of a command in
    /// `cwd`, whose policy the connection's sessions then use.
    fn open(key: ConnectionKey, cwd: &str) -> Result<Self, String> {
        let text = |error: agent_sandbox_frontend::host_client::HostError| error.to_string();
        let sidecar = key
            .broker_path
            .as_deref()
            .zip(key.trusted_config.as_deref())
            .map(|(broker, config)| (std::path::Path::new(broker), std::path::Path::new(config)));
        let transport = match (&key.pipe_name, sidecar) {
            (Some(pipe), _) => WindowsHostTransport::connect_service(pipe).map_err(text)?,
            (None, Some((broker, config))) => {
                WindowsHostTransport::connect_sidecar(broker, config, None).map_err(text)?
            }
            (None, None) => {
                return Err("bridge requires pipe_name or broker_path/trusted_config".into());
            }
        };
        // The mode is fixed for the connection: every session it creates is
        // read-only, or none is.
        let mut transport = transport.read_only(key.read_only);
        let opened = transport
            .open_workspace(&key.profile, cwd, &workspace_root(cwd))
            .map_err(text)?;
        let config = match (&key.pipe_name, sidecar) {
            (Some(pipe), _) => SandboxHostConfig::service(opened.id, pipe.clone()),
            (None, Some((broker, config))) => SandboxHostConfig::sidecar(opened.id, broker, config),
            (None, None) => unreachable!("the transport above needs a pipe or a sidecar"),
        }
        .map_err(text)?;
        let host =
            SandboxHost::connect_with_transport(config, Box::new(transport)).map_err(text)?;
        Ok(Self {
            key,
            host,
            workspace: opened.workspace,
        })
    }

    /// Whether a command in `cwd` belongs to this connection's workspace.
    fn serves(&self, cwd: &str) -> bool {
        normalize_windows_path(cwd).is_ok_and(|cwd| is_same_or_child(&cwd, &self.workspace))
    }

    /// Releases the session. A failure is reported but changes nothing for
    /// earlier commands, whose output and exit status were delivered.
    fn close(self) {
        if let Err(error) = self.host.close() {
            emit_cleanup_error(&error);
        }
    }
}

/// Whether stdin was still open when a command finished.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputState {
    Open,
    Closed,
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--probe") {
        let pipe = match probe_pipe(&args[1..]) {
            Ok(pipe) => pipe,
            Err(message) => {
                eprintln!("{message}");
                std::process::exit(2);
            }
        };
        let result = probe(&pipe);
        println!("{result}");
        std::process::exit(if result["ok"] == serde_json::Value::Bool(true) {
            0
        } else {
            1
        });
    }
    let parent = match parent_pid(args.into_iter()) {
        Ok(parent) => parent,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };
    let input = read_input(parent);
    // Lines that arrived while a command ran; the host sends one request at
    // a time, so this normally stays empty.
    let mut queued = VecDeque::new();
    let mut connection: Option<Connection> = None;
    let mut input_done = false;
    loop {
        let next = match queued.pop_front() {
            Some(next) => next,
            None if input_done => break,
            None => match input.recv() {
                Ok(next) => next,
                Err(_) => break,
            },
        };
        if matches!(next, Input::Closed) {
            input_done = true;
        }
        let state = match next {
            Input::Request(request) => {
                let state = serve(&mut connection, *request, &input, &mut queued);
                emit("done", None, None);
                state
            }
            // Nothing is running.
            Input::Cancel => InputState::Open,
            Input::Invalid(message) => {
                emit_error(message);
                emit("done", None, None);
                InputState::Open
            }
            Input::Closed | Input::HostGone => InputState::Closed,
        };
        if state == InputState::Closed || output_closed() {
            break;
        }
    }
    if let Some(connection) = connection {
        connection.close();
    }
}

#[cfg(windows)]
fn serve(
    connection: &mut Option<Connection>,
    request: Request,
    input: &mpsc::Receiver<Input>,
    queued: &mut VecDeque<Input>,
) -> InputState {
    let key = ConnectionKey {
        profile: request
            .profile
            .clone()
            .unwrap_or_else(|| "workspace".into()),
        pipe_name: request.pipe_name.clone(),
        broker_path: request.broker_path.clone(),
        trusted_config: request.trusted_config.clone(),
        network_access: request.network_access,
        read_only: request.read_only,
    };
    let cwd = request.cwd.clone();
    // A host that times the command must not count the session's creation.
    emit("preparing", None, None);
    let mut timing = Timing::new();
    let (command, options) = match prepare(request) {
        Ok(prepared) => prepared,
        Err(error) => {
            emit_error(error);
            return InputState::Open;
        }
    };
    let mut fresh = false;
    let mut state = InputState::Open;
    let workload = loop {
        if connection
            .as_ref()
            .is_none_or(|current| current.key != key || !current.serves(&cwd))
        {
            if let Some(old) = connection.take() {
                old.close();
            }
            match Connection::open(key.clone(), &cwd) {
                Ok(opened) => {
                    *connection = Some(opened);
                    fresh = true;
                }
                Err(error) => {
                    emit_error(error);
                    return InputState::Open;
                }
            }
        }
        let host = &connection.as_ref().expect("connected above").host;
        // Creating the session can take long, and a cancel that arrives
        // meanwhile waits in the input. The host asks for it right before it
        // would start the command, so a cancelled command never starts.
        let mut cancelled = false;
        let started = host.run_unless(&command, options.clone(), || {
            cancelled = take_input(input, queued, &mut state);
            cancelled
        });
        match started {
            Ok(workload) => {
                timing.run = Some(timing.received.elapsed());
                emit("started", None, None);
                break workload;
            }
            // Nothing ran. Report what a command cancelled while running
            // reports; the session, if one was created, serves the next one.
            Err(_) if cancelled => {
                emit("exit", None, Some(1));
                return state;
            }
            // The broker restarted while the bridge was idle. Its sessions
            // died with it, so drop the connection and connect once more.
            Err(error)
                if !fresh
                    && matches!(
                        error.stage,
                        HostErrorStage::Transport | HostErrorStage::BrokerUnavailable
                    ) =>
            {
                connection.take();
            }
            Err(error) => {
                emit_error(error.to_string());
                return InputState::Open;
            }
        }
    };
    let (state, release) = stream(workload, options.timeout, input, queued, &mut timing);
    timing.emit();
    if release {
        if let Some(old) = connection.take() {
            old.close();
        }
    }
    state
}

/// Takes what arrived on the input since the last look and returns whether the
/// current request is cancelled: by a cancel line, by the host process being
/// gone, or by nobody reading the output any more, which also set `state` to
/// closed. Other lines wait in `queued`, in order.
#[cfg(windows)]
fn take_input(
    input: &mpsc::Receiver<Input>,
    queued: &mut VecDeque<Input>,
    state: &mut InputState,
) -> bool {
    let mut cancel = false;
    loop {
        match input.try_recv() {
            Ok(Input::Cancel) => cancel = true,
            // End of input is handled in order, after any requests queued
            // before it; the current command continues. Treating it as the
            // end here dropped those requests.
            Ok(Input::Closed) => queued.push_back(Input::Closed),
            // The reader sends `Closed` before it stops.
            Err(mpsc::TryRecvError::Disconnected) => break,
            Ok(Input::HostGone) => {
                *state = InputState::Closed;
                cancel = true;
                break;
            }
            Ok(other) => queued.push_back(other),
            Err(mpsc::TryRecvError::Empty) => break,
        }
    }
    if output_closed() {
        *state = InputState::Closed;
        cancel = true;
    }
    cancel
}

/// Forwards one workload's events until it ends. Returns the input state and
/// whether the session must be released because its state is unknown.
///
/// A cancel or a timeout terminates the workload, and the bridge still waits
/// for its end: the session is idle again before the next command, and only
/// the first terminal outcome is reported.
#[cfg(windows)]
fn stream(
    mut workload: WorkloadHandle,
    timeout: Option<Duration>,
    input: &mpsc::Receiver<Input>,
    queued: &mut VecDeque<Input>,
    timing: &mut Timing,
) -> (InputState, bool) {
    let started = Instant::now();
    let mut state = InputState::Open;
    let mut ending: Option<Instant> = None;
    let mut reported = false;
    loop {
        let cancel = take_input(input, queued, &mut state);
        if cancel && ending.is_none() {
            ending = Some(Instant::now());
            if workload.cancel("cancelled by host").is_err() {
                return (state, true);
            }
        }
        if ending.is_some_and(|since| since.elapsed() > END_WAIT) {
            return (state, true);
        }
        let event = workload.next_event();
        timing.observe(&event);
        match event {
            Ok(SandboxEvent::Stdout { bytes, .. }) if !reported => {
                emit("stdout", Some(&String::from_utf8_lossy(&bytes)), None)
            }
            Ok(SandboxEvent::Stderr { bytes, .. }) if !reported => {
                emit("stderr", Some(&String::from_utf8_lossy(&bytes)), None)
            }
            Ok(SandboxEvent::Exited { code, .. }) => {
                if !reported {
                    emit("exit", None, code.map(|value| value as i64));
                }
                return (state, false);
            }
            Ok(SandboxEvent::Failed { error, .. }) => {
                if !reported {
                    // The runner enforces the same timeout and usually notices first.
                    if timeout.is_some_and(|limit| started.elapsed() >= limit) {
                        emit("timeout", None, None);
                    } else {
                        emit_error(error.message);
                    }
                }
                return (state, false);
            }
            Ok(_) => {}
            // The host terminated the workload; the runner reports its end next.
            Err(error) if error.stage == HostErrorStage::Timeout => {
                if !reported {
                    emit("timeout", None, None);
                    reported = true;
                }
                ending.get_or_insert_with(Instant::now);
            }
            Err(error) => {
                if !reported {
                    emit_error(error.to_string());
                }
                return (state, true);
            }
        }
    }
}

/// Where a request's time goes, reported as a `timing` line before `done`
/// when `SANDBOX_BRIDGE_TIMING=1`. All values are milliseconds since the
/// request arrived; `reads` counts ReadEvent round trips.
#[cfg(windows)]
struct Timing {
    received: Instant,
    run: Option<Duration>,
    started: Option<Duration>,
    output: Option<Duration>,
    ended: Option<Duration>,
    reads: u32,
}

#[cfg(windows)]
impl Timing {
    fn new() -> Self {
        Self {
            received: Instant::now(),
            run: None,
            started: None,
            output: None,
            ended: None,
            reads: 0,
        }
    }

    fn observe(
        &mut self,
        event: &Result<SandboxEvent, agent_sandbox_frontend::host_client::HostError>,
    ) {
        self.reads += 1;
        let now = Some(self.received.elapsed());
        match event {
            Ok(SandboxEvent::Started { .. }) => self.started = self.started.or(now),
            Ok(SandboxEvent::Stdout { .. } | SandboxEvent::Stderr { .. }) => {
                self.output = self.output.or(now)
            }
            Ok(SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }) => self.ended = now,
            _ => {}
        }
    }

    fn emit(&self) {
        if std::env::var_os("SANDBOX_BRIDGE_TIMING").is_none_or(|value| value != "1") {
            return;
        }
        let ms = |value: Option<Duration>| value.map(|value| value.as_secs_f64() * 1000.0);
        write_line(&serde_json::json!({
            "type": "timing",
            "run_ms": ms(self.run),
            "started_ms": ms(self.started),
            "output_ms": ms(self.output),
            "ended_ms": ms(self.ended),
            "reads": self.reads,
        }));
    }
}

/// The folder to open as the workspace of a command in `cwd` when no
/// workspace contains it yet: the root of the git repository `cwd` is in, so
/// that commands anywhere in the repository share one workspace, or else
/// `cwd` itself. The broker falls back to `cwd` when it refuses the root.
#[cfg(windows)]
fn workspace_root(cwd: &str) -> String {
    let cwd = std::path::Path::new(cwd);
    cwd.ancestors()
        .find(|folder| folder.join(".git").exists())
        .unwrap_or(cwd)
        .to_string_lossy()
        .into_owned()
}

/// Turns a request into the shell command line and run options.
#[cfg(windows)]
fn prepare(request: Request) -> Result<(Vec<String>, RunOptions), String> {
    let mut options = RunOptions::new(request.cwd);
    options.timeout = request.timeout_ms.map(Duration::from_millis);
    options.network = Some(if request.network_access {
        agent_sandbox_frontend::NetworkMode::Unrestricted
    } else {
        agent_sandbox_frontend::NetworkMode::Offline
    });
    let shell = request
        .env
        .get("VANORA_SANDBOX_SHELL")
        .cloned()
        .unwrap_or(request.shell);
    const ALLOWED_ENVIRONMENT: [&str; 8] = [
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "COMSPEC",
        "TEMP",
        "TMP",
        "CI",
        // Set by the host only when its rustup home is a granted tool root.
        "RUSTUP_HOME",
    ];
    options.environment = request
        .env
        .into_iter()
        .filter(|(name, _)| {
            name != "VANORA_SANDBOX_SHELL"
                && ALLOWED_ENVIRONMENT
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(name))
        })
        .collect();
    options.environment.extend(git_safe_directory_environment(
        &request.git_safe_directories,
    )?);
    let shell_name = std::path::Path::new(&shell)
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or(&shell)
        .to_ascii_lowercase();
    let command = if shell_name == "powershell" || shell_name == "pwsh" {
        vec![
            shell,
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            request.command,
        ]
    } else if shell_name == "cmd" {
        vec![
            shell,
            "/d".into(),
            "/s".into(),
            "/c".into(),
            request.command,
        ]
    } else {
        vec![shell, "-c".into(), request.command]
    };
    Ok((command, options))
}

#[cfg(windows)]
fn emit(kind: &str, data: Option<&str>, code: Option<i64>) {
    let mut value = serde_json::json!({ "type": kind });
    if let Some(data) = data {
        value["data"] = serde_json::Value::String(data.into());
    }
    if let Some(code) = code {
        value["code"] = serde_json::Value::Number(code.into());
    }
    write_line(&value);
}

/// Set when writing to stdout failed: nobody reads the output any more, so
/// the host is gone even if it did not close stdin.
#[cfg(windows)]
static OUTPUT_CLOSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(windows)]
fn output_closed() -> bool {
    OUTPUT_CLOSED.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(windows)]
fn write_line(value: &serde_json::Value) {
    let mut stdout = io::stdout().lock();
    if writeln!(stdout, "{value}")
        .and_then(|()| stdout.flush())
        .is_err()
    {
        OUTPUT_CLOSED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(windows)]
fn emit_error(message: String) {
    emit("error", Some(&message), None);
}

#[cfg(windows)]
fn emit_cleanup_error(error: &agent_sandbox_frontend::host_client::HostError) {
    let value = serde_json::json!({
        "type": "cleanup",
        "status": "failed",
        "stage": format!("{:?}", error.stage),
        "message": error.message,
        "recovery_required": matches!(
            error.stage,
            agent_sandbox_frontend::host_client::HostErrorStage::CleanupFailed
                | agent_sandbox_frontend::host_client::HostErrorStage::RecoveryRequired
        ),
    });
    write_line(&value);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("sandbox-bridge is only available on Windows");
    std::process::exit(78);
}

#[cfg(all(test, windows))]
mod tests {
    use super::{
        DEFAULT_PIPE, Input, git_safe_directory_environment, parent_pid, parse_input, probe,
        probe_pipe, usable_features, workspace_root,
    };

    #[test]
    fn the_workspace_root_is_the_enclosing_repository_or_the_folder() {
        let base = std::env::temp_dir().join(format!("bridge-workspace-{}", uuid::Uuid::new_v4()));
        let repo = base.join("repo");
        let inner = repo.join("src").join("lib");
        let plain = base.join("plain");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::create_dir_all(&plain).unwrap();
        let root = |path: &std::path::Path| workspace_root(&path.to_string_lossy());
        // Only meaningful when %TEMP% is in no repository itself.
        if base.ancestors().all(|folder| !folder.join(".git").exists()) {
            assert_eq!(root(&inner), inner.to_string_lossy());
            assert_eq!(root(&plain), plain.to_string_lossy());
        }
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        assert_eq!(root(&inner), repo.to_string_lossy());
        assert_eq!(root(&repo), repo.to_string_lossy());
        // A worktree or submodule has a `.git` file instead.
        std::fs::remove_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join(".git"), "gitdir: elsewhere\n").unwrap();
        assert_eq!(root(&inner), repo.to_string_lossy());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn read_only_is_off_unless_requested() {
        let request = |line: &str| match parse_input(line) {
            Input::Request(request) => request,
            _ => panic!("not a request: {line}"),
        };
        assert!(!request(r#"{"command":"dir","cwd":"C:\\w"}"#).read_only);
        assert!(request(r#"{"command":"dir","cwd":"C:\\w","read_only":true}"#).read_only);
    }

    #[test]
    fn probe_takes_an_optional_pipe() {
        let args = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(probe_pipe(&args(&[])).unwrap(), DEFAULT_PIPE);
        assert_eq!(
            probe_pipe(&args(&["--pipe", r"\\.\pipe\other"])).unwrap(),
            r"\\.\pipe\other"
        );
        assert!(probe_pipe(&args(&["--pipe"])).is_err());
        assert!(probe_pipe(&args(&["--workspace", "C:\\w"])).is_err());
    }

    #[test]
    fn a_feature_needs_the_broker_too() {
        assert_eq!(usable_features(&["read-only".into()]), ["read-only"]);
        // An older broker lists nothing; a newer one may list more.
        assert!(usable_features(&[]).is_empty());
        assert_eq!(
            usable_features(&["future".into(), "read-only".into()]),
            ["read-only"]
        );
    }

    #[test]
    fn probe_reports_a_broker_that_does_not_answer() {
        let pipe = format!(r"\\.\pipe\sandbox-bridge-probe-test-{}", std::process::id());
        let result = probe(&pipe);
        assert_eq!(result["ok"], false);
        assert_eq!(result["stage"], "broker");
        assert!(
            result["reason"]
                .as_str()
                .is_some_and(|reason| !reason.is_empty())
        );
    }

    #[test]
    fn parent_pid_is_optional_and_strict() {
        let args = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .into_iter()
        };
        assert_eq!(parent_pid(args(&[])), Ok(None));
        assert_eq!(parent_pid(args(&["--parent-pid", "42"])), Ok(Some(42)));
        assert!(parent_pid(args(&["--parent-pid"])).is_err());
        assert!(parent_pid(args(&["--parent-pid", "x"])).is_err());
        assert!(parent_pid(args(&["--parent-pid", "42", "extra"])).is_err());
        assert!(parent_pid(args(&["--other"])).is_err());
    }

    #[test]
    fn git_safe_directories_become_command_scope_config() {
        let environment =
            git_safe_directory_environment(&["C:/Data/repo".into(), "C:/Data/repo/*".into()])
                .unwrap();
        assert_eq!(environment["GIT_CONFIG_COUNT"], "2");
        assert_eq!(environment["GIT_CONFIG_KEY_0"], "safe.directory");
        assert_eq!(environment["GIT_CONFIG_VALUE_0"], "C:/Data/repo");
        assert_eq!(environment["GIT_CONFIG_KEY_1"], "safe.directory");
        assert_eq!(environment["GIT_CONFIG_VALUE_1"], "C:/Data/repo/*");
    }

    #[test]
    fn untrusted_folders_reset_inherited_git_config() {
        let environment = git_safe_directory_environment(&[]).unwrap();
        assert_eq!(environment.len(), 1);
        assert_eq!(environment["GIT_CONFIG_COUNT"], "0");
    }

    #[test]
    fn git_safe_directories_are_absolute_and_bounded() {
        assert!(git_safe_directory_environment(&["repo".into()]).is_err());
        assert!(git_safe_directory_environment(&["*".into()]).is_err());
        assert!(git_safe_directory_environment(&["C:/repo\n".into()]).is_err());
        assert!(
            git_safe_directory_environment(&["C:/a".into(), "C:/b".into(), "C:/c".into()]).is_err()
        );
    }
}
