//! JSON-lines bridge used by JavaScript hosts on Linux.
//!
//! Speaks the same protocol as the Windows `sandbox-bridge.exe`, so a host
//! drives both the same way. One bridge serves one host process and runs one
//! command at a time. It keeps its session between commands, so the session's
//! `/tmp` and `$HOME` persist. Input lines are requests or `{"type":"cancel"}`,
//! which ends the running command, or keeps a command from starting when it
//! arrives while its sandbox is still being built. The bridge answers a
//! request with `{"type":"preparing"}` at once and with `{"type":"started"}`
//! when the command runs; a request that fails before its command runs gets
//! no `started`. Each request ends with a `{"type":"done"}` line. When stdin closes, the
//! bridge finishes the running command, releases its session and exits. With
//! `--parent-pid <pid>`, the bridge cancels the running command and exits
//! when that process exits.
//!
//! The Windows-only request fields `pipe_name`, `broker_path` and
//! `trusted_config` are accepted and ignored: there is no broker on Linux.
//! An optional `workspace` field names the project folder; without it the
//! policy file's `workspace`, then `cwd`, is used. An explicit `network` of
//! `"offline"` or `"proxy-only"` overrides `network_access`. A host using this
//! field must omit `network_access` or set it to `false`, so an older bridge
//! stays offline.

#[cfg(target_os = "linux")]
mod bridge {
    use agent_sandbox_core::command::{DEFAULT_SHELL, git_safe_directory_environment, shell_argv};
    use agent_sandbox_core::host_client::{
        HostError, HostErrorStage, RunOptions, SandboxHost, SandboxHostConfig, WorkloadHandle,
    };
    use agent_sandbox_core::{NetworkMode, SandboxEvent};
    use linux_agent_sandbox::LinuxHostTransport;
    use serde::Deserialize;
    use std::collections::{BTreeMap, VecDeque};
    use std::io::{self, BufRead, Write};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[derive(Debug, Deserialize)]
    pub struct Request {
        command: String,
        cwd: String,
        #[serde(default)]
        workspace: Option<String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        network_access: bool,
        #[serde(default)]
        network: Option<RequestedNetwork>,
        /// Nothing on the host is writable, the workspace included.
        #[serde(default)]
        pub(super) read_only: bool,
        profile: Option<String>,
        #[serde(default = "default_shell")]
        shell: String,
        #[serde(default)]
        git_safe_directories: Vec<String>,
    }

    #[derive(Debug, Clone, Copy, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum RequestedNetwork {
        Offline,
        ProxyOnly,
    }

    impl Request {
        fn requested_network(&self) -> NetworkMode {
            match self.network {
                Some(RequestedNetwork::ProxyOnly) => NetworkMode::ProxyOnly,
                Some(RequestedNetwork::Offline) => NetworkMode::Offline,
                None if self.network_access => NetworkMode::Unrestricted,
                None => NetworkMode::Offline,
            }
        }
    }

    fn default_shell() -> String {
        DEFAULT_SHELL.into()
    }

    /// Variables a request may pass through. Everything else the command
    /// sees is composed by the host client and the backend.
    const ALLOWED_ENVIRONMENT: [&str; 8] = [
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "CI",
        "RUSTUP_HOME",
    ];

    /// How long a cancelled or timed-out workload may take to report its end
    /// before the bridge releases the session, which kills the sandbox.
    const END_WAIT: Duration = Duration::from_secs(20);

    pub enum Input {
        Request(Box<Request>),
        Cancel,
        Invalid(String),
        Closed,
        HostGone,
    }

    pub fn parse_input(line: &str) -> Input {
        let value = match serde_json::from_str::<serde_json::Value>(line) {
            Ok(value) => value,
            Err(error) => return Input::Invalid(format!("invalid bridge request: {error}")),
        };
        if value.get("type").and_then(serde_json::Value::as_str) == Some("cancel") {
            return Input::Cancel;
        }
        match serde_json::from_str::<Request>(line) {
            Ok(request) => Input::Request(Box::new(request)),
            Err(error) => Input::Invalid(format!("invalid bridge request: {error}")),
        }
    }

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

    /// Blocks until process `pid` exits, through a pidfd when the kernel has
    /// one, else by polling.
    fn wait_for_exit(pid: u32) {
        // Guard against 0 or values exceeding pid_t::MAX: casting them to pid_t
        // would signal our own process group, all processes, or an unrelated PGID.
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return;
        };
        if pid <= 0 {
            return;
        }
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd >= 0 {
            let mut poll = libc::pollfd {
                fd: fd as i32,
                events: libc::POLLIN,
                revents: 0,
            };
            while unsafe { libc::poll(&mut poll, 1, -1) } < 0
                && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
            {}
            unsafe { libc::close(fd as i32) };
            return;
        }
        // If pidfd_open reports ESRCH, the target has already exited; do not
        // fall back to polling kill(pid, 0) against a potentially reused PID.
        if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return;
        }
        while unsafe { libc::kill(pid, 0) } == 0
            || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        {
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    pub fn parent_pid(mut args: impl Iterator<Item = String>) -> Result<Option<u32>, String> {
        match (args.next().as_deref(), args.next(), args.next()) {
            (None, _, _) => Ok(None),
            (Some("--parent-pid"), Some(pid), None) => pid
                .parse::<libc::pid_t>()
                .ok()
                .filter(|&value| value > 0)
                .map(|value| Some(value as u32))
                .ok_or_else(|| format!("invalid --parent-pid: {pid}")),
            _ => Err("usage: linux-sandbox-bridge [--parent-pid <pid>]".into()),
        }
    }

    /// What a session is fixed to. A request with another key gets a new
    /// connection; closing the old one releases its session.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ConnectionKey {
        profile: String,
        workspace: String,
        network: NetworkMode,
        read_only: bool,
    }

    struct Connection {
        key: ConnectionKey,
        host: SandboxHost,
    }

    impl Connection {
        fn open(key: ConnectionKey) -> Result<Self, String> {
            let transport = LinuxHostTransport::open(&key.workspace)
                .map_err(|error| error.to_string())?
                .read_only(key.read_only);
            let config = SandboxHostConfig::in_process(key.profile.clone(), key.workspace.as_str())
                .map_err(|error| error.to_string())?;
            let host = SandboxHost::connect_with_transport(config, Box::new(transport))
                .map_err(|error| error.to_string())?;
            Ok(Self { key, host })
        }

        fn close(self) {
            if let Err(error) = self.host.close() {
                emit_cleanup_error(&error);
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum InputState {
        Open,
        Closed,
    }

    pub fn main() {
        let parent = match parent_pid(std::env::args().skip(1)) {
            Ok(parent) => parent,
            Err(message) => {
                eprintln!("{message}");
                std::process::exit(2);
            }
        };
        let input = read_input(parent);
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
            workspace: request
                .workspace
                .clone()
                .unwrap_or_else(|| request.cwd.clone()),
            network: request.requested_network(),
            read_only: request.read_only,
        };
        // A host that times the command must not count building the sandbox.
        emit("preparing", None, None);
        let mut timing = Timing::new();
        let (command, options) = match prepare(request) {
            Ok(prepared) => prepared,
            Err(error) => {
                emit_error(error);
                return InputState::Open;
            }
        };
        if connection.as_ref().is_none_or(|current| current.key != key) {
            if let Some(old) = connection.take() {
                old.close();
            }
            match Connection::open(key) {
                Ok(opened) => *connection = Some(opened),
                Err(error) => {
                    emit_error(error);
                    return InputState::Open;
                }
            }
        }
        let host = &connection.as_ref().expect("connected above").host;
        // A cancel that arrives while the sandbox is built waits in the
        // input. The host asks for it right before the runner would start,
        // so a cancelled command never starts.
        let mut state = InputState::Open;
        let mut cancelled = false;
        let started = host.run_unless(&command, options.clone(), || {
            cancelled |= take_input(input, queued, &mut state);
            cancelled
        });
        let mut workload = match started {
            Ok(workload) => workload,
            // Nothing ran. Report what a command cancelled while running
            // reports; the session serves the next one.
            Err(_) if cancelled => {
                emit("exit", None, Some(1));
                return state;
            }
            Err(error) => {
                emit_error(error.to_string());
                return InputState::Open;
            }
        };
        timing.run = Some(timing.received.elapsed());
        emit("started", None, None);
        // The host sends no stdin: a command that reads it sees end of file
        // instead of waiting until its timeout.
        let _ = workload.close_stdin();
        let (state, release) = stream(workload, options.timeout, input, queued, &mut timing);
        timing.emit();
        if release {
            if let Some(old) = connection.take() {
                old.close();
            }
        }
        state
    }

    /// Takes what arrived on the input since the last look and returns
    /// whether the current request is cancelled: by a cancel line, by the
    /// host process being gone, or by nobody reading the output any more,
    /// which also set `state` to closed. Other lines wait in `queued`, in
    /// order.
    fn take_input(
        input: &mpsc::Receiver<Input>,
        queued: &mut VecDeque<Input>,
        state: &mut InputState,
    ) -> bool {
        let mut cancel = false;
        loop {
            match input.try_recv() {
                Ok(Input::Cancel) => cancel = true,
                // End of input is handled in order, after any requests
                // queued before it; the current command continues.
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

    /// Forwards one workload's events until it ends. Returns the input state
    /// and whether the session must be released because its state is unknown.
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
                        emit("exit", None, code.map(i64::from));
                    }
                    return (state, false);
                }
                Ok(SandboxEvent::Failed { error, .. }) => {
                    if !reported {
                        if timeout.is_some_and(|limit| started.elapsed() >= limit) {
                            emit("timeout", None, None);
                        } else {
                            emit_error(error.message);
                        }
                    }
                    return (state, false);
                }
                Ok(_) => {}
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

    struct Timing {
        received: Instant,
        run: Option<Duration>,
        started: Option<Duration>,
        output: Option<Duration>,
        ended: Option<Duration>,
        reads: u32,
    }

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

        fn observe(&mut self, event: &Result<SandboxEvent, HostError>) {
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

    /// Turns a request into the shell argv and run options.
    pub fn prepare(request: Request) -> Result<(Vec<String>, RunOptions), String> {
        let mut options = RunOptions::new(&request.cwd);
        options.timeout = request.timeout_ms.map(Duration::from_millis);
        options.network = Some(request.requested_network());
        let shell = request
            .env
            .get("VANORA_SANDBOX_SHELL")
            .cloned()
            .unwrap_or(request.shell);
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
        Ok((shell_argv(&shell, request.command)?, options))
    }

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

    static OUTPUT_CLOSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    fn output_closed() -> bool {
        OUTPUT_CLOSED.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn write_line(value: &serde_json::Value) {
        let mut stdout = io::stdout().lock();
        if writeln!(stdout, "{value}")
            .and_then(|()| stdout.flush())
            .is_err()
        {
            OUTPUT_CLOSED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn emit_error(message: String) {
        emit("error", Some(&message), None);
    }

    fn emit_cleanup_error(error: &HostError) {
        write_line(&serde_json::json!({
            "type": "cleanup",
            "status": "failed",
            "stage": format!("{:?}", error.stage),
            "message": error.message,
            "recovery_required": matches!(
                error.stage,
                HostErrorStage::CleanupFailed | HostErrorStage::RecoveryRequired
            ),
        }));
    }
}

/// `--probe [--workspace <dir>]`: whether a command can run in the sandbox.
///
/// A host calls it at startup to show a precise reason instead of failing
/// every command. It checks, in order, that the kernel allows the
/// namespaces, that the runner is present, that the user's policy resolves
/// for the requested workspace and keeps the runner outside writable roots,
/// and that a real sandbox can be built and run. The last step uses a fresh
/// folder under the system temp folder and the default policy, so no session
/// runs in the user's project. Prints one JSON line; exits 0 when ready, 1
/// otherwise.
#[cfg(target_os = "linux")]
mod probe {
    use agent_sandbox_core::{NetworkMode, SandboxError, SandboxEvent};
    use linux_agent_sandbox::policy::{LinuxPolicyConfig, ResolvedPolicy};
    use linux_agent_sandbox::{LinuxSandbox, LinuxSandboxConfig, namespaces_available};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    pub fn workspace_argument(args: &[String]) -> Result<Option<PathBuf>, String> {
        match args {
            [] => Ok(None),
            [flag, path] if flag == "--workspace" => Ok(Some(PathBuf::from(path))),
            _ => Err("usage: linux-sandbox-bridge --probe [--workspace <dir>]".into()),
        }
    }

    pub fn run(workspace: Option<&Path>) -> serde_json::Value {
        match check(workspace) {
            Ok(ready) => ready,
            Err((stage, reason)) => {
                serde_json::json!({ "ok": false, "stage": stage, "reason": reason })
            }
        }
    }

    fn check(workspace: Option<&Path>) -> Result<serde_json::Value, (&'static str, String)> {
        namespaces_available().map_err(|reason| ("namespaces", reason))?;
        let config =
            LinuxSandboxConfig::from_environment().map_err(|reason| ("configuration", reason))?;
        let policy_file = config.policy_file.clone();
        let mut engine = LinuxSandbox::open(config).map_err(|error| ("runner", error.message))?;
        let mut ready = serde_json::json!({
            "ok": true,
            "backend": "linux",
            "policyFile": policy_file,
            // What a host may rely on. Older bridges may ignore the
            // `read_only` and `network` request fields.
            "features": ["read-only", "proxy-only"],
        });
        if let Some(workspace) = workspace {
            let policy =
                check_workspace(&engine, workspace).map_err(|error| ("policy", error.message))?;
            ready["workspace"] = serde_json::json!(policy.policy.workspace);
            ready["readRoots"] = serde_json::json!(policy.policy.read_roots);
            ready["writeRoots"] = serde_json::json!(policy.policy.write_roots);
            ready["denyWrite"] = serde_json::json!(policy.policy.deny_write);
            ready["network"] = serde_json::json!(policy.network_ceiling);
        }
        run_trivial_command(&mut engine).map_err(|reason| ("sandbox", reason))?;
        Ok(ready)
    }

    fn check_workspace(
        engine: &LinuxSandbox,
        workspace: &Path,
    ) -> Result<ResolvedPolicy, SandboxError> {
        let policy = engine.resolve_policy(workspace)?;
        engine.validate_session_policy(&policy)?;
        Ok(policy)
    }

    fn run_trivial_command(engine: &mut LinuxSandbox) -> Result<(), String> {
        let folder = std::env::temp_dir().join(format!(
            "vanora-sandbox-probe-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir(&folder)
            .map_err(|error| format!("cannot create {}: {error}", folder.display()))?;
        let result = (|| {
            let folder = std::fs::canonicalize(&folder).map_err(|error| error.to_string())?;
            let policy =
                ResolvedPolicy::resolve(&LinuxPolicyConfig::default(), &folder, engine.host())?;
            let shell = policy.resolve_tool("sh")?;
            let session = engine
                .create_session(policy, NetworkMode::Offline)
                .map_err(|error| error.message)?;
            let outcome = (|| {
                engine
                    .spawn(
                        session,
                        &shell,
                        &["sh".into(), "-c".into(), "exit 0".into()],
                        &folder,
                        &BTreeMap::new(),
                        false,
                        Some(Duration::from_secs(15)),
                    )
                    .map_err(|error| error.message)?;
                let deadline = Instant::now() + Duration::from_secs(20);
                while Instant::now() < deadline {
                    match engine.poll_event(session).map_err(|error| error.message)? {
                        SandboxEvent::Exited { code: Some(0), .. } => return Ok(()),
                        SandboxEvent::Exited { code, .. } => {
                            return Err(format!("the probe command exited with {code:?}"));
                        }
                        SandboxEvent::Failed { error, .. } => return Err(error.message),
                        _ => {}
                    }
                }
                Err("the probe command did not finish in time".into())
            })();
            let released = engine
                .release_session(session)
                .map_err(|error| error.message);
            outcome.and(released)
        })();
        let _ = std::fs::remove_dir_all(&folder);
        result
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::symlink;

        #[test]
        fn workspace_probe_checks_runner_placement_without_creating_a_session() {
            struct TempDir(PathBuf);
            impl Drop for TempDir {
                fn drop(&mut self) {
                    let _ = fs::remove_dir_all(&self.0);
                }
            }

            let temp = TempDir(
                std::env::temp_dir()
                    .join(format!("vanora-workspace-probe-{}", uuid::Uuid::new_v4())),
            );
            fs::create_dir(&temp.0).unwrap();
            let root = fs::canonicalize(&temp.0).unwrap();
            let workspace = root.join("workspace");
            let install = root.join("install");
            fs::create_dir(&workspace).unwrap();
            fs::create_dir(&install).unwrap();
            let runner = install.join("runner");
            // The test only checks paths and never launches this fixture.
            symlink(std::env::current_exe().unwrap(), &runner).unwrap();
            let config = LinuxSandboxConfig {
                runner,
                state_dir: root.join("state"),
                policy_file: root.join("policy.json"),
                vanora_settings: None,
            };
            let mut policy = serde_json::json!({ "readRoots": [&install], "denyWrite": [".env"] });
            fs::write(&config.policy_file, policy.to_string()).unwrap();
            let engine = LinuxSandbox::open(config.clone()).unwrap();
            assert_eq!(
                check_workspace(&engine, &workspace).unwrap().workspace(),
                workspace
            );

            policy["writeRoots"] = serde_json::json!([&install]);
            fs::write(&config.policy_file, policy.to_string()).unwrap();
            let error = check_workspace(&engine, &workspace).unwrap_err();
            assert_eq!(error.stage, agent_sandbox_core::ErrorStage::Configuration);
            assert!(error.message.contains("sandbox-writable root"));
            assert!(error.message.contains(install.to_str().unwrap()));

            let read_only = engine
                .resolve_policy(&workspace)
                .unwrap()
                .read_only()
                .unwrap();
            engine.validate_session_policy(&read_only).unwrap();
            assert!(fs::read_dir(&workspace).unwrap().next().is_none());
            assert!(
                fs::read_dir(config.state_dir.join("sessions"))
                    .unwrap()
                    .next()
                    .is_none()
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    // A host that stops reading must not kill the bridge with SIGPIPE before
    // it has released its session.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--probe") {
        let workspace = match probe::workspace_argument(&args[1..]) {
            Ok(workspace) => workspace,
            Err(message) => {
                eprintln!("{message}");
                std::process::exit(2);
            }
        };
        let result = probe::run(workspace.as_deref());
        println!("{result}");
        std::process::exit(if result["ok"] == serde_json::Value::Bool(true) {
            0
        } else {
            1
        });
    }
    bridge::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("linux-sandbox-bridge is only available on Linux");
    std::process::exit(78);
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::bridge::{Input, parent_pid, parse_input, prepare};

    fn request(line: &str) -> super::bridge::Request {
        match parse_input(line) {
            Input::Request(request) => *request,
            _ => panic!("not a request: {line}"),
        }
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
        assert!(parent_pid(args(&["--parent-pid", "0"])).is_err());
        assert!(parent_pid(args(&["--parent-pid", "-1"])).is_err());
        assert!(parent_pid(args(&["--parent-pid", "4294967295"])).is_err());
        assert!(parent_pid(args(&["--parent-pid", "x"])).is_err());
        assert!(parent_pid(args(&["--other"])).is_err());
    }

    #[test]
    fn shells_become_registered_names_and_windows_fields_are_ignored() {
        let (argv, options) = prepare(request(
            r#"{"command":"echo hi","cwd":"/w","shell":"/usr/bin/bash","pipe_name":"\\\\.\\pipe\\x","timeout_ms":5}"#,
        ))
        .unwrap();
        assert_eq!(argv, vec!["bash", "-c", "echo hi"]);
        assert_eq!(options.timeout, Some(std::time::Duration::from_millis(5)));
        assert_eq!(
            options.network,
            Some(agent_sandbox_core::NetworkMode::Offline)
        );
        let (argv, _) = prepare(request(
            r#"{"command":"ls","cwd":"/w","shell":"powershell"}"#,
        ))
        .unwrap();
        assert_eq!(argv[0], "pwsh");
        assert!(prepare(request(r#"{"command":"dir","cwd":"/w","shell":"cmd"}"#)).is_err());
        let (argv, _) = prepare(request(r#"{"command":"ls","cwd":"/w"}"#)).unwrap();
        assert_eq!(argv[0], "bash");
    }

    #[test]
    fn explicit_network_modes_do_not_change_legacy_defaults() {
        use agent_sandbox_core::NetworkMode;

        for (line, expected) in [
            (
                r#"{"command":"ls","cwd":"/w","network_access":true}"#,
                NetworkMode::Unrestricted,
            ),
            (
                r#"{"command":"ls","cwd":"/w","network_access":false}"#,
                NetworkMode::Offline,
            ),
            (
                r#"{"command":"ls","cwd":"/w","network":"offline","network_access":true}"#,
                NetworkMode::Offline,
            ),
            (
                r#"{"command":"ls","cwd":"/w","network":"proxy-only"}"#,
                NetworkMode::ProxyOnly,
            ),
            (
                r#"{"command":"ls","cwd":"/w","network":"proxy-only","network_access":true}"#,
                NetworkMode::ProxyOnly,
            ),
        ] {
            let (_, options) = prepare(request(line)).unwrap();
            assert_eq!(options.network, Some(expected));
        }
        for line in [
            r#"{"command":"ls","cwd":"/w","network":"unknown"}"#,
            r#"{"command":"ls","cwd":"/w","network":"unrestricted"}"#,
            r#"{"command":"ls","cwd":"/w","network":"offline","network":"proxy-only"}"#,
        ] {
            assert!(matches!(parse_input(line), Input::Invalid(_)));
        }
    }

    #[test]
    fn read_only_is_off_unless_requested() {
        assert!(!request(r#"{"command":"ls","cwd":"/w"}"#).read_only);
        assert!(request(r#"{"command":"ls","cwd":"/w","read_only":true}"#).read_only);
    }

    #[test]
    fn request_environment_is_filtered() {
        let (_, options) = prepare(request(
            r#"{"command":"x","cwd":"/w","env":{"PATH":"/bin","AWS_SECRET_ACCESS_KEY":"k","VANORA_SANDBOX_SHELL":"sh"}}"#,
        ))
        .unwrap();
        assert_eq!(options.environment["PATH"], "/bin");
        assert!(!options.environment.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!options.environment.contains_key("VANORA_SANDBOX_SHELL"));
        assert_eq!(options.environment["GIT_CONFIG_COUNT"], "0");
    }
}
