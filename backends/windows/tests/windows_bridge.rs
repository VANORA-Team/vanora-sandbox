//! The real `sandbox-bridge.exe` over a real control pipe, against a broker
//! that is a fake: it records what it is asked and can be made slow.
//!
//! Covered here: `read_only` from a bridge request to the broker's
//! `CreateSession` (what makes a session read-only once the broker has the
//! constraint is covered by `windows_workspace_grant.rs`), a cancel that
//! arrives while the broker is still creating the session, and the
//! `preparing` and `started` lines that tell a host when the command runs.
#![cfg(windows)]
#![allow(clippy::result_large_err)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use uuid::Uuid;
use windows_agent_sandbox::api::{Backend, Enforcement, Session};
use windows_agent_sandbox::capability::CapabilitySet;
use windows_agent_sandbox::control::{
    CONTROL_PROTOCOL_VERSION, ControlFrame, ControlMessage, ControlPeerIdentity, ControlReply,
    FEATURE_READ_ONLY,
};
use windows_agent_sandbox::error::SandboxError;
use windows_agent_sandbox::ipc::{IpcFrame, IpcMessage};
use windows_agent_sandbox::policy::normalize_windows_path;
use windows_agent_sandbox::policy_catalog::{
    PolicyDescriptor, RegisteredTool, SessionConstraints, WorkspaceDescriptor,
};
use windows_agent_sandbox::service_host::ServiceControlListener;
use windows_agent_sandbox::windows_backend::{ControlPipeServer, OwnedHandle};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

fn own_sid() -> String {
    let mut raw = std::ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) },
        0
    );
    let token = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(test)").unwrap() };
    let mut size = 0;
    unsafe {
        GetTokenInformation(token.raw(), TokenUser, std::ptr::null_mut(), 0, &mut size);
    }
    let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.raw(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size,
                &mut size,
            )
        },
        0
    );
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut text = std::ptr::null_mut();
    assert_ne!(
        unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) },
        0
    );
    let sid = unsafe {
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
    };
    unsafe {
        LocalFree(text.cast());
    }
    sid
}

/// What the fake broker was asked, and what the test told it to hold back.
#[derive(Default)]
struct BrokerState {
    /// The constraints of the sessions it was asked for.
    created: Mutex<Vec<SessionConstraints>>,
    /// The session and command requests, in the order they arrived.
    requests: Mutex<Vec<&'static str>>,
    gates: Mutex<Gates>,
    opened: Condvar,
}

#[derive(Default)]
struct Gates {
    /// `CreateSession` does not answer: the broker is busy, as it is while it
    /// writes a workspace's first grant.
    sessions_held: bool,
    /// Commands do not end by themselves.
    commands_held: bool,
    terminated: bool,
}

impl BrokerState {
    fn note(&self, request: &'static str) {
        self.requests.lock().unwrap().push(request);
    }
}

/// A broker that accepts every request, records the sessions and commands it
/// was asked for, and ends every command at once with exit code 0, unless the
/// test holds sessions or commands back.
struct FakeBroker {
    name: String,
    listener: ServiceControlListener,
    state: Arc<BrokerState>,
}

impl FakeBroker {
    /// `features` is what the broker lists in its `Hello` reply; a broker
    /// from before read-only sessions lists none.
    fn start(features: &[&str]) -> Self {
        let name = format!(r"\\.\pipe\sandbox-bridge-test-{}", Uuid::new_v4());
        let features = features
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        let state = Arc::new(BrokerState::default());
        let recorded = Arc::clone(&state);
        let server = ControlPipeServer::create(&name, own_sid(), 1).unwrap();
        let mut listener = ServiceControlListener::prepare(
            server,
            move |_: &ControlPeerIdentity,
                  frame: ControlFrame|
                  -> Result<ControlReply, SandboxError> {
                Ok(match frame.message {
                    ControlMessage::Hello { .. } => ControlReply::HelloAccepted {
                        protocol_version: CONTROL_PROTOCOL_VERSION,
                        features: features.clone(),
                    },
                    ControlMessage::ListPolicies => {
                        ControlReply::Policies(vec![PolicyDescriptor {
                            id: "workspace".into(),
                            hash: "a".repeat(64),
                        }])
                    }
                    // The pipe turns `OpenWorkspace` into `CheckedWorkspace`.
                    // Every folder is its own workspace under the one policy,
                    // named normalized as the real broker names it.
                    ControlMessage::CheckedWorkspace { cwd, .. } => {
                        ControlReply::Workspace(WorkspaceDescriptor {
                            id: "workspace".into(),
                            hash: "a".repeat(64),
                            workspace: normalize_windows_path(&cwd)?,
                        })
                    }
                    ControlMessage::ListTools { .. } => ControlReply::Tools(vec![]),
                    ControlMessage::ResolveTool { command_name, .. } => {
                        ControlReply::Tool(RegisteredTool {
                            tool_id: command_name.clone(),
                            command_name,
                            absolute_executable: r"C:\Windows\System32\cmd.exe".into(),
                            version: None,
                            runtime_roots: vec![],
                            policy_compatible: true,
                            prefix_args: vec![],
                            runtime_profile_id: None,
                            launcher_kind: agent_sandbox_core::LauncherKind::Direct,
                        })
                    }
                    ControlMessage::CreateSession { constraints, .. } => {
                        recorded.created.lock().unwrap().push(constraints);
                        recorded.note("create_session");
                        let gates = recorded.gates.lock().unwrap();
                        drop(
                            recorded
                                .opened
                                .wait_while(gates, |gates| gates.sessions_held)
                                .unwrap(),
                        );
                        ControlReply::Session(Session {
                            session_id: Uuid::new_v4(),
                            policy_hash: "a".repeat(64),
                            backend: Backend::WindowsElevated,
                            enforcement: Enforcement::Partial,
                            limitations: Vec::new(),
                            capabilities: CapabilitySet {
                                workspace_key: "workspace".into(),
                                session_key: "session".into(),
                                temp_key: "temp".into(),
                                network_key: "network".into(),
                            },
                            temp_path: None,
                        })
                    }
                    ControlMessage::Spawn(_) => {
                        recorded.note("spawn");
                        recorded.gates.lock().unwrap().terminated = false;
                        ControlReply::Accepted
                    }
                    ControlMessage::Terminate { .. } => {
                        recorded.note("terminate");
                        recorded.gates.lock().unwrap().terminated = true;
                        ControlReply::Accepted
                    }
                    ControlMessage::ReleaseSession { .. } => {
                        recorded.note("release_session");
                        ControlReply::Accepted
                    }
                    ControlMessage::ReadEvent { session_id, .. } => {
                        let (held, terminated) = {
                            let gates = recorded.gates.lock().unwrap();
                            (gates.commands_held, gates.terminated)
                        };
                        if held && !terminated {
                            // The real broker waits for the runner before
                            // it says that nothing happened.
                            std::thread::sleep(Duration::from_millis(20));
                            ControlReply::NoEvent
                        } else {
                            // A terminated command ends with code 1.
                            let code = Some(i32::from(terminated));
                            ControlReply::Event(IpcFrame::new(
                                1,
                                session_id,
                                IpcMessage::Exit { code },
                            ))
                        }
                    }
                    _ => ControlReply::Accepted,
                })
            },
        )
        .unwrap();
        listener.activate().unwrap();
        Self {
            name,
            listener,
            state,
        }
    }

    fn created(&self) -> Vec<SessionConstraints> {
        self.state.created.lock().unwrap().clone()
    }

    fn requests(&self) -> Vec<&'static str> {
        self.state.requests.lock().unwrap().clone()
    }

    fn hold(&self, change: impl FnOnce(&mut Gates)) {
        change(&mut self.state.gates.lock().unwrap());
        self.state.opened.notify_all();
    }

    /// Waits until the broker has received `request`.
    fn wait_for(&self, request: &'static str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !self.requests().contains(&request) {
            assert!(Instant::now() < deadline, "the broker never got {request}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn stop(mut self) {
        self.listener.stop().unwrap();
    }
}

/// Runs the bridge with `requests` as its input, one per line, and returns
/// the events it wrote.
fn bridge(requests: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sandbox-bridge"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    {
        // Closing stdin after the last request ends the bridge once it has
        // served them all.
        let mut stdin = child.stdin.take().unwrap();
        for request in requests {
            writeln!(stdin, "{request}").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// A bridge the test talks to line by line, as a host that keeps one does.
struct Bridge {
    child: Child,
    stdin: Option<ChildStdin>,
    events: mpsc::Receiver<serde_json::Value>,
}

impl Bridge {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sandbox-bridge"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, events) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(serde_json::from_str(&line).unwrap()).is_err() {
                    break;
                }
            }
        });
        Self {
            stdin: child.stdin.take(),
            child,
            events,
        }
    }

    fn send(&mut self, line: &serde_json::Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{line}").unwrap();
    }

    /// The events of the current request, up to and including `done`.
    fn until_done(&self) -> Vec<serde_json::Value> {
        let mut events = Vec::new();
        loop {
            let event = self
                .events
                .recv_timeout(Duration::from_secs(20))
                .unwrap_or_else(|_| panic!("the bridge did not finish the request: {events:?}"));
            let done = event["type"] == "done";
            events.push(event);
            if done {
                return events;
            }
        }
    }

    /// Ends the input, on which the bridge releases its session and exits.
    fn finish(mut self) {
        drop(self.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

fn request(broker: &FakeBroker, read_only: Option<bool>) -> serde_json::Value {
    let mut request = serde_json::json!({
        "command": "echo hi",
        "cwd": r"C:\Repo",
        "shell": "cmd",
        "profile": "workspace",
        "pipe_name": broker.name,
        "network_access": false,
        "env": {},
        "git_safe_directories": [],
    });
    if let Some(read_only) = read_only {
        request["read_only"] = read_only.into();
    }
    request
}

fn kinds(events: &[serde_json::Value]) -> Vec<&str> {
    events
        .iter()
        .map(|event| event["type"].as_str().unwrap())
        .collect()
}

/// The lines of a request whose command ran and exited.
const RAN: [&str; 4] = ["preparing", "started", "exit", "done"];

/// The exit code a request's lines report.
fn exit_code(events: &[serde_json::Value]) -> &serde_json::Value {
    &events
        .iter()
        .find(|event| event["type"] == "exit")
        .unwrap_or_else(|| panic!("no exit: {events:?}"))["code"]
}

fn probe(pipe: &str) -> (Option<i32>, serde_json::Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_sandbox-bridge"))
        .args(["--probe", "--pipe", pipe])
        .output()
        .unwrap();
    let line = String::from_utf8(output.stdout).unwrap();
    (
        output.status.code(),
        serde_json::from_str(line.trim()).unwrap(),
    )
}

#[test]
fn a_read_only_request_creates_a_read_only_session() {
    let broker = FakeBroker::start(&[FEATURE_READ_ONLY]);
    let events = bridge(&[request(&broker, Some(true))]);
    assert_eq!(kinds(&events), RAN, "{events:?}");
    let created = broker.created();
    assert_eq!(created.len(), 1);
    assert!(created[0].read_only);
    broker.stop();
}

#[test]
fn a_request_without_the_field_creates_a_writable_session() {
    let broker = FakeBroker::start(&[FEATURE_READ_ONLY]);
    let events = bridge(&[request(&broker, None), request(&broker, Some(false))]);
    assert_eq!(kinds(&events), [RAN, RAN].concat(), "{events:?}");
    // The same mode: the second command reuses the first one's session.
    let created = broker.created();
    assert_eq!(created.len(), 1);
    assert!(!created[0].read_only);
    broker.stop();
}

#[test]
fn a_change_of_mode_never_reuses_a_session() {
    let broker = FakeBroker::start(&[FEATURE_READ_ONLY]);
    let events = bridge(&[
        request(&broker, Some(false)),
        request(&broker, Some(true)),
        request(&broker, Some(true)),
        request(&broker, Some(false)),
    ]);
    assert_eq!(kinds(&events), [RAN, RAN, RAN, RAN].concat(), "{events:?}");
    let modes = broker
        .created()
        .iter()
        .map(|constraints| constraints.read_only)
        .collect::<Vec<_>>();
    assert_eq!(modes, [false, true, false]);
    broker.stop();
}

#[test]
fn a_broker_without_the_feature_runs_nothing_read_only() {
    // The broker of an installation that was not upgraded.
    let broker = FakeBroker::start(&[]);
    let events = bridge(&[request(&broker, Some(true))]);
    // Nothing ran, so there is no `started`.
    assert_eq!(kinds(&events), ["preparing", "error", "done"], "{events:?}");
    assert!(
        events[1]["data"]
            .as_str()
            .is_some_and(|message| message.contains("read-only")),
        "{events:?}"
    );
    // No session was asked for: not a read-only one the broker would have
    // misread, and not a writable one instead.
    assert!(broker.created().is_empty());

    // The same broker still runs writable commands for this bridge.
    let events = bridge(&[request(&broker, None)]);
    assert_eq!(kinds(&events), RAN, "{events:?}");
    assert_eq!(broker.created().len(), 1);
    broker.stop();
}

#[test]
fn the_probe_lists_read_only_only_when_the_broker_does() {
    let current = FakeBroker::start(&[FEATURE_READ_ONLY, "some-later-feature"]);
    let (code, result) = probe(&current.name);
    assert_eq!(code, Some(0));
    assert_eq!(
        result,
        serde_json::json!({ "ok": true, "backend": "windows", "features": ["read-only"] })
    );
    assert!(current.created().is_empty(), "a probe creates no session");
    current.stop();

    let older = FakeBroker::start(&[]);
    let (code, result) = probe(&older.name);
    assert_eq!(code, Some(0));
    assert_eq!(
        result,
        serde_json::json!({ "ok": true, "backend": "windows", "features": [] })
    );
    older.stop();

    let (code, result) = probe(r"\\.\pipe\sandbox-bridge-read-only-test-absent");
    assert_eq!(code, Some(1));
    assert_eq!(result["ok"], false);
    assert_eq!(result["stage"], "broker");
}

/// Regression: a cancel that arrived while the broker was still creating the
/// session (the first session of a workspace writes its grant, which can take
/// many seconds) was looked at only after the command had been started. The
/// bridge sent `Spawn` and then `Terminate`, so a cancelled command ran for a
/// moment.
#[test]
fn a_command_cancelled_while_its_session_is_created_never_starts() {
    let broker = FakeBroker::start(&[]);
    broker.hold(|gates| gates.sessions_held = true);
    let mut bridge = Bridge::start();
    bridge.send(&request(&broker, None));
    broker.wait_for("create_session");
    bridge.send(&serde_json::json!({ "type": "cancel" }));
    // Nothing reports that the bridge has read the line, so give it time
    // before the session is ready.
    std::thread::sleep(Duration::from_millis(300));
    broker.hold(|gates| gates.sessions_held = false);

    // It reports what a command cancelled while running reports, without
    // `started`.
    let events = bridge.until_done();
    assert_eq!(kinds(&events), ["preparing", "exit", "done"], "{events:?}");
    assert_eq!(exit_code(&events), 1);
    // The broker was never asked to start the command, so there was nothing
    // to terminate either.
    assert_eq!(broker.requests(), ["create_session"]);

    // The session it waited for is not wasted: the next command runs in it.
    bridge.send(&request(&broker, None));
    let events = bridge.until_done();
    assert_eq!(kinds(&events), RAN, "{events:?}");
    assert_eq!(exit_code(&events), 0);
    assert_eq!(broker.requests(), ["create_session", "spawn"]);

    bridge.finish();
    assert_eq!(
        broker.requests(),
        ["create_session", "spawn", "release_session"]
    );
    broker.stop();
}

/// Control for the test above: a command that is already running when the
/// cancel arrives is terminated, as before.
#[test]
fn a_running_command_that_is_cancelled_is_terminated() {
    let broker = FakeBroker::start(&[]);
    broker.hold(|gates| gates.commands_held = true);
    let mut bridge = Bridge::start();
    bridge.send(&request(&broker, None));
    broker.wait_for("spawn");
    bridge.send(&serde_json::json!({ "type": "cancel" }));

    let events = bridge.until_done();
    assert_eq!(kinds(&events), RAN, "{events:?}");
    assert_eq!(exit_code(&events), 1);
    assert_eq!(broker.requests(), ["create_session", "spawn", "terminate"]);
    bridge.finish();
    broker.stop();
}

/// A session that takes long to create is waited for when nobody cancels.
/// The host hears `preparing` at once and `started` only once the command
/// runs, so it can tell the wait from the command and time only the command.
#[test]
fn a_command_waits_for_a_slow_session_and_then_runs() {
    let broker = FakeBroker::start(&[]);
    broker.hold(|gates| gates.sessions_held = true);
    let mut bridge = Bridge::start();
    bridge.send(&request(&broker, None));
    let first = bridge
        .events
        .recv_timeout(Duration::from_secs(20))
        .expect("the bridge answers the request at once");
    assert_eq!(first["type"], "preparing");
    broker.wait_for("create_session");
    std::thread::sleep(Duration::from_millis(300));
    // Nothing else is reported while it waits, and nothing has been started.
    assert!(bridge.events.try_recv().is_err());
    assert_eq!(broker.requests(), ["create_session"]);
    broker.hold(|gates| gates.sessions_held = false);

    let events = bridge.until_done();
    assert_eq!(kinds(&events), ["started", "exit", "done"], "{events:?}");
    assert_eq!(exit_code(&events), 0);
    assert_eq!(broker.requests(), ["create_session", "spawn"]);

    // A command in the session that exists reports the same lines.
    bridge.send(&request(&broker, None));
    let events = bridge.until_done();
    assert_eq!(kinds(&events), RAN, "{events:?}");
    assert_eq!(broker.requests(), ["create_session", "spawn", "spawn"]);
    bridge.finish();
    broker.stop();
}
