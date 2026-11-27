//! The portable `Sandbox` over the real Windows transport and control pipe,
//! against a broker that is a fake. Like the real broker, the fake keeps a
//! session busy, refusing another spawn, until the end of its workload was
//! read, so these tests show whether a cancelled, abandoned or timed-out
//! command is finished before its session runs the next one.
#![cfg(windows)]
#![allow(clippy::result_large_err)]

use agent_sandbox::platform::api::{Backend, Session};
use agent_sandbox::platform::capability::CapabilitySet;
use agent_sandbox::platform::control::{
    CONTROL_PROTOCOL_VERSION, ControlFrame, ControlMessage, ControlPeerIdentity, ControlReply,
    FEATURE_READ_ONLY,
};
use agent_sandbox::platform::error::{ErrorStage, SandboxError};
use agent_sandbox::platform::ipc::{IpcFrame, IpcMessage};
use agent_sandbox::platform::policy::normalize_windows_path;
use agent_sandbox::platform::policy_catalog::{
    PolicyDescriptor, RegisteredTool, WorkspaceDescriptor,
};
use agent_sandbox::platform::service_host::ServiceControlListener;
use agent_sandbox::platform::windows_backend::{ControlPipeServer, OwnedHandle};
use agent_sandbox::{Command, HostErrorStage, Sandbox, SandboxConfig, SessionId};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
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

/// What the fake broker was asked, and its sessions.
#[derive(Default)]
struct BrokerState {
    requests: Mutex<Vec<&'static str>>,
    /// Sessions whose workload's end is unread, and whether it was
    /// terminated.
    busy: Mutex<BTreeMap<SessionId, bool>>,
    /// Workloads run until they are terminated.
    hold: AtomicBool,
}

struct FakeBroker {
    listener: ServiceControlListener,
    state: Arc<BrokerState>,
}

impl FakeBroker {
    fn start(pipe: &str) -> Self {
        Self::with_features(pipe, Vec::new())
    }

    fn with_features(pipe: &str, features: Vec<String>) -> Self {
        let state = Arc::new(BrokerState::default());
        let broker = Arc::clone(&state);
        let server = ControlPipeServer::create(pipe, own_sid(), 1).unwrap();
        let mut listener = ServiceControlListener::prepare(
            server,
            move |_: &ControlPeerIdentity,
                  frame: ControlFrame|
                  -> Result<ControlReply, SandboxError> {
                let note = |request| broker.requests.lock().unwrap().push(request);
                Ok(match frame.message {
                    ControlMessage::Hello { .. } => {
                        note("hello");
                        ControlReply::HelloAccepted {
                            protocol_version: CONTROL_PROTOCOL_VERSION,
                            features: features.clone(),
                        }
                    }
                    ControlMessage::ListPolicies => {
                        ControlReply::Policies(vec![PolicyDescriptor {
                            id: "workspace".into(),
                            hash: "a".repeat(64),
                        }])
                    }
                    ControlMessage::CheckedWorkspace { cwd, .. } => {
                        note("open_workspace");
                        ControlReply::Workspace(WorkspaceDescriptor {
                            id: "workspace".into(),
                            hash: "a".repeat(64),
                            workspace: normalize_windows_path(&cwd)?,
                        })
                    }
                    ControlMessage::ListTools { .. } => ControlReply::Tools(Vec::new()),
                    ControlMessage::ResolveTool { command_name, .. } => {
                        ControlReply::Tool(RegisteredTool {
                            tool_id: command_name.clone(),
                            command_name,
                            absolute_executable: r"C:\Windows\System32\cmd.exe".into(),
                            version: None,
                            runtime_roots: Vec::new(),
                            policy_compatible: true,
                            prefix_args: Vec::new(),
                            runtime_profile_id: None,
                            launcher_kind: agent_sandbox::contract::LauncherKind::Direct,
                        })
                    }
                    ControlMessage::CreateSession { .. } => {
                        note("create_session");
                        ControlReply::Session(Session {
                            session_id: SessionId::new_v4(),
                            policy_hash: "a".repeat(64),
                            backend: Backend::WindowsElevated,
                            enforcement: agent_sandbox::platform::api::Enforcement::Partial,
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
                    ControlMessage::Spawn(request) => {
                        let mut busy = broker.busy.lock().unwrap();
                        if busy.contains_key(&request.session_id) {
                            note("refused_spawn");
                            return Err(SandboxError::new(
                                ErrorStage::Ipc,
                                "Spawn",
                                "a workload is already active",
                            ));
                        }
                        busy.insert(request.session_id, false);
                        note("spawn");
                        ControlReply::Accepted
                    }
                    ControlMessage::Terminate { session_id, .. } => {
                        note("terminate");
                        if let Some(terminated) = broker.busy.lock().unwrap().get_mut(&session_id) {
                            *terminated = true;
                        }
                        ControlReply::Accepted
                    }
                    ControlMessage::ReleaseSession { session_id } => {
                        note("release_session");
                        broker.busy.lock().unwrap().remove(&session_id);
                        ControlReply::Accepted
                    }
                    ControlMessage::ReadEvent { session_id, .. } => {
                        let mut busy = broker.busy.lock().unwrap();
                        match busy.get(&session_id).copied() {
                            Some(terminated)
                                if terminated || !broker.hold.load(Ordering::SeqCst) =>
                            {
                                busy.remove(&session_id);
                                // A terminated workload ends with code 1.
                                ControlReply::Event(IpcFrame::new(
                                    1,
                                    session_id,
                                    IpcMessage::Exit {
                                        code: Some(i32::from(terminated)),
                                    },
                                ))
                            }
                            _ => {
                                drop(busy);
                                // The real broker waits for the runner before
                                // it says that nothing happened.
                                std::thread::sleep(Duration::from_millis(20));
                                ControlReply::NoEvent
                            }
                        }
                    }
                    _ => ControlReply::Accepted,
                })
            },
        )
        .unwrap();
        listener.activate().unwrap();
        Self { listener, state }
    }

    fn hold(&self, hold: bool) {
        self.state.hold.store(hold, Ordering::SeqCst);
    }

    fn count(&self, request: &str) -> usize {
        self.state
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| **seen == request)
            .count()
    }

    fn stop(mut self) {
        self.listener.stop().unwrap();
    }
}

fn pipe_name() -> String {
    format!(
        r"\\.\pipe\agent-sandbox-facade-test-{}",
        SessionId::new_v4()
    )
}

fn open(pipe: &str) -> Sandbox {
    Sandbox::open(SandboxConfig::new(std::env::temp_dir()).broker_pipe(pipe)).unwrap()
}

#[test]
fn probing_only_handshakes_and_negotiates_read_only_support() {
    for support in [false, true] {
        let pipe = pipe_name();
        let mut features = vec!["future-feature".to_owned()];
        if support {
            features.push(FEATURE_READ_ONLY.to_owned());
        }
        let broker = FakeBroker::with_features(&pipe, features);
        let config = SandboxConfig::new(std::env::temp_dir())
            .broker_pipe(&pipe)
            .read_only(true);
        assert_eq!(
            Sandbox::probe(&config).unwrap().supports_read_only(),
            support
        );
        assert_eq!(*broker.state.requests.lock().unwrap(), ["hello"]);
        broker.stop();
    }
}

fn command() -> Command {
    Command::new(["cmd", "/c", "exit"])
}

#[test]
fn a_cancelled_command_is_finished_and_its_session_runs_the_next() {
    let pipe = pipe_name();
    let broker = FakeBroker::start(&pipe);
    let sandbox = open(&pipe);
    broker.hold(true);
    let mut first = sandbox.run(&command()).unwrap();
    first.cancel("test").unwrap();
    broker.hold(false);
    assert_eq!(sandbox.output(&command()).unwrap().code, Some(0));
    assert_eq!(broker.count("create_session"), 1);
    assert_eq!(broker.count("refused_spawn"), 0);
    assert_eq!(broker.count("spawn"), 2);
    assert_eq!(broker.count("release_session"), 0);
    broker.stop();
}

#[test]
fn a_dropped_command_is_terminated_and_frees_its_session() {
    let pipe = pipe_name();
    let broker = FakeBroker::start(&pipe);
    let sandbox = open(&pipe);
    broker.hold(true);
    drop(sandbox.run(&command()).unwrap());
    assert_eq!(broker.count("terminate"), 1);
    broker.hold(false);
    assert_eq!(sandbox.output(&command()).unwrap().code, Some(0));
    assert_eq!(broker.count("create_session"), 1);
    assert_eq!(broker.count("refused_spawn"), 0);
    broker.stop();
}

#[test]
fn a_timed_out_command_is_finished_and_its_session_runs_the_next() {
    let pipe = pipe_name();
    let broker = FakeBroker::start(&pipe);
    let sandbox = open(&pipe);
    broker.hold(true);
    let error = sandbox
        .output(&command().timeout(Duration::from_millis(1)))
        .unwrap_err();
    assert_eq!(error.stage, HostErrorStage::Timeout);
    broker.hold(false);
    assert_eq!(sandbox.output(&command()).unwrap().code, Some(0));
    assert_eq!(broker.count("create_session"), 1);
    assert_eq!(broker.count("refused_spawn"), 0);
    broker.stop();
}

#[test]
fn a_broker_restart_is_survived_with_a_new_connection() {
    let pipe = pipe_name();
    let first = FakeBroker::start(&pipe);
    let sandbox = open(&pipe);
    assert_eq!(sandbox.output(&command()).unwrap().code, Some(0));
    first.stop();
    let second = FakeBroker::start(&pipe);
    assert_eq!(sandbox.output(&command()).unwrap().code, Some(0));
    assert_eq!(second.count("open_workspace"), 1);
    assert_eq!(second.count("create_session"), 1);
    assert_eq!(second.count("spawn"), 1);
    second.stop();
}
