//! Concurrency, long-lived connections and session ownership of the broker
//! control listener, over real named pipes. The listener runs as the current
//! user; no SCM service is installed.
#![cfg(windows)]
#![allow(clippy::result_large_err)]

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;
use windows_agent_sandbox::api::{Backend, Enforcement, Session, SessionId};
use windows_agent_sandbox::capability::CapabilitySet;
use windows_agent_sandbox::control::{
    ControlFrame, ControlMessage, ControlPeerIdentity, ControlReply, ControlReplyFrame,
};
use windows_agent_sandbox::error::SandboxError;
use windows_agent_sandbox::policy_catalog::{PolicyReference, SessionConstraints};
use windows_agent_sandbox::service_host::{ControlDispatch, ServiceControlListener};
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

fn pipe_name() -> String {
    format!(r"\\.\pipe\sandbox-concurrency-test-{}", Uuid::new_v4())
}

/// A control client speaking raw frames, with its own sequence counter.
struct Client {
    pipe: File,
    sequence: u64,
}

impl Client {
    fn connect(name: &str) -> Self {
        let deadline = Instant::now() + Duration::from_secs(5);
        let pipe = loop {
            match OpenOptions::new().read(true).write(true).open(name) {
                Ok(pipe) => break pipe,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("cannot connect to {name}: {error}"),
            }
        };
        let mut client = Self { pipe, sequence: 0 };
        let reply = client.request(ControlMessage::Hello {
            client_nonce: Uuid::new_v4(),
        });
        assert!(
            !matches!(reply, ControlReply::Error(_)),
            "hello rejected: {reply:?}"
        );
        client
    }

    fn request(&mut self, message: ControlMessage) -> ControlReply {
        self.sequence += 1;
        let frame = ControlFrame::new(self.sequence, Uuid::new_v4(), message);
        self.pipe.write_all(&frame.encode().unwrap()).unwrap();
        let mut prefix = [0; 4];
        self.pipe.read_exact(&mut prefix).unwrap();
        let size = u32::from_le_bytes(prefix) as usize;
        let mut bytes = vec![0; 4 + size];
        bytes[..4].copy_from_slice(&prefix);
        self.pipe.read_exact(&mut bytes[4..]).unwrap();
        ControlReplyFrame::decode(&bytes).unwrap().reply
    }
}

fn listener(
    dispatch: impl Fn(&ControlPeerIdentity, ControlFrame) -> Result<ControlReply, SandboxError>
    + Send
    + Sync
    + 'static,
) -> (String, ServiceControlListener) {
    let name = pipe_name();
    let server = ControlPipeServer::create(&name, own_sid(), 1).unwrap();
    let mut listener = ServiceControlListener::prepare(server, dispatch).unwrap();
    listener.activate().unwrap();
    (name, listener)
}

/// Every client's request must be inside dispatch at the same time: each
/// dispatch waits until all of them have entered. A listener that serves one
/// connection at a time never gets past the first.
#[test]
fn clients_are_served_concurrently() {
    const CLIENTS: usize = 8;
    let entered = Arc::new((Mutex::new(0usize), Condvar::new()));
    let gate = Arc::clone(&entered);
    let (name, mut listener) = listener(move |_, frame| {
        if matches!(frame.message, ControlMessage::Hello { .. }) {
            return Ok(ControlReply::Accepted);
        }
        let (count, all_entered) = &*gate;
        let mut count = count.lock().unwrap();
        *count += 1;
        all_entered.notify_all();
        let (count, timeout) = all_entered
            .wait_timeout_while(count, Duration::from_secs(5), |count| *count < CLIENTS)
            .unwrap();
        assert!(!timeout.timed_out(), "only {} of {CLIENTS} entered", *count);
        Ok(ControlReply::Accepted)
    });
    let clients = (0..CLIENTS)
        .map(|_| {
            let name = name.clone();
            std::thread::spawn(move || {
                let mut client = Client::connect(&name);
                client.request(ControlMessage::ListPolicies)
            })
        })
        .collect::<Vec<_>>();
    for client in clients {
        assert_eq!(client.join().unwrap(), ControlReply::Accepted);
    }
    listener.stop().unwrap();
}

/// A request that takes long (a long-poll, a slow session start) holds only
/// its own connection.
#[test]
fn a_slow_request_does_not_delay_another_client() {
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Mutex::new(released);
    let (name, mut listener) = listener(move |_, frame| {
        if matches!(frame.message, ControlMessage::ListPolicies) {
            released
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
        }
        Ok(ControlReply::Accepted)
    });
    let slow_name = name.clone();
    let slow = std::thread::spawn(move || {
        let mut client = Client::connect(&slow_name);
        client.request(ControlMessage::ListPolicies)
    });
    std::thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    let mut fast = Client::connect(&name);
    assert_eq!(
        fast.request(ControlMessage::GetRuntimeStatus {
            runtime_profile_id: "x".into()
        }),
        ControlReply::Accepted
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    release.send(()).unwrap();
    assert_eq!(slow.join().unwrap(), ControlReply::Accepted);
    listener.stop().unwrap();
}

/// A command that runs for a long time keeps polling on one connection. The
/// listener must not cut it off after a fixed number of requests (it used to
/// close the connection after 4096 request ids).
#[test]
fn a_long_lived_connection_is_not_cut_off_after_many_requests() {
    let (name, mut listener) = listener(|_, _| Ok(ControlReply::NoEvent));
    let mut client = Client::connect(&name);
    let session_id = Uuid::new_v4();
    for _ in 0..6_000 {
        assert_eq!(
            client.request(ControlMessage::ReadEvent {
                session_id,
                hex_output: false,
            }),
            ControlReply::NoEvent
        );
    }
    listener.stop().unwrap();
}

/// Creates sessions on request and records which sessions the listener
/// reports as abandoned.
struct SessionRecorder {
    abandoned: Arc<Mutex<Vec<SessionId>>>,
}

impl ControlDispatch for SessionRecorder {
    fn dispatch(
        &self,
        _peer: &ControlPeerIdentity,
        frame: ControlFrame,
    ) -> Result<ControlReply, SandboxError> {
        Ok(match frame.message {
            ControlMessage::CreateSession { .. } => ControlReply::Session(Session {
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
            }),
            _ => ControlReply::Accepted,
        })
    }

    fn release_abandoned(&self, _peer: &ControlPeerIdentity, session_id: SessionId) {
        self.abandoned.lock().unwrap().push(session_id);
    }
}

fn create_session(client: &mut Client) -> SessionId {
    match client.request(ControlMessage::CreateSession {
        agent_id: "test".into(),
        policy_ref: PolicyReference {
            id: "workspace".into(),
            hash: "a".repeat(64),
        },
        constraints: SessionConstraints::default(),
    }) {
        ControlReply::Session(session) => session.session_id,
        other => panic!("expected a session, got {other:?}"),
    }
}

/// A client that dies or disconnects without releasing its sessions must not
/// leave them (and their runners) behind; sessions it did release are not
/// released twice.
#[test]
fn sessions_of_a_disconnected_client_are_released() {
    let abandoned = Arc::new(Mutex::new(Vec::new()));
    let name = pipe_name();
    let server = ControlPipeServer::create(&name, own_sid(), 1).unwrap();
    let mut listener = ServiceControlListener::prepare_dispatch(
        server,
        SessionRecorder {
            abandoned: Arc::clone(&abandoned),
        },
    )
    .unwrap();
    listener.activate().unwrap();

    let mut client = Client::connect(&name);
    let kept = create_session(&mut client);
    let released = create_session(&mut client);
    assert_eq!(
        client.request(ControlMessage::ReleaseSession {
            session_id: released
        }),
        ControlReply::Accepted
    );
    drop(client);

    let deadline = Instant::now() + Duration::from_secs(5);
    while abandoned.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(*abandoned.lock().unwrap(), vec![kept]);
    listener.stop().unwrap();
}

/// Stopping the listener counts as the end of every connection: their
/// sessions are released before `stop` returns.
#[test]
fn stopping_the_listener_releases_sessions_of_live_connections() {
    let abandoned = Arc::new(Mutex::new(Vec::new()));
    let name = pipe_name();
    let server = ControlPipeServer::create(&name, own_sid(), 1).unwrap();
    let mut listener = ServiceControlListener::prepare_dispatch(
        server,
        SessionRecorder {
            abandoned: Arc::clone(&abandoned),
        },
    )
    .unwrap();
    listener.activate().unwrap();
    let mut client = Client::connect(&name);
    let session = create_session(&mut client);
    listener.stop().unwrap();
    assert_eq!(*abandoned.lock().unwrap(), vec![session]);
    drop(client);
}

/// The broker keeps owning its pipe name while clients come and go, so no
/// other process can create the first instance of that name and receive
/// clients meant for the broker.
#[test]
fn the_pipe_name_stays_owned_between_connections() {
    let (name, mut listener) = listener(|_, _| Ok(ControlReply::Accepted));
    for _ in 0..3 {
        let mut client = Client::connect(&name);
        assert_eq!(
            client.request(ControlMessage::ListPolicies),
            ControlReply::Accepted
        );
    }
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        ControlPipeServer::create(&name, own_sid(), 1).is_err(),
        "another server claimed the name while the listener was running"
    );
    listener.stop().unwrap();
    drop(ControlPipeServer::create(&name, own_sid(), 1).unwrap());
}
