//! Real Windows accept/read/write cancellation and service listener ownership.
//! These tests use the current user's SID; they do not install an SCM service.
#![cfg(windows)]
// Match the library API: SandboxError deliberately carries structured metadata.
#![allow(clippy::result_large_err)]
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use uuid::Uuid;
use windows_agent_sandbox::control::{
    ControlFrame, ControlMessage, ControlPeerIdentity, ControlReply, ControlReplyFrame,
};
use windows_agent_sandbox::ipc::{IpcFrame, IpcMessage};
use windows_agent_sandbox::service_host::ServiceControlListener;
use windows_agent_sandbox::windows_backend::{
    ControlPipeServer, NamedPipeServer, NamedPipeSpec, OwnedHandle,
};
use windows_sys::Win32::Foundation::{ERROR_OPERATION_ABORTED, LocalFree};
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
    let result = unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    };
    unsafe {
        LocalFree(text.cast());
    }
    result
}
fn raw_pipe() -> NamedPipeServer {
    NamedPipeServer::create(&NamedPipeSpec {
        allowed_sids: vec![own_sid()],
    })
    .unwrap()
}
fn connect(name: &str) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(name)
        .unwrap()
}
fn hello(client: &mut File) {
    client
        .write_all(
            &ControlFrame::new(
                1,
                Uuid::new_v4(),
                ControlMessage::Hello {
                    client_nonce: Uuid::new_v4(),
                },
            )
            .encode()
            .unwrap(),
        )
        .unwrap();
}
fn reply(client: &mut File) -> ControlReplyFrame {
    let mut prefix = [0; 4];
    client.read_exact(&mut prefix).unwrap();
    let size = u32::from_le_bytes(prefix) as usize;
    assert!(size <= 1024 * 1024);
    let mut bytes = vec![0; 4 + size];
    bytes[..4].copy_from_slice(&prefix);
    client.read_exact(&mut bytes[4..]).unwrap();
    ControlReplyFrame::decode(&bytes).unwrap()
}
fn listener() -> (String, ServiceControlListener, Arc<AtomicUsize>) {
    let name = format!(r"\\.\pipe\sandbox-listener-test-{}", Uuid::new_v4());
    let server = ControlPipeServer::create(&name, own_sid(), 1).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let dispatched = Arc::clone(&calls);
    let listener = ServiceControlListener::prepare(server, move |_, _| {
        dispatched.fetch_add(1, Ordering::SeqCst);
        Ok(ControlReply::HelloAccepted {
            protocol_version: 2,
            features: vec![],
        })
    })
    .unwrap();
    (name, listener, calls)
}
fn stop_bounded(mut listener: ServiceControlListener) {
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let result = listener.stop().and_then(|_| listener.stop());
        done.send(result).unwrap();
    });
    finished
        .recv_timeout(Duration::from_secs(2))
        .expect("listener shutdown blocked")
        .unwrap();
}
#[test]
fn listener_has_no_dispatch_before_activation_and_releases_connected_pipe() {
    let (name, mut listener, calls) = listener();
    let mut client = connect(&name);
    hello(&mut client);
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    listener.activate().unwrap();
    assert!(matches!(
        reply(&mut client).reply,
        ControlReply::HelloAccepted { .. }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // The next ReadFile is idle; stop must cancel it rather than wait 30 sec.
    stop_bounded(listener);
    drop(client);
    let replacement = ControlPipeServer::create(&name, own_sid(), 1).unwrap();
    drop(replacement);
}
#[test]
fn listener_can_stop_while_paused_or_accepting_and_reuse_its_name() {
    for activated in [false, true] {
        for _ in 0..8 {
            let (name, mut listener, calls) = listener();
            if activated {
                listener.activate().unwrap();
            }
            stop_bounded(listener);
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            drop(ControlPipeServer::create(&name, own_sid(), 1).unwrap());
        }
    }
}

#[test]
fn pipe_disconnect_is_recovered_by_the_same_listener() {
    let (name, mut listener, calls) = listener();
    listener.activate().unwrap();
    let mut first = connect(&name);
    hello(&mut first);
    assert!(matches!(
        reply(&mut first).reply,
        ControlReply::HelloAccepted { .. }
    ));
    drop(first);

    // The worker must disconnect the old instance and return to accept before
    // the next client is allowed through the same named-pipe handle.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut second = loop {
        match OpenOptions::new().read(true).write(true).open(&name) {
            Ok(client) => break client,
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("listener did not recover pipe: {error}"),
        }
    };
    hello(&mut second);
    assert!(matches!(
        reply(&mut second).reply,
        ControlReply::HelloAccepted { .. }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    stop_bounded(listener);
}
#[test]
fn server_cancellation_covers_pending_accept_and_future_io() {
    for immediate in [false, true] {
        let server = Arc::new(raw_pipe());
        let worker_server = Arc::clone(&server);
        let (done, finished) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = done.send(worker_server.accept(None));
        });
        if !immediate {
            std::thread::sleep(Duration::from_millis(20));
        }
        server.cancel_io();
        assert_eq!(
            finished
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap_err()
                .win32_error,
            Some(ERROR_OPERATION_ABORTED)
        );
        worker.join().unwrap();
        assert_eq!(
            server.read_frame().unwrap_err().win32_error,
            Some(ERROR_OPERATION_ABORTED)
        );
        assert_eq!(
            server.try_read_frame().unwrap_err().win32_error,
            Some(ERROR_OPERATION_ABORTED)
        );
        assert!(server.accept(None).is_err());
    }
}
#[test]
fn server_cancellation_drains_pending_read() {
    let server = Arc::new(raw_pipe());
    let _client = connect(server.name());
    server.accept(None).unwrap();
    let worker_server = Arc::clone(&server);
    let (done, finished) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let _ = done.send(worker_server.read_frame());
    });
    assert!(matches!(
        finished.recv_timeout(Duration::from_millis(30)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    server.cancel_io();
    assert_eq!(
        finished
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap_err()
            .win32_error,
        Some(ERROR_OPERATION_ABORTED)
    );
    worker.join().unwrap();
}
#[test]
fn server_cancellation_drains_backpressured_write() {
    let server = Arc::new(raw_pipe());
    let _client = connect(server.name());
    server.accept(None).unwrap();
    let worker_server = Arc::clone(&server);
    let (done, finished) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let frame = IpcFrame::new(1, Uuid::new_v4(), IpcMessage::Stdout(vec![b'x'; 200_000]));
        let result = (0..32).try_for_each(|_| worker_server.write_frame(&frame));
        let _ = done.send(result);
    });
    assert!(matches!(
        finished.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    let before = Instant::now();
    server.cancel_io();
    assert_eq!(
        finished
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap_err()
            .win32_error,
        Some(ERROR_OPERATION_ABORTED)
    );
    assert!(before.elapsed() < Duration::from_secs(2));
    worker.join().unwrap();
}

#[test]
fn listener_shutdown_waits_for_inflight_dispatch_before_releasing_handle() {
    let name = format!(r"\\.\pipe\sandbox-inflight-test-{}", Uuid::new_v4());
    let server = ControlPipeServer::create(&name, own_sid(), 1).unwrap();
    let (entered, in_dispatch) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    // Dispatch runs on connection threads, so its state must be shareable.
    let released = std::sync::Mutex::new(released);
    let mut listener = ServiceControlListener::prepare(server, move |_, _| {
        entered.send(()).unwrap();
        released.lock().unwrap().recv().unwrap();
        Ok(ControlReply::Accepted)
    })
    .unwrap();
    listener.activate().unwrap();
    let mut client = connect(&name);
    hello(&mut client);
    in_dispatch.recv_timeout(Duration::from_secs(2)).unwrap();
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(listener.stop());
    });
    assert!(matches!(
        finished.recv_timeout(Duration::from_millis(30)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    release.send(()).unwrap();
    finished
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap();
    drop(client);
    drop(ControlPipeServer::create(&name, own_sid(), 1).unwrap());
}

#[test]
fn listener_dispatch_receives_effective_authenticated_peer_identity() {
    let name = format!(r"\\.\pipe\sandbox-effective-peer-{}", Uuid::new_v4());
    let sid = own_sid();
    let server = ControlPipeServer::create(&name, sid.clone(), 1).unwrap();
    let captured = Arc::new(std::sync::Mutex::new(None::<ControlPeerIdentity>));
    let captured_dispatch = Arc::clone(&captured);
    let mut listener = ServiceControlListener::prepare(server, move |peer, _| {
        *captured_dispatch.lock().unwrap() = Some(peer.clone());
        Ok(ControlReply::Accepted)
    })
    .unwrap();
    listener.activate().unwrap();
    let mut client = connect(&name);
    hello(&mut client);
    assert_eq!(reply(&mut client).reply, ControlReply::Accepted);
    let peer = captured
        .lock()
        .unwrap()
        .clone()
        .expect("authenticated peer");
    assert_eq!(peer.user_sid, sid);
    assert_ne!(peer.pid, 0);
    assert!(peer.integrity_level > 0);
    stop_bounded(listener);
    drop(client);
}

#[test]
fn rejected_client_does_not_dispatch_or_prevent_listener_shutdown() {
    let name = format!(r"\\.\pipe\sandbox-rejected-test-{}", Uuid::new_v4());
    let server = ControlPipeServer::create(&name, own_sid(), u32::MAX).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let dispatched = Arc::clone(&calls);
    let mut listener = ServiceControlListener::prepare(server, move |_, _| {
        dispatched.fetch_add(1, Ordering::SeqCst);
        Ok(ControlReply::Accepted)
    })
    .unwrap();
    listener.activate().unwrap();
    let client = connect(&name);
    std::thread::sleep(Duration::from_millis(30));
    stop_bounded(listener);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop(client);
    drop(ControlPipeServer::create(&name, own_sid(), 1).unwrap());
}
