//! The portable `Sandbox` against the installed Windows broker service.
//!
//! Ignored by default: they need the service, and they open
//! `target\real-broker-test` as a workspace. Run them with
//!
//! ```text
//! cargo test -p agent-sandbox --test windows_real_broker -- --ignored --test-threads=1
//! ```
//!
//! `AGENT_SANDBOX_PIPE` names another broker pipe. The restart test also
//! needs `AGENT_SANDBOX_RESTART_BROKER=1`: it restarts the service, which
//! asks for administrator rights and ends every session of the broker.
#![cfg(windows)]

use agent_sandbox::{
    BackendKind, Command, HostError, HostErrorStage, NetworkMode, Sandbox, SandboxConfig,
    SandboxEvent, SessionId, WorkloadHandle,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long a marker command sleeps before it writes its marker.
const MARKER_DELAY: Duration = Duration::from_secs(5);

fn pipe() -> String {
    std::env::var("AGENT_SANDBOX_PIPE").unwrap_or_else(|_| r"\\.\pipe\agent-sandbox-control".into())
}

/// A new, empty folder for one test.
fn folder(test: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("real-broker-test")
        .join(format!("{test}-{}", SessionId::new_v4().simple()));
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

fn open(folder: &Path) -> Sandbox {
    let started = Instant::now();
    let sandbox = Sandbox::open(SandboxConfig::new(folder).broker_pipe(pipe())).unwrap();
    eprintln!(
        "opened {} in {:?}",
        sandbox.workspace().display(),
        started.elapsed()
    );
    sandbox
}

/// Writes `marker` after `MARKER_DELAY`, unless it is ended first.
fn marker_command(folder: &Path, marker: &Path) -> Command {
    Command::shell(format!(
        "Start-Sleep -Seconds {}; Set-Content -LiteralPath '{}' -Value done",
        MARKER_DELAY.as_secs(),
        marker.display()
    ))
    .cwd(folder)
}

fn echo(folder: &Path, text: &str) -> Command {
    Command::shell(format!("Write-Output {text}")).cwd(folder)
}

/// Reads events until the command runs.
fn wait_started(workload: &mut WorkloadHandle) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match workload.next_event().unwrap() {
            SandboxEvent::Started { .. } => return,
            SandboxEvent::Exited { code, .. } => panic!("ended before it started: {code:?}"),
            SandboxEvent::Failed { error, .. } => panic!("failed: {}", error.message),
            _ => assert!(Instant::now() < deadline, "the command never started"),
        }
    }
}

/// Reads events until the command ends; its stdout and exit code.
fn finish(workload: &mut WorkloadHandle) -> Result<(String, Option<u32>), HostError> {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut stdout = String::new();
    loop {
        match workload.next_event()? {
            SandboxEvent::Stdout { bytes, .. } => stdout.push_str(&String::from_utf8_lossy(&bytes)),
            SandboxEvent::Exited { code, .. } => return Ok((stdout, code)),
            SandboxEvent::Failed { error, .. } => {
                return Err(HostError::new(
                    HostErrorStage::WorkloadStartFailed,
                    error.message,
                ));
            }
            _ => assert!(Instant::now() < deadline, "the command never ended"),
        }
    }
}

/// Waits until a marker command that was not ended would have written its
/// marker, and a little longer.
fn wait_past_marker() {
    std::thread::sleep(MARKER_DELAY + Duration::from_secs(3));
}

#[test]
#[ignore = "needs the installed Windows broker service"]
fn open_runs_a_command_on_the_windows_backend() {
    let folder = folder("open");
    let sandbox = open(&folder);
    assert_eq!(
        sandbox.capabilities().unwrap().backend,
        BackendKind::Windows
    );
    let output = sandbox.output(&echo(&folder, "hello")).unwrap();
    assert_eq!(output.code, Some(0));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "hello");
    sandbox.close().unwrap();
}

#[test]
#[ignore = "needs the installed Windows broker service"]
fn consecutive_commands_reuse_their_session() {
    let folder = folder("reuse");
    let sandbox = open(&folder);
    let started = Instant::now();
    let mut first = sandbox.run(&echo(&folder, "one")).unwrap();
    assert_eq!(finish(&mut first).unwrap().1, Some(0));
    let first_took = started.elapsed();
    let started = Instant::now();
    let mut second = sandbox.run(&echo(&folder, "two")).unwrap();
    let (stdout, code) = finish(&mut second).unwrap();
    eprintln!(
        "first command {first_took:?} (with its session), second {:?}",
        started.elapsed()
    );
    assert_eq!((stdout.trim(), code), ("two", Some(0)));
    assert_eq!(second.session_id, first.session_id);
    sandbox.close().unwrap();
}

#[test]
#[ignore = "needs the installed Windows broker service"]
fn a_cancelled_command_is_ended_and_its_session_runs_the_next() {
    let folder = folder("cancel");
    let sandbox = open(&folder);
    // The sandbox can write the folder, so a missing marker below means the
    // command was ended.
    let control = folder.join("control.txt");
    let mut writer = sandbox
        .run(
            &Command::shell(format!(
                "Set-Content -LiteralPath '{}' -Value ok",
                control.display()
            ))
            .cwd(&folder),
        )
        .unwrap();
    assert_eq!(finish(&mut writer).unwrap().1, Some(0));
    assert!(control.exists());

    let marker = folder.join("cancelled.txt");
    let mut cancelled = sandbox.run(&marker_command(&folder, &marker)).unwrap();
    wait_started(&mut cancelled);
    cancelled.cancel("test").unwrap();
    // Not read to its end: the next command reads it first.
    let started = Instant::now();
    let mut next = sandbox.run(&echo(&folder, "next")).unwrap();
    let (stdout, code) = finish(&mut next).unwrap();
    eprintln!("next command after a cancel took {:?}", started.elapsed());
    assert_eq!((stdout.trim(), code), ("next", Some(0)));
    assert_eq!(next.session_id, cancelled.session_id);
    wait_past_marker();
    assert!(!marker.exists(), "the cancelled command ran on");
    sandbox.close().unwrap();
}

#[test]
#[ignore = "needs the installed Windows broker service"]
fn a_timed_out_command_is_ended_and_its_session_runs_the_next() {
    let folder = folder("timeout");
    let sandbox = open(&folder);
    let marker = folder.join("timed-out.txt");
    let started = Instant::now();
    let error = sandbox
        .output(&marker_command(&folder, &marker).timeout(Duration::from_secs(2)))
        .unwrap_err();
    eprintln!(
        "timed out after {:?}: {:?} {}",
        started.elapsed(),
        error.stage,
        error.message
    );
    assert_eq!(error.stage, HostErrorStage::Timeout);
    let mut next = sandbox.run(&echo(&folder, "next")).unwrap();
    assert_eq!(finish(&mut next).unwrap().1, Some(0));
    wait_past_marker();
    assert!(!marker.exists(), "the timed-out command ran on");
    sandbox.close().unwrap();
}

#[test]
#[ignore = "needs the installed Windows broker service"]
fn a_dropped_command_is_ended_although_no_command_follows() {
    let folder = folder("drop");
    let sandbox = open(&folder);
    let marker = folder.join("dropped.txt");
    let mut dropped = sandbox.run(&marker_command(&folder, &marker)).unwrap();
    wait_started(&mut dropped);
    drop(dropped);
    // The sandbox stays open and idle: only the drop can have ended it.
    wait_past_marker();
    assert!(!marker.exists(), "the dropped command ran on");
    let mut next = sandbox.run(&echo(&folder, "next")).unwrap();
    assert_eq!(finish(&mut next).unwrap().1, Some(0));
    sandbox.close().unwrap();
}

#[test]
#[ignore = "needs the installed Windows broker service"]
fn cancelling_dropping_and_reusing_concurrently_end_no_other_workload() {
    let folder = folder("concurrent");
    let sandbox = open(&folder);
    let offline_marker = folder.join("offline.txt");
    let online_marker = folder.join("online.txt");
    let reused_marker = folder.join("reused.txt");
    // Two sessions of one sandbox: the network mode differs.
    let mut offline = sandbox
        .run(&marker_command(&folder, &offline_marker))
        .unwrap();
    let mut online = sandbox
        .run(&marker_command(&folder, &online_marker).network(NetworkMode::Unrestricted))
        .unwrap();
    assert_ne!(offline.session_id, online.session_id);
    wait_started(&mut offline);
    wait_started(&mut online);

    let mut canceller = offline.clone();
    let online_clone = online.clone();
    let cancel = std::thread::spawn(move || canceller.cancel("test").unwrap());
    // Not the last clone: dropping it must not end the online command.
    let dropper = std::thread::spawn(move || drop(online_clone));
    cancel.join().unwrap();
    dropper.join().unwrap();

    // The offline session runs a new command once the cancelled one ended.
    let mut reused = sandbox
        .run(&marker_command(&folder, &reused_marker))
        .unwrap();
    assert_eq!(reused.session_id, offline.session_id);
    wait_started(&mut reused);
    // The old handle now names a finished workload of a reused session.
    offline.cancel("stale").unwrap();
    drop(offline);

    assert_eq!(finish(&mut online).unwrap().1, Some(0));
    assert_eq!(finish(&mut reused).unwrap().1, Some(0));
    assert!(online_marker.exists(), "the online command was ended");
    assert!(
        reused_marker.exists(),
        "the reused session's command was ended"
    );
    assert!(!offline_marker.exists(), "the cancelled command ran on");
    sandbox.close().unwrap();
}

#[test]
#[ignore = "restarts the Windows broker service"]
fn a_broker_restart_is_survived() {
    if std::env::var_os("AGENT_SANDBOX_RESTART_BROKER").is_none_or(|value| value != "1") {
        eprintln!("skipped: set AGENT_SANDBOX_RESTART_BROKER=1 to restart the service");
        return;
    }
    let folder = folder("restart");
    let sandbox = open(&folder);
    let mut before = sandbox.run(&echo(&folder, "before")).unwrap();
    assert_eq!(finish(&mut before).unwrap().1, Some(0));

    let restart = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden \
             -ArgumentList '-NoProfile','-Command','Restart-Service WindowsAgentSandboxBroker'",
        ])
        .status()
        .unwrap();
    assert!(restart.success(), "restarting the service failed");

    let started = Instant::now();
    let mut after = sandbox.run(&echo(&folder, "after")).unwrap();
    let (stdout, code) = finish(&mut after).unwrap();
    eprintln!(
        "first command after the restart took {:?}",
        started.elapsed()
    );
    assert_eq!((stdout.trim(), code), ("after", Some(0)));
    assert_ne!(after.session_id, before.session_id);
    sandbox.close().unwrap();
}
