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

fn echo(folder: &Path, text: &str) -> Command {
    Command::shell(format!("Write-Output {text}")).cwd(folder)
}

/// A command that keeps running until it is ended.
fn long_command(folder: &Path) -> Command {
    Command::shell("Start-Sleep -Seconds 60").cwd(folder)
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
