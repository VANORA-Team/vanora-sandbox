//! ProcessContainer tests exercise the real Windows transport.

use super::super::WindowsHostTransport;
use crate::contract::{
    HostErrorStage, NetworkMode, ResourcePolicy, RunOptions, SandboxEvent, SandboxHost,
    SandboxHostConfig, SessionId,
    command::{git_safe_directory_environment, shell_argv},
};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

pub(super) struct Fixture(pub(super) PathBuf);
impl Fixture {
    pub(super) fn new() -> Self {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("agent sandbox mxc {}", SessionId::new_v4()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    pub(super) fn host(&self, read_only: bool, resources: &ResourcePolicy) -> Option<SandboxHost> {
        let transport = WindowsHostTransport::open(&self.0, read_only, resources).unwrap();
        if let Err(reason) = transport.probe() {
            assert_eq!(reason.stage, HostErrorStage::BackendUnavailable, "{reason}");
            let native = mxc_sdk::v1::probe(None).unwrap().probes;
            assert!(
                !native.base_container_api_present || !native.base_container_supports_deny_paths,
                "{reason}"
            );
            return None;
        }
        Some(
            SandboxHost::connect_with_transport(
                SandboxHostConfig::in_process("workspace", &self.0).unwrap(),
                Box::new(transport),
            )
            .unwrap(),
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn run_options(cwd: &Path) -> RunOptions {
    // Match the public Sandbox API so Git settings from the test runner
    // cannot cause an unrelated policy denial before the command starts.
    let mut options = RunOptions::new(cwd);
    options.environment = git_safe_directory_environment(&[]).unwrap();
    options
}

pub(super) fn run(host: &SandboxHost, cwd: &Path, command: &str) -> (u32, String, String) {
    let mut options = run_options(cwd);
    options.timeout = Some(Duration::from_secs(60));
    options.stdin = Some(b"line\n".to_vec());
    options.network = Some(NetworkMode::Offline);
    let mut child = host
        .run(&shell_argv("powershell", command).unwrap(), options)
        .unwrap();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    loop {
        match child.next_event().unwrap() {
            SandboxEvent::Stdout { bytes, .. } => stdout.extend(bytes),
            SandboxEvent::Stderr { bytes, .. } => stderr.extend(bytes),
            SandboxEvent::Exited { code, .. } => {
                return (
                    code.unwrap(),
                    String::from_utf8(stdout).unwrap(),
                    String::from_utf8(stderr).unwrap(),
                );
            }
            SandboxEvent::Failed { error, .. } => panic!("{error:?}"),
            _ => {}
        }
    }
}
