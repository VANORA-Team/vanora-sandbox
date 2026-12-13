//! ProcessContainer tests exercise the real Windows transport.

use super::super::{WindowsHostTransport, launcher::check_windows_support};
use crate::contract::{
    HostErrorStage, NetworkMode, ResourcePolicy, RunOptions, SandboxEvent, SandboxHost,
    SandboxHostConfig, SessionId, command::shell_argv,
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
        if let Err(reason) = check_windows_support() {
            assert_eq!(reason.stage, HostErrorStage::BackendUnavailable);
            assert!(
                reason
                    .message
                    .contains("requires a supported Windows 11 client"),
                "{reason}"
            );
            let result = WindowsHostTransport::open(&self.0, read_only, resources);
            assert_eq!(result.err(), Some(reason));
            return None;
        }
        let transport = WindowsHostTransport::open(&self.0, read_only, resources).unwrap();
        transport.probe().unwrap();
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

pub(super) fn run(host: &SandboxHost, cwd: &Path, command: &str) -> (u32, String, String) {
    let mut options = RunOptions::new(cwd);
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
