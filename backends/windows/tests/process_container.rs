//! End-to-end tests for the signed helper on patched Windows 11 machines.
//! Other Windows releases must reject startup for the documented OS reason.

#![cfg(windows)]

use agent_sandbox_core::{
    HostErrorStage, NetworkMode, ResourcePolicy, RunOptions, SandboxEvent, SandboxHost,
    SandboxHostConfig, SessionId, command::shell_argv,
};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows_agent_sandbox::{WindowsHostTransport, check_windows_support};

mod support;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("vanora mxc {}", SessionId::new_v4()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn host(&self, read_only: bool, resources: &ResourcePolicy) -> Option<SandboxHost> {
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
        support::stage();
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

fn run(host: &SandboxHost, cwd: &Path, command: &str) -> (u32, String, String) {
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

#[test]
fn strict_proxy_is_refused_before_any_command_runs() {
    let workspace = Fixture::new();
    let mut policy = ResourcePolicy::default();
    policy.domains.push(agent_sandbox_core::NetworkTarget {
        host: "example.com".into(),
        port: 443,
    });
    let result = WindowsHostTransport::open(&workspace.0, false, &policy);
    assert_eq!(result.err().unwrap().stage, HostErrorStage::PolicyDenied);
}

#[test]
fn command_scope_enforces_protected_paths_and_extra_directory_grants() {
    let (workspace, sdk, build) = (Fixture::new(), Fixture::new(), Fixture::new());
    fs::create_dir_all(workspace.0.join(r"nested\.git")).unwrap();
    fs::write(workspace.0.join(r"nested\.git\config"), "kept").unwrap();
    fs::write(workspace.0.join(".env"), "kept").unwrap();
    fs::write(sdk.0.join("header"), "sdk").unwrap();
    let extra = ResourcePolicy {
        read_roots: vec![sdk.0.clone()],
        write_roots: vec![build.0.clone()],
        deny_read: vec![workspace.0.join("hidden")],
        ..Default::default()
    };
    fs::write(workspace.0.join("hidden"), "secret").unwrap();
    let Some(host) = workspace.host(false, &extra) else {
        return;
    };
    let script = format!(
        r#"
        $ErrorActionPreference='Stop'
        if ([IO.File]::ReadAllText('nested\.git\config') -ne 'kept') {{exit 1}}
        if ([IO.File]::ReadAllText('{sdk}\header') -ne 'sdk') {{exit 2}}
        if ([IO.File]::Exists('hidden')) {{exit 3}}
        foreach ($p in @('.env','.git','.vanora','nested\.git\config','{sdk}\header')) {{
            try {{ [IO.File]::WriteAllText($p,'replaced');exit 4 }} catch [UnauthorizedAccessException] {{}}
        }}
        [IO.File]::WriteAllText('result','ok')
        [IO.File]::WriteAllText('{build}\out','ok')
        [Console]::Write([Console]::ReadLine())
        [Console]::Error.Write('error')
        exit 17
    "#,
        sdk = sdk.0.display(),
        build = build.0.display()
    );
    let result = run(&host, &workspace.0, &script);
    assert_eq!(result, (17, "line".into(), "error".into()));
    assert_eq!(fs::read(workspace.0.join("result")).unwrap(), b"ok");
    assert_eq!(fs::read(build.0.join("out")).unwrap(), b"ok");
    host.close().unwrap();
    let limited = workspace.host(true, &ResourcePolicy::default()).unwrap();
    let result = run(
        &limited,
        &workspace.0,
        &format!(
            r#"
        $ErrorActionPreference='Stop'
        if ([IO.File]::Exists('{}\out')) {{exit 4}}
        [IO.File]::WriteAllText((Join-Path $env:TEMP 'private'),'ok')
        try {{ [IO.File]::Delete('result');exit 5 }} catch [UnauthorizedAccessException] {{}}
        exit 0
    "#,
            build.0.display()
        ),
    );
    assert_eq!(result.0, 0, "{result:?}");
    assert!(workspace.0.join("result").exists());
}

#[test]
fn conpty_resizes_interactively_and_cancellation_releases_the_tree() {
    let workspace = Fixture::new();
    let Some(host) = workspace.host(false, &ResourcePolicy::default()) else {
        return;
    };
    let mut options = RunOptions::new(&workspace.0);
    options.tty = true;
    options.timeout = Some(Duration::from_secs(60));
    let mut child = host.run(&shell_argv("powershell", r#"
        [Console]::WriteLine("ready")
        $line = [Console]::ReadLine()
        $ErrorActionPreference='Stop'
        $child = [Diagnostics.ProcessStartInfo]::new()
        $child.FileName = "$PSHOME\powershell.exe"
        $child.UseShellExecute = $false
        $child.Arguments = '-NoProfile -Command "$file=[IO.File]::Open(''held'', ''CreateNew'', ''ReadWrite'', ''None'');[Console]::WriteLine(''locked'');[Threading.ManualResetEvent]::new($false).WaitOne()"'
        [Console]::WriteLine("size=" + [Console]::WindowWidth + "," + [Console]::WindowHeight + "," + $line)
        [Diagnostics.Process]::Start($child).WaitForExit()
    "#).unwrap(),options).unwrap();
    let mut output = String::new();
    let mut sent = false;
    loop {
        match child.next_event().unwrap() {
            SandboxEvent::Stdout { bytes, .. } => {
                output.push_str(&String::from_utf8_lossy(&bytes));
                if !sent && output.contains("ready") {
                    child.resize(31, 108).unwrap();
                    child.write_stdin(b"input\r").unwrap();
                    sent = true;
                }
                if output.contains("size=108,31,input") && output.contains("locked") {
                    break;
                }
            }
            SandboxEvent::Failed { .. } | SandboxEvent::Exited { .. } => panic!("{output}"),
            _ => {}
        }
    }
    let held = workspace.0.join("held");
    assert_eq!(fs::File::open(&held).unwrap_err().raw_os_error(), Some(32));
    child.cancel("test").unwrap();
    child.release().unwrap();
    fs::remove_file(held).unwrap();
    assert_eq!(run(&host, &workspace.0, "exit 0").0, 0);
}

#[test]
fn host_loopback_stays_closed_even_for_direct_egress() {
    let workspace = Fixture::new();
    let Some(host) = workspace.host(false, &ResourcePolicy::default()) else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let command = shell_argv(
        "powershell",
        format!(
            r#"
        $ErrorActionPreference='Stop'
        $client = [Net.Sockets.TcpClient]::new()
        try {{ $client.Connect('127.0.0.1',{port});exit 1 }}
        catch [Net.Sockets.SocketException] {{exit 0}}
    "#
        ),
    )
    .unwrap();
    for mode in [NetworkMode::Offline, NetworkMode::Unrestricted] {
        let mut options = RunOptions::new(&workspace.0);
        options.network = Some(mode);
        options.timeout = Some(Duration::from_secs(60));
        let mut child = host.run(&command, options).unwrap();
        let events = child.events().collect::<Result<Vec<_>, _>>().unwrap();
        assert!(
            matches!(
                events.last(),
                Some(SandboxEvent::Exited { code: Some(0), .. })
            ),
            "{mode:?}: {events:?}"
        );
    }
}

#[test]
fn a_new_hard_link_cannot_reuse_a_previously_valid_workspace() {
    let workspace = Fixture::new();
    let Some(host) = workspace.host(false, &ResourcePolicy::default()) else {
        return;
    };
    let external = Fixture::new();
    let original = external.0.join("private");
    fs::write(&original, b"kept").unwrap();
    fs::hard_link(&original, workspace.0.join("alias")).unwrap();
    let command = shell_argv("powershell", "[IO.File]::WriteAllText('alias','changed')").unwrap();
    assert_eq!(
        host.run(&command, RunOptions::new(&workspace.0))
            .err()
            .unwrap()
            .stage,
        HostErrorStage::PolicyDenied
    );
    assert_eq!(fs::read(original).unwrap(), b"kept");
}
