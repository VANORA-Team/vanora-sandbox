//! Exercises the public API using real AppContainer processes without a service.
#![cfg(windows)]

use std::{fs, path::PathBuf, time::Duration};

use agent_sandbox::platform::capability::SessionTemp;
use agent_sandbox::{Command, NetworkMode, Sandbox, SandboxConfig, SessionId};

fn workspace() -> (SessionTemp, PathBuf) {
    let home = std::env::var_os("USERPROFILE").expect("Windows user profile");
    let fixture = SessionTemp::create(home, SessionId::new_v4()).unwrap();
    let workspace = fixture.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    (fixture, workspace)
}

#[test]
fn app_container_writes_the_workspace_and_protects_host_paths() {
    let (fixture, workspace) = workspace();
    fs::write(workspace.join(".env"), "original").unwrap();
    fs::create_dir(workspace.join(".git")).unwrap();
    fs::write(workspace.join(".git").join("config"), "original").unwrap();
    let secret = fixture.path().join("outside.txt");
    fs::write(&secret, "outside").unwrap();

    let config = SandboxConfig::new(&workspace).windows_user_app_container(vec![], None);
    assert!(Sandbox::probe(&config).unwrap().supports_read_only());
    let sandbox = Sandbox::open(config).unwrap();
    let command = Command::shell_with("cmd", r"echo workspace> allowed.txt && (echo denied> .env) && exit /b 11 || (echo denied> .git\config) && exit /b 12 || type ..\outside.txt && exit /b 13 || (echo denied> .vanora) && exit /b 14 || exit /b 0")
        .stdin(Vec::new()).timeout(Duration::from_secs(20));
    let output = sandbox.output(&command).unwrap();
    assert_eq!(output.code, Some(0), "{output:?}");
    assert_eq!(
        fs::read_to_string(workspace.join("allowed.txt"))
            .unwrap()
            .trim(),
        "workspace"
    );
    assert_eq!(
        fs::read_to_string(workspace.join(".env")).unwrap(),
        "original"
    );
    assert_eq!(
        fs::read_to_string(workspace.join(".git").join("config")).unwrap(),
        "original"
    );
    assert!(!workspace.join(".vanora").exists());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("outside"));
}

#[test]
fn app_container_read_only_and_offline_are_independent_of_the_service() {
    let (_fixture, workspace) = workspace();
    fs::write(workspace.join("source.txt"), "readable").unwrap();
    let sandbox = Sandbox::open(
        SandboxConfig::new(&workspace)
            .windows_user_app_container(vec![], None)
            .read_only(true),
    )
    .unwrap();
    let output = sandbox
        .output(
            &Command::shell_with(
                "cmd",
                "type source.txt && (echo denied> write.txt && exit /b 9) || exit /b 0",
            )
            .stdin(Vec::new())
            .timeout(Duration::from_secs(20)),
        )
        .unwrap();
    assert_eq!(output.code, Some(0), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "readable");
    assert!(!workspace.join("write.txt").exists());
    assert!(
        sandbox
            .output(&Command::shell("'network'").network(NetworkMode::Unrestricted))
            .is_err()
    );

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    // The first Windows PowerShell launch in a fresh AppContainer can be slow.
    let command = Command::shell(format!(
        "try {{ $client = [Net.Sockets.TcpClient]::new(); $client.Connect('127.0.0.1', {}); exit 9 }} catch {{ 'offline' }}",
        listener.local_addr().unwrap().port(),
    ))
    .stdin(Vec::new())
    .timeout(Duration::from_secs(60));
    let output = sandbox.output(&command).unwrap();
    assert_eq!(output.code, Some(0), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "offline");
}
