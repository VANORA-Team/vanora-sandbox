//! The portable host must forward approved directories and keep them isolated
//! from a second instance. Backend-only tests cannot exercise facade selection.
#![cfg(any(windows, target_os = "linux", target_os = "macos"))]

use agent_sandbox::{Command, ResourcePolicy, Sandbox, SandboxConfig, SessionId};
use std::{fs, path::PathBuf, time::Duration};

struct Tree(PathBuf);
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn confined_workload_has_only_its_own_write_grant() -> Result<(), Box<dyn std::error::Error>> {
    let tree = Tree(
        std::env::temp_dir()
            .canonicalize()?
            .join(format!("sandbox-{}", SessionId::new_v4())),
    );
    let workspace = tree.0.join("project");
    let sdk = tree.0.join("sdk");
    let out = tree.0.join("output");
    for dir in [&workspace, &sdk, &out] {
        fs::create_dir_all(dir)?;
    }
    fs::write(sdk.join("header"), "input")?;
    fs::write(workspace.join(".env"), "keep")?;
    let config = SandboxConfig::new(&workspace);
    #[cfg(target_os = "linux")]
    let config = {
        if let Err(reason) = agent_sandbox::platform::namespaces_available() {
            assert_ne!(
                std::env::var("VANORA_SANDBOX_REQUIRE_E2E").as_deref(),
                Ok("1"),
                "{reason}"
            );
            eprintln!("Linux sandbox unavailable: {reason}");
            return Ok(());
        }
        config.runner(env!("CARGO_BIN_EXE_agent-sandbox"))
    };
    let granted = config.clone().resources(ResourcePolicy {
        read_roots: vec![sdk.clone()],
        write_roots: vec![out.clone()],
        ..Default::default()
    });
    #[cfg(windows)]
    {
        if let Err(reason) = agent_sandbox::platform::check_windows_support() {
            assert_eq!(
                reason.stage,
                agent_sandbox::HostErrorStage::BackendUnavailable
            );
            assert!(
                reason
                    .message
                    .contains("requires a supported Windows 11 client"),
                "{reason}"
            );
            assert_eq!(Sandbox::probe(&granted).unwrap_err(), reason);
            assert_eq!(Sandbox::open(granted).unwrap_err(), reason);
            return Ok(());
        }
    }
    assert!(Sandbox::probe(&granted)?.supports_read_only());
    let sandbox = Sandbox::open(granted)?;
    #[cfg(unix)]
    let script = format!(
        "echo changed > .env; echo changed > '{0}/header'; cat '{0}/header' > '{1}/result'",
        sdk.display(),
        out.display()
    );
    #[cfg(windows)]
    let script = format!(
        r#"try {{ [IO.File]::WriteAllText('.env','changed') }} catch {{}}
        try {{ [IO.File]::WriteAllText('{0}\header','changed') }} catch {{}}
        [IO.File]::Copy('{0}\header','{1}\result')
        exit 0"#,
        sdk.display(),
        out.display()
    );
    let run = |sandbox: &Sandbox, script: String| {
        sandbox.output(
            &Command::shell(script)
                .stdin(Vec::new())
                .timeout(Duration::from_secs(60)),
        )
    };
    let result = run(&sandbox, script)?;
    assert_eq!(result.code, Some(0), "{result:?}");
    assert_eq!(fs::read(workspace.join(".env"))?, b"keep");
    assert_eq!(fs::read(sdk.join("header"))?, b"input");
    assert_eq!(fs::read(out.join("result"))?, b"input");
    let other = Sandbox::open(config.read_only(true))?;
    #[cfg(unix)]
    let script = format!(
        "echo changed > '{}/result'; echo changed > local; echo ok",
        out.display()
    );
    #[cfg(windows)]
    let script = format!(
        r#"foreach ($file in @('{}\result','local')) {{try {{ [IO.File]::WriteAllText($file,'changed') }} catch {{}} }}
        [Console]::Write('ok')
        exit 0"#,
        out.display()
    );
    let result = run(&other, script)?;
    assert_eq!(
        String::from_utf8_lossy(&result.stdout).trim(),
        "ok",
        "{result:?}"
    );
    assert!(!workspace.join("local").exists());
    assert_eq!(fs::read(out.join("result"))?, b"input");
    Ok(())
}

// A transport probe can run with no destinations. The host must reject
// that configuration before advertising a usable proxy session.
#[cfg(target_os = "macos")]
#[test]
fn proxy_requires_approved_destinations_at_preflight() -> Result<(), Box<dyn std::error::Error>> {
    use agent_sandbox::{HostErrorStage, NetworkMode};

    let config = SandboxConfig::new(std::env::temp_dir().canonicalize()?);
    let proxy = Some(NetworkMode::ProxyOnly);
    let error = config
        .network_limits(proxy, &[], NetworkMode::ProxyOnly)
        .unwrap_err();
    assert_eq!(error.stage, HostErrorStage::Configuration);
    let offline = config.network_limits(proxy, &[], NetworkMode::Offline)?;
    assert_eq!(offline.ceiling, NetworkMode::Offline);
    Ok(())
}
