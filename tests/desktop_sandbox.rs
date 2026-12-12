//! The portable host must forward approved directories and keep them isolated
//! from a second instance. Backend-only tests cannot exercise facade selection.
#![cfg(any(windows, target_os = "linux", target_os = "macos"))]

use agent_sandbox::{Command, ResourcePolicy, Sandbox, SandboxConfig, SessionId};
use std::{fs, path::PathBuf, time::Duration};

#[cfg(windows)]
#[path = "../backends/windows/tests/support/mod.rs"]
mod mxc_fixture;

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
        let exe = std::env::current_exe()?;
        let runner = exe
            .ancestors()
            .find(|dir| {
                matches!(
                    dir.file_name().and_then(|s| s.to_str()),
                    Some("debug" | "release")
                )
            })
            .expect("Cargo profile directory")
            .join("linux-sandbox-runner");
        if !runner.is_file() && std::env::var("VANORA_SANDBOX_REQUIRE_E2E").as_deref() != Ok("1") {
            eprintln!("build linux-sandbox-runner before running the SDK facade test");
            return Ok(());
        }
        config.runner(runner)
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
        mxc_fixture::stage();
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
