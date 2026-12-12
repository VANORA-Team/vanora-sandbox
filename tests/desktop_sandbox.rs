//! The portable host must forward approved directories and keep them isolated
//! from a second instance. Backend-only tests cannot exercise facade selection.

// This test is the embedding host. Its executable must also handle the
// SDK's private child entry point before any test threads are started.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    agent_sandbox::init();
    #[cfg(target_os = "macos")]
    proxy_requires_approved_destinations_at_preflight()?;
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    confined_workload_has_only_its_own_write_grant()?;
    Ok(())
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn confined_workload_has_only_its_own_write_grant() -> Result<(), Box<dyn std::error::Error>> {
    use agent_sandbox::{Command, ResourcePolicy, Sandbox, SandboxConfig, SessionId};
    use std::{fs, path::PathBuf, time::Duration};

    struct Tree(PathBuf);
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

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
    let granted = config.clone().resources(ResourcePolicy {
        read_roots: vec![sdk.clone()],
        write_roots: vec![out.clone()],
        ..Default::default()
    });
    let support = Sandbox::probe(&granted);
    #[cfg(windows)]
    if let Err(reason) = &support {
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
        assert_eq!(&Sandbox::open(granted).unwrap_err(), reason);
        return Ok(());
    }
    assert!(support?.supports_read_only());
    let sandbox = Sandbox::open(granted)?;
    #[cfg(unix)]
    let script =
        "echo changed > .env; echo changed > ../sdk/header; cat ../sdk/header > ../output/result";
    #[cfg(windows)]
    let script = r#"try { [IO.File]::WriteAllText('.env','changed') } catch {}
        try { [IO.File]::WriteAllText('..\sdk\header','changed') } catch {}
        [IO.File]::Copy('..\sdk\header','..\output\result')
        exit 0"#;
    let run = |sandbox: &Sandbox, script: &str| {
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
    let script = "echo changed > ../output/result; echo changed > local; echo ok";
    #[cfg(windows)]
    let script = r#"foreach ($file in @('..\output\result','local')) {try { [IO.File]::WriteAllText($file,'changed') } catch {} }
        [Console]::Write('ok')
        exit 0"#;
    let result = run(&other, script)?;
    assert_eq!(
        String::from_utf8_lossy(&result.stdout).trim(),
        "ok",
        "{result:?}"
    );
    assert!(!workspace.join("local").exists());
    assert_eq!(fs::read(out.join("result"))?, b"input");

    // A delegated task can see its nested workspace but must not be able to
    // edit the parent checkout through a relative path.
    let checkout = tree.0.join(".vanora/tasks/run/checkout");
    let selected = checkout.join("deps/library");
    fs::create_dir_all(&selected)?;
    fs::write(checkout.join("input.txt"), "original")?;
    fs::write(selected.join("result.txt"), "approved")?;
    let task = Sandbox::open(SandboxConfig::new(&selected).resources(ResourcePolicy {
        managed_checkout: Some(checkout.clone()),
        ..Default::default()
    }))?;
    #[cfg(unix)]
    let script = r#"
        test -f result.txt || exit 1
        if cat ../../input.txt >/dev/null 2>&1; then exit 2; fi
        # A private /tmp can have a writable directory at the same path.
        # The host checks its own input file after the command exits.
        (printf escaped > ../../input.txt) 2>/dev/null || :
        printf confined > task.txt
    "#;
    #[cfg(windows)]
    let script = r#"
        if (![IO.File]::Exists('result.txt')) { exit 1 }
        try { [IO.File]::WriteAllText('..\..\input.txt','escaped') } catch {}
        [IO.File]::WriteAllText('task.txt','confined')
        exit 0"#;
    let result = run(&task, script)?;
    assert_eq!(result.code, Some(0), "{result:?}");
    assert_eq!(fs::read(selected.join("task.txt"))?, b"confined");
    assert_eq!(fs::read(checkout.join("input.txt"))?, b"original");
    Ok(())
}

// A transport probe can run with no destinations. The host must reject
// that configuration before advertising a usable proxy session.
#[cfg(target_os = "macos")]
fn proxy_requires_approved_destinations_at_preflight() -> Result<(), Box<dyn std::error::Error>> {
    use agent_sandbox::{HostErrorStage, NetworkMode, SandboxConfig};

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
