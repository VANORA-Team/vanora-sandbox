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
    fs::write(workspace.join(".demo"), "settings")?;
    let layout = agent_sandbox::HostLayout::new(".demo", "demo/sandbox")?;
    // Two hosts sharing a policy file must not reuse approvals for different
    // protected project directories.
    #[cfg(target_os = "linux")]
    assert_ne!(
        layout.policy_version()?,
        agent_sandbox::HostLayout::new(".other", "demo/sandbox")?.policy_version()?
    );
    let config = SandboxConfig::new(&workspace);
    let granted = config.clone().resources(ResourcePolicy {
        layout,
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
    // The piped command below must still succeed on this same sandbox
    // after cancelling and releasing a terminal and its descendants.
    #[cfg(windows)]
    cancel_interactive_terminal(&sandbox)?;
    #[cfg(unix)]
    let script = "echo changed > .env; echo changed > .demo; echo changed > ../sdk/header; cat ../sdk/header > ../output/result";
    #[cfg(windows)]
    let script = r#"try { [IO.File]::WriteAllText('.env','changed') } catch {}
        try { [IO.File]::WriteAllText('.demo','changed') } catch {}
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
    assert_eq!(fs::read(workspace.join(".demo"))?, b"settings");
    assert_eq!(fs::read(sdk.join("header"))?, b"input");
    assert_eq!(fs::read(out.join("result"))?, b"input");
    let other = Sandbox::open(config.clone().read_only(true))?;
    // Support is a property of the host even when this policy forbids writes.
    assert!(
        other
            .capabilities()?
            .capabilities
            .contains(&agent_sandbox::Capability::WriteRoots)
    );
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

    // Reading the parent exposes siblings without taking writes away from the workspace.
    let parent = Sandbox::open(config.clone().resources(ResourcePolicy {
        layout,
        read_roots: vec![tree.0.clone()],
        ..Default::default()
    }))?;
    #[cfg(unix)]
    let script = r#"
        cat ../sdk/header > local || exit 1
        if printf changed > ../sdk/header; then exit 2; fi
    "#;
    #[cfg(windows)]
    let script = r#"
        $ErrorActionPreference = 'Stop'
        [IO.File]::Copy('..\sdk\header','local')
        try { [IO.File]::WriteAllText('..\sdk\header','changed'); exit 2 }
        catch [UnauthorizedAccessException] {}
        exit 0"#;
    let result = run(&parent, script)?;
    assert_eq!(result.code, Some(0), "{result:?}");
    assert_eq!(fs::read(workspace.join("local"))?, b"input");
    assert_eq!(fs::read(sdk.join("header"))?, b"input");

    // A writable parent contains a read-only SDK, writable build output and
    // another read-only directory below that output. Each boundary matters.
    let build = sdk.join("build");
    let frozen = build.join("frozen");
    fs::create_dir_all(&frozen)?;
    let nested = ResourcePolicy {
        layout,
        read_roots: vec![frozen.clone(), sdk.clone()],
        write_roots: vec![build.clone(), tree.0.clone()],
        ..Default::default()
    };
    let expanded = Sandbox::open(config.clone().resources(nested.clone()))?;
    #[cfg(unix)]
    let script = r#"
        set -e
        printf workspace > local
        printf sibling > ../output/result
        cat ../sdk/header > ../sdk/build/result
        if touch ../sdk/bad || touch ../sdk/build/frozen/bad || printf bad > .demo; then exit 1; fi
    "#;
    #[cfg(windows)]
    let script = r#"
        $ErrorActionPreference = 'Stop'
        [IO.File]::WriteAllText('local','workspace')
        [IO.File]::WriteAllText('..\output\result','sibling')
        [IO.File]::Copy('..\sdk\header','..\sdk\build\result')
        foreach ($file in @('..\sdk\bad','..\sdk\build\frozen\bad','.demo')) {
            try { [IO.File]::WriteAllText($file,'bad'); exit 1 }
            catch [UnauthorizedAccessException] {}
        }
        exit 0"#;
    let result = run(&expanded, script)?;
    assert_eq!(result.code, Some(0), "{result:?}");
    assert_eq!(fs::read(workspace.join("local"))?, b"workspace");
    assert_eq!(fs::read(out.join("result"))?, b"sibling");
    assert_eq!(fs::read(build.join("result"))?, b"input");
    assert_eq!(fs::read(workspace.join(".demo"))?, b"settings");

    for conflict in [
        ResourcePolicy {
            read_roots: vec![build.clone()],
            ..nested.clone()
        },
        ResourcePolicy {
            tool_roots: vec![sdk.clone()],
            ..nested.clone()
        },
        ResourcePolicy {
            deny_write: vec![sdk.clone()],
            ..nested.clone()
        },
        ResourcePolicy {
            deny_read: vec![sdk.clone()],
            ..nested
        },
    ] {
        assert_eq!(
            Sandbox::probe(&config.clone().resources(conflict))
                .unwrap_err()
                .stage,
            agent_sandbox::HostErrorStage::PolicyDenied
        );
    }

    // A delegated task can see its nested workspace but must not be able to
    // edit the parent checkout through a relative path.
    let checkout = tree.0.join(".demo/tasks/run/checkout");
    let selected = checkout.join("deps/library");
    fs::create_dir_all(&selected)?;
    fs::write(checkout.join("input.txt"), "original")?;
    fs::write(selected.join("result.txt"), "approved")?;
    let task = Sandbox::open(SandboxConfig::new(&selected).resources(ResourcePolicy {
        layout,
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

// ConPTY re-enters the embedding executable. Only this harness registers the
// terminal host before processing arguments, as a real application does.
#[cfg(windows)]
fn cancel_interactive_terminal(
    sandbox: &agent_sandbox::Sandbox,
) -> Result<(), Box<dyn std::error::Error>> {
    use agent_sandbox::{Capability, Command, SandboxEvent};
    use std::{fs, time::Duration};

    let advertised = sandbox.capabilities()?;
    assert!(advertised.capabilities.contains(&Capability::Pseudoconsole));
    let script = r#"
        [Console]::WriteLine("ready")
        $line = [Console]::ReadLine()
        $ErrorActionPreference='Stop'
        $child = [Diagnostics.ProcessStartInfo]::new()
        $child.FileName = "$PSHOME\powershell.exe"
        $child.UseShellExecute = $false
        $child.Arguments = '-NoProfile -Command "$file=[IO.File]::Open(''held'', ''CreateNew'', ''ReadWrite'', ''None'');[Console]::WriteLine(''locked'');[Threading.ManualResetEvent]::new($false).WaitOne()"'
        [Console]::WriteLine("size=" + [Console]::WindowWidth + "," + [Console]::WindowHeight + "," + $line)
        [Diagnostics.Process]::Start($child).WaitForExit()
    "#;
    let mut child = sandbox.run(
        &Command::shell(script)
            .tty(true)
            .timeout(Duration::from_secs(60)),
    )?;
    let mut output = String::new();
    let mut sent = false;
    loop {
        match child.next_event()? {
            SandboxEvent::Stdout { bytes, .. } => {
                output.push_str(&String::from_utf8_lossy(&bytes));
                if !sent && output.contains("ready") {
                    child.resize(31, 108)?;
                    child.write_stdin(b"input\r")?;
                    sent = true;
                }
                if output.contains("size=108,31,input") && output.contains("locked") {
                    break;
                }
            }
            event @ (SandboxEvent::Failed { .. } | SandboxEvent::Exited { .. }) => {
                panic!("ConPTY ended before the descendant locked its file: {event:?}\n{output}")
            }
            _ => {}
        }
    }
    let held = sandbox.workspace().join("held");
    assert_eq!(fs::File::open(&held).unwrap_err().raw_os_error(), Some(32));
    child.cancel("test")?;
    child.release()?;
    fs::remove_file(held)?;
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
