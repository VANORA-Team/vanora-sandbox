//! The portable host must forward approved directories and keep them isolated
//! from a second instance. Backend-only tests cannot exercise facade selection.

// This test is the embedding host. Its executable must also handle the
// SDK's private child entry point before any test threads are started.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    agent_sandbox::init();
    #[cfg(windows)]
    match std::env::args().nth(1).as_deref() {
        Some("--warm-probe") => return warm_probe_starts_no_children(),
        Some("--host-in-workspace") => return terminal_loads_no_planted_library(),
        _ => {}
    }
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
    let native = mxc_sdk::v1::probe(None)?.probes;
    #[cfg(windows)]
    if !native.base_container_api_present || !native.base_container_supports_deny_paths {
        let reason = support.unwrap_err();
        assert_eq!(
            reason.stage,
            agent_sandbox::HostErrorStage::BackendUnavailable
        );
        assert_eq!(Sandbox::open(granted).unwrap_err(), reason);
        return Ok(());
    }
    assert!(support?.supports_read_only());
    let sandbox = Sandbox::open(granted)?;
    #[cfg(windows)]
    if sandbox
        .capabilities()?
        .capabilities
        .contains(&agent_sandbox::Capability::DirectNetwork)
    {
        // A clean process cannot reuse a connection or any in-memory state.
        // Windows preserves `..` in the path reported by current_exe when
        // the launcher supplies it in the application path.
        let exe = std::env::current_exe()?;
        let folder = exe.parent().expect("test executable directory");
        let launch_path = folder
            .join("..")
            .join(folder.file_name().expect("test executable directory name"))
            .join(exe.file_name().expect("test executable name"));
        let status = std::process::Command::new(launch_path)
            .arg("--warm-probe")
            .arg(&workspace)
            .status()?;
        assert!(
            status.success(),
            "warm MXC capability check failed: {status}"
        );
    }
    // The piped command below must still succeed on this same sandbox
    // after cancelling and releasing a terminal and its descendants.
    #[cfg(windows)]
    {
        cancel_interactive_terminal(&sandbox)?;
        // Run a copy of this program as a host inside its own workspace.
        let workspace = tree.0.join("host");
        fs::create_dir(&workspace)?;
        let name = format!("{}.exe", SessionId::new_v4());
        let program = workspace.join(&name);
        fs::copy(std::env::current_exe()?, &program)?;
        let status = std::process::Command::new(&program)
            .arg("--host-in-workspace")
            .arg(&workspace)
            .status()?;
        assert!(status.success(), "host in its workspace: {status}");
        let copies = fs::read_dir(std::env::temp_dir())?
            .flatten()
            .filter(|area| area.path().join("work").join(&name).exists());
        assert_eq!(copies.count(), 0, "the host left its private copy behind");
    }
    #[cfg(unix)]
    let script =
        "echo changed > .demo; echo changed > ../sdk/header; cat ../sdk/header > ../output/result";
    #[cfg(windows)]
    let script = r#"try { [IO.File]::WriteAllText('.demo','changed') } catch {}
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

// Job accounting observes all descendants, including short-lived PowerShell
// processes that have already exited by the time the probe returns.
#[cfg(windows)]
fn warm_probe_starts_no_children() -> Result<(), Box<dyn std::error::Error>> {
    use agent_sandbox::{Capability, HostLayout, ResourcePolicy, Sandbox, SandboxConfig};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JobObjectBasicAccountingInformation, QueryInformationJobObject,
        },
        Threading::GetCurrentProcess,
    };
    let config =
        SandboxConfig::new(std::env::args_os().nth(2).unwrap()).resources(ResourcePolicy {
            layout: HostLayout::new(".demo", "demo/sandbox")?,
            ..Default::default()
        });
    // SAFETY: The anonymous job has a single owner and remains open for both calls.
    let job = unsafe {
        let handle = CreateJobObjectW(null(), null());
        if handle.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let job = OwnedHandle::from_raw_handle(handle);
        if AssignProcessToJobObject(handle, GetCurrentProcess()) == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        job
    };
    let capabilities = Sandbox::probe_capabilities(&config)?;
    assert!(
        capabilities
            .capabilities
            .contains(&Capability::DirectNetwork)
    );
    let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    // SAFETY: The buffer and length match the requested accounting class.
    if unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicAccountingInformation,
            (&raw mut info).cast(),
            size_of_val(&info) as u32,
            null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    assert_eq!(info.TotalProcesses, 1, "a warm probe launched children");
    Ok(())
}

// Windows prefers a library in the folder of a program to the one of the
// system. A command can create such a file next to a host in its workspace.
#[cfg(windows)]
fn terminal_loads_no_planted_library() -> Result<(), Box<dyn std::error::Error>> {
    use agent_sandbox::{Command, Sandbox, SandboxConfig, SandboxEvent};
    use std::time::Duration;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetErrorMode(mode: u32) -> u32;
    }
    const SEM_FAILCRITICALERRORS: u32 = 1;
    // SAFETY: This only selects how Windows reports errors. The terminal
    // inherits it and fails instead of waiting for an answer to a dialog.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS) };
    let workspace = std::env::args_os().nth(2).unwrap();
    let sandbox = Sandbox::open(SandboxConfig::new(workspace))?;
    let command = |script: &str| Command::shell(script).timeout(Duration::from_secs(60));
    let script = "[IO.File]::WriteAllText('userenv.dll','planted'); exit 0";
    let planted = sandbox.output(&command(script))?;
    assert_eq!(planted.code, Some(0), "{planted:?}");
    for _ in 0..2 {
        let mut terminal = sandbox.run(&command("exit 7").tty(true))?;
        let end = terminal.events().last();
        assert!(
            matches!(end, Some(Ok(SandboxEvent::Exited { code: Some(7), .. }))),
            "{end:?}"
        );
    }
    sandbox.close()?;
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
