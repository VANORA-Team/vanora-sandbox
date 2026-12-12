//! This test needs its own main so the host can re-enter the executable in
//! a ConPTY before any test harness consumes the launch arguments.

#[cfg(windows)]
mod support;

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    use agent_sandbox_core::{
        Capability, ResourcePolicy, RunOptions, SandboxEvent, command::shell_argv,
    };
    use std::{fs, time::Duration};
    use support::{Fixture, run};

    windows_agent_sandbox::run_mxc_pty_if_requested();
    let workspace = Fixture::new();
    let Some(host) = workspace.host(false, &ResourcePolicy::default()) else {
        return;
    };
    let advertised = host.capabilities().unwrap();
    assert!(advertised.capabilities.contains(&Capability::Pseudoconsole));
    let mut options = RunOptions::new(&workspace.0);
    options.tty = true;
    options.timeout = Some(Duration::from_secs(60));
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
    let mut child = host
        .run(&shell_argv("powershell", script).unwrap(), options)
        .unwrap();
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
