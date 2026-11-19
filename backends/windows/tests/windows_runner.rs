//! Real Windows transport/process tests. They deliberately use the test user's
//! token; passing these does not prove provisioned account/ACL/Firewall isolation.
#![cfg(windows)]

use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use uuid::Uuid;
use windows_agent_sandbox::api::{Environment, SpawnRequest};
use windows_agent_sandbox::ipc::{IpcEventValidator, IpcFrame, IpcMessage};
use windows_agent_sandbox::windows_backend::{
    JobLimits, JobObject, NamedPipeServer, NamedPipeSpec, OwnedHandle,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

struct Runner {
    pipe: NamedPipeServer,
    child: Child,
    job: Arc<JobObject>,
    watchdog: Option<mpsc::Sender<()>>,
    session: Uuid,
    sequence: u64,
    validator: IpcEventValidator,
}

impl Runner {
    fn new(budget: u64, timeout: u64) -> Self {
        let pipe = NamedPipeServer::create(&NamedPipeSpec {
            allowed_sids: vec!["S-1-5-32-545".into()],
        })
        .unwrap();
        let session = Uuid::new_v4();
        let job = Arc::new(JobObject::create(JobLimits::default()).unwrap());
        let child = Command::new(env!("CARGO_BIN_EXE_sandbox-runner"))
            .args([
                "--pipe",
                pipe.name(),
                "--session",
                &session.to_string(),
                "--policy-hash",
                "test-policy",
                "--image-hash",
                "test-image",
                "--max-output-bytes",
                &budget.to_string(),
                "--timeout-ms",
                &timeout.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        assert_ne!(
            unsafe { AssignProcessToJobObject(job.raw(), child.as_raw_handle()) },
            0
        );
        let (watchdog, stopped) = mpsc::channel();
        let watchdog_job = Arc::clone(&job);
        std::thread::spawn(move || {
            if stopped.recv_timeout(Duration::from_secs(25)).is_err() {
                let _ = watchdog_job.terminate(99);
            }
        });
        pipe.accept(Some(child.id())).unwrap();
        assert!(matches!(
            pipe.read_frame().unwrap().message,
            IpcMessage::SpawnReady { .. }
        ));
        Self {
            pipe,
            child,
            job,
            watchdog: Some(watchdog),
            session,
            sequence: 1,
            validator: IpcEventValidator::new(session, budget).unwrap(),
        }
    }

    fn control(&mut self, message: IpcMessage) {
        self.pipe
            .write_frame(&IpcFrame::new(self.sequence, self.session, message))
            .unwrap();
        self.sequence += 1;
    }

    fn spawn(&mut self, application: &str, args: &[&str], tty: bool) -> u32 {
        self.spawn_with_timeout(application, args, tty, None)
    }

    fn spawn_with_timeout(
        &mut self,
        application: &str,
        args: &[&str],
        tty: bool,
        timeout_ms: Option<u64>,
    ) -> u32 {
        let mut argv = vec![application.to_owned()];
        argv.extend(args.iter().map(|v| (*v).to_owned()));
        let env = Environment {
            values: std::env::vars()
                .filter(|(k, _)| {
                    ["SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATH"]
                        .contains(&k.to_uppercase().as_str())
                })
                .collect(),
        };
        self.validator.begin_workload().unwrap();
        self.control(IpcMessage::SpawnRequest(SpawnRequest {
            session_id: self.session,
            argv,
            cwd: std::env::current_dir()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            env,
            tty,
            timeout_ms,
        }));
        match self.event().message {
            IpcMessage::SpawnStarted { process_id } => process_id,
            other => panic!("expected start first: {other:?}"),
        }
    }

    fn event(&mut self) -> IpcFrame {
        let frame = self.pipe.read_frame().unwrap();
        self.validator.accept(&frame).unwrap();
        frame
    }

    fn finish(&mut self) -> (Vec<u8>, Vec<u8>, IpcMessage) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        loop {
            match self.event().message {
                IpcMessage::Stdout(bytes) => stdout.extend(bytes),
                IpcMessage::Stderr(bytes) => stderr.extend(bytes),
                terminal @ (IpcMessage::Exit { .. } | IpcMessage::Error(_)) => {
                    return (stdout, stderr, terminal);
                }
                other => panic!("unexpected event {other:?}"),
            }
        }
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = self.pipe.disconnect();
        let _ = self.job.terminate(1);
        let _ = self.child.wait();
        if let Some(stopped) = self.watchdog.take() {
            let _ = stopped.send(());
        }
    }
}

fn cmd() -> String {
    format!(r"{}\System32\cmd.exe", std::env::var("SystemRoot").unwrap())
}
fn powershell() -> String {
    format!(
        r"{}\System32\WindowsPowerShell\v1.0\powershell.exe",
        std::env::var("SystemRoot").unwrap()
    )
}
fn sleeping(runner: &mut Runner, tty: bool) -> u32 {
    runner.spawn(
        &powershell(),
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 60",
        ],
        tty,
    )
}

#[test]
fn sequential_workloads_serialize_events_and_drain_both_streams() {
    let mut runner = Runner::new(1024 * 1024, 10_000);
    for i in 0..12 {
        let text = format!("echo stdout-{i}& echo stderr-{i} 1>&2");
        runner.spawn(&cmd(), &["/d", "/s", "/c", &text], false);
        let (stdout, stderr, terminal) = runner.finish();
        assert!(String::from_utf8_lossy(&stdout).contains(&format!("stdout-{i}")));
        assert!(String::from_utf8_lossy(&stderr).contains(&format!("stderr-{i}")));
        assert_eq!(terminal, IpcMessage::Exit { code: Some(0) });
    }
}

#[test]
fn stdin_eof_and_large_output_are_drained_before_exit() {
    let mut runner = Runner::new(1024 * 1024, 10_000);
    runner.spawn(&powershell(), &["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$v=[Console]::In.ReadToEnd(); [Console]::Out.Write($v); [Console]::Out.Write(('x'*100000)); [Console]::Error.Write(('y'*100000))"], false);
    runner.control(IpcMessage::Stdin(b"hello-input".to_vec()));
    runner.control(IpcMessage::CloseStdin);
    let (stdout, stderr, terminal) = runner.finish();
    assert!(stdout.starts_with(b"hello-input"));
    assert_eq!(stdout.len(), 100_011);
    assert_eq!(stderr.len(), 100_000);
    assert_eq!(terminal, IpcMessage::Exit { code: Some(0) });
}

#[test]
fn timeout_and_output_limit_are_single_terminal_errors_and_session_is_reusable() {
    let mut runner = Runner::new(32, 500);
    sleeping(&mut runner, false);
    assert!(
        matches!(runner.finish().2, IpcMessage::Error(error) if error.message.contains("exceeded its timeout"))
    );
    runner.spawn(
        &cmd(),
        &[
            "/d",
            "/s",
            "/c",
            "echo abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz",
        ],
        false,
    );
    assert!(
        matches!(runner.finish().2, IpcMessage::Error(error) if error.message.contains("maxOutputBytes"))
    );
    runner.spawn(&cmd(), &["/d", "/s", "/c", "echo recovered"], false);
    assert_eq!(runner.finish().2, IpcMessage::Exit { code: Some(0) });
}

#[test]
fn terminate_remains_responsive_during_blocked_stdin() {
    let mut runner = Runner::new(1024 * 1024, 10_000);
    sleeping(&mut runner, false);
    runner.control(IpcMessage::Stdin(vec![b'x'; 128 * 1024]));
    let start = Instant::now();
    runner.control(IpcMessage::Terminate {
        reason: "test".into(),
    });
    assert!(matches!(runner.finish().2, IpcMessage::Exit { .. }));
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn conpty_output_resize_input_and_sequential_reuse() {
    let mut runner = Runner::new(1024 * 1024, 10_000);
    for _ in 0..3 {
        runner.spawn(&cmd(), &["/d", "/q"], true);
        runner.control(IpcMessage::Resize {
            rows: 40,
            cols: 100,
        });
        runner.control(IpcMessage::Stdin(b"echo tty-ok\r\nexit\r\n".to_vec()));
        let (stdout, stderr, terminal) = runner.finish();
        assert_eq!(terminal, IpcMessage::Exit { code: Some(0) });
        assert!(
            String::from_utf8_lossy(&stdout).contains("tty-ok"),
            "{}",
            String::from_utf8_lossy(&stdout)
        );
        assert!(stderr.is_empty());
        assert_eq!(terminal, IpcMessage::Exit { code: Some(0) });
    }
}

fn process_handle(pid: u32) -> OwnedHandle {
    unsafe {
        OwnedHandle::from_raw(
            OpenProcess(PROCESS_SYNCHRONIZE, 0, pid),
            "OpenProcess(test)",
        )
        .unwrap()
    }
}

#[test]
fn broker_disconnect_terminates_runner_and_workload() {
    let mut runner = Runner::new(1024 * 1024, 10_000);
    let pid = sleeping(&mut runner, false);
    let workload = process_handle(pid);
    runner.pipe.disconnect().unwrap();
    assert_eq!(unsafe { WaitForSingleObject(workload.raw(), 5000) }, 0);
    let start = Instant::now();
    while runner.child.try_wait().unwrap().is_none() {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn runner_crash_kills_job_owned_workload() {
    let mut runner = Runner::new(1024 * 1024, 10_000);
    let pid = sleeping(&mut runner, false);
    let workload = process_handle(pid);
    runner.child.kill().unwrap();
    runner.child.wait().unwrap();
    // The runner's per-workload KILL_ON_JOB_CLOSE handle dies with it.
    assert_eq!(unsafe { WaitForSingleObject(workload.raw(), 5000) }, 0);
    assert!(runner.pipe.try_read_frame().is_err());
}

#[test]
fn request_timeout_ends_one_workload_and_the_session_keeps_its_own() {
    // The harness watchdog ends the runner after 25 s, so the session cap stays short.
    let mut runner = Runner::new(1024 * 1024, 6_000);
    let started = Instant::now();
    runner.spawn_with_timeout(
        &powershell(),
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 60",
        ],
        false,
        Some(700),
    );
    assert!(
        matches!(runner.finish().2, IpcMessage::Error(error) if error.message.contains("exceeded its timeout"))
    );
    assert!(started.elapsed() < Duration::from_secs(4));
    // The next workload of the reused session falls back to the session's timeout.
    runner.spawn(
        &cmd(),
        &["/d", "/s", "/c", "ping -n 2 127.0.0.1 >nul & echo after"],
        false,
    );
    let (stdout, _, terminal) = runner.finish();
    assert!(String::from_utf8_lossy(&stdout).contains("after"));
    assert_eq!(terminal, IpcMessage::Exit { code: Some(0) });
    // A request may not raise the session's timeout.
    runner.spawn_with_timeout(
        &powershell(),
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 60",
        ],
        false,
        Some(600_000),
    );
    let started = Instant::now();
    assert!(
        matches!(runner.finish().2, IpcMessage::Error(error) if error.message.contains("exceeded its timeout"))
    );
    assert!(started.elapsed() >= Duration::from_millis(5_500));
    assert!(started.elapsed() < Duration::from_secs(12));
}

#[test]
fn conpty_input_close_and_timeout_release_console() {
    let mut runner = Runner::new(1024 * 1024, 800);
    sleeping(&mut runner, true);
    runner.control(IpcMessage::CloseStdin);
    // Closing the console input is a hangup, not a portable Unix EOF character.
    // Either a native exit or the policy timeout must completely release it.
    let terminal = runner.finish().2;
    assert!(
        matches!(&terminal, IpcMessage::Exit { .. })
            || matches!(&terminal, IpcMessage::Error(error) if error.message.contains("exceeded its timeout")),
        "{terminal:?}"
    );
    sleeping(&mut runner, true);
    assert!(
        matches!(runner.finish().2, IpcMessage::Error(error) if error.message.contains("exceeded its timeout"))
    );
    runner.spawn(&cmd(), &["/d", "/s", "/c", "echo tty-recovered"], true);
    let (stdout, _, terminal) = runner.finish();
    assert!(String::from_utf8_lossy(&stdout).contains("tty-recovered"));
    assert_eq!(terminal, IpcMessage::Exit { code: Some(0) });
}

#[test]
fn required_compatibility_cases_run_through_pipe_and_conpty() {
    use serde_json::json;
    use windows_agent_sandbox::compatibility::compatibility_matrix;
    let mut runner = Runner::new(1024 * 1024, 15_000);
    let mut results = Vec::new();
    let mut failures = Vec::new();
    for case in compatibility_matrix() {
        let executable = case.executable_candidates.iter().find_map(|candidate| {
            let expanded = candidate.replace("%SystemRoot%", &std::env::var("SystemRoot").unwrap());
            let path = std::path::PathBuf::from(expanded);
            if path.is_absolute() {
                return path.is_file().then_some(path);
            }
            std::env::split_paths(&std::env::var_os("PATH")?)
                .map(|root| root.join(&path))
                .find(|p| p.is_file())
        });
        let Some(executable) = executable else {
            results.push(json!({ "case": case.id, "status": "skipped-missing-host-tool" }));
            continue;
        };
        for tty in [false, true] {
            let args = case.args.iter().map(String::as_str).collect::<Vec<_>>();
            runner.spawn(&executable.to_string_lossy(), &args, tty);
            let (stdout, stderr, terminal) = runner.finish();
            let output = String::from_utf8_lossy(&stdout);
            let passed = terminal == (IpcMessage::Exit { code: Some(0) })
                && output.contains(&case.expected_stdout);
            if !passed {
                failures.push(format!(
                    "{} tty={tty}: {terminal:?}, stdout={output}, stderr={}",
                    case.id,
                    String::from_utf8_lossy(&stderr)
                ));
            }
            results.push(
                json!({ "case": case.id, "tty": tty, "executable": executable,
                "status": if passed { "passed" } else { "failed" }, "stdout_bytes": stdout.len(),
                "stderr_bytes": stderr.len(), "terminal": terminal }),
            );
        }
    }
    let report = json!({ "scope": "current-user-runner-transport", "isolation_verified": false, "results": results });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root")
        .join("target/windows-runner-compatibility-report.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
#[test]
fn idle_poll_is_nonblocking_preserves_process_and_observes_later_exit() {
    let mut runner = Runner::new(1024 * 1024, 10_000);
    let pid = sleeping(&mut runner, false);
    let workload = process_handle(pid);
    let start = Instant::now();
    for _ in 0..20 {
        assert!(runner.pipe.try_read_frame().unwrap().is_none());
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(unsafe { WaitForSingleObject(workload.raw(), 0) }, 258); // WAIT_TIMEOUT, still alive
    runner.control(IpcMessage::Terminate {
        reason: "poll test".into(),
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(event) = runner.pipe.try_read_frame().unwrap() {
            runner.validator.accept(&event).unwrap();
            assert!(matches!(event.message, IpcMessage::Exit { .. }));
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    runner.spawn(&cmd(), &["/d", "/s", "/c", "echo poll-reused"], false);
    assert_eq!(runner.finish().2, IpcMessage::Exit { code: Some(0) });
}
