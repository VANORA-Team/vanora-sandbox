//! Real low-box token/access checks; no administrator privileges are required.
#![cfg(windows)]
use std::io::Read;
use std::os::windows::io::FromRawHandle;
use windows_agent_sandbox::windows_backend::{
    AppContainerProfile, JobLimits, ProcessSpec, SpawnedProcess,
};

#[test]
fn acl_snapshot_refuses_a_replaced_object() {
    use windows_agent_sandbox::windows_backend::AclSnapshot;
    let base = std::env::temp_dir().join(format!("sandbox-acl-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&base).unwrap();
    let path = base.join("target.txt");
    std::fs::write(&path, b"original").unwrap();
    let snapshot = AclSnapshot::capture(&path.to_string_lossy()).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replacement").unwrap();
    let error = snapshot
        .restore()
        .expect_err("replacement identity must fail closed");
    assert!(error.message.contains("identity changed"));
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn creates_and_distinguishes_appcontainer_and_lpac_tokens() {
    let mut profile = AppContainerProfile::create(uuid::Uuid::new_v4()).unwrap();
    let root = std::env::var("SystemRoot").unwrap();
    let cmd = format!(r"{root}\System32\cmd.exe");
    for less_privileged in [false, true] {
        let mut container_spec = profile.process_spec();
        container_spec.less_privileged = less_privileged;
        let mut process = SpawnedProcess::spawn_current(&ProcessSpec {
            application_path: cmd.clone(),
            argv: vec![
                cmd.clone(),
                "/d".into(),
                "/c".into(),
                "echo lowbox-ok".into(),
            ],
            current_directory: root.clone(),
            environment: vec![],
            tty: false,
            desktop: None,
            job_limits: JobLimits::default(),
            app_container: Some(container_spec),
        })
        .unwrap();
        let identity = process.app_container_identity().unwrap();
        assert_eq!(identity.sid.as_deref(), Some(profile.sid()));
        assert_eq!(identity.less_privileged, less_privileged);
        drop(process.take_stdin());
        let mut output =
            unsafe { std::fs::File::from_raw_handle(process.take_stdout().unwrap().into_raw()) };
        let mut bytes = String::new();
        output.read_to_string(&mut bytes).unwrap();
        assert_eq!(process.wait().unwrap(), 0);
        assert!(bytes.contains("lowbox-ok"), "{bytes}");
        drop(process);
    }
    profile.delete().unwrap();
}

#[test]
fn lpac_enforces_access_for_files_created_after_launch() {
    use std::io::{BufRead, BufReader, Write};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;
    use windows_agent_sandbox::windows_backend::apply_read_root;
    let base = std::env::temp_dir().join(format!("sandbox-lpac-{}", uuid::Uuid::new_v4()));
    let allowed = base.join("allowed");
    let outside = base.join("outside");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let image = allowed.join("access-probe.exe");
    let compile = std::process::Command::new("rustc")
        .args(["--edition", "2024", "--crate-name", "sandbox_access_probe"])
        .arg(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/access_probe.rs"),
        )
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let mut profile = AppContainerProfile::create(uuid::Uuid::new_v4()).unwrap();
    apply_read_root(&allowed.to_string_lossy(), profile.sid()).unwrap();
    let initial_allowed = allowed.join("initial.txt");
    let initial_outside = outside.join("initial.txt");
    windows_agent_sandbox::windows_backend::apply_app_container_write_root(
        &outside.to_string_lossy(),
        "S-1-1-0",
    )
    .unwrap();
    std::fs::write(&initial_allowed, b"allowed").unwrap();
    std::fs::write(&initial_outside, b"secret").unwrap();
    let image = image.to_string_lossy().into_owned();
    let source =
        windows_agent_sandbox::windows_backend::AppContainerToken::from_current_process().unwrap();
    let mut process = SpawnedProcess::spawn_app_container(
        &source,
        &ProcessSpec {
            application_path: image.clone(),
            argv: vec![image],
            current_directory: allowed.to_string_lossy().into_owned(),
            environment: vec![],
            tty: false,
            desktop: None,
            job_limits: JobLimits::default(),
            app_container: Some(profile.process_spec()),
        },
    )
    .unwrap();
    let mut input =
        unsafe { std::fs::File::from_raw_handle(process.take_stdin().unwrap().into_raw()) };
    let mut output = BufReader::new(unsafe {
        std::fs::File::from_raw_handle(process.take_stdout().unwrap().into_raw())
    });
    let process = Arc::new(process);
    let watchdog_process = Arc::clone(&process);
    let (stopped, stop) = mpsc::channel();
    std::thread::spawn(move || {
        if stop.recv_timeout(Duration::from_secs(10)).is_err() {
            let _ = watchdog_process.terminate(99);
        }
    });
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");
    let mut probe = |operation: &str, path: &std::path::Path| {
        writeln!(input, "{operation}|{}", path.display()).unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        line.trim().to_owned()
    };
    assert_eq!(probe("read", &initial_allowed), "allowed");
    assert_eq!(probe("read", &initial_outside), "denied:5");
    let later_allowed = allowed.join("later.txt");
    let later_outside = outside.join("later.txt");
    std::fs::write(&later_allowed, b"allowed after launch").unwrap();
    std::fs::write(&later_outside, b"secret after launch").unwrap();
    assert_eq!(probe("read", &later_allowed), "allowed");
    assert_eq!(probe("read", &later_outside), "denied:5");
    // A read grant must not turn into an ambient write capability.
    assert_eq!(
        probe("write", &allowed.join("unexpected-write.txt")),
        "denied:5"
    );
    windows_agent_sandbox::windows_backend::apply_app_container_write_root(
        &allowed.to_string_lossy(),
        profile.sid(),
    )
    .unwrap();
    assert_eq!(
        probe("write", &allowed.join("authorized-write.txt")),
        "allowed"
    );
    writeln!(input, "exit").unwrap();
    drop(input);
    assert_eq!(process.wait().unwrap(), 0);
    stopped.send(()).unwrap();
    drop(process);
    drop(output);
    profile.delete().unwrap();
    std::fs::remove_dir_all(base).unwrap();
}
#[test]
fn appcontainer_runner_connects_and_children_keep_lowbox_identity() {
    // LPAC can create a child when the broker stages the child image under an
    // explicit package read root. A copied cmd.exe is intentionally not used
    // here: its system runtime dependency chain needs ambient ALL APPLICATION
    // PACKAGES access and correctly fails closed under LPAC.
    use windows_agent_sandbox::api::{Environment, SpawnRequest};
    use windows_agent_sandbox::ipc::{IpcFrame, IpcMessage};
    use windows_agent_sandbox::windows_backend::{
        AppContainerIdentity, NamedPipeServer, NamedPipeSpec, OwnedHandle, apply_read_root,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let profile = AppContainerProfile::create(uuid::Uuid::new_v4()).unwrap();
    let base = std::env::temp_dir().join(format!("sandbox-lpac-runner-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&base).unwrap();
    let image = base.join("sandbox-runner.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_sandbox-runner"), &image).unwrap();
    let child_source = base.join("child.rs");
    let staged_child = base.join("child.exe");
    std::fs::write(
        &child_source,
        "fn main() { println!(\"inherited-lowbox\"); }\n",
    )
    .unwrap();
    let compiled = std::process::Command::new("rustc")
        .args(["--edition", "2024", "--crate-name", "sandbox_lpac_child"])
        .arg(&child_source)
        .arg("-o")
        .arg(&staged_child)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    apply_read_root(&base.to_string_lossy(), profile.sid()).unwrap();
    let pipe = NamedPipeServer::create_app_container(&NamedPipeSpec {
        allowed_sids: vec!["S-1-5-32-545".into(), profile.sid().into()],
    })
    .unwrap();
    let session = uuid::Uuid::new_v4();
    let image = image.to_string_lossy().into_owned();
    let args = vec![
        image.clone(),
        "--pipe".into(),
        pipe.name().into(),
        "--session".into(),
        session.to_string(),
        "--policy-hash".into(),
        "test".into(),
        "--image-hash".into(),
        "test".into(),
    ];
    let mut runner = SpawnedProcess::spawn_current(&ProcessSpec {
        application_path: image,
        argv: args,
        current_directory: base.to_string_lossy().into_owned(),
        environment: vec![],
        tty: false,
        desktop: None,
        job_limits: JobLimits::default(),
        app_container: Some(
            windows_agent_sandbox::windows_backend::AppContainerProcessSpec {
                sid: profile.sid().into(),
                less_privileged: false,
            },
        ),
    })
    .unwrap();
    // A startup/transport regression must not leave a hidden fixture process running.
    let errors = runner.take_stderr().unwrap();
    let pid = runner.process_id();
    let runner = std::sync::Arc::new(runner);
    let timer_runner = std::sync::Arc::clone(&runner);
    let (stopped, stop) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if stop
            .recv_timeout(std::time::Duration::from_secs(15))
            .is_err()
        {
            let _ = timer_runner.terminate(99);
        }
    });
    if let Err(error) = pipe.accept_with_timeout(Some(pid), 3000) {
        runner.terminate(1).unwrap();
        let mut diagnostic = String::new();
        let mut stream = unsafe { std::fs::File::from_raw_handle(errors.into_raw()) };
        stream.read_to_string(&mut diagnostic).unwrap();
        panic!("{error:?}: {diagnostic}");
    }
    assert!(matches!(
        pipe.read_frame().unwrap().message,
        IpcMessage::SpawnReady { .. }
    ));
    let shell = staged_child.to_string_lossy().into_owned();
    pipe.write_frame(&IpcFrame::new(
        1,
        session,
        IpcMessage::SpawnRequest(SpawnRequest {
            session_id: session,
            argv: vec![shell],
            cwd: base.to_string_lossy().into_owned(),
            env: Environment::default(),
            tty: false,
            timeout_ms: None,
        }),
    ))
    .unwrap();
    let workload_pid = match pipe.read_frame().unwrap().message {
        IpcMessage::SpawnStarted { process_id } => process_id,
        other => {
            runner.terminate(1).unwrap();
            let mut diagnostic = String::new();
            let mut stream = unsafe { std::fs::File::from_raw_handle(errors.into_raw()) };
            stream.read_to_string(&mut diagnostic).unwrap();
            panic!("{other:?}: {diagnostic}");
        }
    };
    let process = unsafe {
        OwnedHandle::from_raw(
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, workload_pid),
            "OpenProcess(test)",
        )
        .unwrap()
    };
    let identity = unsafe { AppContainerIdentity::for_process(process.raw()) }.unwrap();
    assert_eq!(identity.sid.as_deref(), Some(profile.sid()));
    assert!(!identity.less_privileged);
    let mut output = Vec::new();
    loop {
        match pipe.read_frame().unwrap().message {
            IpcMessage::Stdout(bytes) => output.extend(bytes),
            IpcMessage::Exit { code } => {
                assert_eq!(code, Some(0));
                break;
            }
            IpcMessage::Error(error) => panic!("{error:?}"),
            _ => {}
        }
    }
    assert!(String::from_utf8_lossy(&output).contains("inherited-lowbox"));
    pipe.disconnect().unwrap();
    runner.wait().unwrap();
    let _ = stopped.send(());
    drop(runner);
    std::fs::remove_dir_all(base).unwrap();
}
#[test]
fn restricted_primary_token_can_launch_verified_appcontainer() {
    use windows_agent_sandbox::windows_backend::{RestrictedToken, RestrictedTokenSpec};
    let profile = AppContainerProfile::create(uuid::Uuid::new_v4()).unwrap();
    let token = RestrictedToken::from_current_process(&RestrictedTokenSpec {
        restricting_sids: vec!["S-1-1-0".into()],
        object_access_sids: Vec::new(),
    })
    .unwrap();
    let root = std::env::var("SystemRoot").unwrap();
    let shell = format!(r"{root}\System32\cmd.exe");
    let mut process = SpawnedProcess::spawn(
        &token,
        &ProcessSpec {
            application_path: shell.clone(),
            argv: vec![
                shell,
                "/d".into(),
                "/c".into(),
                "echo restricted-lowbox".into(),
            ],
            current_directory: root,
            environment: vec![],
            tty: false,
            desktop: None,
            job_limits: JobLimits::default(),
            app_container: Some(
                windows_agent_sandbox::windows_backend::AppContainerProcessSpec {
                    sid: profile.sid().into(),
                    less_privileged: false,
                },
            ),
        },
    )
    .unwrap();
    assert_eq!(
        process.app_container_identity().unwrap().sid.as_deref(),
        Some(profile.sid())
    );
    drop(process.take_stdin());
    let mut output =
        unsafe { std::fs::File::from_raw_handle(process.take_stdout().unwrap().into_raw()) };
    let mut bytes = String::new();
    output.read_to_string(&mut bytes).unwrap();
    assert_eq!(process.wait().unwrap(), 0);
    assert!(bytes.contains("restricted-lowbox"));
}

#[test]
fn existing_profile_is_not_adopted_or_deleted_by_another_lease() {
    let session = uuid::Uuid::new_v4();
    let mut owned = AppContainerProfile::create(session).unwrap();
    assert!(AppContainerProfile::create(session).is_err());
    owned.delete().unwrap();
    let mut replacement = AppContainerProfile::create(session).unwrap();
    replacement.delete().unwrap();
}

#[test]
fn appcontainer_token_source_cannot_launch_without_package_identity() {
    let source =
        windows_agent_sandbox::windows_backend::AppContainerToken::from_current_process().unwrap();
    let root = std::env::var("SystemRoot").unwrap();
    let shell = format!(r"{root}\System32\cmd.exe");
    let error = SpawnedProcess::spawn_app_container(
        &source,
        &ProcessSpec {
            application_path: shell.clone(),
            argv: vec![shell, "/d".into(), "/c".into(), "echo must-not-run".into()],
            current_directory: root,
            environment: vec![],
            tty: false,
            desktop: None,
            job_limits: JobLimits::default(),
            app_container: None,
        },
    )
    .unwrap_err();
    assert_eq!(error.api, "AppContainer launch");
}
