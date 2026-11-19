//! Real process-instance recovery checks against children owned by this test.
#![cfg(windows)]
use windows_agent_sandbox::windows_backend::{
    JobLimits, ProcessSpec, SpawnedProcess, reap_recorded_process,
};
fn sleeper() -> SpawnedProcess {
    let root = std::env::var("SystemRoot").unwrap();
    let shell = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
    SpawnedProcess::spawn_current(&ProcessSpec {
        application_path: shell.clone(),
        argv: vec![
            shell,
            "-NoLogo".into(),
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            "Start-Sleep -Seconds 60".into(),
        ],
        current_directory: root.clone(),
        environment: vec![("SystemRoot".into(), root)],
        tty: false,
        desktop: None,
        job_limits: JobLimits::default(),
        app_container: None,
    })
    .unwrap()
}
#[test]
fn recovery_preserves_mismatched_instance_then_terminates_matching_instance() {
    let process = sleeper();
    let created = process.creation_time_100ns().unwrap();
    assert_ne!(created, 0);
    assert!(reap_recorded_process(0, None).is_err());
    assert!(reap_recorded_process(process.process_id(), Some(0)).is_err());
    reap_recorded_process(process.process_id(), Some(created + 1)).unwrap();
    assert!(
        process.is_running().unwrap(),
        "recovery killed a different process instance"
    );
    reap_recorded_process(process.process_id(), Some(created)).unwrap();
    assert!(!process.is_running().unwrap());
    reap_recorded_process(process.process_id(), Some(created)).unwrap();
}
#[test]
fn legacy_live_pid_is_rejected_until_process_exit_is_confirmed() {
    let process = sleeper();
    let error = reap_recorded_process(process.process_id(), None).unwrap_err();
    assert_eq!(error.api, "RecoveryIdentity");
    assert!(process.is_running().unwrap());
    process.terminate(1).unwrap();
    process.wait().unwrap();
    reap_recorded_process(process.process_id(), None).unwrap();
}

#[test]
fn suspended_launch_has_no_user_side_effect_until_resumed() {
    let base = std::env::temp_dir().join(format!("suspended-process-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&base).unwrap();
    let image = base.join("marker.exe");
    let source = base.join("marker.rs");
    std::fs::write(
        &source,
        "fn main(){std::fs::write(std::env::args().nth(1).unwrap(),b\"executed\").unwrap();}",
    )
    .unwrap();
    let compiled = std::process::Command::new("rustc")
        .args(["--edition", "2024", "--crate-name", "suspended_marker"])
        .arg(&source)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(compiled.status.success());
    let marker = base.join("marker.txt");
    let path = image.to_string_lossy().into_owned();
    let spec = ProcessSpec {
        application_path: path.clone(),
        argv: vec![path, marker.to_string_lossy().into_owned()],
        current_directory: base.to_string_lossy().into_owned(),
        environment: vec![],
        tty: false,
        desktop: None,
        job_limits: JobLimits::default(),
        app_container: None,
    };
    let mut child = SpawnedProcess::spawn_current_suspended(&spec).unwrap();
    assert!(child.creation_time_100ns().unwrap() > 0);
    std::thread::sleep(std::time::Duration::from_millis(30));
    assert!(!marker.exists());
    child.resume().unwrap();
    assert_eq!(child.wait().unwrap(), 0);
    assert_eq!(std::fs::read(&marker).unwrap(), b"executed");
    drop(child);
    std::fs::remove_file(&marker).unwrap();
    let child = SpawnedProcess::spawn_current_suspended(&spec).unwrap();
    child.terminate_tree_and_wait(2000).unwrap();
    drop(child);
    assert!(!marker.exists());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match std::fs::remove_dir_all(&base) {
            Ok(()) => break,
            Err(error)
                if matches!(error.raw_os_error(), Some(5 | 32))
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(20))
            }
            Err(error) => panic!("fixture cleanup failed: {error}"),
        }
    }
}

#[test]
fn job_quiescence_waits_for_descendants_after_root_has_exited() {
    use std::io::{BufRead, BufReader};
    use std::os::windows::io::FromRawHandle;
    use windows_agent_sandbox::windows_backend::OwnedHandle;
    use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    let base = std::env::temp_dir().join(format!("quiescence-process-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&base).unwrap();
    let source = base.join("probe.rs");
    let image = base.join("probe.exe");
    std::fs::write(
        &source,
        r#"
        fn main() {
            if std::env::args().nth(1).as_deref() == Some("child") {
                std::thread::sleep(std::time::Duration::from_secs(60));
            } else {
                let child = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("child").stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
                    .spawn().unwrap();
                println!("{}", child.id());
            }
        }
    "#,
    )
    .unwrap();
    let compiled = std::process::Command::new("rustc")
        .args(["--edition", "2024", "--crate-name", "quiescence_probe"])
        .arg(&source)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(compiled.status.success());
    let path = image.to_string_lossy().into_owned();
    let mut root = SpawnedProcess::spawn_current(&ProcessSpec {
        application_path: path.clone(),
        argv: vec![path],
        current_directory: base.to_string_lossy().into_owned(),
        environment: vec![],
        tty: false,
        desktop: None,
        job_limits: JobLimits::default(),
        app_container: None,
    })
    .unwrap();
    drop(root.take_stdin());
    let stdout = unsafe { std::fs::File::from_raw_handle(root.take_stdout().unwrap().into_raw()) };
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let pid = line.trim().parse().unwrap();
    let descendant = unsafe {
        OwnedHandle::from_raw(
            OpenProcess(PROCESS_SYNCHRONIZE, 0, pid),
            "OpenProcess(descendant test)",
        )
        .unwrap()
    };
    assert_eq!(root.wait().unwrap(), 0);
    assert_eq!(
        unsafe { WaitForSingleObject(descendant.raw(), 0) },
        WAIT_TIMEOUT
    );
    root.terminate_tree_and_wait(5000).unwrap();
    assert_eq!(
        unsafe { WaitForSingleObject(descendant.raw(), 0) },
        0,
        "deny removal barrier returned before descendant exit"
    );
    drop(descendant);
    drop(root);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match std::fs::remove_dir_all(&base) {
            Ok(()) => break,
            Err(error)
                if matches!(error.raw_os_error(), Some(5 | 32))
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(20))
            }
            Err(error) => panic!("quiescence fixture cleanup: {error}"),
        }
    }
}
