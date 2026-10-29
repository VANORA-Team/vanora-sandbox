//! Real process-instance recovery checks against children owned by this test.
#![cfg(windows)]
use agent_sandbox::windows_backend::{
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
