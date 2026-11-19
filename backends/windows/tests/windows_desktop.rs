//! Native desktop security tests; no desktop is displayed or switched.
#![cfg(windows)]
#![allow(clippy::result_large_err)]
use windows_agent_sandbox::windows_backend::{OwnedHandle, PrivateDesktop};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
static CASE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn own_sid() -> String {
    let mut raw = std::ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) },
        0
    );
    let token = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(test)").unwrap() };
    let mut bytes = 0;
    unsafe {
        GetTokenInformation(token.raw(), TokenUser, std::ptr::null_mut(), 0, &mut bytes);
    }
    let mut storage = vec![0usize; (bytes as usize).div_ceil(std::mem::size_of::<usize>())];
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.raw(),
                TokenUser,
                storage.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        },
        0
    );
    let info = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let mut sid = std::ptr::null_mut();
    assert_ne!(
        unsafe { ConvertSidToStringSidW(info.User.Sid, &mut sid) },
        0
    );
    let value = unsafe {
        let mut length = 0;
        while *sid.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(sid, length))
    };
    unsafe {
        windows_sys::Win32::Foundation::LocalFree(sid.cast());
    }
    value
}
fn case_grant_and_restore() {
    let _case = CASE_LOCK.lock().unwrap();
    let desktop = create_test_desktop(&format!("SandboxDesktop-{}", uuid::Uuid::new_v4())).unwrap();
    desktop
        .grant_participants(&own_sid(), "S-1-5-21-0-0-0-1999999999")
        .unwrap();
    assert!(desktop.participant_descriptor().unwrap().is_some());
    desktop.restore_participants().unwrap();
    assert!(desktop.participant_descriptor().unwrap().is_none());
}

use std::io::Read;
use std::os::windows::io::FromRawHandle;
use std::path::PathBuf;
use windows_agent_sandbox::windows_backend::{
    AppContainerProcessSpec, AppContainerProfile, JobLimits, ProcessSpec, RestrictedToken,
    RestrictedTokenSpec, SpawnedProcess, apply_read_root,
};
struct Fixture(PathBuf, bool);
impl Fixture {
    fn compile() -> Self {
        if let Some(image) = std::env::var_os("SANDBOX_DESKTOP_PROBE_IMAGE") {
            return Self(PathBuf::from(image).parent().unwrap().to_owned(), false);
        }
        let root = std::env::temp_dir().join(format!("desktop-probe-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let image = root.join("desktop-probe.exe");
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2024", "--crate-name", "sandbox_desktop_probe"])
            .arg(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/desktop_probe.rs"),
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
        Self(root, true)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if self.1 {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
fn run_native_probe(app_container: bool) -> (&'static str, u32) {
    let _case = CASE_LOCK.lock().unwrap();
    let fixture = Fixture::compile();
    let image = fixture
        .0
        .join("desktop-probe.exe")
        .to_string_lossy()
        .into_owned();
    let leaf = format!("SandboxProbe-{}", uuid::Uuid::new_v4());
    let desktop = create_test_desktop(&leaf).unwrap();
    let original = desktop.current_descriptor().unwrap();
    let session_sid = "S-1-5-21-0-0-0-1999999999";
    desktop.grant_participants(&own_sid(), session_sid).unwrap();
    let profile = app_container.then(|| AppContainerProfile::create(uuid::Uuid::new_v4()).unwrap());
    if let Some(profile) = &profile {
        desktop.grant_app_container(profile.sid()).unwrap();
        apply_read_root(&fixture.0.to_string_lossy(), profile.sid()).unwrap();
    }
    let token = RestrictedToken::from_current_process(&RestrictedTokenSpec {
        restricting_sids: vec![own_sid(), session_sid.into()],
        object_access_sids: Vec::new(),
    })
    .unwrap();
    let root = std::env::var("SystemRoot").unwrap();
    let spec = ProcessSpec {
        application_path: image.clone(),
        argv: vec![image, leaf.clone()],
        current_directory: fixture.0.to_string_lossy().into_owned(),
        environment: vec![("SystemRoot".into(), root)],
        tty: false,
        desktop: Some(desktop.qualified_name().into()),
        job_limits: JobLimits::default(),
        app_container: profile.as_ref().map(|profile| AppContainerProcessSpec {
            sid: profile.sid().into(),
            less_privileged: false,
        }),
    };
    let mut process = if app_container {
        let source =
            windows_agent_sandbox::windows_backend::AppContainerToken::from_current_process()
                .unwrap();
        SpawnedProcess::spawn_app_container(&source, &spec).unwrap()
    } else {
        SpawnedProcess::spawn(&token, &spec).unwrap()
    };
    drop(process.take_stdin());
    let mut output =
        unsafe { std::fs::File::from_raw_handle(process.take_stdout().unwrap().into_raw()) };
    let mut errors =
        unsafe { std::fs::File::from_raw_handle(process.take_stderr().unwrap().into_raw()) };
    if let Some(profile) = &profile {
        assert_eq!(
            process.app_container_identity().unwrap().sid.as_deref(),
            Some(profile.sid())
        );
    }
    let process = std::sync::Arc::new(process);
    let watchdog_process = std::sync::Arc::clone(&process);
    let (stopped, stop) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if stop
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_err()
        {
            let _ = watchdog_process.terminate(99);
        }
    });
    let mut text = String::new();
    output.read_to_string(&mut text).unwrap();
    let mut diagnostic = String::new();
    errors.read_to_string(&mut diagnostic).unwrap();
    let exit = process.wait().unwrap();
    if !app_container && exit == 0xc0000142 {
        stopped.send(()).unwrap();
        drop(process);
        desktop.restore_participants().unwrap();
        return ("unsupported", exit);
    }
    assert_eq!(exit, 0, "{diagnostic}; {text}");
    stopped.send(()).unwrap();
    drop(process);
    assert!(text.contains(&format!(
        "station={}\n",
        desktop.qualified_name().split('\\').next().unwrap()
    )));
    assert!(text.contains(&format!("desktop={leaf}\n")));
    assert!(text.contains("user32-window=ok"));
    assert!(text.contains("cng=ok"));
    assert!(text.contains("switch-denied=5"), "{text}");
    desktop.restore_participants().unwrap();
    assert_eq!(desktop.current_descriptor().unwrap(), original);
    ("supported", exit)
}

fn case_recovery() {
    let _case = CASE_LOCK.lock().unwrap();
    let leaf = format!("SandboxRecovery-{}", uuid::Uuid::new_v4());
    let desktop = create_test_desktop(&leaf).unwrap();
    let recovered = PrivateDesktop::open_for_recovery(desktop.qualified_name())
        .unwrap()
        .unwrap();
    assert_ne!(
        unsafe { windows_sys::Win32::System::StationsAndDesktops::CloseDesktop(recovered) },
        0
    );
    assert!(
        PrivateDesktop::open_for_recovery(&format!("not-this-station\\{leaf}"))
            .unwrap()
            .is_none()
    );
    if std::env::var("SANDBOX_DESKTOP_CHILD_MODE").as_deref() == Ok("anonymous") {
        assert!(create_test_desktop(&leaf).is_err());
    } else {
        let other = create_test_desktop(&leaf).unwrap();
        assert_ne!(other.qualified_name(), desktop.qualified_name());
    }
}

fn create_test_desktop(name: &str) -> Result<PrivateDesktop, windows_agent_sandbox::SandboxError> {
    if std::env::var("SANDBOX_DESKTOP_CHILD_MODE").as_deref() == Ok("anonymous") {
        PrivateDesktop::create_for_current_logon(name)
    } else {
        PrivateDesktop::create(name)
    }
}
fn actual_case(case: &str) -> (&'static str, u32) {
    match case {
        "grant" => {
            case_grant_and_restore();
            ("passed", 0)
        }
        "restricted" => run_native_probe(false),
        "appcontainer" => run_native_probe(true),
        "recovery" => {
            case_recovery();
            ("passed", 0)
        }
        _ => panic!("unknown desktop fixture"),
    }
}
fn save_report(case: &str, scope: &str, outcome: (&str, u32)) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root")
        .join("target")
        .join(format!("windows-desktop-{case}.json"));
    std::fs::write(path,serde_json::to_vec_pretty(&serde_json::json!({"case":case,"scope":scope,"status":outcome.0,"exit_code":outcome.1,
        "administrator_service_verified":false,"named_station_verified":scope=="elevated-named-station"})).unwrap()).unwrap();
}
fn execute_case(case: &str) {
    use windows_sys::Win32::System::Threading::*;
    let mut raw = std::ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) },
        0
    );
    let token = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(test)").unwrap() };
    let mut elevated = 0u32;
    let mut returned = 0;
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.raw(),
                windows_sys::Win32::Security::TokenElevation,
                (&mut elevated as *mut u32).cast(),
                4,
                &mut returned,
            )
        },
        0
    );
    if elevated != 0 {
        let outcome = actual_case(case);
        save_report(case, "elevated-named-station", outcome);
        return;
    }
    // NETCREDENTIALS_ONLY creates a fresh LSA logon ID with the caller's local
    // identity. Dummy credentials are never authenticated or used for networking.
    // The fresh logon lets unprivileged tests own an unnamed CREATE_ONLY station.
    let probe = matches!(case, "restricted" | "appcontainer").then(Fixture::compile);
    let root = std::env::temp_dir().join(format!("desktop-logon-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let result = root.join("result.txt");
    let image = std::env::current_exe().unwrap();
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut command = wide(&format!(
        "\"{}\" --exact station_child_fixture --ignored --nocapture --test-threads=1",
        image.display()
    ));
    let mut environment = std::env::vars()
        .filter(|(k, _)| {
            [
                "SYSTEMROOT",
                "WINDIR",
                "TEMP",
                "TMP",
                "PATH",
                "USERPROFILE",
                "LOCALAPPDATA",
                "APPDATA",
            ]
            .contains(&k.to_ascii_uppercase().as_str())
        })
        .collect::<Vec<_>>();
    environment.extend([
        ("SANDBOX_DESKTOP_CHILD_MODE".into(), "anonymous".into()),
        ("SANDBOX_DESKTOP_CHILD_CASE".into(), case.into()),
        (
            "SANDBOX_DESKTOP_CHILD_RESULT".into(),
            result.to_string_lossy().into_owned(),
        ),
    ]);
    if let Some(probe) = &probe {
        environment.push((
            "SANDBOX_DESKTOP_PROBE_IMAGE".into(),
            probe
                .0
                .join("desktop-probe.exe")
                .to_string_lossy()
                .into_owned(),
        ));
    }
    environment.sort_by_key(|(k, _)| k.to_ascii_uppercase());
    let mut block = Vec::new();
    for (name, value) in environment {
        block.extend(format!("{name}={value}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    let ok = unsafe {
        CreateProcessWithLogonW(
            wide("SandboxLocalProbe").as_ptr(),
            wide(".").as_ptr(),
            wide("unused-netonly-test-password").as_ptr(),
            LOGON_NETCREDENTIALS_ONLY,
            wide(&image.to_string_lossy()).as_ptr(),
            command.as_mut_ptr(),
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | CREATE_SUSPENDED,
            block.as_ptr().cast(),
            wide(&root.to_string_lossy()).as_ptr(),
            &startup,
            &mut info,
        )
    };
    assert_ne!(ok, 0, "CreateProcessWithLogonW error {}", unsafe {
        windows_sys::Win32::Foundation::GetLastError()
    });
    let process =
        unsafe { OwnedHandle::from_raw(info.hProcess, "CreateProcessWithLogonW").unwrap() };
    let thread = unsafe { OwnedHandle::from_raw(info.hThread, "CreateProcessWithLogonW").unwrap() };
    let job =
        windows_agent_sandbox::windows_backend::JobObject::create(JobLimits::default()).unwrap();
    job.assign(&process).unwrap();
    assert_ne!(unsafe { ResumeThread(thread.raw()) }, u32::MAX);
    let wait = unsafe { WaitForSingleObject(process.raw(), 20000) };
    if wait != 0 {
        job.terminate(99).unwrap();
        panic!("isolated desktop fixture timed out");
    }
    let mut code = 0;
    assert_ne!(unsafe { GetExitCodeProcess(process.raw(), &mut code) }, 0);
    let content = std::fs::read_to_string(&result).unwrap_or_else(|e| e.to_string());
    assert_eq!(code, 0, "isolated {case} failed: {content}");
    let outcome: (String, u32) = serde_json::from_str(&content).unwrap();
    assert!(
        outcome.0 == "passed"
            || outcome.0 == "supported"
            || (case == "restricted" && outcome.0 == "unsupported"),
        "{content}"
    );
    save_report(
        case,
        "fresh-netonly-logon-anonymous-station",
        (&outcome.0, outcome.1),
    );
    std::fs::remove_dir_all(root).unwrap();
}
#[test]
#[ignore = "child fixture: invoked by the desktop tests with an isolated logon ID"]
fn station_child_fixture() {
    unsafe {
        windows_sys::Win32::System::Diagnostics::Debug::SetErrorMode(0x8003);
    }
    assert_eq!(
        std::env::var("SANDBOX_DESKTOP_CHILD_MODE").unwrap(),
        "anonymous"
    );
    let case = std::env::var("SANDBOX_DESKTOP_CHILD_CASE").unwrap();
    let result = std::env::var("SANDBOX_DESKTOP_CHILD_RESULT").unwrap();
    let outcome = std::panic::catch_unwind(|| actual_case(&case));
    match &outcome {
        Ok(outcome) => std::fs::write(result, serde_json::to_vec(outcome).unwrap()).unwrap(),
        Err(payload) => {
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_else(|| "fixture panicked".into());
            std::fs::write(result, message).unwrap();
        }
    }
    assert!(outcome.is_ok());
}
#[test]
fn private_desktop_can_grant_and_restore_its_dacl() {
    execute_case("grant");
}
#[test]
fn strict_gui_result_is_reported_without_compatibility_retry() {
    execute_case("restricted");
}
#[test]
fn appcontainer_child_initializes_user32_and_cng_on_private_desktop() {
    execute_case("appcontainer");
}
#[test]
fn desktop_recovery_uses_the_recorded_station_and_leaf() {
    execute_case("recovery");
}
