//! Windows Service Control Manager lifecycle host.

use std::path::PathBuf;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, OnceLock};

use windows_sys::Win32::Foundation::{ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, GetLastError};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW,
    RegisterServiceCtrlHandlerExW, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

use crate::control::{ControlFrame, ControlMessage, ControlPeerIdentity, ControlReply};
use crate::error::{ErrorStage, SandboxError};
use crate::service_diagnostics::{ServiceDiagnostics, ServiceEvent};
use crate::service_state::ServiceLifecycle;
use crate::windows_backend::ControlPipeServer;

static APPLICATION: OnceLock<Mutex<Option<Box<dyn ServiceApplication>>>> = OnceLock::new();
static CONTROL: OnceLock<Mutex<Option<Sender<ServiceControl>>>> = OnceLock::new();
static CONFIG: OnceLock<ServiceHostConfig> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct ServiceHostConfig {
    pub service_name: String,
    pub runtime_version: String,
    pub state_path: PathBuf,
    pub control_pipe_name: Option<String>,
    pub control_user_sid: Option<String>,
    pub control_min_integrity_level: u32,
}

pub trait ServiceApplication: Send {
    fn start(&mut self) -> Result<(), SandboxError>;
    fn stop(&mut self) -> Result<(), SandboxError>;
    fn handle_control(
        &mut self,
        _peer: &ControlPeerIdentity,
        _frame: ControlFrame,
    ) -> Result<ControlReply, SandboxError> {
        Err(service_error("service application has no control adapter"))
    }
}

pub fn install_service(
    service_name: &str,
    display_name: &str,
    binary_path: &std::path::Path,
    config_path: &std::path::Path,
) -> Result<(), SandboxError> {
    if !binary_path.is_absolute() || !config_path.is_absolute() {
        return Err(service_error(
            "service binary and provisioning config paths must be absolute",
        ));
    }
    if service_name.trim().is_empty() || display_name.trim().is_empty() {
        return Err(service_error("service names must be non-empty"));
    }
    let command_line = format!(
        "{} --service --config {}",
        quote_windows_argument(&binary_path.to_string_lossy()),
        quote_windows_argument(&config_path.to_string_lossy())
    );
    let manager = unsafe {
        OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CREATE_SERVICE,
        )
    };
    if manager.is_null() {
        return Err(
            service_error("OpenSCManagerW failed").with_win32_error(unsafe { GetLastError() })
        );
    }
    let service = unsafe {
        CreateServiceW(
            manager,
            wide(service_name).as_ptr(),
            wide(display_name).as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            wide(&command_line).as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    let result = if service.is_null() {
        Err(service_error("CreateServiceW failed").with_win32_error(unsafe { GetLastError() }))
    } else {
        Ok(())
    };
    if !service.is_null() {
        unsafe {
            let _ = CloseServiceHandle(service);
        }
    }
    unsafe {
        let _ = CloseServiceHandle(manager);
    }
    result
}

pub fn uninstall_service(service_name: &str) -> Result<(), SandboxError> {
    let manager = unsafe {
        OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CREATE_SERVICE,
        )
    };
    if manager.is_null() {
        return Err(
            service_error("OpenSCManagerW failed").with_win32_error(unsafe { GetLastError() })
        );
    }
    let service = unsafe { OpenServiceW(manager, wide(service_name).as_ptr(), SERVICE_ALL_ACCESS) };
    if service.is_null() {
        let code = unsafe { GetLastError() };
        unsafe {
            let _ = CloseServiceHandle(manager);
        }
        if code == 1060 {
            return Ok(());
        }
        return Err(service_error("OpenServiceW failed").with_win32_error(code));
    }
    let result = if unsafe { DeleteService(service) } == 0 {
        Err(service_error("DeleteService failed").with_win32_error(unsafe { GetLastError() }))
    } else {
        Ok(())
    };
    unsafe {
        let _ = CloseServiceHandle(service);
        let _ = CloseServiceHandle(manager);
    }
    result
}

#[derive(Debug, Clone, Copy)]
enum ServiceControl {
    Stop,
}

pub fn run_service(
    application: Box<dyn ServiceApplication>,
    config: ServiceHostConfig,
) -> Result<(), SandboxError> {
    APPLICATION
        .set(Mutex::new(Some(application)))
        .map_err(|_| service_error("service application was already installed"))?;
    CONFIG
        .set(config.clone())
        .map_err(|_| service_error("service host configuration was already installed"))?;
    CONTROL
        .set(Mutex::new(None))
        .map_err(|_| service_error("service control channel was already installed"))?;

    let service_name = config
        .service_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: service_name.as_ptr() as *mut u16,
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        let message = if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            "process is not connected to the Service Control Manager"
        } else {
            "StartServiceCtrlDispatcherW failed"
        };
        let error = SandboxError::new(ErrorStage::Setup, "StartServiceCtrlDispatcherW", message)
            .with_win32_error(code);
        ServiceDiagnostics::new(config.state_path.clone(), &config.runtime_version)?
            .report_failure(ServiceEvent::DispatcherFailed, &error);
        return Err(error);
    }
    Ok(())
}

/// Provisioning and endpoint preparation are one startup transaction. The
/// service cannot publish ready if either persistence sink is unavailable.
fn start_application_transaction<T>(
    application: &mut dyn ServiceApplication,
    diagnostics: &ServiceDiagnostics,
    prepare_endpoint: impl FnOnce() -> Result<T, SandboxError>,
) -> Result<T, SandboxError> {
    let result = (|| {
        diagnostics.transition(ServiceLifecycle::Starting, ServiceEvent::ServiceStarting)?;
        application.start()?;
        diagnostics.event(ServiceLifecycle::Starting, ServiceEvent::ApplicationStarted)?;
        let endpoint = prepare_endpoint()?;
        diagnostics.event(
            ServiceLifecycle::Starting,
            ServiceEvent::ControlEndpointPrepared,
        )?;
        diagnostics.transition(ServiceLifecycle::Ready, ServiceEvent::ServiceReady)?;
        Ok(endpoint)
    })();
    if let Err(error) = &result {
        if let Err(cleanup) = application.stop() {
            diagnostics.report_failure(ServiceEvent::CleanupFailed, &cleanup);
        }
        diagnostics.report_failure(ServiceEvent::StartupFailed, error);
    }
    result
}

fn stop_application(diagnostics: &ServiceDiagnostics) -> Result<(), SandboxError> {
    let result = APPLICATION
        .get()
        .and_then(|application| application.lock().ok())
        .and_then(|mut application| application.as_mut().map(|application| application.stop()))
        .unwrap_or_else(|| Err(service_error("service application missing during cleanup")));
    if let Err(error) = &result {
        diagnostics.report_failure(ServiceEvent::CleanupFailed, error);
    }
    result
}

fn report_stopped(handle: SERVICE_STATUS_HANDLE, diagnostics: &ServiceDiagnostics, exit_code: u32) {
    if let Err(error) = set_status(handle, SERVICE_STOPPED, 0, 0, exit_code) {
        diagnostics.report_failure(ServiceEvent::ScmStatusFailed, &error);
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let Some(config) = CONFIG.get() else { return };
    let diagnostics =
        match ServiceDiagnostics::new(config.state_path.clone(), &config.runtime_version) {
            Ok(diagnostics) => diagnostics,
            Err(error) => {
                eprintln!(
                    "sandbox-broker diagnostics configuration: {:?}",
                    crate::service_diagnostics::FailureSummary::from(&error)
                );
                return;
            }
        };
    let name = wide(&config.service_name);
    let status_handle = unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_handler), std::ptr::null())
    };
    if status_handle.is_null() {
        let error = SandboxError::new(
            ErrorStage::Setup,
            "RegisterServiceCtrlHandlerExW",
            "cannot register service handler",
        )
        .with_win32_error(unsafe { GetLastError() });
        diagnostics.report_failure(ServiceEvent::HandlerRegistrationFailed, &error);
        return;
    }
    if let Err(error) = set_status(status_handle, SERVICE_START_PENDING, 0, 30_000, 0) {
        diagnostics.report_failure(ServiceEvent::ScmStatusFailed, &error);
        report_stopped(status_handle, &diagnostics, error.win32_error.unwrap_or(1));
        return;
    }
    let (sender, receiver) = mpsc::channel();
    if let Some(control) = CONTROL.get() {
        if let Ok(mut slot) = control.lock() {
            *slot = Some(sender);
        }
    }
    let start_result = APPLICATION
        .get()
        .and_then(|application| application.lock().ok())
        .and_then(|mut application| {
            application.as_mut().map(|application| {
                start_application_transaction(application.as_mut(), &diagnostics, || {
                    match (
                        config.control_pipe_name.as_deref(),
                        config.control_user_sid.as_deref(),
                    ) {
                        (Some(name), Some(sid)) => {
                            let server = ControlPipeServer::create(
                                name,
                                sid,
                                config.control_min_integrity_level,
                            )?;
                            ServiceControlListener::prepare(server, dispatch_control_frame)
                                .map(Some)
                        }
                        (None, None) => Ok(None),
                        _ => Err(service_error(
                            "control pipe name and SID must both be configured",
                        )),
                    }
                })
            })
        })
        .unwrap_or_else(|| {
            let error = service_error("service application missing");
            diagnostics.report_failure(ServiceEvent::StartupFailed, &error);
            Err(error)
        });
    let mut listener = match start_result {
        Ok(server) => server,
        Err(error) => {
            report_stopped(status_handle, &diagnostics, error.win32_error.unwrap_or(1));
            return;
        }
    };
    if let Err(error) = set_status(
        status_handle,
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        0,
        0,
    ) {
        if let Some(listener) = &mut listener {
            if let Err(cleanup) = listener.stop() {
                diagnostics.report_failure(ServiceEvent::CleanupFailed, &cleanup);
            }
        }
        let _cleanup_result = stop_application(&diagnostics); // failure is reported by the helper
        diagnostics.report_failure(ServiceEvent::ScmStatusFailed, &error);
        report_stopped(status_handle, &diagnostics, error.win32_error.unwrap_or(1));
        return;
    }
    if let Some(listener) = &mut listener {
        if let Err(error) = listener.activate() {
            if let Err(cleanup) = listener.stop() {
                diagnostics.report_failure(ServiceEvent::CleanupFailed, &cleanup);
            }
            let _cleanup_result = stop_application(&diagnostics);
            diagnostics.report_failure(ServiceEvent::StartupFailed, &error);
            report_stopped(status_handle, &diagnostics, error.win32_error.unwrap_or(1));
            return;
        }
    }
    let stop_signal = loop {
        match receiver.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(_) => break Ok(()),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Err(service_error("service stop channel disconnected"));
            }
            Err(mpsc::RecvTimeoutError::Timeout)
                if listener
                    .as_ref()
                    .is_some_and(ServiceControlListener::is_finished) =>
            {
                break Err(service_error("control listener exited unexpectedly"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    if let Some(listener) = &mut listener {
        listener.request_stop();
    }
    let mut failure = stop_signal.err();
    if let Err(error) = set_status(status_handle, SERVICE_STOP_PENDING, 0, 30_000, 0) {
        diagnostics.report_failure(ServiceEvent::ScmStatusFailed, &error);
        failure.get_or_insert(error);
    }
    if let Err(error) =
        diagnostics.transition(ServiceLifecycle::Stopping, ServiceEvent::ServiceStopping)
    {
        failure.get_or_insert(error);
    }
    // Cleanup is mandatory even if the stopping marker or SCM update fails.
    if let Some(listener) = &mut listener {
        if let Err(error) = listener.stop() {
            diagnostics.report_failure(ServiceEvent::ControlListenerFailed, &error);
            failure.get_or_insert(error);
        }
    }
    if let Err(error) = stop_application(&diagnostics) {
        failure.get_or_insert(error);
    }
    if failure.is_none() {
        if let Err(error) =
            diagnostics.transition(ServiceLifecycle::Stopped, ServiceEvent::ServiceStopped)
        {
            failure = Some(error);
        }
    }
    if let Some(error) = failure {
        diagnostics.report_failure(ServiceEvent::ShutdownFailed, &error);
        report_stopped(status_handle, &diagnostics, error.win32_error.unwrap_or(1));
    } else {
        report_stopped(status_handle, &diagnostics, 0);
    }
}

fn dispatch_control_frame(
    peer: &ControlPeerIdentity,
    frame: ControlFrame,
) -> Result<ControlReply, SandboxError> {
    APPLICATION
        .get()
        .and_then(|application| application.lock().ok())
        .and_then(|mut application| {
            application
                .as_mut()
                .map(|application| application.handle_control(peer, frame))
        })
        .unwrap_or_else(|| Err(service_error("service application missing")))
}

/// Owns the listener thread and its handle through shutdown. Prepared listeners
/// cannot dispatch requests until the host explicitly activates them.
pub struct ServiceControlListener {
    server: Option<Arc<ControlPipeServer>>,
    worker: Option<std::thread::JoinHandle<Result<(), SandboxError>>>,
    activation: Option<Sender<()>>,
}

impl ServiceControlListener {
    pub fn prepare(
        server: ControlPipeServer,
        dispatch: impl FnMut(&ControlPeerIdentity, ControlFrame) -> Result<ControlReply, SandboxError>
        + Send
        + 'static,
    ) -> Result<Self, SandboxError> {
        let server = Arc::new(server);
        let worker_server = Arc::clone(&server);
        let (activation, activated) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("sandbox-control".into())
            .spawn(move || {
                if activated.recv().is_err() {
                    return Ok(());
                }
                run_control_server(&worker_server, dispatch)
            })
            .map_err(|error| {
                service_error("control listener thread creation failed")
                    .with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
            })?;
        Ok(Self {
            server: Some(server),
            worker: Some(worker),
            activation: Some(activation),
        })
    }

    pub fn activate(&mut self) -> Result<(), SandboxError> {
        self.activation
            .take()
            .ok_or_else(|| service_error("listener is stopped or already active"))?
            .send(())
            .map_err(|_| service_error("control listener exited before activation"))
    }

    pub fn is_finished(&self) -> bool {
        self.worker
            .as_ref()
            .is_none_or(std::thread::JoinHandle::is_finished)
    }

    pub fn request_stop(&mut self) {
        self.activation.take(); // Wake a prepared thread that was never activated.
        if let Some(server) = &self.server {
            server.cancel_io();
        }
    }

    pub fn stop(&mut self) -> Result<(), SandboxError> {
        self.request_stop();
        let server = self.server.take();
        let result = match self.worker.take() {
            Some(worker) => worker
                .join()
                .map_err(|_| service_error("control listener panicked"))?,
            None => Ok(()),
        };
        drop(server); // Release the pipe only after all pending I/O has completed.
        result
    }
}

impl Drop for ServiceControlListener {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn run_control_server(
    server: &ControlPipeServer,
    mut dispatch: impl FnMut(&ControlPeerIdentity, ControlFrame) -> Result<ControlReply, SandboxError>,
) -> Result<(), SandboxError> {
    while !server.is_cancelled() {
        let peer = match server.accept_peer() {
            Ok(Some(peer)) => peer,
            Ok(None) => {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            Err(_) if server.is_cancelled() => break,
            Err(error) => return Err(error),
        };
        let mut last_sequence = 0u64;
        let mut reply_sequence = 1u64;
        let mut hello_seen = false;
        let mut request_ids = std::collections::BTreeSet::new();
        while !server.is_cancelled() {
            let frame = match server.read_frame() {
                Ok(frame) => frame,
                Err(_) => break,
            };
            if server.is_cancelled() {
                break;
            }
            let request_id = frame.request_id;
            let request_budget_exceeded = request_ids.len() >= 4_096;
            let result = if frame.sequence <= last_sequence {
                Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ControlServer",
                    "control sequence is duplicated or out of order",
                ))
            } else if request_budget_exceeded {
                Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ControlServer",
                    "control connection exceeded the request-id budget",
                ))
            } else if !request_ids.insert(request_id) {
                Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ControlServer",
                    "control request id was replayed",
                ))
            } else if !hello_seen && !matches!(&frame.message, ControlMessage::Hello { .. }) {
                Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ControlServer",
                    "control Hello is required before service requests",
                ))
            } else if hello_seen && matches!(&frame.message, ControlMessage::Hello { .. }) {
                Err(SandboxError::new(
                    ErrorStage::Ipc,
                    "ControlServer",
                    "control Hello may only be sent once",
                ))
            } else {
                last_sequence = frame.sequence;
                if matches!(&frame.message, ControlMessage::Hello { .. }) {
                    hello_seen = true;
                }
                if server.is_cancelled() {
                    break;
                }
                dispatch(&peer, frame)
            };
            let reply = match result {
                Ok(reply) => reply,
                Err(error) => ControlReply::Error(error),
            };
            if server
                .write_reply(reply_sequence, request_id, reply)
                .is_err()
            {
                break;
            }
            if request_budget_exceeded {
                break;
            }
            reply_sequence = reply_sequence.saturating_add(1);
        }
        server.disconnect()?;
    }
    Ok(())
}

unsafe extern "system" fn service_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
        if let Some(control_sender) = CONTROL.get() {
            if let Ok(sender) = control_sender.lock() {
                if let Some(sender) = sender.as_ref() {
                    let _ = sender.send(ServiceControl::Stop);
                }
            }
        }
    }
    0
}

fn set_status(
    handle: SERVICE_STATUS_HANDLE,
    state: u32,
    accepted: u32,
    wait_hint: u32,
    exit_code: u32,
) -> Result<(), SandboxError> {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: if wait_hint == 0 { 0 } else { 1 },
        dwWaitHint: wait_hint,
    };
    let ok = unsafe { SetServiceStatus(handle, &status) };
    if ok == 0 {
        return Err(SandboxError::new(
            ErrorStage::Setup,
            "SetServiceStatus",
            "service status update failed",
        )
        .with_win32_error(unsafe { GetLastError() }));
    }
    Ok(())
}

fn service_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "WindowsServiceHost", message)
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn quote_windows_argument(value: &str) -> String {
    if !value.is_empty()
        && !value
            .chars()
            .any(|character| character.is_whitespace() || character == '"')
    {
        return value.to_owned();
    }
    format!("\"{}\"", value.replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_install_requires_absolute_inputs() {
        let error = install_service(
            "SandboxTest",
            "Sandbox Test",
            std::path::Path::new("sandbox-broker.exe"),
            std::path::Path::new(r"C:\ProgramData\Sandbox\provisioning.json"),
        )
        .expect_err("relative binary must be rejected before SCM");
        assert!(error.message.contains("absolute"));
    }

    #[test]
    fn service_command_arguments_quote_spaces() {
        assert_eq!(
            quote_windows_argument(r"C:\Program Files\Sandbox\broker.exe"),
            r#""C:\Program Files\Sandbox\broker.exe""#
        );
        assert_eq!(quote_windows_argument("simple"), "simple");
    }
}

#[cfg(test)]
mod startup_transaction_tests {
    use super::*;
    use std::fs;
    use uuid::Uuid;
    struct TestApplication {
        calls: Vec<&'static str>,
        fail_start: bool,
        fail_stop: bool,
    }
    impl ServiceApplication for TestApplication {
        fn start(&mut self) -> Result<(), SandboxError> {
            self.calls.push("start");
            if self.fail_start {
                Err(service_error("sensitive-startup-payload"))
            } else {
                Ok(())
            }
        }
        fn stop(&mut self) -> Result<(), SandboxError> {
            self.calls.push("stop");
            if self.fail_stop {
                Err(service_error("sensitive-cleanup-payload"))
            } else {
                Ok(())
            }
        }
    }
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("service-startup-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn diagnostics(&self) -> ServiceDiagnostics {
            ServiceDiagnostics::new(self.0.join("state.json"), "0.1.0").unwrap()
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn application_failure_always_cleans_up_and_retains_both_failure_records() {
        let dir = Directory::new();
        let diagnostics = dir.diagnostics();
        let mut application = TestApplication {
            calls: vec![],
            fail_start: true,
            fail_stop: true,
        };
        assert!(
            start_application_transaction(
                &mut application,
                &diagnostics,
                || -> Result<(), SandboxError> { panic!("endpoint must not be prepared") }
            )
            .is_err()
        );
        assert_eq!(application.calls, ["start", "stop"]);
        let state = crate::service_state::ServiceState::load(dir.0.join("state.json")).unwrap();
        assert_eq!(state.lifecycle, ServiceLifecycle::Degraded);
        let log = fs::read_to_string(diagnostics.log_path()).unwrap();
        assert!(log.contains("cleanup_failed"));
        assert!(log.contains("startup_failed"));
        assert!(!log.contains("sensitive-"));
        assert!(!log.contains("service_ready"));
    }
    #[test]
    fn endpoint_failure_rolls_back_before_ready() {
        let dir = Directory::new();
        let diagnostics = dir.diagnostics();
        let mut application = TestApplication {
            calls: vec![],
            fail_start: false,
            fail_stop: false,
        };
        assert!(
            start_application_transaction(
                &mut application,
                &diagnostics,
                || -> Result<(), SandboxError> {
                    Err(
                        SandboxError::new(ErrorStage::Ipc, "CreateNamedPipeW", "test failure")
                            .with_win32_error(5),
                    )
                }
            )
            .is_err()
        );
        assert_eq!(application.calls, ["start", "stop"]);
        let state = crate::service_state::ServiceState::load(dir.0.join("state.json")).unwrap();
        assert_eq!(state.error_win32_error, Some(5));
        assert!(
            !fs::read_to_string(diagnostics.log_path())
                .unwrap()
                .contains("service_ready")
        );
    }
    #[test]
    fn marker_failure_after_endpoint_preparation_cleans_up_application() {
        let dir = Directory::new();
        let diagnostics = dir.diagnostics();
        let mut application = TestApplication {
            calls: vec![],
            fail_start: false,
            fail_stop: false,
        };
        assert!(
            start_application_transaction(&mut application, &diagnostics, || {
                fs::remove_file(dir.0.join("state.json")).unwrap();
                fs::create_dir(dir.0.join("state.json")).unwrap();
                Ok(())
            })
            .is_err()
        );
        assert_eq!(application.calls, ["start", "stop"]);
        assert!(
            fs::read_to_string(diagnostics.log_path())
                .unwrap()
                .contains("startup_failed")
        );
    }
}
