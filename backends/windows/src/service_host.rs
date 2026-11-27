//! Windows Service Control Manager lifecycle host.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, GetLastError, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_NONE,
    SC_ACTION_RESTART, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

use crate::api::SessionId;
use crate::control::{ControlFrame, ControlMessage, ControlPeerIdentity, ControlReply};
use crate::error::{ErrorStage, SandboxError};
use crate::service_diagnostics::{ServiceDiagnostics, ServiceEvent};
use crate::service_state::ServiceLifecycle;
use crate::windows_backend::{ControlConnection, ControlPipeServer};

/// Control connections dispatch concurrently under the read side; only
/// start/stop take the write side, after the listener has been joined.
static APPLICATION: OnceLock<RwLock<Option<Box<dyn ServiceApplication>>>> = OnceLock::new();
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

/// `handle_control` and `release_abandoned_session` run concurrently on
/// connection threads; implementations synchronize their own shared state.
pub trait ServiceApplication: Send + Sync {
    fn start(&mut self) -> Result<(), SandboxError>;
    fn stop(&mut self) -> Result<(), SandboxError>;
    fn health_check(&self) -> Result<(), SandboxError> {
        Ok(())
    }
    fn handle_control(
        &self,
        _peer: &ControlPeerIdentity,
        _frame: ControlFrame,
    ) -> Result<ControlReply, SandboxError> {
        Err(service_error("service application has no control adapter"))
    }
    /// Releases a session whose creating connection ended without releasing
    /// it, so a crashed or killed client leaves no runner behind.
    fn release_abandoned_session(
        &self,
        _peer: &ControlPeerIdentity,
        _session_id: SessionId,
    ) -> Result<(), SandboxError> {
        Ok(())
    }
}

/// Request handling shared by all control connections.
pub trait ControlDispatch: Send + Sync + 'static {
    fn dispatch(
        &self,
        peer: &ControlPeerIdentity,
        frame: ControlFrame,
    ) -> Result<ControlReply, SandboxError>;
    /// Called after a connection ends, once per session it created and did
    /// not release.
    fn release_abandoned(&self, _peer: &ControlPeerIdentity, _session_id: SessionId) {}
}

impl<F> ControlDispatch for F
where
    F: Fn(&ControlPeerIdentity, ControlFrame) -> Result<ControlReply, SandboxError>
        + Send
        + Sync
        + 'static,
{
    fn dispatch(
        &self,
        peer: &ControlPeerIdentity,
        frame: ControlFrame,
    ) -> Result<ControlReply, SandboxError> {
        self(peer, frame)
    }
}

/// Dispatch into an application owned by a sidecar.
struct SidecarDispatch(Arc<RwLock<crate::windows_backend::ProvisionedServiceApplication>>);

impl ControlDispatch for SidecarDispatch {
    fn dispatch(
        &self,
        peer: &ControlPeerIdentity,
        frame: ControlFrame,
    ) -> Result<ControlReply, SandboxError> {
        self.0
            .read()
            .map_err(|_| service_error("sidecar application lock poisoned"))?
            .handle_control(peer, frame)
    }

    fn release_abandoned(&self, peer: &ControlPeerIdentity, session_id: SessionId) {
        if let Ok(application) = self.0.read() {
            let _ = application.release_abandoned_session(peer, session_id);
        }
    }
}

/// Dispatch into the SCM-hosted application.
struct ServiceDispatch;

impl ControlDispatch for ServiceDispatch {
    fn dispatch(
        &self,
        peer: &ControlPeerIdentity,
        frame: ControlFrame,
    ) -> Result<ControlReply, SandboxError> {
        with_application(|application| application.handle_control(peer, frame))
    }

    fn release_abandoned(&self, peer: &ControlPeerIdentity, session_id: SessionId) {
        let _ =
            with_application(|application| application.release_abandoned_session(peer, session_id));
    }
}

fn with_application<T>(
    operation: impl FnOnce(&dyn ServiceApplication) -> Result<T, SandboxError>,
) -> Result<T, SandboxError> {
    let application = APPLICATION
        .get()
        .ok_or_else(|| service_error("service application missing"))?
        .read()
        .map_err(|_| service_error("service application lock poisoned"))?;
    operation(
        application
            .as_deref()
            .ok_or_else(|| service_error("service application missing"))?,
    )
}

/// Run the provisioned broker as a sidecar bound to a private pipe. The
/// parent process owns the lifetime; when it exits, the sidecar drains and
/// cleans all sessions before returning.
pub fn run_sidecar(
    config_path: &Path,
    control_pipe: &str,
    parent_pid: u32,
) -> Result<(), SandboxError> {
    if parent_pid == 0 {
        return Err(service_error("sidecar parent PID must be non-zero"));
    }
    if !control_pipe.starts_with(r"\\.\pipe\")
        || control_pipe.contains(['\0', '\r', '\n', '*', '?'])
    {
        return Err(service_error("sidecar control pipe is invalid"));
    }
    let config = crate::service_config::ProvisioningConfig::load(config_path)?;
    let allowed_sid = config
        .control_user_sid
        .clone()
        .ok_or_else(|| service_error("sidecar provisioning must specify control_user_sid"))?;
    let application = Arc::new(RwLock::new(
        crate::windows_backend::ProvisionedServiceApplication::from_config(config.clone())?,
    ));
    application
        .write()
        .map_err(|_| service_error("sidecar application lock poisoned"))?
        .start()?;
    let server = ControlPipeServer::create(
        control_pipe,
        allowed_sid,
        config.control_min_integrity_level,
    )?;
    let mut listener = ServiceControlListener::prepare_dispatch(
        server,
        SidecarDispatch(Arc::clone(&application)),
    )?;
    listener.activate()?;
    while !listener.is_finished() && parent_is_alive(parent_pid) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let listener_error = listener.stop().err();
    let stop_error = application
        .write()
        .map_err(|_| service_error("sidecar application lock poisoned"))?
        .stop()
        .err();
    match (listener_error, stop_error) {
        (None, None) => Ok(()),
        (Some(error), None) | (None, Some(error)) => Err(error),
        (Some(error), Some(_cleanup)) => Err(error),
    }
}

fn parent_is_alive(pid: u32) -> bool {
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let alive = unsafe { WaitForSingleObject(handle, 0) == WAIT_TIMEOUT };
    unsafe { CloseHandle(handle) };
    alive
}

pub const DEFAULT_SERVICE_NAME: &str = "WindowsAgentSandboxBroker";

pub fn validate_service_name(name: &str) -> Result<(), SandboxError> {
    if name.is_empty()
        || name.trim() != name
        || name.encode_utf16().count() > 256
        || name
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | '"'))
    {
        return Err(service_error("invalid Windows service name"));
    }
    Ok(())
}

fn service_command_line(
    service_name: &str,
    binary: &std::path::Path,
    config: &std::path::Path,
) -> Result<String, SandboxError> {
    validate_service_name(service_name)?;
    if !binary.is_absolute() || !config.is_absolute() {
        return Err(service_error(
            "service binary and provisioning config paths must be absolute",
        ));
    }
    Ok(format!(
        "{} --service --service-name {} --config {}",
        quote_windows_argument(&binary.to_string_lossy()),
        quote_windows_argument(service_name),
        quote_windows_argument(&config.to_string_lossy())
    ))
}

fn configure_failure_recovery(
    service: windows_sys::Win32::System::Services::SC_HANDLE,
) -> Result<(), SandboxError> {
    // Bounded crash recovery, with no reboot/command action. Intentional
    // nonzero SERVICE_STOPPED (e.g. invalid setup) must not restart-loop.
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 30000,
        },
        SC_ACTION {
            Type: SC_ACTION_NONE,
            Delay: 0,
        },
    ];
    let config = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86400,
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
        ..Default::default()
    };
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: 0,
    };
    for (level, data) in [
        (
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&config as *const SERVICE_FAILURE_ACTIONSW).cast(),
        ),
        (
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            (&flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast(),
        ),
    ] {
        if unsafe { ChangeServiceConfig2W(service, level, data) } == 0 {
            return Err(SandboxError::new(
                ErrorStage::Setup,
                "ChangeServiceConfig2W",
                "cannot configure bounded service crash recovery",
            )
            .with_win32_error(unsafe { GetLastError() }));
        }
    }
    Ok(())
}

/// Services the broker needs before it can start: the filtering engine that
/// holds its WFP filters, the firewall service whose profiles it checks, and
/// the user profile service that loads the sandbox account's profile. The
/// list is NUL-separated; `wide` adds the final NUL that ends it.
const SERVICE_DEPENDENCIES: &str = "BFE\0MpsSvc\0ProfSvc\0";

/// Makes an installed service start at boot, after its dependencies. Upgrades
/// call this so services installed as manual-start are switched over.
pub fn configure_automatic_start(service_name: &str) -> Result<(), SandboxError> {
    validate_service_name(service_name)?;
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(
            service_error("OpenSCManagerW failed").with_win32_error(unsafe { GetLastError() })
        );
    }
    let service =
        unsafe { OpenServiceW(manager, wide(service_name).as_ptr(), SERVICE_CHANGE_CONFIG) };
    let result = if service.is_null() {
        Err(service_error("OpenServiceW failed").with_win32_error(unsafe { GetLastError() }))
    } else if unsafe {
        ChangeServiceConfigW(
            service,
            SERVICE_NO_CHANGE,
            SERVICE_AUTO_START,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            wide(SERVICE_DEPENDENCIES).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    } == 0
    {
        Err(service_error("ChangeServiceConfigW failed")
            .with_win32_error(unsafe { GetLastError() }))
    } else {
        Ok(())
    };
    unsafe {
        if !service.is_null() {
            let _ = CloseServiceHandle(service);
        }
        let _ = CloseServiceHandle(manager);
    }
    result
}

pub fn install_service(
    service_name: &str,
    display_name: &str,
    binary_path: &std::path::Path,
    config_path: &std::path::Path,
) -> Result<(), SandboxError> {
    let command_line = service_command_line(service_name, binary_path, config_path)?;
    let _binary = crate::windows_backend::open_trusted_file(binary_path)?;
    let _configuration = crate::windows_backend::read_trusted_file(config_path, 1024 * 1024)?;
    if display_name.trim().is_empty() || display_name.contains('\0') {
        return Err(service_error("service names must be non-empty"));
    }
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
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            wide(&command_line).as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            wide(SERVICE_DEPENDENCIES).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    let result = if service.is_null() {
        Err(service_error("CreateServiceW failed").with_win32_error(unsafe { GetLastError() }))
    } else {
        let result = configure_failure_recovery(service);
        if result.is_err() && unsafe { DeleteService(service) } == 0 {
            Err(SandboxError::new(
                ErrorStage::Setup,
                "DeleteService(install rollback)",
                "recovery configuration failed and the newly created service could not be removed",
            )
            .with_win32_error(unsafe { GetLastError() }))
        } else {
            result
        }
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
    validate_service_name(service_name)?;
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

/// The pending phase owns its reporter until it joins. No stale START_PENDING
/// or STOP_PENDING write can arrive after Running/Stopped has been published.
struct PendingStatusPump {
    stop: Option<Sender<()>>,
    worker: Option<std::thread::JoinHandle<Result<(), SandboxError>>>,
}
impl PendingStatusPump {
    fn start(handle: SERVICE_STATUS_HANDLE, state: u32) -> Result<Self, SandboxError> {
        // SCM registration remains live until service_main returns; this pump
        // is joined before that return and before the next state transition.
        let handle_bits = handle as usize;
        Self::with_reporter(std::time::Duration::from_secs(1), move |checkpoint| {
            set_status_checkpoint(
                handle_bits as SERVICE_STATUS_HANDLE,
                state,
                0,
                30_000,
                0,
                checkpoint,
            )
        })
    }
    fn with_reporter(
        interval: std::time::Duration,
        mut report: impl FnMut(u32) -> Result<(), SandboxError> + Send + 'static,
    ) -> Result<Self, SandboxError> {
        if interval.is_zero() {
            return Err(service_error("pending heartbeat interval must be nonzero"));
        }
        report(1)?;
        let (stop, receiver) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("scm-pending-heartbeat".into())
            .spawn(move || {
                let mut checkpoint = 1u32;
                loop {
                    match receiver.recv_timeout(interval) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            checkpoint = checkpoint
                                .checked_add(1)
                                .ok_or_else(|| service_error("SCM pending checkpoint exhausted"))?;
                            report(checkpoint)?;
                        }
                    }
                }
            })
            .map_err(|error| {
                service_error("cannot create SCM heartbeat thread")
                    .with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
            })?;
        Ok(Self {
            stop: Some(stop),
            worker: Some(worker),
        })
    }
    fn stop_and_join(&mut self) -> Result<(), SandboxError> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| service_error("SCM heartbeat thread panicked"))??;
        }
        Ok(())
    }
    fn finish(mut self) -> Result<(), SandboxError> {
        self.stop_and_join()
    }
}
impl Drop for PendingStatusPump {
    fn drop(&mut self) {
        if let Err(error) = self.stop_and_join() {
            eprintln!(
                "sandbox-broker heartbeat cleanup: {:?}",
                crate::service_diagnostics::FailureSummary::from(&error)
            );
        }
    }
}

pub fn run_service(
    application: Box<dyn ServiceApplication>,
    config: ServiceHostConfig,
) -> Result<(), SandboxError> {
    validate_service_name(&config.service_name)?;
    APPLICATION
        .set(RwLock::new(Some(application)))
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
        .and_then(|application| application.write().ok())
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
    let start_pending = match PendingStatusPump::start(status_handle, SERVICE_START_PENDING) {
        Ok(pump) => pump,
        Err(error) => {
            diagnostics.report_failure(ServiceEvent::ScmStatusFailed, &error);
            report_stopped(status_handle, &diagnostics, error.win32_error.unwrap_or(1));
            return;
        }
    };
    let (sender, receiver) = mpsc::channel();
    if let Some(control) = CONTROL.get() {
        if let Ok(mut slot) = control.lock() {
            *slot = Some(sender);
        }
    }
    let mut start_result = APPLICATION
        .get()
        .and_then(|application| application.write().ok())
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
                            ServiceControlListener::prepare_dispatch(server, ServiceDispatch)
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
    if let Err(error) = start_pending.finish() {
        diagnostics.report_failure(ServiceEvent::ScmStatusFailed, &error);
        if let Ok(listener) = &mut start_result {
            if let Some(listener) = listener {
                if let Err(cleanup) = listener.stop() {
                    diagnostics.report_failure(ServiceEvent::CleanupFailed, &cleanup);
                }
            }
            let _cleanup_result = stop_application(&diagnostics);
            // Cleanup errors may have replaced the marker; retain the status
            // failure too, and never allow Running after a failed heartbeat.
            diagnostics.report_failure(ServiceEvent::StartupFailed, &error);
            start_result = Err(error);
        }
    }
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
    let mut last_scoped_health_report: Option<Instant> = None;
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
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(application) = APPLICATION.get() {
                    if let Err(error) = poll_application_health(application) {
                        if error.stage == ErrorStage::Acl && error.resource.is_some() {
                            let report = last_scoped_health_report.is_none_or(|last| {
                                last.elapsed() >= std::time::Duration::from_secs(5)
                            });
                            if report {
                                diagnostics.report_failure(ServiceEvent::SessionDegraded, &error);
                                last_scoped_health_report = Some(Instant::now());
                            }
                            // The coordinator has quarantined the affected
                            // leases. Keep the broker alive for unrelated
                            // sessions and control requests.
                            continue;
                        }
                        break Err(error);
                    }
                }
            }
        }
    };
    if let Some(listener) = &mut listener {
        listener.request_stop();
    }
    let mut failure = stop_signal.err();
    let stop_pending = match PendingStatusPump::start(status_handle, SERVICE_STOP_PENDING) {
        Ok(pump) => Some(pump),
        Err(error) => {
            diagnostics.report_failure(ServiceEvent::ScmStatusFailed, &error);
            failure.get_or_insert(error);
            None
        }
    };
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
    if let Some(pump) = stop_pending {
        if let Err(error) = pump.finish() {
            diagnostics.report_failure(ServiceEvent::ScmStatusFailed, &error);
            failure.get_or_insert(error);
        }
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

fn poll_application_health(
    application: &RwLock<Option<Box<dyn ServiceApplication>>>,
) -> Result<(), SandboxError> {
    match application.try_read() {
        Ok(application) => application
            .as_ref()
            .ok_or_else(|| service_error("service application is missing"))?
            .health_check(),
        // Start or stop owns the application; never stall STOP polling.
        Err(std::sync::TryLockError::WouldBlock) => Ok(()),
        Err(std::sync::TryLockError::Poisoned(_)) => {
            Err(service_error("service application health lock poisoned"))
        }
    }
}

/// Owns the accept thread, and through it every connection thread, until
/// shutdown. Prepared listeners cannot dispatch requests until the host
/// explicitly activates them.
pub struct ServiceControlListener {
    server: Option<Arc<ControlPipeServer>>,
    worker: Option<std::thread::JoinHandle<Result<(), SandboxError>>>,
    activation: Option<Sender<()>>,
}

impl ServiceControlListener {
    /// Prepares a listener whose requests are handled by `dispatch`, called
    /// concurrently from every connection thread.
    pub fn prepare(
        server: ControlPipeServer,
        dispatch: impl Fn(&ControlPeerIdentity, ControlFrame) -> Result<ControlReply, SandboxError>
        + Send
        + Sync
        + 'static,
    ) -> Result<Self, SandboxError> {
        Self::prepare_dispatch(server, dispatch)
    }

    pub fn prepare_dispatch(
        server: ControlPipeServer,
        dispatch: impl ControlDispatch,
    ) -> Result<Self, SandboxError> {
        let server = Arc::new(server);
        let worker_server = Arc::clone(&server);
        let dispatch: Arc<dyn ControlDispatch> = Arc::new(dispatch);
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

/// Accepts clients until the server is cancelled. Each connection is served on
/// its own thread, so a long-polling or slow client never delays another.
/// Before returning, cancels every connection and joins its thread, so no
/// dispatch outlives the listener.
fn run_control_server(
    server: &Arc<ControlPipeServer>,
    dispatch: Arc<dyn ControlDispatch>,
) -> Result<(), SandboxError> {
    let mut connections: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let result = loop {
        if server.is_cancelled() {
            break Ok(());
        }
        let (finished, running): (Vec<_>, Vec<_>) = connections
            .into_iter()
            .partition(std::thread::JoinHandle::is_finished);
        connections = running;
        for handle in finished {
            let _ = handle.join();
        }
        let connection = match server.accept() {
            Ok(Some(connection)) => connection,
            Ok(None) => continue,
            Err(_) if server.is_cancelled() => break Ok(()),
            Err(error) => break Err(error),
        };
        let dispatch = Arc::clone(&dispatch);
        match std::thread::Builder::new()
            .name("sandbox-control-connection".into())
            .spawn(move || serve_connection(connection, dispatch.as_ref()))
        {
            Ok(handle) => connections.push(handle),
            // The connection was dropped with the closure; its client sees
            // the pipe close and the instance returns to the pool.
            Err(_) => continue,
        }
    };
    server.cancel_io();
    for handle in connections {
        let _ = handle.join();
    }
    result
}

/// Sequence numbers already reject replays within a connection; the request
/// id window only catches a client reusing an id with a fresh sequence. It
/// is bounded so a long-lived connection never runs out of request ids.
const REQUEST_ID_WINDOW: usize = 1_024;

fn serve_connection(connection: ControlConnection, dispatch: &dyn ControlDispatch) {
    let mut last_sequence = 0u64;
    let mut reply_sequence = 1u64;
    let mut hello_seen = false;
    let mut recent_ids = VecDeque::with_capacity(REQUEST_ID_WINDOW);
    let mut recent_id_set = HashSet::with_capacity(REQUEST_ID_WINDOW);
    let mut first_identity: Option<ControlPeerIdentity> = None;
    // Sessions this connection created and has not released. They belong to
    // the connection: when it ends for any reason, they are released.
    let mut owned_sessions = BTreeSet::new();
    // A read error is the end of the connection: the client closed its
    // handle, its process exited, or the server is stopping.
    while let Ok(frame) = connection.read_frame() {
        let (peer, token) = match connection.authenticate_read_peer() {
            Ok(authenticated) => authenticated,
            Err(_) => break,
        };
        if let Some(first) = &first_identity {
            if first.user_sid != peer.user_sid || first.integrity_level != peer.integrity_level {
                break;
            }
        } else {
            first_identity = Some(peer.clone());
        }
        let request_id = frame.request_id;
        let result = if frame.sequence <= last_sequence {
            Err(SandboxError::new(
                ErrorStage::Ipc,
                "ControlServer",
                "control sequence is duplicated or out of order",
            ))
        } else if recent_id_set.contains(&request_id) {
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
            recent_id_set.insert(request_id);
            recent_ids.push_back(request_id);
            if recent_ids.len() > REQUEST_ID_WINDOW {
                if let Some(oldest) = recent_ids.pop_front() {
                    recent_id_set.remove(&oldest);
                }
            }
            if matches!(&frame.message, ControlMessage::Hello { .. }) {
                hello_seen = true;
            }
            let creates_session = matches!(&frame.message, ControlMessage::CreateSession { .. });
            let releases_session = match &frame.message {
                ControlMessage::ReleaseSession { session_id } => Some(*session_id),
                _ => None,
            };
            // Whether the caller may open a folder as a workspace depends on
            // what it may do to the folder itself, which only its own token
            // tells; the application never sees the token.
            let frame = ControlFrame {
                message: crate::windows_backend::check_workspace_request(
                    frame.message,
                    token.raw(),
                ),
                ..frame
            };
            // A panic would otherwise end this connection's thread and close
            // the pipe with no word: the client reads a broken pipe, and the
            // service, which has no console, logs nothing. Reply with it.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                dispatch.dispatch(&peer, frame)
            }))
            .unwrap_or_else(|panic| {
                let what = panic
                    .downcast_ref::<&str>()
                    .map(|text| (*text).to_owned())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "an unknown panic".to_owned());
                Err(SandboxError::new(
                    ErrorStage::Setup,
                    "ControlServer",
                    format!("the service failed while handling this request: {what}"),
                ))
            });
            if let (true, Ok(ControlReply::Session(session))) = (creates_session, &result) {
                owned_sessions.insert(session.session_id);
            }
            // The application forgets a session as soon as release starts,
            // even if cleanup later fails and leaves recovery to the broker.
            if let Some(session_id) = releases_session {
                owned_sessions.remove(&session_id);
            }
            result
        };
        let reply = match result {
            Ok(reply) => reply,
            Err(error) => ControlReply::Error(error),
        };
        if connection
            .write_reply(reply_sequence, request_id, reply)
            .is_err()
        {
            break;
        }
        reply_sequence = reply_sequence.saturating_add(1);
    }
    // Return the pipe instance before the potentially slow session cleanup.
    drop(connection);
    if let Some(peer) = first_identity {
        for session_id in owned_sessions {
            dispatch.release_abandoned(&peer, session_id);
        }
    }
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
    set_status_checkpoint(
        handle,
        state,
        accepted,
        wait_hint,
        exit_code,
        if wait_hint == 0 { 0 } else { 1 },
    )
}
fn set_status_checkpoint(
    handle: SERVICE_STATUS_HANDLE,
    state: u32,
    accepted: u32,
    wait_hint: u32,
    exit_code: u32,
    checkpoint: u32,
) -> Result<(), SandboxError> {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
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
    fn sidecar_rejects_invalid_parent_and_pipe_before_loading_config() {
        let error = run_sidecar(
            std::path::Path::new("relative-config.json"),
            "not-a-pipe",
            0,
        )
        .expect_err("invalid sidecar inputs must fail closed");
        assert!(error.message.contains("parent PID"));
    }

    #[test]
    fn service_command_arguments_quote_spaces() {
        assert_eq!(
            quote_windows_argument(r"C:\Program Files\Sandbox\broker.exe"),
            r#""C:\Program Files\Sandbox\broker.exe""#
        );
        assert_eq!(quote_windows_argument("simple"), "simple");
        let command = service_command_line(
            "Sandbox Test",
            std::path::Path::new(r"C:\Program Files\Sandbox\broker.exe"),
            std::path::Path::new(r"C:\Service Data\config.json"),
        )
        .unwrap();
        assert!(command.contains("--service-name \"Sandbox Test\""));
        for bad in ["", "../x", "a\\b", "a\0b", " x", "x\n", "a\"b"] {
            assert!(validate_service_name(bad).is_err());
        }
    }

    #[test]
    fn pending_heartbeat_increments_and_joins_before_next_state() {
        let (sender, receiver) = mpsc::channel();
        let pump = PendingStatusPump::with_reporter(
            std::time::Duration::from_millis(5),
            move |checkpoint| {
                sender.send(checkpoint).unwrap();
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            receiver
                .recv_timeout(std::time::Duration::from_secs(1))
                .unwrap(),
            1
        );
        assert_eq!(
            receiver
                .recv_timeout(std::time::Duration::from_secs(1))
                .unwrap(),
            2
        );
        pump.finish().unwrap();
        while receiver.try_recv().is_ok() {}
        assert!(matches!(
            receiver.recv_timeout(std::time::Duration::from_millis(20)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn pending_status_failure_is_returned_to_readiness_gate() {
        let (sender, receiver) = mpsc::channel();
        let pump = PendingStatusPump::with_reporter(
            std::time::Duration::from_millis(5),
            move |checkpoint| {
                if checkpoint > 1 {
                    sender.send(()).unwrap();
                    return Err(service_error("injected status failure").with_win32_error(6));
                }
                Ok(())
            },
        )
        .unwrap();
        receiver
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap();
        assert_eq!(pump.finish().unwrap_err().win32_error, Some(6));
    }
    struct BrokenProfile;
    impl ServiceApplication for BrokenProfile {
        fn start(&mut self) -> Result<(), SandboxError> {
            Ok(())
        }
        fn stop(&mut self) -> Result<(), SandboxError> {
            Ok(())
        }
        fn health_check(&self) -> Result<(), SandboxError> {
            Err(service_error("profile guardian lost").with_win32_error(6))
        }
    }

    #[test]
    fn health_failure_is_observed_while_dispatches_hold_the_application() {
        let application: Arc<RwLock<Option<Box<dyn ServiceApplication>>>> =
            Arc::new(RwLock::new(Some(Box::new(BrokenProfile))));
        let dispatch = application.read().unwrap();
        let copy = Arc::clone(&application);
        let (sender, receiver) = mpsc::channel();
        let worker =
            std::thread::spawn(move || sender.send(poll_application_health(&copy)).unwrap());
        assert_eq!(
            receiver
                .recv_timeout(std::time::Duration::from_secs(1))
                .unwrap()
                .unwrap_err()
                .win32_error,
            Some(6)
        );
        drop(dispatch);
        worker.join().unwrap();
    }

    #[test]
    fn health_poll_never_waits_on_start_or_stop() {
        let application: Arc<RwLock<Option<Box<dyn ServiceApplication>>>> =
            Arc::new(RwLock::new(Some(Box::new(BrokenProfile))));
        let lifecycle = application.write().unwrap();
        let copy = Arc::clone(&application);
        let (sender, receiver) = mpsc::channel();
        let worker =
            std::thread::spawn(move || sender.send(poll_application_health(&copy)).unwrap());
        assert!(
            receiver
                .recv_timeout(std::time::Duration::from_secs(1))
                .unwrap()
                .is_ok()
        );
        drop(lifecycle);
        worker.join().unwrap();
        assert_eq!(
            poll_application_health(&application)
                .unwrap_err()
                .win32_error,
            Some(6)
        );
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
