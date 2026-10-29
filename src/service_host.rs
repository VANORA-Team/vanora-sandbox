//! Windows Service Control Manager lifecycle host.

use std::path::PathBuf;
use std::sync::mpsc::{self, Sender};
use std::sync::{Mutex, OnceLock};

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
use crate::service_state::{ServiceLifecycle, ServiceState};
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
        return Err(service_error(message).with_win32_error(code));
    }
    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let Some(config) = CONFIG.get() else { return };
    let name = config
        .service_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let status_handle = unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_handler), std::ptr::null())
    };
    if status_handle.is_null() {
        let _ = write_state(config, ServiceLifecycle::Degraded, None);
        return;
    }
    let _ = set_status(
        status_handle,
        SERVICE_START_PENDING,
        SERVICE_ACCEPT_STOP,
        30_000,
        0,
    );
    let _ = write_state(config, ServiceLifecycle::Starting, None);

    let (sender, receiver) = mpsc::channel();
    if let Some(control) = CONTROL.get() {
        if let Ok(mut slot) = control.lock() {
            *slot = Some(sender);
        }
    }
    let start_result = APPLICATION
        .get()
        .and_then(|application| application.lock().ok())
        .and_then(|mut application| application.as_mut().map(|application| application.start()))
        .unwrap_or_else(|| Err(service_error("service application missing")));
    if let Err(error) = start_result {
        let _ = write_state(config, ServiceLifecycle::Degraded, Some(&error));
        let _ = set_status(
            status_handle,
            SERVICE_STOPPED,
            0,
            0,
            error.win32_error.unwrap_or(1),
        );
        return;
    }
    if write_state(config, ServiceLifecycle::Ready, None).is_err() {
        let error = service_error("failed to persist ready service state");
        let _ = write_state(config, ServiceLifecycle::Degraded, Some(&error));
        let _ = set_status(status_handle, SERVICE_STOPPED, 0, 0, 1);
        return;
    }
    let control_server = match (
        config.control_pipe_name.as_deref(),
        config.control_user_sid.as_deref(),
    ) {
        (Some(pipe_name), Some(user_sid)) => {
            match ControlPipeServer::create(pipe_name, user_sid, config.control_min_integrity_level)
            {
                Ok(server) => Some(server),
                Err(error) => {
                    if let Some(application) = APPLICATION.get() {
                        if let Ok(mut application) = application.lock() {
                            if let Some(application) = application.as_mut() {
                                let _ = application.stop();
                            }
                        }
                    }
                    let _ = write_state(config, ServiceLifecycle::Degraded, Some(&error));
                    let _ = set_status(status_handle, SERVICE_STOPPED, 0, 0, 1);
                    return;
                }
            }
        }
        (None, None) => None,
        _ => {
            let error =
                service_error("control pipe name and control user SID must be configured together");
            if let Some(application) = APPLICATION.get() {
                if let Ok(mut application) = application.lock() {
                    if let Some(application) = application.as_mut() {
                        let _ = application.stop();
                    }
                }
            }
            let _ = write_state(config, ServiceLifecycle::Degraded, Some(&error));
            let _ = set_status(status_handle, SERVICE_STOPPED, 0, 0, 1);
            return;
        }
    };
    if let Some(server) = control_server {
        std::thread::spawn(move || run_control_server(server));
    }
    let _ = set_status(
        status_handle,
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        0,
        0,
    );

    let _ = receiver.recv();
    let _ = set_status(
        status_handle,
        SERVICE_STOP_PENDING,
        SERVICE_ACCEPT_STOP,
        30_000,
        0,
    );
    let _ = write_state(config, ServiceLifecycle::Stopping, None);
    let stop_result = APPLICATION
        .get()
        .and_then(|application| application.lock().ok())
        .and_then(|mut application| application.as_mut().map(|application| application.stop()))
        .unwrap_or_else(|| Err(service_error("service application missing")));
    match stop_result {
        Ok(()) => {
            let _ = write_state(config, ServiceLifecycle::Stopped, None);
            let _ = set_status(status_handle, SERVICE_STOPPED, 0, 0, 0);
        }
        Err(error) => {
            let _ = write_state(config, ServiceLifecycle::Degraded, Some(&error));
            let _ = set_status(
                status_handle,
                SERVICE_STOPPED,
                0,
                0,
                error.win32_error.unwrap_or(1),
            );
        }
    }
}

fn run_control_server(server: ControlPipeServer) {
    loop {
        let peer = match server.accept_peer() {
            Ok(Some(peer)) => peer,
            Ok(None) => {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            Err(_) => break,
        };
        let mut last_sequence = 0u64;
        let mut reply_sequence = 1u64;
        let mut hello_seen = false;
        let mut request_ids = std::collections::BTreeSet::new();
        while let Ok(frame) = server.read_frame() {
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
                APPLICATION
                    .get()
                    .and_then(|application| application.lock().ok())
                    .and_then(|mut application| {
                        application
                            .as_mut()
                            .map(|application| application.handle_control(&peer, frame))
                    })
                    .unwrap_or_else(|| Err(service_error("service application missing")))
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
        let _ = server.disconnect();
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
        return Err(
            service_error("SetServiceStatus failed").with_win32_error(unsafe { GetLastError() })
        );
    }
    Ok(())
}

fn write_state(
    config: &ServiceHostConfig,
    lifecycle: ServiceLifecycle,
    error: Option<&SandboxError>,
) -> Result<(), SandboxError> {
    let mut state = ServiceState::new(&config.runtime_version, lifecycle);
    if let Some(error) = error {
        state = state.with_error(error);
    }
    state.write_atomic(&config.state_path)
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
