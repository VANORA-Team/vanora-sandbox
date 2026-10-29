//! Workload loop executed inside the already restricted runner process.

#[cfg(windows)]
use std::io::{Read, Write};
#[cfg(windows)]
use std::process::{Child, Command, Stdio};
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(windows)]
use std::sync::{Arc, Mutex, mpsc};
#[cfg(windows)]
use std::thread;
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use uuid::Uuid;

#[cfg(windows)]
use crate::api::Environment;
#[cfg(windows)]
use crate::error::{ErrorStage, SandboxError};
#[cfg(windows)]
use crate::ipc::{IpcFrame, IpcMessage};
#[cfg(windows)]
use crate::windows_backend::NamedPipeClient;

#[cfg(windows)]
pub fn run(
    client: NamedPipeClient,
    session_id: Uuid,
    max_output_bytes: u64,
    timeout_ms: u64,
) -> Result<(), SandboxError> {
    let client = Arc::new(client);
    let sequence = Arc::new(AtomicU64::new(1));
    let first = client.read_frame()?;
    let IpcMessage::SpawnRequest(request) = first.message else {
        return send_error(
            &client,
            &sequence,
            session_id,
            "first workload frame must be SpawnRequest",
        );
    };
    if request.session_id != session_id {
        return send_error(
            &client,
            &sequence,
            session_id,
            "workload session id mismatch",
        );
    }
    if request.tty {
        return send_error(
            &client,
            &sequence,
            session_id,
            "runner workload TTY must be provisioned through the outer ConPTY",
        );
    }
    let mut child = match spawn_workload(&request.argv, &request.cwd, &request.env) {
        Ok(child) => child,
        Err(error) => {
            let _ = send_frame(
                &client,
                &sequence,
                session_id,
                IpcMessage::Error(error.clone()),
            );
            return Err(error);
        }
    };
    let stdin = Arc::new(Mutex::new(Some(child.stdin.take().ok_or_else(|| {
        runtime_error(ErrorStage::StdioCreate, "workload stdin was not created")
    })?)));
    let child = Arc::new(Mutex::new(child));
    let output_budget = Arc::new(AtomicU64::new(0));
    let output_limit_triggered = Arc::new(AtomicBool::new(false));
    spawn_output_thread(
        child_stdout(&child)?,
        Arc::clone(&child),
        Arc::clone(&client),
        Arc::clone(&sequence),
        Arc::clone(&output_budget),
        Arc::clone(&output_limit_triggered),
        max_output_bytes,
        session_id,
        true,
    );
    spawn_output_thread(
        child_stderr(&child)?,
        Arc::clone(&child),
        Arc::clone(&client),
        Arc::clone(&sequence),
        Arc::clone(&output_budget),
        Arc::clone(&output_limit_triggered),
        max_output_bytes,
        session_id,
        false,
    );

    let timeout_client = Arc::clone(&client);
    let timeout_sequence = Arc::clone(&sequence);
    let timeout_child = Arc::clone(&child);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(timeout_ms));
        let still_running = timeout_child
            .lock()
            .ok()
            .and_then(|mut child| child.try_wait().ok().map(|status| status.is_none()))
            .unwrap_or(false);
        if still_running {
            if let Ok(mut child) = timeout_child.lock() {
                let _ = child.kill();
            }
            let _ = send_error(
                &timeout_client,
                &timeout_sequence,
                session_id,
                "workload exceeded policy timeoutMs",
            );
        }
    });

    let (events_tx, events_rx) = mpsc::channel();
    let reader_client = Arc::clone(&client);
    let reader_tx = events_tx.clone();
    thread::spawn(move || {
        while let Ok(frame) = reader_client.read_frame() {
            if reader_tx.send(RuntimeEvent::Control(frame)).is_err() {
                break;
            }
        }
    });
    let waiter_child = Arc::clone(&child);
    thread::spawn(move || {
        let exit = waiter_child
            .lock()
            .ok()
            .and_then(|mut child| child.wait().ok());
        let _ = events_tx.send(RuntimeEvent::Exited(exit));
    });

    for event in events_rx {
        match event {
            RuntimeEvent::Control(frame) => match frame.message {
                IpcMessage::Stdin(bytes) => {
                    if let Ok(mut stdin) = stdin.lock() {
                        if let Some(stdin) = stdin.as_mut() {
                            let _ = stdin.write_all(&bytes);
                            let _ = stdin.flush();
                        }
                    }
                }
                IpcMessage::CloseStdin => {
                    if let Ok(mut stdin) = stdin.lock() {
                        *stdin = None;
                    }
                }
                IpcMessage::Terminate { reason: _ } => {
                    if let Ok(mut child) = child.lock() {
                        let _ = child.kill();
                    }
                }
                _ => {
                    send_error(
                        &client,
                        &sequence,
                        session_id,
                        "unsupported runner control message",
                    )?;
                }
            },
            RuntimeEvent::Exited(code) => {
                send_frame(
                    &client,
                    &sequence,
                    session_id,
                    IpcMessage::Exit {
                        code: code.and_then(|value| value.code()),
                    },
                )?;
                break;
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
enum RuntimeEvent {
    Control(IpcFrame),
    Exited(Option<std::process::ExitStatus>),
}

#[cfg(windows)]
fn spawn_workload(argv: &[String], cwd: &str, env: &Environment) -> Result<Child, SandboxError> {
    let executable = argv
        .first()
        .ok_or_else(|| runtime_error(ErrorStage::ProcessCreate, "workload argv is empty"))?;
    let executable = crate::policy::normalize_windows_path(executable).map_err(|_| {
        runtime_error(
            ErrorStage::ProcessCreate,
            "workload executable must be an absolute Windows path",
        )
    })?;
    let cwd = crate::policy::normalize_windows_path(cwd).map_err(|_| {
        runtime_error(
            ErrorStage::ProcessCreate,
            "workload cwd must be an absolute Windows path",
        )
    })?;
    if argv.iter().any(|value| value.contains('\0')) {
        return Err(runtime_error(
            ErrorStage::ProcessCreate,
            "workload contains NUL",
        ));
    }
    for (name, value) in &env.values {
        if name.is_empty()
            || !name.bytes().enumerate().all(|(index, byte)| {
                if index == 0 {
                    byte.is_ascii_alphabetic() || byte == b'_'
                } else {
                    byte.is_ascii_alphanumeric() || byte == b'_'
                }
            })
            || value.contains(['\0', '\r', '\n'])
        {
            return Err(runtime_error(
                ErrorStage::ProcessCreate,
                "workload environment contains an invalid entry",
            ));
        }
    }
    let mut command = Command::new(executable);
    command.args(argv.iter().skip(1));
    command.current_dir(cwd);
    command.env_clear();
    command.envs(&env.values);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
        .spawn()
        .map_err(|error| runtime_error(ErrorStage::ProcessCreate, error.to_string()))
}

#[cfg(windows)]
fn child_stdout(child: &Arc<Mutex<Child>>) -> Result<std::process::ChildStdout, SandboxError> {
    child
        .lock()
        .map_err(|_| runtime_error(ErrorStage::StdioCreate, "child store poisoned"))?
        .stdout
        .take()
        .ok_or_else(|| runtime_error(ErrorStage::StdioCreate, "workload stdout missing"))
}

#[cfg(windows)]
fn child_stderr(child: &Arc<Mutex<Child>>) -> Result<std::process::ChildStderr, SandboxError> {
    child
        .lock()
        .map_err(|_| runtime_error(ErrorStage::StdioCreate, "child store poisoned"))?
        .stderr
        .take()
        .ok_or_else(|| runtime_error(ErrorStage::StdioCreate, "workload stderr missing"))
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn spawn_output_thread<R: Read + Send + 'static>(
    mut stream: R,
    child: Arc<Mutex<Child>>,
    client: Arc<NamedPipeClient>,
    sequence: Arc<AtomicU64>,
    output_budget: Arc<AtomicU64>,
    output_limit_triggered: Arc<AtomicBool>,
    max_output_bytes: u64,
    session_id: Uuid,
    stdout: bool,
) {
    thread::spawn(move || {
        let mut buffer = [0u8; 16 * 1024];
        while let Ok(read) = stream.read(&mut buffer) {
            if read == 0 {
                break;
            }
            let consumed = output_budget.fetch_add(read as u64, Ordering::Relaxed);
            if consumed.saturating_add(read as u64) > max_output_bytes {
                if !output_limit_triggered.swap(true, Ordering::AcqRel) {
                    let _ = send_error(
                        &client,
                        &sequence,
                        session_id,
                        "workload output exceeded policy maxOutputBytes",
                    );
                    if let Ok(mut child) = child.lock() {
                        let _ = child.kill();
                    }
                }
                break;
            }
            let message = if stdout {
                IpcMessage::Stdout(buffer[..read].to_vec())
            } else {
                IpcMessage::Stderr(buffer[..read].to_vec())
            };
            let _ = send_frame(&client, &sequence, session_id, message);
        }
    });
}

#[cfg(windows)]
fn send_error(
    client: &NamedPipeClient,
    sequence: &AtomicU64,
    session_id: Uuid,
    message: &str,
) -> Result<(), SandboxError> {
    send_frame(
        client,
        sequence,
        session_id,
        IpcMessage::Error(runtime_error(ErrorStage::ProcessCreate, message)),
    )
}

#[cfg(windows)]
fn send_frame(
    client: &NamedPipeClient,
    sequence: &AtomicU64,
    session_id: Uuid,
    message: IpcMessage,
) -> Result<(), SandboxError> {
    let sequence = sequence.fetch_add(1, Ordering::Relaxed);
    client.send_frame(&IpcFrame::new(sequence, session_id, message))
}

#[cfg(windows)]
fn runtime_error(stage: ErrorStage, message: impl Into<String>) -> SandboxError {
    SandboxError::new(stage, "sandbox-runner", message)
}
