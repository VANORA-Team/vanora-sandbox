//! Runner entry point. It only becomes active when launched by the broker with
//! a complete handshake contract; direct invocation remains fail-closed.

#[cfg(windows)]
pub fn main() {
    use crate::ipc::{IpcFrame, IpcMessage, RunnerIdentity};
    use crate::runner_runtime;
    use crate::windows_backend::NamedPipeClient;
    use std::env;
    use std::process;
    use uuid::Uuid;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    let args = env::args().collect::<Vec<_>>();
    let value = |name: &str| {
        args.windows(2)
            .find(|pair| pair[0] == name)
            .map(|pair| pair[1].clone())
    };
    let Some(pipe) = value("--pipe") else {
        eprintln!("sandbox-runner: missing broker pipe; refusing to launch workload");
        process::exit(78);
    };
    let Some(session) = value("--session").and_then(|value| Uuid::parse_str(&value).ok()) else {
        eprintln!("sandbox-runner: invalid session; refusing to launch workload");
        process::exit(78);
    };
    let Some(policy_hash) = value("--policy-hash") else {
        eprintln!("sandbox-runner: missing policy hash; refusing to launch workload");
        process::exit(78);
    };
    let Some(image_hash) = value("--image-hash") else {
        eprintln!("sandbox-runner: missing image hash; refusing to launch workload");
        process::exit(78);
    };
    let max_output_bytes = value("--max-output-bytes")
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(64 * 1024 * 1024);
    let timeout_ms = value("--timeout-ms")
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(30 * 60 * 1000);
    let client = match NamedPipeClient::connect(&pipe) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("sandbox-runner: {error}");
            process::exit(78);
        }
    };
    // After connecting, so the broker sees the pipe close at once rather than
    // waiting for a connection that never comes; before SpawnReady, so a
    // runner that cannot make its workloads' token fails its handshake.
    let launcher = match runner_runtime::WorkloadLauncher::for_runner(value("--session-sid")) {
        Ok(launcher) => launcher,
        Err(error) => {
            // The broker reads the first frame as the handshake and reports
            // this error; the runner's own stderr goes nowhere.
            let _ = client.send_frame(&IpcFrame::new(0, session, IpcMessage::Error(error.clone())));
            eprintln!("sandbox-runner: {error}");
            process::exit(78);
        }
    };
    let pid = unsafe { GetCurrentProcessId() };
    let frame = IpcFrame::new(
        0,
        session,
        IpcMessage::SpawnReady {
            process_id: pid,
            runner: RunnerIdentity {
                pid,
                image_hash,
                policy_hash,
            },
        },
    );
    if let Err(error) = client.send_frame(&frame) {
        eprintln!("sandbox-runner: {error}");
        process::exit(78);
    }
    if let Err(error) = runner_runtime::run(client, session, launcher, max_output_bytes, timeout_ms)
    {
        eprintln!("sandbox-runner: {error}");
        process::exit(78);
    }
}

#[cfg(not(windows))]
pub fn main() {
    eprintln!("sandbox-runner: Windows backend is required; refusing to launch workload");
    std::process::exit(78);
}
