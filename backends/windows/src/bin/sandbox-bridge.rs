//! JSON-lines bridge used by JavaScript hosts.
//!
//! The bridge keeps the authenticated Windows host-client in Rust. It never
//! accepts an executable path as authority: the shell executable is selected by
//! the registered tool policy and the submitted command is only an argument.

#[cfg(windows)]
use agent_sandbox::host_client::WindowsHostTransport;
#[cfg(windows)]
use agent_sandbox_frontend::SandboxEvent;
#[cfg(windows)]
use agent_sandbox_frontend::host_client::RunOptions;
#[cfg(windows)]
use serde::Deserialize;
#[cfg(windows)]
use std::io::{self, BufRead, Write};

#[cfg(windows)]
#[derive(Debug, Deserialize)]
struct Request {
    command: String,
    cwd: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    network_access: bool,
    profile: Option<String>,
    pipe_name: Option<String>,
    broker_path: Option<String>,
    trusted_config: Option<String>,
    #[serde(default = "default_shell")]
    shell: String,
}

#[cfg(windows)]
fn default_shell() -> String {
    "powershell".into()
}

#[cfg(windows)]
fn main() {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) if !line.trim().is_empty() => line,
            Ok(_) => continue,
            Err(error) => {
                emit_error(error.to_string());
                break;
            }
        };
        let request = match serde_json::from_str::<Request>(&line) {
            Ok(request) => request,
            Err(error) => {
                emit_error(format!("invalid bridge request: {error}"));
                continue;
            }
        };
        if let Err(error) = run(request) {
            emit_error(error);
        }
    }
}

#[cfg(windows)]
fn run(request: Request) -> Result<(), String> {
    let profile = request.profile.unwrap_or_else(|| "workspace".into());
    let host = if let Some(pipe) = request.pipe_name {
        WindowsHostTransport::connect_service_host(profile, &pipe)
    } else if let (Some(broker), Some(config)) = (request.broker_path, request.trusted_config) {
        WindowsHostTransport::connect_sidecar_host(
            profile,
            std::path::Path::new(&broker),
            std::path::Path::new(&config),
            None,
        )
    } else {
        return Err("bridge requires pipe_name or broker_path/trusted_config".into());
    }
    .map_err(|error| error.to_string())?;
    let mut options = RunOptions::new(request.cwd);
    options.timeout = request.timeout_ms.map(std::time::Duration::from_millis);
    options.network = Some(if request.network_access {
        agent_sandbox_frontend::NetworkMode::Unrestricted
    } else {
        agent_sandbox_frontend::NetworkMode::Offline
    });
    let shell = request
        .env
        .get("VANORA_SANDBOX_SHELL")
        .cloned()
        .unwrap_or(request.shell);
    const ALLOWED_ENVIRONMENT: [&str; 7] = [
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "COMSPEC",
        "TEMP",
        "TMP",
        "CI",
    ];
    options.environment = request
        .env
        .into_iter()
        .filter(|(name, _)| {
            name != "VANORA_SANDBOX_SHELL"
                && ALLOWED_ENVIRONMENT
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(name))
        })
        .collect();
    let shell_name = std::path::Path::new(&shell)
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or(&shell)
        .to_ascii_lowercase();
    let command = if shell_name == "powershell" || shell_name == "pwsh" {
        vec![
            shell,
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            request.command,
        ]
    } else if shell_name == "cmd" {
        vec![
            shell,
            "/d".into(),
            "/s".into(),
            "/c".into(),
            request.command,
        ]
    } else {
        vec![shell, "-c".into(), request.command]
    };
    let mut workload = host
        .run(&command, options)
        .map_err(|error| error.to_string())?;
    for event in workload.events() {
        let event = match event {
            Ok(event) => event,
            Err(error) => {
                let _ = host.close();
                return Err(error.to_string());
            }
        };
        match event {
            SandboxEvent::Stdout { bytes, .. } => {
                emit("stdout", Some(&String::from_utf8_lossy(&bytes)), None)
            }
            SandboxEvent::Stderr { bytes, .. } => {
                emit("stderr", Some(&String::from_utf8_lossy(&bytes)), None)
            }
            SandboxEvent::Exited { code, .. } => {
                emit("exit", None, code.map(|value| value as i64));
                break;
            }
            SandboxEvent::Failed { error, .. } => {
                let _ = host.close();
                return Err(error.message);
            }
            SandboxEvent::Started { .. } | SandboxEvent::NoEvent => {}
        }
    }
    match host.close() {
        Ok(()) => Ok(()),
        Err(error) => {
            // Workload output and its exit event have already been emitted.
            // Cleanup is a separate lifecycle phase and must not be reported
            // as if the command transport had failed.
            emit_cleanup_error(&error);
            Ok(())
        }
    }
}

#[cfg(windows)]
fn emit(kind: &str, data: Option<&str>, code: Option<i64>) {
    let mut value = serde_json::json!({ "type": kind });
    if let Some(data) = data {
        value["data"] = serde_json::Value::String(data.into());
    }
    if let Some(code) = code {
        value["code"] = serde_json::Value::Number(code.into());
    }
    println!("{}", value);
    let _ = io::stdout().flush();
}

#[cfg(windows)]
fn emit_error(message: String) {
    emit("error", Some(&message), None);
}

#[cfg(windows)]
fn emit_cleanup_error(error: &agent_sandbox_frontend::host_client::HostError) {
    let value = serde_json::json!({
        "type": "cleanup",
        "status": "failed",
        "stage": format!("{:?}", error.stage),
        "message": error.message,
        "recovery_required": matches!(
            error.stage,
            agent_sandbox_frontend::host_client::HostErrorStage::CleanupFailed
                | agent_sandbox_frontend::host_client::HostErrorStage::RecoveryRequired
        ),
    });
    println!("{}", value);
    let _ = io::stdout().flush();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("sandbox-bridge is only available on Windows");
    std::process::exit(78);
}
