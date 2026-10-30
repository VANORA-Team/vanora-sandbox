//! Small interactive terminal client for the public Agent Sandbox facade.
//!
//! The client only uses the versioned WebSocket API. It never receives or
//! constructs Windows SIDs, native handles, ACLs, credentials or named-pipe
//! paths. Input is line-buffered so it works in PowerShell, cmd and ordinary
//! CI consoles without a platform-specific raw-terminal library.

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use http::HeaderValue;
use serde_json::{Value, json};
use std::{collections::BTreeMap, env, error::Error, process::ExitCode, time::Duration};
use tokio::{
    io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::mpsc,
    time::sleep,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest},
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

#[derive(Debug, Clone)]
struct Config {
    websocket_url: String,
    bearer_token: String,
    policy_id: String,
    policy_hash: String,
    cwd: String,
    shell: Shell,
    read_roots: Vec<String>,
    write_roots: Vec<String>,
    network: NetworkSelection,
    path: Option<String>,
}

#[derive(Debug, Clone, Copy)]
enum Shell {
    Cmd,
    PowerShell,
}

#[derive(Debug, Clone, Copy)]
enum NetworkSelection {
    Registered,
    Offline,
}

impl Shell {
    fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "cmd" => Ok(Self::Cmd),
            "powershell" | "pwsh" => Ok(Self::PowerShell),
            other => Err(format!("unsupported shell {other:?}; use cmd or powershell").into()),
        }
    }
}

impl NetworkSelection {
    fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "policy" | "registered" => Ok(Self::Registered),
            "offline" | "off" => Ok(Self::Offline),
            other => {
                Err(format!("unsupported network mode {other:?}; use policy or offline").into())
            }
        }
    }
}

impl Config {
    fn from_args() -> Result<Self> {
        let mut websocket_url = env::var("AGENT_SANDBOX_WEBSOCKET_URL")
            .unwrap_or_else(|_| "ws://127.0.0.1:8790/v1/stream".into());
        let mut bearer_token = env::var("AGENT_SANDBOX_BEARER_TOKEN").unwrap_or_default();
        let mut policy_id =
            env::var("AGENT_SANDBOX_POLICY_ID").unwrap_or_else(|_| "workspace".into());
        let mut policy_hash = env::var("AGENT_SANDBOX_POLICY_HASH").unwrap_or_default();
        let mut cwd = env::current_dir()?.to_string_lossy().into_owned();
        let mut shell = Shell::Cmd;
        let mut read_roots = Vec::new();
        let mut write_roots = Vec::new();
        let mut network = NetworkSelection::parse(
            &env::var("AGENT_SANDBOX_NETWORK").unwrap_or_else(|_| "policy".into()),
        )?;
        let mut path = env::var("AGENT_SANDBOX_TERMINAL_PATH").ok();
        let args: Vec<String> = env::args().skip(1).collect();
        let mut index = 0;
        while index < args.len() {
            let argument = &args[index];
            if argument == "--help" || argument == "-h" {
                print_help();
                std::process::exit(0);
            }
            let value = |name: &str, index: &mut usize| -> Result<String> {
                *index += 1;
                args.get(*index)
                    .cloned()
                    .ok_or_else(|| format!("missing value for {name}").into())
            };
            match argument.as_str() {
                "--websocket" => websocket_url = value(argument, &mut index)?,
                "--token" => bearer_token = value(argument, &mut index)?,
                "--policy-id" => policy_id = value(argument, &mut index)?,
                "--policy-hash" => policy_hash = value(argument, &mut index)?,
                "--cwd" => cwd = value(argument, &mut index)?,
                "--shell" => shell = Shell::parse(&value(argument, &mut index)?)?,
                "--read-root" => read_roots.push(value(argument, &mut index)?),
                "--write-root" => write_roots.push(value(argument, &mut index)?),
                "--network" => network = NetworkSelection::parse(&value(argument, &mut index)?)?,
                "--path" => path = Some(value(argument, &mut index)?),
                other => return Err(format!("unknown argument {other:?}; use --help").into()),
            }
            index += 1;
        }
        if bearer_token.trim().is_empty() {
            return Err(
                "bearer token is required; set AGENT_SANDBOX_BEARER_TOKEN or pass --token".into(),
            );
        }
        if policy_hash.len() != 64 || !policy_hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("registered policy hash must be a 64-character hexadecimal SHA-256 value; set AGENT_SANDBOX_POLICY_HASH or pass --policy-hash".into());
        }
        if !std::path::Path::new(&cwd).is_absolute() {
            return Err("--cwd must be an absolute path".into());
        }
        for root in read_roots.iter().chain(write_roots.iter()) {
            if !std::path::Path::new(root).is_absolute() {
                return Err(format!("policy root must be absolute: {root}").into());
            }
        }
        Ok(Self {
            websocket_url,
            bearer_token,
            policy_id,
            policy_hash,
            cwd,
            shell,
            read_roots,
            write_roots,
            network,
            path,
        })
    }
}

fn print_help() {
    println!(
        r#"sandbox-terminal - try an interactive Agent Sandbox workload

Environment:
  AGENT_SANDBOX_BEARER_TOKEN   required facade bearer token
  AGENT_SANDBOX_POLICY_HASH    registered policy SHA-256 hash (64 hex chars)
  AGENT_SANDBOX_POLICY_ID      registered policy id (default: workspace)
  AGENT_SANDBOX_WEBSOCKET_URL  default: ws://127.0.0.1:8790/v1/stream

Options:
  --shell cmd|powershell       workload shell (default: cmd)
  --cwd C:\absolute\path       sandbox working directory
  --network policy|offline     use registered network policy or narrow to offline
  --read-root C:\absolute\path  narrow a registered read root (repeatable)
  --write-root C:\absolute\path narrow a registered write root (repeatable)
  --path DIR1;DIR2             PATH passed to the workload (must be policy-allowed)
  --token SECRET               bearer token override
  --policy-id ID               registered policy id override
  --policy-hash HASH           registered policy hash override
  --websocket URL              WebSocket facade URL override

Input is line-buffered. Type commands and press Enter. EOF terminates the
workload and releases the session.
"#
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sandbox-terminal: {error}");
            ExitCode::from(1)
        }
    }
}

async fn run() -> Result {
    let config = Config::from_args()?;
    let mut request = config.websocket_url.clone().into_client_request()?;
    request.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", config.bearer_token))?,
    );
    let (socket, _) = connect_async(request).await?;
    let (mut sink, mut stream) = socket.split();

    send(
        &mut sink,
        json!({
            "op": "create_session",
            "request": {
                "agent_id": "sandbox-terminal",
                "policy": { "kind": "registered", "id": config.policy_id, "hash": config.policy_hash },
                "constraints": {
                    "read_roots": config.read_roots,
                    "write_roots": config.write_roots,
                    "offline": matches!(config.network, NetworkSelection::Offline)
                }
            }
        }),
    )
    .await?;
    let session_reply = next_json(&mut stream).await?;
    ensure_ok(&session_reply, "create_session")?;
    let session_id = session_reply["result"]["session_id"]
        .as_str()
        .ok_or("facade response omitted session_id")?
        .to_owned();

    let (argv, shell_name) = shell_command(config.shell);
    let mut environment = BTreeMap::new();
    if let Some(path) = config.path {
        environment.insert("PATH".to_owned(), path);
    }
    send(
        &mut sink,
        json!({
            "op": "spawn",
            "request": {
                "session_id": session_id,
                "request": {
                    "session_id": session_id,
                    "argv": argv,
                    "cwd": config.cwd,
                    "environment": environment,
                    "tty": true
                }
            }
        }),
    )
    .await?;
    let spawn_reply = next_json(&mut stream).await?;
    ensure_ok(&spawn_reply, "spawn")?;
    eprintln!("sandbox-terminal: connected; shell={shell_name}; type commands and press Enter");

    let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(8);
    tokio::spawn(async move {
        let mut lines = BufReader::new(io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if input_tx
                .send(format!("{line}\r\n").into_bytes())
                .await
                .is_err()
            {
                break;
            }
        }
    });

    send(&mut sink, poll_request(&session_id)).await?;
    let mut exited = false;
    let mut input_closed = false;
    while !exited {
        tokio::select! {
            input = input_rx.recv(), if !input_closed => {
                match input {
                    Some(bytes) => send(&mut sink, json!({"op":"write_stdin","request":{"session_id":session_id,"bytes":bytes}})).await?,
                    None => {
                        input_closed = true;
                        send(&mut sink, json!({"op":"terminate","request":{"session_id":session_id,"reason":"terminal input closed"}})).await?;
                    }
                }
            }
            response = next_json(&mut stream) => {
                let response = response?;
                ensure_ok(&response, "poll/event")?;
                if response["result"].is_null() {
                    continue;
                }
                match response["result"]["type"].as_str().unwrap_or_default() {
                    "started" => {}
                    "stdout" => write_event_bytes(&response, false).await?,
                    "stderr" => write_event_bytes(&response, true).await?,
                    "failed" => return Err(format!("workload failed: {}", response["result"]).into()),
                    "exited" => {
                        exited = true;
                        eprintln!("\nsandbox-terminal: workload exited with code {}", response["result"]["payload"]["code"]);
                    }
                    "no-event" => sleep(Duration::from_millis(25)).await,
                    other => return Err(format!("unknown sandbox event {other:?}").into()),
                }
                if !exited {
                    send(&mut sink, poll_request(&session_id)).await?;
                }
            }
        }
    }
    send(
        &mut sink,
        json!({"op":"release_session","request":{"session_id":session_id}}),
    )
    .await?;
    let release = next_json(&mut stream).await?;
    ensure_ok(&release, "release_session")?;
    Ok(())
}

fn shell_command(shell: Shell) -> (Vec<String>, &'static str) {
    let root = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    match shell {
        Shell::Cmd => (
            vec![
                format!(r"{root}\System32\cmd.exe"),
                "/d".into(),
                "/q".into(),
            ],
            "cmd",
        ),
        Shell::PowerShell => (
            vec![
                format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe"),
                "-NoLogo".into(),
                "-NoProfile".into(),
            ],
            "powershell",
        ),
    }
}

fn poll_request(session_id: &str) -> Value {
    json!({"op":"poll_event","request":{"session_id":session_id}})
}

async fn send<S>(sink: &mut S, value: Value) -> Result
where
    S: Sink<Message> + Unpin,
    S::Error: Error + Send + Sync + 'static,
{
    sink.send(Message::Text(value.to_string().into())).await?;
    Ok(())
}

async fn next_json<S>(stream: &mut S) -> Result<Value>
where
    S: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    while let Some(message) = stream.next().await {
        match message? {
            Message::Text(value) => return Ok(serde_json::from_str(&value)?),
            Message::Close(_) => return Err("facade closed the WebSocket".into()),
            _ => {}
        }
    }
    Err("facade WebSocket ended unexpectedly".into())
}

fn ensure_ok(response: &Value, operation: &str) -> Result {
    if response["ok"].as_bool() == Some(true) {
        Ok(())
    } else {
        Err(format!("{operation} rejected: {}", response["error"]).into())
    }
}

async fn write_event_bytes(response: &Value, stderr: bool) -> Result {
    let bytes: Vec<u8> = response["result"]["payload"]["bytes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("output event did not contain bytes"))?
        .iter()
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| std::io::Error::other("output event contained a non-byte value"))
                .map(|value| value as u8)
        })
        .collect::<std::result::Result<Vec<_>, std::io::Error>>()?;
    if stderr {
        io::stderr().write_all(&bytes).await?;
        io::stderr().flush().await?;
    } else {
        io::stdout().write_all(&bytes).await?;
        io::stdout().flush().await?;
    }
    Ok(())
}
