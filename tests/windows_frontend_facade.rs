#![cfg(windows)]
#![allow(clippy::result_large_err)]

//! Real Windows Service facade E2E.
//!
//! The administrator fixture starts the native broker first. This test starts
//! the external facade against that authenticated pipe, then exercises all
//! three public transports with independent session lifecycles.

use agent_sandbox::service::grpc;
use futures_util::{SinkExt, StreamExt};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::{env, error::Error, time::Duration};
use tokio::{
    process::{Child, Command},
    time::sleep,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};
use tonic::{Request, metadata::MetadataValue};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

#[tokio::test]
#[ignore = "requires an administrator provisioned Windows Service and named pipe"]
async fn external_facade_http_grpc_websocket_long_flow() -> TestResult {
    let server = env::var("SANDBOX_FACADE_SERVER_EXE")?;
    let pipe = env::var("SANDBOX_FRONTEND_CONTROL_PIPE")?;
    let workspace = env::var("SANDBOX_FRONTEND_WORKSPACE")?;
    let token = env::var("SANDBOX_FRONTEND_BEARER_TOKEN")?;
    let policy_id = env::var("SANDBOX_FRONTEND_POLICY_ID").unwrap_or_else(|_| "workspace".into());
    let policy_hash = env::var("SANDBOX_FRONTEND_POLICY_HASH")?;
    let http_addr = env::var("SANDBOX_FACADE_HTTP_ADDR")?;
    let grpc_addr = env::var("SANDBOX_FACADE_GRPC_ADDR")?;
    let http_url = format!("http://{http_addr}");
    let grpc_url = format!("http://{grpc_addr}");

    let mut child = Command::new(server)
        .args(["--pipe", &pipe, "--http", &http_addr, "--grpc", &grpc_addr])
        .env("AGENT_SANDBOX_BEARER_TOKEN", &token)
        .spawn()?;
    let result = run_protocols(
        &mut child,
        &http_url,
        &grpc_url,
        &token,
        &policy_id,
        &policy_hash,
        &workspace,
    )
    .await;
    stop_child(&mut child).await;
    result
}

async fn run_protocols(
    child: &mut Child,
    http_url: &str,
    grpc_url: &str,
    token: &str,
    policy_id: &str,
    policy_hash: &str,
    workspace: &str,
) -> TestResult {
    let client = Client::new();
    wait_until_ready(child, &client, http_url, token).await?;

    let unauthorized = client
        .get(format!("{http_url}/v1/capabilities"))
        .send()
        .await?;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    http_flow(&client, http_url, token, policy_id, policy_hash, workspace).await?;
    grpc_flow(grpc_url, token, policy_id, policy_hash, workspace).await?;
    websocket_flow(http_url, token, policy_id, policy_hash, workspace).await?;
    Ok(())
}

async fn wait_until_ready(
    child: &mut Child,
    client: &Client,
    http_url: &str,
    token: &str,
) -> TestResult {
    for _ in 0..240 {
        if let Some(status) = child.try_wait()? {
            return Err(format!("facade exited before readiness: {status}").into());
        }
        let response = client
            .get(format!("{http_url}/v1/capabilities"))
            .bearer_auth(token)
            .send()
            .await;
        if let Ok(response) = response {
            if response.status().is_success() {
                return Ok(());
            }
        }
        sleep(Duration::from_millis(250)).await;
    }
    Err("facade readiness timeout".into())
}

fn policy_source(id: &str, hash: &str) -> Value {
    json!({ "kind": "registered", "id": id, "hash": hash })
}

fn spawn_json(session_id: &str, workspace: &str, marker: &str) -> Value {
    let system_root = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    json!({
        "session_id": session_id,
        "argv": [format!(r"{system_root}\System32\cmd.exe"), "/d", "/s", "/c", format!("echo {marker}")],
        "cwd": workspace,
        "environment": {},
        "tty": false
    })
}

async fn http_flow(
    client: &Client,
    base: &str,
    token: &str,
    policy_id: &str,
    policy_hash: &str,
    workspace: &str,
) -> TestResult {
    let session: Value = client
        .post(format!("{base}/v1/sessions"))
        .bearer_auth(token)
        .json(&json!({ "agent_id": "facade-http-e2e", "policy": policy_source(policy_id, policy_hash) }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let id = session["session_id"]
        .as_str()
        .ok_or("HTTP session id missing")?;
    assert_eq!(session["security"]["model_version"], json!(1));
    let _: Value = client
        .post(format!("{base}/v1/sessions/{id}/workloads"))
        .bearer_auth(token)
        .json(&spawn_json(id, workspace, "facade-http-ok"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    poll_http_events(client, base, token, id, "facade-http-ok").await?;
    client
        .delete(format!("{base}/v1/sessions/{id}"))
        .bearer_auth(token)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

async fn poll_http_events(
    client: &Client,
    base: &str,
    token: &str,
    id: &str,
    expected: &str,
) -> TestResult {
    let mut started = false;
    let mut output = false;
    for _ in 0..240 {
        let event: Value = client
            .get(format!("{base}/v1/sessions/{id}/events"))
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        match event["type"].as_str().unwrap_or_default() {
            "started" => started = true,
            "stdout" => {
                output |= String::from_utf8_lossy(
                    event["payload"]["bytes"]
                        .as_array()
                        .map(|values| {
                            values
                                .iter()
                                .filter_map(|value| value.as_u64().map(|value| value as u8))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default()
                        .as_slice(),
                )
                .contains(expected)
            }
            "failed" => return Err(format!("HTTP workload failed: {event}").into()),
            "exited" => {
                if !started || !output || event["payload"]["code"] != json!(0) {
                    return Err(format!("HTTP workload assertions failed: {event}").into());
                }
                return Ok(());
            }
            _ => {}
        }
    }
    Err("HTTP event timeout".into())
}

async fn grpc_flow(
    base: &str,
    token: &str,
    policy_id: &str,
    policy_hash: &str,
    workspace: &str,
) -> TestResult {
    let mut client =
        grpc::agent_sandbox_client::AgentSandboxClient::connect(base.to_owned()).await?;
    let policy = grpc::PolicySource {
        source: Some(grpc::policy_source::Source::Registered(
            grpc::RegisteredPolicy {
                id: policy_id.into(),
                hash: policy_hash.into(),
            },
        )),
    };
    let session = client
        .create_session(auth(
            Request::new(grpc::CreateSessionRequest {
                agent_id: "facade-grpc-e2e".into(),
                policy: Some(policy),
                constraints: None,
            }),
            token,
        ))
        .await?
        .into_inner();
    let session_id = session.session_id.clone();
    let _ = client
        .spawn(auth(
            Request::new(grpc::SpawnRequest {
                session_id: session_id.clone(),
                argv: vec![
                    r"C:\Windows\System32\cmd.exe".into(),
                    "/d".into(),
                    "/s".into(),
                    "/c".into(),
                    "echo facade-grpc-ok".into(),
                ],
                cwd: workspace.into(),
                environment: Default::default(),
                tty: false,
            }),
            token,
        ))
        .await?
        .into_inner();
    let mut started = false;
    let mut output = false;
    for _ in 0..240 {
        let event = client
            .poll_event(auth(
                Request::new(grpc::PollEventRequest {
                    session_id: session_id.clone(),
                }),
                token,
            ))
            .await?
            .into_inner();
        match event.r#type.as_str() {
            "started" => started = true,
            "stdout" => output |= String::from_utf8_lossy(&event.bytes).contains("facade-grpc-ok"),
            "failed" => return Err(format!("gRPC workload failed: {:?}", event.error).into()),
            "exited" => {
                if !started || !output || !event.has_exit_code || event.exit_code != 0 {
                    return Err(format!("gRPC workload assertions failed: {event:?}").into());
                }
                break;
            }
            _ => {}
        }
    }
    client
        .release_session(auth(
            Request::new(grpc::ReleaseSessionRequest { session_id }),
            token,
        ))
        .await?;
    Ok(())
}

async fn websocket_flow(
    http_base: &str,
    token: &str,
    policy_id: &str,
    policy_hash: &str,
    workspace: &str,
) -> TestResult {
    let ws_url = http_base.replacen("http://", "ws://", 1) + "/v1/stream";
    let mut request = ws_url.into_client_request()?;
    request.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}"))?,
    );
    let (mut socket, _) = connect_async(request).await?;
    socket
        .send(Message::Text(
            json!({ "op": "create_session", "request": { "agent_id": "facade-websocket-e2e", "policy": policy_source(policy_id, policy_hash) } })
                .to_string()
                .into(),
        ))
        .await?;
    let session = next_json(&mut socket).await?;
    if !session["ok"].as_bool().unwrap_or(false) {
        return Err(format!("WebSocket create failed: {session}").into());
    }
    let id = session["result"]["session_id"]
        .as_str()
        .ok_or("WebSocket session id missing")?
        .to_string();
    socket
        .send(Message::Text(
            json!({ "op": "spawn", "request": { "session_id": id, "request": spawn_json(&id, workspace, "facade-websocket-ok") } })
                .to_string()
                .into(),
        ))
        .await?;
    let spawn = next_json(&mut socket).await?;
    if !spawn["ok"].as_bool().unwrap_or(false) {
        return Err(format!("WebSocket spawn failed: {spawn}").into());
    }
    let mut started = false;
    let mut output = false;
    for _ in 0..240 {
        socket
            .send(Message::Text(
                json!({ "op": "poll_event", "request": { "session_id": id } })
                    .to_string()
                    .into(),
            ))
            .await?;
        let event = next_json(&mut socket).await?;
        if !event["ok"].as_bool().unwrap_or(false) {
            return Err(format!("WebSocket poll failed: {event}").into());
        }
        match event["result"]["type"].as_str().unwrap_or_default() {
            "started" => started = true,
            "stdout" => {
                output |= String::from_utf8_lossy(
                    &event["result"]["payload"]["bytes"]
                        .as_array()
                        .map(|values| {
                            values
                                .iter()
                                .filter_map(|value| value.as_u64().map(|value| value as u8))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default(),
                )
                .contains("facade-websocket-ok")
            }
            "failed" => return Err(format!("WebSocket workload failed: {event}").into()),
            "exited" => {
                if !started || !output || event["result"]["payload"]["code"] != json!(0) {
                    return Err(format!("WebSocket workload assertions failed: {event}").into());
                }
                break;
            }
            _ => {}
        }
        sleep(Duration::from_millis(25)).await;
    }
    socket
        .send(Message::Text(
            json!({ "op": "release_session", "request": { "session_id": id } })
                .to_string()
                .into(),
        ))
        .await?;
    let release = next_json(&mut socket).await?;
    if !release["ok"].as_bool().unwrap_or(false) {
        return Err(format!("WebSocket release failed: {release}").into());
    }
    Ok(())
}

async fn next_json<S>(socket: &mut tokio_tungstenite::WebSocketStream<S>) -> TestResult<Value>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    while let Some(message) = socket.next().await {
        match message? {
            Message::Text(value) => return Ok(serde_json::from_str(&value)?),
            Message::Close(_) => return Err("WebSocket closed before response".into()),
            _ => {}
        }
    }
    Err("WebSocket ended before response".into())
}

fn auth<T>(mut request: Request<T>, token: &str) -> Request<T> {
    request.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Bearer {token}")).expect("valid authorization metadata"),
    );
    request
}

async fn stop_child(child: &mut Child) {
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill().await;
    }
    let _ = child.wait().await;
}
