//! Versioned external service boundary for the portable sandbox contract.
//!
//! HTTP and WebSocket use the serde JSON contract. gRPC uses the protobuf in
//! `proto/agent_sandbox.proto`. All three transports call the same frontend
//! coordinator, require bearer authentication, and never expose native
//! handles, SIDs, ACL masks or credentials.

use crate::{
    AgentSandbox, BackendCapabilities, CreateSessionRequest, ErrorStage, Policy, PolicySource,
    SandboxBackend, SandboxError, SandboxEvent, Session, SessionConstraints, SessionId,
    SpawnRequest, Workload,
};
use axum::{
    Json, Router,
    extract::{
        Path, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::Mutex;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{
    Request, Response as GrpcResponse, Status, metadata::MetadataValue, transport::Server,
};
use uuid::Uuid;

pub const API_VERSION: &str = "v1";

#[derive(Debug, Clone)]
pub struct ServiceConfig {
    pub http_addr: SocketAddr,
    pub grpc_addr: SocketAddr,
    /// A non-empty bearer token is mandatory. There is no anonymous mode.
    pub bearer_token: String,
}

impl ServiceConfig {
    pub fn new(
        http_addr: SocketAddr,
        grpc_addr: SocketAddr,
        bearer_token: impl Into<String>,
    ) -> Result<Self, ServiceError> {
        let bearer_token = bearer_token.into();
        if bearer_token.trim().is_empty() {
            return Err(ServiceError::Configuration(
                "bearer token cannot be empty".into(),
            ));
        }
        Ok(Self {
            http_addr,
            grpc_addr,
            bearer_token,
        })
    }
}

#[derive(Debug)]
pub enum ServiceError {
    Configuration(String),
    Io(std::io::Error),
    Transport(tonic::transport::Error),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Configuration(value) => write!(f, "configuration: {value}"),
            Self::Io(value) => write!(f, "io: {value}"),
            Self::Transport(value) => write!(f, "transport: {value}"),
        }
    }
}
impl std::error::Error for ServiceError {}

struct ServiceState<B> {
    sandbox: Arc<Mutex<AgentSandbox<B>>>,
    bearer_token: Arc<String>,
}
impl<B> Clone for ServiceState<B> {
    fn clone(&self) -> Self {
        Self {
            sandbox: self.sandbox.clone(),
            bearer_token: self.bearer_token.clone(),
        }
    }
}

/// Run HTTP, WebSocket and gRPC listeners until one listener fails.
pub async fn serve<B>(backend: B, config: ServiceConfig) -> Result<(), ServiceError>
where
    B: SandboxBackend + Send + 'static,
{
    let state = ServiceState {
        sandbox: Arc::new(Mutex::new(AgentSandbox::new(backend))),
        bearer_token: Arc::new(config.bearer_token.clone()),
    };
    let http_listener = tokio::net::TcpListener::bind(config.http_addr)
        .await
        .map_err(ServiceError::Io)?;
    let grpc_listener = tokio::net::TcpListener::bind(config.grpc_addr)
        .await
        .map_err(ServiceError::Io)?;
    let http_app = http_router(state.clone());
    let grpc_service = grpc::agent_sandbox_server::AgentSandboxServer::new(GrpcApi { state });
    let http = axum::serve(http_listener, http_app);
    let grpc = Server::builder()
        .add_service(grpc_service)
        .serve_with_incoming(TcpListenerStream::new(grpc_listener));
    tokio::try_join!(async { http.await.map_err(ServiceError::Io) }, async {
        grpc.await.map_err(ServiceError::Transport)
    },)
    .map(|_| ())
}

fn http_router<B>(state: ServiceState<B>) -> Router
where
    B: SandboxBackend + Send + 'static,
{
    Router::new()
        .route("/v1/capabilities", get(capabilities::<B>))
        .route("/v1/sessions", post(create_session::<B>))
        .route("/v1/sessions/{id}/workloads", post(spawn::<B>))
        .route("/v1/sessions/{id}/events", get(poll_event::<B>))
        .route("/v1/sessions/{id}/stdin", post(write_stdin::<B>))
        .route("/v1/sessions/{id}/terminate", post(terminate::<B>))
        .route("/v1/sessions/{id}", delete(release_session::<B>))
        .route("/v1/stream", get(websocket::<B>))
        .with_state(state)
}

fn authorized(headers: &HeaderMap, token: &str) -> Result<(), HttpError> {
    let expected = format!("Bearer {token}");
    let Some(actual) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return Err(HttpError::unauthorized());
    };
    if actual != expected {
        return Err(HttpError::unauthorized());
    }
    Ok(())
}

async fn capabilities<B: SandboxBackend + Send + 'static>(
    State(state): State<ServiceState<B>>,
    headers: HeaderMap,
) -> Result<Json<BackendCapabilities>, HttpError> {
    authorized(&headers, &state.bearer_token)?;
    Ok(Json(state.sandbox.lock().await.capabilities()))
}

async fn create_session<B: SandboxBackend + Send + 'static>(
    State(state): State<ServiceState<B>>,
    headers: HeaderMap,
    Json(request): Json<CreateSessionRequest>,
) -> Result<Json<Session>, HttpError> {
    authorized(&headers, &state.bearer_token)?;
    Ok(Json(
        state
            .sandbox
            .lock()
            .await
            .create_session(request)
            .map_err(HttpError::from)?,
    ))
}

async fn spawn<B: SandboxBackend + Send + 'static>(
    State(state): State<ServiceState<B>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut request): Json<SpawnRequest>,
) -> Result<Json<Workload>, HttpError> {
    authorized(&headers, &state.bearer_token)?;
    request.session_id = parse_id(&id)?;
    Ok(Json(
        state
            .sandbox
            .lock()
            .await
            .spawn(request)
            .map_err(HttpError::from)?,
    ))
}

async fn poll_event<B: SandboxBackend + Send + 'static>(
    State(state): State<ServiceState<B>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<SandboxEvent>, HttpError> {
    authorized(&headers, &state.bearer_token)?;
    Ok(Json(
        state
            .sandbox
            .lock()
            .await
            .poll_event(parse_id(&id)?)
            .map_err(HttpError::from)?,
    ))
}

#[derive(Debug, Deserialize)]
struct StdinBody {
    bytes: Vec<u8>,
}

async fn write_stdin<B: SandboxBackend + Send + 'static>(
    State(state): State<ServiceState<B>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<StdinBody>,
) -> Result<StatusCode, HttpError> {
    authorized(&headers, &state.bearer_token)?;
    state
        .sandbox
        .lock()
        .await
        .write_stdin(parse_id(&id)?, body.bytes)
        .map_err(HttpError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct TerminateBody {
    reason: String,
}

async fn terminate<B: SandboxBackend + Send + 'static>(
    State(state): State<ServiceState<B>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<TerminateBody>,
) -> Result<StatusCode, HttpError> {
    authorized(&headers, &state.bearer_token)?;
    state
        .sandbox
        .lock()
        .await
        .terminate(parse_id(&id)?, &body.reason)
        .map_err(HttpError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn release_session<B: SandboxBackend + Send + 'static>(
    State(state): State<ServiceState<B>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, HttpError> {
    authorized(&headers, &state.bearer_token)?;
    state
        .sandbox
        .lock()
        .await
        .release_session(parse_id(&id)?)
        .map_err(HttpError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn websocket<B: SandboxBackend + Send + 'static>(
    State(state): State<ServiceState<B>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, HttpError> {
    authorized(&headers, &state.bearer_token)?;
    Ok(ws
        .on_upgrade(move |socket| websocket_loop(socket, state))
        .into_response())
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", content = "request", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
enum WsRequest {
    Capabilities,
    CreateSession(CreateSessionRequest),
    Spawn {
        session_id: SessionId,
        request: SpawnRequest,
    },
    PollEvent {
        session_id: SessionId,
    },
    WriteStdin {
        session_id: SessionId,
        bytes: Vec<u8>,
    },
    Terminate {
        session_id: SessionId,
        reason: String,
    },
    ReleaseSession {
        session_id: SessionId,
    },
}

#[derive(Debug, Serialize)]
struct WsResponse<T: Serialize> {
    ok: bool,
    result: Option<T>,
    error: Option<SandboxError>,
}

async fn websocket_loop<B: SandboxBackend + Send + 'static>(
    mut socket: WebSocket,
    state: ServiceState<B>,
) {
    while let Some(Ok(Message::Text(text))) = socket.recv().await {
        let response = match serde_json::from_str::<WsRequest>(&text) {
            Ok(request) => dispatch_ws(request, &state).await,
            Err(error) => WsResponse {
                ok: false,
                result: None::<serde_json::Value>,
                error: Some(SandboxError {
                    stage: ErrorStage::Transport,
                    message: format!("invalid websocket request: {error}"),
                    backend: None,
                    retryable: false,
                }),
            },
        };
        if socket
            .send(Message::Text(
                serde_json::to_string(&response).unwrap_or_default().into(),
            ))
            .await
            .is_err()
        {
            break;
        }
    }
}

async fn dispatch_ws<B: SandboxBackend + Send + 'static>(
    request: WsRequest,
    state: &ServiceState<B>,
) -> WsResponse<serde_json::Value> {
    match request {
        WsRequest::Capabilities => ws_ok(state.sandbox.lock().await.capabilities()),
        WsRequest::CreateSession(request) => {
            ws_result(state.sandbox.lock().await.create_session(request))
        }
        WsRequest::Spawn {
            session_id,
            mut request,
        } => {
            request.session_id = session_id;
            ws_result(state.sandbox.lock().await.spawn(request))
        }
        WsRequest::PollEvent { session_id } => {
            ws_result(state.sandbox.lock().await.poll_event(session_id))
        }
        WsRequest::WriteStdin { session_id, bytes } => ws_result(
            state
                .sandbox
                .lock()
                .await
                .write_stdin(session_id, bytes)
                .map(|_| ()),
        ),
        WsRequest::Terminate { session_id, reason } => ws_result(
            state
                .sandbox
                .lock()
                .await
                .terminate(session_id, &reason)
                .map(|_| ()),
        ),
        WsRequest::ReleaseSession { session_id } => ws_result(
            state
                .sandbox
                .lock()
                .await
                .release_session(session_id)
                .map(|_| ()),
        ),
    }
}

fn ws_ok<T: Serialize>(value: T) -> WsResponse<serde_json::Value> {
    WsResponse {
        ok: true,
        result: serde_json::to_value(value).ok(),
        error: None,
    }
}

fn ws_result<T: Serialize>(value: Result<T, SandboxError>) -> WsResponse<serde_json::Value> {
    match value {
        Ok(value) => ws_ok(value),
        Err(error) => WsResponse {
            ok: false,
            result: None,
            error: Some(error),
        },
    }
}

#[derive(Debug, Serialize)]
struct HttpErrorBody {
    error: SandboxError,
}

#[derive(Debug)]
struct HttpError {
    status: StatusCode,
    error: SandboxError,
}
impl HttpError {
    fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: SandboxError {
                stage: ErrorStage::Authorization,
                message: "missing or invalid bearer token".into(),
                backend: None,
                retryable: false,
            },
        }
    }
}
impl From<SandboxError> for HttpError {
    fn from(error: SandboxError) -> Self {
        let status = match error.stage {
            ErrorStage::Authorization => StatusCode::FORBIDDEN,
            ErrorStage::Session => StatusCode::NOT_FOUND,
            ErrorStage::Unsupported => StatusCode::NOT_IMPLEMENTED,
            _ => StatusCode::BAD_REQUEST,
        };
        Self { status, error }
    }
}
impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        (self.status, Json(HttpErrorBody { error: self.error })).into_response()
    }
}

fn parse_id(value: &str) -> Result<Uuid, HttpError> {
    Uuid::parse_str(value).map_err(|error| {
        HttpError::from(SandboxError {
            stage: ErrorStage::Session,
            message: format!("invalid session id: {error}"),
            backend: None,
            retryable: false,
        })
    })
}

pub mod grpc {
    tonic::include_proto!("agent.sandbox.v1");
}

struct GrpcApi<B> {
    state: ServiceState<B>,
}

#[tonic::async_trait]
impl<B: SandboxBackend + Send + 'static> grpc::agent_sandbox_server::AgentSandbox for GrpcApi<B> {
    async fn get_capabilities(
        &self,
        request: Request<grpc::GetCapabilitiesRequest>,
    ) -> Result<GrpcResponse<grpc::Capabilities>, Status> {
        self.auth(&request)?;
        Ok(GrpcResponse::new(capabilities_to_proto(
            self.state.sandbox.lock().await.capabilities(),
        )))
    }
    async fn create_session(
        &self,
        request: Request<grpc::CreateSessionRequest>,
    ) -> Result<GrpcResponse<grpc::Session>, Status> {
        self.auth(&request)?;
        let request = request.into_inner();
        let policy = request
            .policy
            .ok_or_else(|| Status::invalid_argument("policy is required"))?;
        let policy = match policy
            .source
            .ok_or_else(|| Status::invalid_argument("policy source is required"))?
        {
            grpc::policy_source::Source::Inline(value) => PolicySource::Inline(
                serde_json::from_str(&value.json)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?,
            ),
            grpc::policy_source::Source::Registered(value) => PolicySource::Registered {
                id: value.id,
                hash: value.hash,
            },
        };
        let session = self
            .state
            .sandbox
            .lock()
            .await
            .create_session(CreateSessionRequest {
                agent_id: request.agent_id,
                policy,
                constraints: request
                    .constraints
                    .map(map_grpc_constraints)
                    .unwrap_or_default(),
            })
            .map_err(status_from_error)?;
        Ok(GrpcResponse::new(session_to_proto(session)))
    }
    async fn spawn(
        &self,
        request: Request<grpc::SpawnRequest>,
    ) -> Result<GrpcResponse<grpc::Workload>, Status> {
        self.auth(&request)?;
        let request = request.into_inner();
        let session_id = parse_uuid(&request.session_id)?;
        let workload = self
            .state
            .sandbox
            .lock()
            .await
            .spawn(SpawnRequest {
                session_id,
                argv: request.argv,
                cwd: request.cwd,
                environment: request.environment.into_iter().collect(),
                tty: request.tty,
            })
            .map_err(status_from_error)?;
        Ok(GrpcResponse::new(workload_to_proto(workload)))
    }
    async fn poll_event(
        &self,
        request: Request<grpc::PollEventRequest>,
    ) -> Result<GrpcResponse<grpc::Event>, Status> {
        self.auth(&request)?;
        let event = self
            .state
            .sandbox
            .lock()
            .await
            .poll_event(parse_uuid(&request.get_ref().session_id)?)
            .map_err(status_from_error)?;
        Ok(GrpcResponse::new(event_to_proto(event)))
    }
    async fn write_stdin(
        &self,
        request: Request<grpc::WriteStdinRequest>,
    ) -> Result<GrpcResponse<grpc::Accepted>, Status> {
        self.auth(&request)?;
        let request = request.into_inner();
        self.state
            .sandbox
            .lock()
            .await
            .write_stdin(parse_uuid(&request.session_id)?, request.bytes)
            .map_err(status_from_error)?;
        Ok(GrpcResponse::new(grpc::Accepted {}))
    }
    async fn terminate(
        &self,
        request: Request<grpc::TerminateRequest>,
    ) -> Result<GrpcResponse<grpc::Accepted>, Status> {
        self.auth(&request)?;
        let request = request.into_inner();
        self.state
            .sandbox
            .lock()
            .await
            .terminate(parse_uuid(&request.session_id)?, &request.reason)
            .map_err(status_from_error)?;
        Ok(GrpcResponse::new(grpc::Accepted {}))
    }
    async fn release_session(
        &self,
        request: Request<grpc::ReleaseSessionRequest>,
    ) -> Result<GrpcResponse<grpc::Accepted>, Status> {
        self.auth(&request)?;
        let session_id = parse_uuid(&request.get_ref().session_id)?;
        self.state
            .sandbox
            .lock()
            .await
            .release_session(session_id)
            .map_err(status_from_error)?;
        Ok(GrpcResponse::new(grpc::Accepted {}))
    }
}

fn map_grpc_constraints(value: grpc::SessionConstraints) -> SessionConstraints {
    SessionConstraints {
        read_roots: (!value.read_roots.is_empty()).then_some(value.read_roots),
        write_roots: (!value.write_roots.is_empty()).then_some(value.write_roots),
        max_processes: value.has_max_processes.then_some(value.max_processes),
        max_output_bytes: value.has_max_output_bytes.then_some(value.max_output_bytes),
        timeout_ms: value.has_timeout_ms.then_some(value.timeout_ms),
        offline: value.offline,
        disable_local_binding: value.disable_local_binding,
        environment_allow: (!value.environment_allow.is_empty()).then_some(value.environment_allow),
    }
}

impl<B> GrpcApi<B> {
    fn auth<T>(&self, request: &Request<T>) -> Result<(), Status> {
        let expected = format!("Bearer {}", self.state.bearer_token);
        let actual = request
            .metadata()
            .get("authorization")
            .and_then(|v: &MetadataValue<_>| v.to_str().ok());
        if actual != Some(expected.as_str()) {
            return Err(Status::unauthenticated("missing or invalid bearer token"));
        }
        Ok(())
    }
}

fn parse_uuid(value: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value).map_err(|e| Status::invalid_argument(format!("invalid UUID: {e}")))
}
fn status_from_error(error: SandboxError) -> Status {
    if error.retryable {
        Status::unavailable(error.to_string())
    } else {
        Status::failed_precondition(error.to_string())
    }
}

fn enum_name<T: Serialize>(value: T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .unwrap_or_default()
}
fn session_to_proto(value: Session) -> grpc::Session {
    grpc::Session {
        session_id: value.session_id.to_string(),
        policy_hash: value.policy_hash,
        backend: enum_name(value.backend),
        enforcement: enum_name(value.enforcement),
        limitations: value.limitations,
        metadata: value.metadata.into_iter().collect(),
        security: Some(security_to_proto(value.security)),
    }
}
fn workload_to_proto(value: Workload) -> grpc::Workload {
    grpc::Workload {
        workload_id: value.workload_id.to_string(),
        process_id: value.process_id.unwrap_or_default(),
        has_process_id: value.process_id.is_some(),
    }
}
fn event_to_proto(value: SandboxEvent) -> grpc::Event {
    match value {
        SandboxEvent::Started {
            workload_id,
            process_id,
        } => grpc::Event {
            r#type: "started".into(),
            workload_id: workload_id.to_string(),
            process_id,
            has_process_id: true,
            ..Default::default()
        },
        SandboxEvent::Stdout { workload_id, bytes } => grpc::Event {
            r#type: "stdout".into(),
            workload_id: workload_id.to_string(),
            bytes,
            ..Default::default()
        },
        SandboxEvent::Stderr { workload_id, bytes } => grpc::Event {
            r#type: "stderr".into(),
            workload_id: workload_id.to_string(),
            bytes,
            ..Default::default()
        },
        SandboxEvent::Exited { workload_id, code } => grpc::Event {
            r#type: "exited".into(),
            workload_id: workload_id.to_string(),
            exit_code: code.unwrap_or_default(),
            has_exit_code: code.is_some(),
            ..Default::default()
        },
        SandboxEvent::Failed { workload_id, error } => grpc::Event {
            r#type: "failed".into(),
            workload_id: workload_id.to_string(),
            error: Some(error_to_proto(error)),
            ..Default::default()
        },
        SandboxEvent::NoEvent => grpc::Event {
            r#type: "no_event".into(),
            ..Default::default()
        },
    }
}
fn error_to_proto(value: SandboxError) -> grpc::Error {
    grpc::Error {
        stage: enum_name(value.stage),
        message: value.message,
        backend: value.backend.map(enum_name).unwrap_or_default(),
        retryable: value.retryable,
    }
}
fn capabilities_to_proto(value: BackendCapabilities) -> grpc::Capabilities {
    grpc::Capabilities {
        backend: enum_name(value.backend),
        enforcement: enum_name(value.enforcement),
        capabilities: value.capabilities.into_iter().map(enum_name).collect(),
        limitations: value.limitations,
        protocol_version: value.protocol_version,
        security: Some(grpc::SecurityModel {
            model_version: value.security.model_version,
            guarantees: value
                .security
                .guarantees
                .into_iter()
                .map(|v| grpc::SecurityGuarantee {
                    domain: enum_name(v.domain),
                    assurance: enum_name(v.assurance),
                    mechanism: v.mechanism,
                    limitations: v.limitations,
                })
                .collect(),
            fail_closed_boundaries: value.security.fail_closed_boundaries,
        }),
    }
}

fn security_to_proto(value: crate::SecurityModel) -> grpc::SecurityModel {
    grpc::SecurityModel {
        model_version: value.model_version,
        guarantees: value
            .guarantees
            .into_iter()
            .map(|v| grpc::SecurityGuarantee {
                domain: enum_name(v.domain),
                assurance: enum_name(v.assurance),
                mechanism: v.mechanism,
                limitations: v.limitations,
            })
            .collect(),
        fail_closed_boundaries: value.fail_closed_boundaries,
    }
}
fn _keep_policy_type(_: Option<Policy>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BackendKind, SecurityModel};
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    #[test]
    fn service_requires_authentication_secret() {
        let result = ServiceConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "",
        );
        assert!(matches!(result, Err(ServiceError::Configuration(_))));
    }

    #[tokio::test]
    async fn http_capabilities_requires_bearer_and_returns_security_model() {
        let state = ServiceState {
            sandbox: Arc::new(Mutex::new(AgentSandbox::new(TestBackend))),
            bearer_token: Arc::new("secret".into()),
        };
        let router = http_router(state);
        let unauthorized = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/capabilities")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/v1/capabilities")
                    .header("authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let capabilities: BackendCapabilities = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            capabilities.security.model_version,
            SecurityModel::MODEL_VERSION
        );
        assert_eq!(capabilities.security.guarantees.len(), 9);
    }

    #[tokio::test]
    async fn websocket_dispatch_preserves_backend_errors() {
        let state = ServiceState {
            sandbox: Arc::new(Mutex::new(AgentSandbox::new(TestBackend))),
            bearer_token: Arc::new("secret".into()),
        };
        let response = dispatch_ws(
            WsRequest::PollEvent {
                session_id: Uuid::new_v4(),
            },
            &state,
        )
        .await;
        assert!(!response.ok);
        assert!(response.result.is_none());
        assert_eq!(response.error.unwrap().stage, ErrorStage::Session);
    }

    #[derive(Debug, Default)]
    struct TestBackend;
    impl SandboxBackend for TestBackend {
        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities::unavailable(BackendKind::Other, "test")
        }
        fn create_session(&mut self, _: CreateSessionRequest) -> Result<Session, SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Other, "test"))
        }
        fn spawn(&mut self, _: SpawnRequest) -> Result<Workload, SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Other, "test"))
        }
        fn poll_event(&mut self, _: SessionId) -> Result<SandboxEvent, SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Other, "test"))
        }
        fn write_stdin(&mut self, _: SessionId, _: Vec<u8>) -> Result<(), SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Other, "test"))
        }
        fn terminate(&mut self, _: SessionId, _: &str) -> Result<(), SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Other, "test"))
        }
        fn release_session(&mut self, _: SessionId) -> Result<(), SandboxError> {
            Err(SandboxError::unsupported(BackendKind::Other, "test"))
        }
    }
}
