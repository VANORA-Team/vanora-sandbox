//! Adapter from the portable frontend contract to the Windows service control
//! protocol. The transport is deliberately injected: the production service
//! uses an authenticated named-pipe client, while protocol tests can use a
//! deterministic fake without bypassing the broker authority.

use std::collections::BTreeMap;

use agent_sandbox_core::{
    BackendCapabilities, BackendKind, Capability, Enforcement, ErrorStage, PolicySource,
    SandboxBackend as FrontendBackend, SandboxError as FrontendError, SandboxEvent,
    SecurityAssurance, SecurityDomain, SecurityGuarantee, SecurityModel, Session, SessionId,
    SpawnRequest as FrontendSpawnRequest, Workload, WorkloadId,
};

use crate::api::{Environment, Session as WindowsSession, SpawnRequest};
use crate::control::{ControlFrame, ControlMessage, ControlReply, ControlReplyFrame};
use crate::ipc::{IpcFrame, IpcMessage};
use crate::policy_catalog::{PolicyReference, SessionConstraints};
use crate::windows_backend::NamedPipeClient;

/// A transport implementation must already have authenticated the caller to
/// the Windows service. It is not allowed to manufacture a peer identity or
/// send raw JSON outside the bounded control frame codec.
pub trait WindowsControlTransport {
    fn request(
        &mut self,
        message: ControlMessage,
    ) -> Result<ControlReply, crate::error::SandboxError>;

    /// The features the broker at the other end listed (see
    /// [`crate::control::CONTROL_FEATURES`]). None unless the transport
    /// learned them: an unlisted feature must not be used.
    fn features(&self) -> &[String] {
        &[]
    }
}

/// Production transport for the broker's authenticated named-pipe control
/// endpoint. The pipe name must come from trusted provisioning configuration;
/// it is not accepted as a per-request Agent value.
#[derive(Debug)]
pub struct WindowsControlPipeTransport {
    client: NamedPipeClient,
    next_sequence: u64,
    last_reply_sequence: u64,
    /// What the broker listed in its `Hello` reply.
    features: Vec<String>,
}

impl WindowsControlPipeTransport {
    pub fn connect(pipe_name: &str) -> Result<Self, crate::error::SandboxError> {
        if !pipe_name.starts_with(r"\\.\pipe\")
            || pipe_name.contains(['\0', '\r', '\n', '*', '?'])
            || pipe_name.len() > 240
        {
            return Err(crate::error::SandboxError::new(
                crate::error::ErrorStage::Ipc,
                "ControlPipeTransport",
                "control pipe name is not a trusted Windows pipe path",
            ));
        }
        let client = NamedPipeClient::connect(pipe_name)?;
        let mut transport = Self {
            client,
            next_sequence: 1,
            last_reply_sequence: 0,
            features: Vec::new(),
        };
        let reply = transport.request(ControlMessage::Hello {
            client_nonce: uuid::Uuid::new_v4(),
        })?;
        let ControlReply::HelloAccepted { features, .. } = reply else {
            return Err(crate::error::SandboxError::new(
                crate::error::ErrorStage::Ipc,
                "ControlPipeTransport",
                "control endpoint did not accept Hello",
            ));
        };
        transport.features = features;
        Ok(transport)
    }
}

impl WindowsControlTransport for WindowsControlPipeTransport {
    fn request(
        &mut self,
        message: ControlMessage,
    ) -> Result<ControlReply, crate::error::SandboxError> {
        let request_id = uuid::Uuid::new_v4();
        let frame = ControlFrame::new(self.next_sequence, request_id, message);
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.client.write_message(&frame.encode()?)?;
        let reply = ControlReplyFrame::decode(&self.client.read_message()?)?;
        if reply.request_id != request_id {
            return Err(crate::error::SandboxError::new(
                crate::error::ErrorStage::Ipc,
                "ControlPipeTransport",
                "control reply request id mismatch",
            ));
        }
        if reply.sequence <= self.last_reply_sequence {
            return Err(crate::error::SandboxError::new(
                crate::error::ErrorStage::Ipc,
                "ControlPipeTransport",
                "control reply sequence is duplicated or out of order",
            ));
        }
        self.last_reply_sequence = reply.sequence;
        Ok(reply.reply)
    }

    fn features(&self) -> &[String] {
        &self.features
    }
}

#[derive(Debug)]
pub struct WindowsFrontendBackend<T> {
    transport: T,
    active_workloads: BTreeMap<SessionId, ActiveWorkload>,
}

#[derive(Debug, Clone, Copy)]
struct ActiveWorkload {
    id: WorkloadId,
    process_id: Option<u32>,
}

impl<T> WindowsFrontendBackend<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            active_workloads: BTreeMap::new(),
        }
    }

    pub fn into_inner(self) -> T {
        self.transport
    }
}

impl<T: WindowsControlTransport> FrontendBackend for WindowsFrontendBackend<T> {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            backend: BackendKind::Windows,
            enforcement: Enforcement::Partial,
            capabilities: vec![
                Capability::FilesystemWriteIsolation,
                Capability::ReadIsolation,
                Capability::NetworkIsolation,
                Capability::ProcessTreeIsolation,
                Capability::InteractiveDesktop,
                Capability::Pseudoconsole,
                Capability::AuthenticatedControl,
                Capability::CrashRecovery,
            ],
            limitations: windows_limitations(),
            protocol_version: BackendCapabilities::PROTOCOL_VERSION,
            security: windows_security_model(),
        }
    }

    fn create_session(
        &mut self,
        request: agent_sandbox_core::CreateSessionRequest,
    ) -> Result<Session, FrontendError> {
        let PolicySource::Registered { id, hash } = request.policy else {
            return Err(FrontendError::unsupported(
                BackendKind::Windows,
                "Windows service requires an administrator-registered policy reference",
            ));
        };
        let reply = self.request(ControlMessage::CreateSession {
            agent_id: request.agent_id,
            policy_ref: PolicyReference { id, hash },
            constraints: map_constraints(request.constraints),
        })?;
        match reply {
            ControlReply::Session(session) => Ok(map_session(session)),
            other => Err(protocol_error(format!(
                "expected session reply, received {other:?}"
            ))),
        }
    }

    fn spawn(&mut self, request: FrontendSpawnRequest) -> Result<Workload, FrontendError> {
        let workload_id = WorkloadId::new_v4();
        let reply = self.request(ControlMessage::Spawn(SpawnRequest {
            session_id: request.session_id,
            argv: request.argv,
            cwd: request.cwd,
            env: Environment {
                values: request.environment,
            },
            tty: request.tty,
            timeout_ms: None,
        }))?;
        match reply {
            ControlReply::Accepted => {
                self.active_workloads.insert(
                    request.session_id,
                    ActiveWorkload {
                        id: workload_id,
                        process_id: None,
                    },
                );
                Ok(Workload {
                    workload_id,
                    process_id: None,
                })
            }
            other => Err(protocol_error(format!(
                "expected spawn acceptance, received {other:?}"
            ))),
        }
    }

    fn poll_event(&mut self, session_id: SessionId) -> Result<SandboxEvent, FrontendError> {
        let reply = self.request(ControlMessage::ReadEvent {
            session_id,
            hex_output: false,
        })?;
        match reply {
            ControlReply::NoEvent => Ok(SandboxEvent::NoEvent),
            ControlReply::Event(frame) => self.map_event(session_id, frame),
            other => Err(protocol_error(format!(
                "expected event reply, received {other:?}"
            ))),
        }
    }

    fn write_stdin(&mut self, session_id: SessionId, bytes: Vec<u8>) -> Result<(), FrontendError> {
        expect_accepted(self.request(ControlMessage::WriteStdin { session_id, bytes })?)
    }

    fn terminate(&mut self, session_id: SessionId, reason: &str) -> Result<(), FrontendError> {
        expect_accepted(self.request(ControlMessage::Terminate {
            session_id,
            reason: reason.to_owned(),
        })?)
    }

    fn release_session(&mut self, session_id: SessionId) -> Result<(), FrontendError> {
        expect_accepted(self.request(ControlMessage::ReleaseSession { session_id })?)?;
        self.active_workloads.remove(&session_id);
        Ok(())
    }
}

fn map_constraints(value: agent_sandbox_core::SessionConstraints) -> SessionConstraints {
    SessionConstraints {
        read_roots: value.read_roots,
        write_roots: value.write_roots,
        max_processes: value.max_processes,
        max_output_bytes: value.max_output_bytes,
        timeout_ms: value.timeout_ms,
        offline: value.offline,
        disable_local_binding: value.disable_local_binding,
        environment_allow: value.environment_allow,
        // The portable contract has no read-only constraint; the host client
        // carries it (`WindowsHostTransport::read_only`).
        read_only: false,
    }
}

impl<T: WindowsControlTransport> WindowsFrontendBackend<T> {
    fn request(&mut self, message: ControlMessage) -> Result<ControlReply, FrontendError> {
        self.transport
            .request(message)
            .map_err(map_error)
            .and_then(|reply| {
                if let ControlReply::Error(error) = reply {
                    Err(map_error(error))
                } else {
                    Ok(reply)
                }
            })
    }

    fn map_event(
        &mut self,
        session_id: SessionId,
        frame: IpcFrame,
    ) -> Result<SandboxEvent, FrontendError> {
        if frame.session_id != session_id {
            return Err(protocol_error("runner event session id mismatch"));
        }
        let active = self.active_workloads.get_mut(&session_id).ok_or_else(|| {
            protocol_error("runner event arrived without an active frontend workload")
        })?;
        match frame.message {
            IpcMessage::SpawnStarted { process_id } => {
                active.process_id = Some(process_id);
                Ok(SandboxEvent::Started {
                    workload_id: active.id,
                    process_id,
                })
            }
            IpcMessage::Stdout(bytes) => Ok(SandboxEvent::Stdout {
                workload_id: active.id,
                bytes,
            }),
            IpcMessage::Stderr(bytes) => Ok(SandboxEvent::Stderr {
                workload_id: active.id,
                bytes,
            }),
            IpcMessage::Exit { code } => {
                let workload_id = active.id;
                self.active_workloads.remove(&session_id);
                Ok(SandboxEvent::Exited {
                    workload_id,
                    // The runner carries the DWORD exit code as i32; reinterpret the bits
                    // so NTSTATUS failures such as 0xC0000142 stay visible.
                    code: code.map(|value| value as u32),
                })
            }
            IpcMessage::Error(error) => {
                let workload_id = active.id;
                self.active_workloads.remove(&session_id);
                Ok(SandboxEvent::Failed {
                    workload_id,
                    error: map_error(error),
                })
            }
            other => Err(protocol_error(format!(
                "unexpected runner event for frontend: {other:?}"
            ))),
        }
    }
}

fn map_session(session: WindowsSession) -> Session {
    Session {
        session_id: session.session_id,
        policy_hash: session.policy_hash,
        backend: BackendKind::Windows,
        enforcement: match session.enforcement {
            crate::api::Enforcement::Full => Enforcement::Strong,
            crate::api::Enforcement::Partial => Enforcement::Partial,
        },
        limitations: session.limitations,
        metadata: BTreeMap::new(),
        security: windows_security_model(),
    }
}

/// What the Windows backend does not enforce, as every client reports it.
pub(crate) fn windows_limitations() -> Vec<String> {
    vec![
        "ordinary-appcontainer-platform-read-grants".into(),
        "object-level-read-confinement-requires-mxc-or-filter-provider".into(),
        "mxc-provider-required".into(),
        "profile-provider-power-loss-atomicity-not-claimed".into(),
    ]
}

fn windows_security_model() -> SecurityModel {
    SecurityModel {
        model_version: SecurityModel::MODEL_VERSION,
        guarantees: vec![
            SecurityGuarantee {
                domain: SecurityDomain::Identity,
                assurance: SecurityAssurance::Strong,
                mechanism: "service-owned policy reference and dedicated token path".into(),
                limitations: vec![
                    "restricted-token CreateProcess compatibility remains host-dependent".into(),
                ],
            },
            SecurityGuarantee {
                domain: SecurityDomain::FilesystemWrite,
                assurance: SecurityAssurance::Strong,
                mechanism: "private session workspace and ACL/AppContainer grants".into(),
                limitations: vec![],
            },
            SecurityGuarantee {
                domain: SecurityDomain::FilesystemRead,
                assurance: SecurityAssurance::Partial,
                mechanism: "AppContainer/package read isolation and bounded ACL checks".into(),
                limitations: vec![
                    "object-level confinement requires MXC or a filter provider".into(),
                ],
            },
            SecurityGuarantee {
                domain: SecurityDomain::Network,
                assurance: SecurityAssurance::Partial,
                mechanism: "WFP and firewall profile/group reconciliation".into(),
                limitations: vec![
                    "external NIC/GPO/provider combinations require target-host validation".into(),
                ],
            },
            SecurityGuarantee {
                domain: SecurityDomain::ProcessTree,
                assurance: SecurityAssurance::Strong,
                mechanism: "job object and runner crash recovery".into(),
                limitations: vec![],
            },
            SecurityGuarantee {
                domain: SecurityDomain::InteractiveDesktop,
                assurance: SecurityAssurance::Partial,
                mechanism: "private desktop and authenticated pipe".into(),
                limitations: vec![
                    "desktop isolation depends on host interactive-session policy".into(),
                ],
            },
            SecurityGuarantee {
                domain: SecurityDomain::ControlTransport,
                assurance: SecurityAssurance::Strong,
                mechanism: "authenticated bounded named-pipe frames".into(),
                limitations: vec![],
            },
            SecurityGuarantee {
                domain: SecurityDomain::CrashRecovery,
                assurance: SecurityAssurance::Strong,
                mechanism: "guardian markers and stale-resource reconciliation".into(),
                limitations: vec![
                    "profile provider physical power-loss atomicity is not claimed".into(),
                ],
            },
            SecurityGuarantee {
                domain: SecurityDomain::RuntimeDependencies,
                assurance: SecurityAssurance::Partial,
                mechanism: "staged runtime roots and manifest-driven dependency closure".into(),
                limitations: vec![
                    "LPAC dependency closure requires deployment-provided roots".into(),
                ],
            },
        ],
        fail_closed_boundaries: vec![
            "mxc-provider".into(),
            "lpac-runtime-dependency-closure".into(),
            "profile-provider-power-loss-atomicity".into(),
            "object-level-read-confinement".into(),
            "external-nic-gpo-provider-combinations".into(),
        ],
    }
}

fn expect_accepted(reply: ControlReply) -> Result<(), FrontendError> {
    match reply {
        ControlReply::Accepted => Ok(()),
        other => Err(protocol_error(format!(
            "expected accepted reply, received {other:?}"
        ))),
    }
}

fn protocol_error(message: impl Into<String>) -> FrontendError {
    FrontendError {
        stage: ErrorStage::Transport,
        message: message.into(),
        backend: Some(BackendKind::Windows),
        retryable: false,
    }
}

fn map_error(error: crate::error::SandboxError) -> FrontendError {
    let stage = match error.stage {
        crate::error::ErrorStage::PolicyAuthorize | crate::error::ErrorStage::PolicyResolve => {
            ErrorStage::Authorization
        }
        crate::error::ErrorStage::SessionCreate => ErrorStage::Session,
        crate::error::ErrorStage::ProcessCreate
        | crate::error::ErrorStage::TokenCreate
        | crate::error::ErrorStage::JobCreate
        | crate::error::ErrorStage::StdioCreate
        | crate::error::ErrorStage::Desktop => ErrorStage::Workload,
        crate::error::ErrorStage::Ipc => ErrorStage::Transport,
        crate::error::ErrorStage::Terminate => ErrorStage::Recovery,
        _ => ErrorStage::Configuration,
    };
    let message = match error.win32_error {
        Some(code) => format!("{}: {} (Win32 error {code})", error.api, error.message),
        None => format!("{}: {}", error.api, error.message),
    };
    FrontendError {
        stage,
        message,
        backend: Some(BackendKind::Windows),
        retryable: matches!(error.stage, crate::error::ErrorStage::Ipc),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_policy_is_rejected_before_transport() {
        let mut backend = WindowsFrontendBackend::new(FakeTransport::default());
        let request = agent_sandbox_core::CreateSessionRequest {
            agent_id: "agent".into(),
            policy: PolicySource::Inline(agent_sandbox_core::Policy {
                workspace: "C:\\workspace".into(),
                read_roots: vec!["C:\\workspace".into()],
                write_roots: vec!["C:\\workspace".into()],
                deny_read: vec![],
                deny_write: vec![],
                network: agent_sandbox_core::NetworkPolicy {
                    mode: agent_sandbox_core::NetworkMode::Offline,
                    proxy_ports: vec![],
                    allow_local_binding: false,
                },
                process: agent_sandbox_core::ProcessLimits {
                    max_processes: 1,
                    max_output_bytes: 1024,
                    timeout_ms: 1000,
                    tty: false,
                },
                environment_allow: vec![],
            }),
            constraints: agent_sandbox_core::SessionConstraints::default(),
        };
        let error = backend.create_session(request).expect_err("inline policy");
        assert_eq!(error.stage, ErrorStage::Unsupported);
        assert_eq!(backend.into_inner().requests, 0);
    }

    #[test]
    fn registered_policy_and_runner_events_map_to_frontend_contract() {
        let session_id = uuid::Uuid::new_v4();
        let native_session = WindowsSession {
            session_id,
            policy_hash: "a".repeat(64),
            backend: crate::api::Backend::WindowsElevated,
            enforcement: crate::api::Enforcement::Partial,
            limitations: vec!["read-roots-not-confined".into()],
            capabilities: crate::capability::CapabilitySet {
                workspace_key: "workspace-x".into(),
                session_key: "session-x".into(),
                temp_key: "temp-x".into(),
                network_key: "network-x".into(),
            },
            temp_path: None,
        };
        let process_id = 4242;
        let mut backend = WindowsFrontendBackend::new(FakeTransport {
            replies: std::collections::VecDeque::from([
                ControlReply::Session(native_session),
                ControlReply::Accepted,
                ControlReply::Event(IpcFrame::new(
                    1,
                    session_id,
                    IpcMessage::SpawnStarted { process_id },
                )),
                ControlReply::Event(IpcFrame::new(
                    2,
                    session_id,
                    IpcMessage::Stdout(b"ok".to_vec()),
                )),
                ControlReply::Event(IpcFrame::new(
                    3,
                    session_id,
                    IpcMessage::Exit { code: Some(0) },
                )),
            ]),
            requests: 0,
        });
        let session = backend
            .create_session(agent_sandbox_core::CreateSessionRequest {
                agent_id: "agent".into(),
                policy: PolicySource::Registered {
                    id: "workspace".into(),
                    hash: "a".repeat(64),
                },
                constraints: agent_sandbox_core::SessionConstraints::default(),
            })
            .expect("registered session");
        assert_eq!(session.backend, BackendKind::Windows);
        let workload = backend
            .spawn(FrontendSpawnRequest {
                session_id,
                argv: vec!["cmd.exe".into()],
                cwd: "C:\\workspace".into(),
                environment: BTreeMap::new(),
                tty: false,
            })
            .expect("spawn");
        assert!(workload.process_id.is_none());
        assert!(matches!(
            backend.poll_event(session_id).unwrap(),
            SandboxEvent::Started {
                process_id: 4242,
                ..
            }
        ));
        assert!(matches!(
            backend.poll_event(session_id).unwrap(),
            SandboxEvent::Stdout { bytes, .. } if bytes == b"ok"
        ));
        assert!(matches!(
            backend.poll_event(session_id).unwrap(),
            SandboxEvent::Exited { code: Some(0), .. }
        ));
    }

    #[derive(Debug, Default)]
    struct FakeTransport {
        replies: std::collections::VecDeque<ControlReply>,
        requests: usize,
    }

    impl WindowsControlTransport for FakeTransport {
        fn request(
            &mut self,
            _message: ControlMessage,
        ) -> Result<ControlReply, crate::error::SandboxError> {
            self.requests += 1;
            Ok(self.replies.pop_front().unwrap_or(ControlReply::NoEvent))
        }
    }
}
