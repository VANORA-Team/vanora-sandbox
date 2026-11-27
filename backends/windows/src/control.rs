//! Versioned broker control-plane messages.
//!
//! This module deliberately contains no transport or Windows authority. A
//! local named-pipe adapter can authenticate the OS peer, decode these bounded
//! frames, and then dispatch only the broker-owned service adapter methods.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::{Session, SessionId, SpawnRequest, SpawnResponse};
use crate::error::{ErrorStage, SandboxError};
use crate::ipc::{IpcFrame, MAX_FRAME_LEN};
use crate::policy_catalog::{
    PolicyDescriptor, PolicyReference, RegisteredTool, RuntimeProfileDescriptor, RuntimeStatus,
    SessionConstraints, WorkspaceDescriptor,
};
use crate::workspace::WorkspaceCandidate;

pub const CONTROL_PROTOCOL_VERSION: u16 = 2;
pub const MAX_CONTROL_FRAME_LEN: usize = MAX_FRAME_LEN;

/// The broker accepts `read_only` in [`SessionConstraints`].
pub const FEATURE_READ_ONLY: &str = "read-only";

/// The broker answers `ReadEvent { hex_output: true }` with output in hex
/// ([`crate::ipc::IpcMessage::StdoutHex`]) instead of a JSON array of numbers,
/// which takes a large output twice the room and far longer to read.
pub const FEATURE_HEX_OUTPUT: &str = "hex-output";

/// What this broker supports beyond protocol version 2, listed in its `Hello`
/// reply. A feature is an addition a client must not use unless it is listed:
/// an older broker refuses the frame, or would ignore the addition.
pub const CONTROL_FEATURES: &[&str] = &[FEATURE_READ_ONLY, FEATURE_HEX_OUTPUT];

fn is_false(value: &bool) -> bool {
    !*value
}

/// Longest path accepted in a workspace request, in bytes.
const MAX_WORKSPACE_PATH_LEN: usize = 32_767;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlFrame {
    pub version: u16,
    pub sequence: u64,
    pub request_id: Uuid,
    pub message: ControlMessage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReplyFrame {
    pub version: u16,
    pub sequence: u64,
    pub request_id: Uuid,
    pub reply: ControlReply,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ControlMessage {
    Hello {
        client_nonce: Uuid,
    },
    ListPolicies,
    ListTools {
        profile: String,
    },
    ResolveTool {
        profile: String,
        command_name: String,
    },
    ListRuntimeProfiles {
        profile: String,
    },
    ResolveRuntime {
        profile: String,
        runtime_profile_id: String,
    },
    GetRuntimeStatus {
        runtime_profile_id: String,
    },
    CreateSession {
        agent_id: String,
        policy_ref: PolicyReference,
        #[serde(default)]
        constraints: SessionConstraints,
    },
    Spawn(SpawnRequest),
    WriteStdin {
        session_id: SessionId,
        bytes: Vec<u8>,
    },
    CloseStdin {
        session_id: SessionId,
    },
    Resize {
        session_id: SessionId,
        rows: u16,
        cols: u16,
    },
    Terminate {
        session_id: SessionId,
        reason: String,
    },
    GetStatus {
        session_id: SessionId,
    },
    ReadEvent {
        session_id: SessionId,
        /// Asks for output in hex ([`FEATURE_HEX_OUTPUT`]). Sent only to a
        /// broker that lists the feature: an older one refuses the field.
        #[serde(default, skip_serializing_if = "is_false")]
        hex_output: bool,
    },
    ReleaseSession {
        session_id: SessionId,
    },
    /// Asks for the workspace of a command in `cwd` under the published
    /// policy `profile`. A workspace that contains `cwd` is returned; when
    /// none does, the broker opens `root`, or else `cwd` itself, as a new
    /// workspace. The reply is [`ControlReply::Workspace`].
    OpenWorkspace {
        profile: String,
        cwd: String,
        root: String,
    },
    /// An `OpenWorkspace` request after the control transport checked, with
    /// the caller's own token, whether the caller may change the permissions
    /// of each candidate folder. Only the broker builds it: a client frame
    /// that names it does not decode.
    #[serde(skip_deserializing)]
    CheckedWorkspace {
        profile: String,
        cwd: String,
        candidates: Vec<WorkspaceCandidate>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum ControlReply {
    HelloAccepted {
        protocol_version: u16,
        /// See [`CONTROL_FEATURES`]. Absent from a broker that has none.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    Policies(Vec<PolicyDescriptor>),
    Tools(Vec<RegisteredTool>),
    Tool(RegisteredTool),
    RuntimeProfiles(Vec<RuntimeProfileDescriptor>),
    RuntimeProfile(RuntimeProfileDescriptor),
    RuntimeStatus(RuntimeStatus),
    Session(Session),
    Spawn(SpawnResponse),
    Event(IpcFrame),
    NoEvent,
    Status(Session),
    Accepted,
    Error(SandboxError),
    Workspace(WorkspaceDescriptor),
}
impl ControlMessage {
    pub fn session_id(&self) -> Option<SessionId> {
        match self {
            Self::Spawn(request) => Some(request.session_id),
            Self::WriteStdin { session_id, .. }
            | Self::CloseStdin { session_id }
            | Self::Resize { session_id, .. }
            | Self::Terminate { session_id, .. }
            | Self::GetStatus { session_id }
            | Self::ReadEvent { session_id, .. }
            | Self::ReleaseSession { session_id } => Some(*session_id),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPeerIdentity {
    pub pid: u32,
    pub user_sid: String,
    pub integrity_level: u32,
}

impl ControlPeerIdentity {
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.pid == 0 {
            return Err(control_error("control peer PID must be non-zero"));
        }
        if self.user_sid.is_empty()
            || !self.user_sid.starts_with("S-")
            || self.user_sid.contains(['\0', '\r', '\n'])
        {
            return Err(control_error("control peer user SID is invalid"));
        }
        if self.integrity_level == 0 {
            return Err(control_error("control peer integrity level is missing"));
        }
        Ok(())
    }
}

impl ControlFrame {
    pub fn new(sequence: u64, request_id: Uuid, message: ControlMessage) -> Self {
        Self {
            version: CONTROL_PROTOCOL_VERSION,
            sequence,
            request_id,
            message,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, SandboxError> {
        self.validate_header()?;
        let payload = serde_json::to_vec(self)
            .map_err(|error| control_error(format!("failed to encode control frame: {error}")))?;
        if payload.len() > MAX_CONTROL_FRAME_LEN {
            return Err(control_error("control frame exceeds maximum length"));
        }
        let length = u32::try_from(payload.len())
            .map_err(|_| control_error("control frame length overflow"))?;
        let mut encoded = Vec::with_capacity(4 + payload.len());
        encoded.extend_from_slice(&length.to_le_bytes());
        encoded.extend_from_slice(&payload);
        Ok(encoded)
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, SandboxError> {
        if encoded.len() < 4 {
            return Err(control_error("truncated control frame length"));
        }
        let length = u32::from_le_bytes(encoded[..4].try_into().expect("four bytes")) as usize;
        if length > MAX_CONTROL_FRAME_LEN || encoded.len() != length + 4 {
            return Err(control_error("control frame length is invalid"));
        }
        let frame: Self = serde_json::from_slice(&encoded[4..])
            .map_err(|error| control_error(format!("invalid control frame payload: {error}")))?;
        frame.validate_header()?;
        Ok(frame)
    }

    fn validate_header(&self) -> Result<(), SandboxError> {
        if self.version != CONTROL_PROTOCOL_VERSION {
            return Err(control_error(format!(
                "unsupported control protocol version {}",
                self.version
            )));
        }
        if self.sequence == 0 {
            return Err(control_error("control sequence must be non-zero"));
        }
        if self.request_id.is_nil() {
            return Err(control_error("control request id must be non-nil"));
        }
        validate_message(&self.message)
    }
}

impl ControlReplyFrame {
    pub fn new(sequence: u64, request_id: Uuid, reply: ControlReply) -> Self {
        Self {
            version: CONTROL_PROTOCOL_VERSION,
            sequence,
            request_id,
            reply,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, SandboxError> {
        if self.version != CONTROL_PROTOCOL_VERSION
            || self.sequence == 0
            || self.request_id.is_nil()
        {
            return Err(control_error("invalid control reply header"));
        }
        let payload = serde_json::to_vec(self)
            .map_err(|error| control_error(format!("failed to encode control reply: {error}")))?;
        if payload.len() > MAX_CONTROL_FRAME_LEN {
            return Err(control_error("control reply exceeds maximum length"));
        }
        let length = u32::try_from(payload.len())
            .map_err(|_| control_error("control reply length overflow"))?;
        let mut encoded = Vec::with_capacity(4 + payload.len());
        encoded.extend_from_slice(&length.to_le_bytes());
        encoded.extend_from_slice(&payload);
        Ok(encoded)
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, SandboxError> {
        if encoded.len() < 4 {
            return Err(control_error("truncated control reply length"));
        }
        let length = u32::from_le_bytes(encoded[..4].try_into().expect("four bytes")) as usize;
        if length > MAX_CONTROL_FRAME_LEN || encoded.len() != length + 4 {
            return Err(control_error("control reply length is invalid"));
        }
        let frame: Self = serde_json::from_slice(&encoded[4..])
            .map_err(|error| control_error(format!("invalid control reply payload: {error}")))?;
        if frame.version != CONTROL_PROTOCOL_VERSION
            || frame.sequence == 0
            || frame.request_id.is_nil()
        {
            return Err(control_error("invalid control reply header"));
        }
        Ok(frame)
    }
}

#[derive(Debug, Default)]
pub struct ControlFrameDecoder {
    buffer: Vec<u8>,
}

impl ControlFrameDecoder {
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<ControlFrame>, SandboxError> {
        self.buffer.extend_from_slice(chunk);
        if self.buffer.len() > MAX_CONTROL_FRAME_LEN + 4 {
            return Err(control_error(
                "control decoder buffer exceeds maximum length",
            ));
        }
        let mut frames = Vec::new();
        loop {
            if self.buffer.len() < 4 {
                break;
            }
            let length =
                u32::from_le_bytes(self.buffer[..4].try_into().expect("four bytes")) as usize;
            if length > MAX_CONTROL_FRAME_LEN {
                self.buffer.clear();
                return Err(control_error("control frame exceeds maximum length"));
            }
            if self.buffer.len() < length + 4 {
                break;
            }
            let encoded = self.buffer.drain(..length + 4).collect::<Vec<_>>();
            frames.push(ControlFrame::decode(&encoded)?);
        }
        Ok(frames)
    }

    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }
}

fn validate_message(message: &ControlMessage) -> Result<(), SandboxError> {
    match message {
        ControlMessage::Hello { client_nonce } if client_nonce.is_nil() => {
            Err(control_error("control hello nonce must be non-nil"))
        }
        ControlMessage::CreateSession { agent_id, .. } if agent_id.trim().is_empty() => {
            Err(control_error("control agent id must not be empty"))
        }
        ControlMessage::ListTools { profile }
        | ControlMessage::ResolveTool { profile, .. }
        | ControlMessage::ListRuntimeProfiles { profile }
        | ControlMessage::ResolveRuntime { profile, .. }
            if profile.trim().is_empty() || profile.contains(['\0', '\r', '\n']) =>
        {
            Err(control_error("tool profile is invalid"))
        }
        ControlMessage::ResolveTool { command_name, .. }
            if command_name.trim().is_empty() || command_name.contains(['\0', '\r', '\n']) =>
        {
            Err(control_error("tool command name is invalid"))
        }
        ControlMessage::ResolveRuntime {
            runtime_profile_id, ..
        } if runtime_profile_id.trim().is_empty()
            || runtime_profile_id.contains(['\0', '\r', '\n']) =>
        {
            Err(control_error("runtime profile id is invalid"))
        }
        ControlMessage::GetRuntimeStatus { runtime_profile_id }
            if runtime_profile_id.trim().is_empty()
                || runtime_profile_id.contains(['\0', '\r', '\n']) =>
        {
            Err(control_error("runtime profile id is invalid"))
        }
        ControlMessage::CreateSession { policy_ref, .. } => policy_ref.validate(),
        ControlMessage::OpenWorkspace { profile, cwd, root } => {
            if profile.trim().is_empty() || profile.contains(['\0', '\r', '\n']) {
                return Err(control_error("workspace profile is invalid"));
            }
            for path in [cwd, root] {
                if path.trim().is_empty()
                    || path.len() > MAX_WORKSPACE_PATH_LEN
                    || path.contains(['\0', '\r', '\n'])
                {
                    return Err(control_error("workspace path is invalid"));
                }
            }
            Ok(())
        }
        ControlMessage::Spawn(request) if request.session_id.is_nil() => {
            Err(control_error("spawn session id must be non-nil"))
        }
        ControlMessage::Spawn(request) if request.argv.is_empty() => {
            Err(control_error("spawn argv must not be empty"))
        }
        ControlMessage::Resize { rows, cols, .. } if *rows == 0 || *cols == 0 => {
            Err(control_error("control terminal size must be non-zero"))
        }
        ControlMessage::Terminate { reason, .. } if reason.contains(['\0', '\r', '\n']) => Err(
            control_error("terminate reason contains control characters"),
        ),
        ControlMessage::WriteStdin { session_id, .. }
        | ControlMessage::CloseStdin { session_id }
        | ControlMessage::Resize { session_id, .. }
        | ControlMessage::Terminate { session_id, .. }
        | ControlMessage::GetStatus { session_id }
        | ControlMessage::ReadEvent { session_id, .. }
        | ControlMessage::ReleaseSession { session_id }
            if session_id.is_nil() =>
        {
            Err(control_error("control session id must be non-nil"))
        }
        _ => Ok(()),
    }
}

fn control_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Ipc, "ControlFrame", message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{EnvironmentPolicy, NetworkMode, NetworkPolicy, ProcessPolicy};

    fn policy() -> crate::policy::Policy {
        crate::policy::Policy {
            workspace: r"C:\Repo".into(),
            read_roots: vec![r"C:\Repo".into()],
            write_roots: vec![r"C:\Repo".into()],
            deny_read: vec![],
            deny_write: vec![],
            read_only: false,
            network: NetworkPolicy {
                mode: NetworkMode::Offline,
                proxy_ports: vec![],
                allow_local_binding: false,
            },
            process: ProcessPolicy {
                tty: false,
                preserve_descendants: false,
                max_processes: 2,
                max_output_bytes: 1024,
                timeout_ms: 1000,
            },
            environment: EnvironmentPolicy { allow: vec![] },
        }
    }

    #[test]
    fn control_frames_round_trip_and_decode_partial_input() {
        let request_id = Uuid::new_v4();
        let encoded = ControlFrame::new(
            1,
            request_id,
            ControlMessage::CreateSession {
                agent_id: "agent".into(),
                policy_ref: PolicyReference {
                    id: "test".into(),
                    hash: policy().resolve().unwrap().policy_hash,
                },
                constraints: SessionConstraints::default(),
            },
        )
        .encode()
        .expect("encode");
        let mut decoder = ControlFrameDecoder::default();
        assert!(decoder.push(&encoded[..2]).expect("partial").is_empty());
        let frames = decoder.push(&encoded[2..]).expect("complete");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].request_id, request_id);
    }

    #[test]
    fn control_frames_reject_invalid_identity_and_header() {
        assert!(
            ControlPeerIdentity {
                pid: 0,
                user_sid: "S-1-5-21-1".into(),
                integrity_level: 8192,
            }
            .validate()
            .is_err()
        );
        assert!(
            ControlPeerIdentity {
                pid: 42,
                user_sid: "Users".into(),
                integrity_level: 8192,
            }
            .validate()
            .is_err()
        );
        assert!(
            ControlFrame::new(
                0,
                Uuid::new_v4(),
                ControlMessage::Hello {
                    client_nonce: Uuid::new_v4()
                }
            )
            .encode()
            .is_err()
        );
    }

    #[test]
    fn legacy_raw_policy_payload_is_rejected_by_v2_decoder() {
        let payload = serde_json::json!({
            "version": CONTROL_PROTOCOL_VERSION,
            "sequence": 1,
            "request_id": Uuid::new_v4(),
            "message": {
                "type": "create_session",
                "payload": {
                    "agent_id": "legacy",
                    "policy": {
                        "workspace": r"C:\Repo",
                        "readRoots": [r"C:\Repo"],
                        "writeRoots": [r"C:\Repo"]
                    }
                }
            }
        });
        let bytes = serde_json::to_vec(&payload).unwrap();
        let mut encoded = (bytes.len() as u32).to_le_bytes().to_vec();
        encoded.extend_from_slice(&bytes);
        assert!(ControlFrame::decode(&encoded).is_err());
    }

    #[test]
    fn control_message_requires_bound_session_for_workload_operations() {
        assert!(
            ControlFrame::new(
                1,
                Uuid::new_v4(),
                ControlMessage::GetStatus {
                    session_id: SessionId::nil()
                }
            )
            .encode()
            .is_err()
        );
        assert!(
            ControlFrame::new(
                1,
                Uuid::new_v4(),
                ControlMessage::ReadEvent {
                    session_id: SessionId::nil(),
                    hex_output: false,
                }
            )
            .encode()
            .is_err()
        );
    }

    #[test]
    fn control_reply_preserves_request_id() {
        let request_id = Uuid::new_v4();
        let encoded = ControlReplyFrame::new(1, request_id, ControlReply::Accepted)
            .encode()
            .expect("encode reply");
        let decoded = ControlReplyFrame::decode(&encoded).expect("decode reply");
        assert_eq!(decoded.request_id, request_id);
        assert_eq!(decoded.reply, ControlReply::Accepted);
    }

    #[test]
    fn hello_lists_features_and_reads_a_reply_without_them() {
        let frame = ControlReplyFrame::new(
            1,
            Uuid::new_v4(),
            ControlReply::HelloAccepted {
                protocol_version: CONTROL_PROTOCOL_VERSION,
                features: CONTROL_FEATURES
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect(),
            },
        );
        let decoded = ControlReplyFrame::decode(&frame.encode().unwrap()).unwrap();
        assert_eq!(decoded, frame);
        assert!(matches!(
            decoded.reply,
            ControlReply::HelloAccepted { features, .. }
                if features == [FEATURE_READ_ONLY, FEATURE_HEX_OUTPUT]
        ));

        // The reply of a broker from before features existed.
        let payload = serde_json::json!({
            "version": CONTROL_PROTOCOL_VERSION,
            "sequence": 1,
            "request_id": Uuid::new_v4(),
            "reply": { "type": "hello_accepted", "payload": { "protocol_version": 2 } }
        });
        let bytes = serde_json::to_vec(&payload).unwrap();
        let mut encoded = (bytes.len() as u32).to_le_bytes().to_vec();
        encoded.extend_from_slice(&bytes);
        assert_eq!(
            ControlReplyFrame::decode(&encoded).unwrap().reply,
            ControlReply::HelloAccepted {
                protocol_version: 2,
                features: vec![],
            }
        );
    }

    #[test]
    fn a_hex_output_read_is_asked_only_when_wanted() {
        let session_id = SessionId::new_v4();
        let encode = |hex_output| {
            let frame = ControlFrame::new(
                1,
                Uuid::new_v4(),
                ControlMessage::ReadEvent {
                    session_id,
                    hex_output,
                },
            );
            let encoded = frame.encode().unwrap();
            assert_eq!(ControlFrame::decode(&encoded).unwrap(), frame);
            String::from_utf8_lossy(&encoded[4..]).into_owned()
        };
        // Without the request, the frame is what an older broker reads.
        assert!(!encode(false).contains("hex_output"));
        assert!(encode(true).contains("\"hex_output\":true"));
    }

    #[test]
    fn a_read_only_session_request_round_trips_and_is_absent_by_default() {
        let message = |read_only| ControlMessage::CreateSession {
            agent_id: "agent".into(),
            policy_ref: PolicyReference {
                id: "test".into(),
                hash: policy().resolve().unwrap().policy_hash,
            },
            constraints: SessionConstraints {
                read_only,
                ..Default::default()
            },
        };
        let frame = ControlFrame::new(1, Uuid::new_v4(), message(true));
        let encoded = frame.encode().unwrap();
        assert_eq!(ControlFrame::decode(&encoded).unwrap(), frame);
        // An older broker refuses unknown fields, so a writable session must
        // not mention the field at all.
        let writable = ControlFrame::new(1, Uuid::new_v4(), message(false))
            .encode()
            .unwrap();
        assert!(!String::from_utf8_lossy(&writable).contains("read_only"));
        assert!(String::from_utf8_lossy(&encoded).contains("read_only"));
    }

    #[test]
    fn a_workspace_request_round_trips_and_its_checked_form_never_decodes() {
        let open = |profile: &str, cwd: &str, root: &str| {
            ControlFrame::new(
                1,
                Uuid::new_v4(),
                ControlMessage::OpenWorkspace {
                    profile: profile.into(),
                    cwd: cwd.into(),
                    root: root.into(),
                },
            )
        };
        let frame = open("workspace", r"C:\Repo\src", r"C:\Repo");
        assert_eq!(
            ControlFrame::decode(&frame.encode().unwrap()).unwrap(),
            frame
        );
        for frame in [
            open("", r"C:\Repo", r"C:\Repo"),
            open("workspace", "", r"C:\Repo"),
            open("workspace", "C:\\Repo\nC:\\Other", r"C:\Repo"),
            open(
                "workspace",
                r"C:\Repo",
                &"a".repeat(MAX_WORKSPACE_PATH_LEN + 1),
            ),
        ] {
            assert!(frame.encode().is_err(), "{frame:?}");
        }

        // A client cannot claim that the broker checked its folders.
        let checked = ControlFrame {
            version: CONTROL_PROTOCOL_VERSION,
            sequence: 1,
            request_id: Uuid::new_v4(),
            message: ControlMessage::CheckedWorkspace {
                profile: "workspace".into(),
                cwd: r"C:\Other".into(),
                candidates: vec![WorkspaceCandidate {
                    path: r"C:\Other".into(),
                    refusal: None,
                }],
            },
        };
        let bytes = serde_json::to_vec(&checked).unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("checked_workspace"));
        let mut encoded = (bytes.len() as u32).to_le_bytes().to_vec();
        encoded.extend_from_slice(&bytes);
        assert!(ControlFrame::decode(&encoded).is_err());

        let reply = ControlReplyFrame::new(
            1,
            Uuid::new_v4(),
            ControlReply::Workspace(WorkspaceDescriptor {
                id: "workspace.0123456789abcdef".into(),
                hash: "a".repeat(64),
                workspace: r"C:\OTHER".into(),
            }),
        );
        assert_eq!(
            ControlReplyFrame::decode(&reply.encode().unwrap()).unwrap(),
            reply
        );
    }

    #[test]
    fn idle_poll_has_an_explicit_non_error_reply() {
        let frame = ControlReplyFrame::new(3, Uuid::new_v4(), ControlReply::NoEvent);
        let decoded = ControlReplyFrame::decode(&frame.encode().unwrap()).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn registered_tool_messages_round_trip_without_native_authority() {
        let frame = ControlFrame::new(
            1,
            Uuid::new_v4(),
            ControlMessage::ResolveTool {
                profile: "workspace".into(),
                command_name: "cargo".into(),
            },
        );
        let decoded = ControlFrame::decode(&frame.encode().unwrap()).unwrap();
        assert_eq!(decoded.message, frame.message);
        let reply = ControlReplyFrame::new(
            1,
            decoded.request_id,
            ControlReply::Tools(
                vec![PolicyDescriptor {
                    id: "workspace".into(),
                    hash: "a".repeat(64),
                }]
                .into_iter()
                .map(|descriptor| crate::policy_catalog::RegisteredTool {
                    tool_id: descriptor.id.clone(),
                    command_name: "cargo".into(),
                    absolute_executable: r"C:\tooling\cargo.exe".into(),
                    version: None,
                    runtime_roots: vec![r"C:\tooling".into()],
                    policy_compatible: true,
                    prefix_args: vec![],
                    runtime_profile_id: None,
                    launcher_kind: agent_sandbox_core::LauncherKind::Direct,
                })
                .collect(),
            ),
        );
        assert!(ControlReplyFrame::decode(&reply.encode().unwrap()).is_ok());
    }
}
