use serde::{Deserialize, Serialize};
use std::convert::TryInto;

use crate::api::{SessionId, SpawnRequest};
use crate::error::{ErrorStage, SandboxError};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerIdentity {
    pub pid: u32,
    pub image_hash: String,
    pub policy_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerExpectation {
    pub session_id: SessionId,
    pub process_id: u32,
    pub policy_hash: String,
    pub image_hash: String,
}

#[derive(Debug, Clone)]
pub struct IpcEventValidator {
    session_id: SessionId,
    last_sequence: u64,
    output_bytes: u64,
    max_output_bytes: u64,
    terminal: bool,
    workload_active: bool,
}

impl IpcEventValidator {
    pub fn new(session_id: SessionId, max_output_bytes: u64) -> Result<Self, SandboxError> {
        if max_output_bytes == 0 {
            return Err(ipc_error("max output bytes must be non-zero"));
        }
        Ok(Self {
            session_id,
            last_sequence: 0,
            output_bytes: 0,
            max_output_bytes,
            terminal: false,
            workload_active: false,
        })
    }

    /// Reject concurrent Spawn before preparing any workload resources.
    pub fn ensure_idle(&self) -> Result<(), SandboxError> {
        if self.workload_active {
            return Err(ipc_error("a workload is already active"));
        }
        Ok(())
    }

    /// Start the next sequential workload on the same runner session. The
    /// event sequence remains monotonic across the session, while output
    /// accounting and terminal state are scoped to this workload.
    pub fn begin_workload(&mut self) -> Result<(), SandboxError> {
        self.ensure_idle()?;
        self.workload_active = true;
        self.terminal = false;
        self.output_bytes = 0;
        Ok(())
    }

    pub fn accept(&mut self, frame: &IpcFrame) -> Result<(), SandboxError> {
        if self.terminal {
            return Err(ipc_error("runner emitted an event after terminal state"));
        }
        if !self.workload_active {
            return Err(ipc_error(
                "runner emitted an event without an active workload",
            ));
        }
        if frame.session_id != self.session_id {
            return Err(ipc_error("runner event session id mismatch"));
        }
        if frame.sequence <= self.last_sequence {
            return Err(ipc_error(
                "runner event sequence is duplicated or out of order",
            ));
        }
        self.last_sequence = frame.sequence;
        match &frame.message {
            IpcMessage::Stdout(bytes) | IpcMessage::Stderr(bytes) => {
                self.output_bytes = self
                    .output_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| ipc_error("runner output byte counter overflow"))?;
                if self.output_bytes > self.max_output_bytes {
                    return Err(ipc_error("runner output exceeded broker policy budget"));
                }
            }
            IpcMessage::Exit { .. } | IpcMessage::Error(_) => {
                self.terminal = true;
                self.workload_active = false;
            }
            _ => {}
        }
        Ok(())
    }

    pub fn output_bytes(&self) -> u64 {
        self.output_bytes
    }

    /// Ends the current workload without an end from the runner, when the
    /// broker ended it itself: the session no longer has a running workload,
    /// and the runner may send nothing more. Returns a sequence number past
    /// every accepted one, for the end the broker reports in the runner's
    /// place.
    pub fn abandon_workload(&mut self) -> u64 {
        self.terminal = true;
        self.workload_active = false;
        self.last_sequence = self.last_sequence.saturating_add(1);
        self.last_sequence
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcMessage {
    SpawnRequest(SpawnRequest),
    SpawnReady {
        process_id: u32,
        runner: RunnerIdentity,
    },
    SpawnStarted {
        process_id: u32,
    },
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// `Stdout` as it travels between peers that both read it: the bytes in
    /// hex, half the size of a JSON array of numbers and far quicker to
    /// read. Never kept in memory: [`IpcMessage::from_wire`] turns it back.
    StdoutHex(String),
    /// `Stderr` in hex, as [`IpcMessage::StdoutHex`].
    StderrHex(String),
    Stdin(Vec<u8>),
    CloseStdin,
    Resize {
        rows: u16,
        cols: u16,
    },
    Terminate {
        reason: String,
    },
    Exit {
        code: Option<i32>,
    },
    Error(SandboxError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcFrame {
    pub version: u16,
    pub sequence: u64,
    pub session_id: SessionId,
    pub message: IpcMessage,
}

/// Incremental decoder for named-pipe reads.  Windows pipe reads are allowed
/// to return a partial frame, so callers feed arbitrary chunks and receive all
/// complete frames currently buffered.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<IpcFrame>, SandboxError> {
        self.buffer.extend_from_slice(chunk);
        let mut frames = Vec::new();
        loop {
            if self.buffer.len() < 4 {
                break;
            }
            let length =
                u32::from_le_bytes(self.buffer[..4].try_into().expect("four bytes")) as usize;
            if length > MAX_FRAME_LEN {
                self.buffer.clear();
                return Err(ipc_error("frame exceeds maximum length"));
            }
            if self.buffer.len() < 4 + length {
                break;
            }
            let encoded = self.buffer.drain(..4 + length).collect::<Vec<_>>();
            frames.push(IpcFrame::decode(&encoded)?);
        }
        Ok(frames)
    }

    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }
}

impl IpcFrame {
    pub fn new(sequence: u64, session_id: SessionId, message: IpcMessage) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            sequence,
            session_id,
            message,
        }
    }

    /// Encode a frame as a little-endian length-prefixed JSON record.  The
    /// length prefix is bounded before allocation by the decoder.
    ///
    /// Frames on the runner pipe carry output in hex ([`IpcMessage::to_wire`]):
    /// the runner and the broker are always the same build, since the broker
    /// checks the runner's image hash.
    pub fn encode(&self) -> Result<Vec<u8>, SandboxError> {
        let payload = match self.message.to_wire() {
            Some(message) => serde_json::to_vec(&IpcFrame {
                version: self.version,
                sequence: self.sequence,
                session_id: self.session_id,
                message,
            }),
            None => serde_json::to_vec(self),
        }
        .map_err(|error| ipc_error(format!("failed to encode frame: {error}")))?;
        if payload.len() > MAX_FRAME_LEN {
            return Err(ipc_error("frame exceeds maximum length"));
        }
        let length =
            u32::try_from(payload.len()).map_err(|_| ipc_error("frame length overflow"))?;
        let mut output = Vec::with_capacity(4 + payload.len());
        output.extend_from_slice(&length.to_le_bytes());
        output.extend_from_slice(&payload);
        Ok(output)
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, SandboxError> {
        if encoded.len() < 4 {
            return Err(ipc_error("truncated frame length"));
        }
        let length = u32::from_le_bytes(encoded[..4].try_into().expect("four bytes")) as usize;
        if length > MAX_FRAME_LEN {
            return Err(ipc_error("frame exceeds maximum length"));
        }
        if encoded.len() != 4 + length {
            return Err(ipc_error("frame length does not match payload"));
        }
        let mut frame: Self = serde_json::from_slice(&encoded[4..])
            .map_err(|error| ipc_error(format!("invalid frame payload: {error}")))?;
        frame.message = frame.message.from_wire()?;
        if frame.version != PROTOCOL_VERSION {
            return Err(ipc_error(format!(
                "unsupported protocol version {}",
                frame.version
            )));
        }
        Ok(frame)
    }
}

impl IpcMessage {
    /// This message with its output in hex, for a peer that reads it; `None`
    /// for a message without output, which travels as it is.
    pub fn to_wire(&self) -> Option<Self> {
        match self {
            Self::Stdout(bytes) => Some(Self::StdoutHex(encode_hex(bytes))),
            Self::Stderr(bytes) => Some(Self::StderrHex(encode_hex(bytes))),
            _ => None,
        }
    }

    /// The message as it is kept in memory: output that travelled in hex
    /// becomes bytes again.
    pub fn from_wire(self) -> Result<Self, SandboxError> {
        match self {
            Self::StdoutHex(text) => decode_hex(&text).map(Self::Stdout),
            Self::StderrHex(text) => decode_hex(&text).map(Self::Stderr),
            other => Ok(other),
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

fn decode_hex(text: &str) -> Result<Vec<u8>, SandboxError> {
    fn nibble(digit: u8) -> Result<u8, SandboxError> {
        match digit {
            b'0'..=b'9' => Ok(digit - b'0'),
            b'a'..=b'f' => Ok(digit - b'a' + 10),
            _ => Err(ipc_error("output is not lowercase hex")),
        }
    }
    let digits = text.as_bytes();
    if digits.len() % 2 != 0 {
        return Err(ipc_error("output hex has an odd length"));
    }
    digits
        .chunks_exact(2)
        .map(|pair| Ok((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

fn ipc_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Ipc, "IpcFrame", message)
}

pub fn validate_spawn_ready(
    frame: &IpcFrame,
    expectation: &RunnerExpectation,
) -> Result<(), SandboxError> {
    if frame.sequence != 0 {
        return Err(ipc_error("runner handshake must use sequence zero"));
    }
    if frame.session_id != expectation.session_id {
        return Err(ipc_error("runner handshake session id mismatch"));
    }
    // A runner that cannot start its workloads says why before it exits;
    // the caller sees that rather than a closed pipe.
    if let IpcMessage::Error(error) = &frame.message {
        let mut error = error.clone();
        error.message = format!("the sandbox runner could not start: {}", error.message);
        return Err(error);
    }
    let IpcMessage::SpawnReady { process_id, runner } = &frame.message else {
        return Err(ipc_error("runner handshake must start with SpawnReady"));
    };
    if *process_id != expectation.process_id || runner.pid != expectation.process_id {
        return Err(ipc_error("runner handshake PID mismatch"));
    }
    if !runner
        .image_hash
        .eq_ignore_ascii_case(&expectation.image_hash)
    {
        return Err(ipc_error("runner handshake image hash mismatch"));
    }
    if runner.policy_hash != expectation.policy_hash {
        return Err(ipc_error("runner handshake policy hash mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Environment, SpawnRequest};

    #[test]
    fn round_trips_versioned_frame() {
        let session = SessionId::new_v4();
        let frame = IpcFrame::new(
            4,
            session,
            IpcMessage::SpawnRequest(SpawnRequest {
                session_id: session,
                argv: vec!["cmd.exe".into(), "/c".into(), "echo ok".into()],
                cwd: r"C:\Repo".into(),
                env: Environment::default(),
                tty: false,
                timeout_ms: None,
            }),
        );
        let encoded = frame.encode().expect("encode");
        assert_eq!(IpcFrame::decode(&encoded).expect("decode"), frame);
    }

    #[test]
    fn output_travels_in_hex_and_older_frames_still_decode() {
        let session = SessionId::new_v4();
        let bytes = (0..=255).collect::<Vec<u8>>();
        let frame = IpcFrame::new(1, session, IpcMessage::Stdout(bytes.clone()));
        let encoded = frame.encode().unwrap();
        let text = String::from_utf8_lossy(&encoded[4..]).into_owned();
        assert!(text.contains("stdout_hex"), "{text}");
        assert!(text.contains("00010203"), "{text}");
        // In memory the output is bytes again.
        assert_eq!(IpcFrame::decode(&encoded).unwrap(), frame);

        // A frame of a build from before hex: output as a number array.
        let payload = serde_json::to_vec(&IpcFrame::new(
            2,
            session,
            IpcMessage::Stderr(vec![104, 105]),
        ))
        .unwrap();
        assert!(String::from_utf8_lossy(&payload).contains("[104,105]"));
        let mut older = (payload.len() as u32).to_le_bytes().to_vec();
        older.extend_from_slice(&payload);
        assert_eq!(
            IpcFrame::decode(&older).unwrap().message,
            IpcMessage::Stderr(b"hi".to_vec())
        );

        // Messages without output travel as they are.
        assert!(IpcMessage::Exit { code: Some(0) }.to_wire().is_none());
        // Hex that is not lowercase digits in pairs is refused.
        for bad in ["0", "zz", "0A"] {
            assert!(
                IpcMessage::StdoutHex(bad.into()).from_wire().is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn rejects_trailing_bytes_and_wrong_version() {
        let session = SessionId::new_v4();
        let frame = IpcFrame::new(0, session, IpcMessage::CloseStdin);
        let mut encoded = frame.encode().expect("encode");
        encoded.push(0);
        assert!(IpcFrame::decode(&encoded).is_err());

        let mut wrong = frame;
        wrong.version = 99;
        assert!(IpcFrame::decode(&wrong.encode().expect("encode")).is_err());
    }

    #[test]
    fn validates_runner_identity_and_policy_hash() {
        let session = SessionId::new_v4();
        let expectation = RunnerExpectation {
            session_id: session,
            process_id: 42,
            policy_hash: "policy".into(),
            image_hash: "a".repeat(64),
        };
        let frame = IpcFrame::new(
            0,
            session,
            IpcMessage::SpawnReady {
                process_id: 42,
                runner: RunnerIdentity {
                    pid: 42,
                    image_hash: "A".repeat(64),
                    policy_hash: "policy".into(),
                },
            },
        );
        validate_spawn_ready(&frame, &expectation).expect("valid handshake");
    }

    #[test]
    fn incremental_decoder_handles_partial_and_multiple_frames() {
        let session = SessionId::new_v4();
        let first = IpcFrame::new(0, session, IpcMessage::CloseStdin)
            .encode()
            .expect("encode");
        let second = IpcFrame::new(1, session, IpcMessage::Exit { code: Some(0) })
            .encode()
            .expect("encode");
        let mut bytes = first.clone();
        bytes.extend_from_slice(&second);
        let mut decoder = FrameDecoder::new();
        assert!(decoder.push(&bytes[..2]).expect("partial").is_empty());
        let frames = decoder.push(&bytes[2..]).expect("complete");
        assert_eq!(frames.len(), 2);
        assert_eq!(decoder.buffered_len(), 0);
    }

    #[test]
    fn event_validator_rejects_replay_and_output_overflow() {
        let session = SessionId::new_v4();
        let mut validator = IpcEventValidator::new(session, 3).expect("validator");
        validator.begin_workload().expect("begin");
        let first = IpcFrame::new(1, session, IpcMessage::Stdout(vec![1, 2]));
        validator.accept(&first).expect("first");
        assert_eq!(validator.output_bytes(), 2);
        assert!(validator.accept(&first).is_err());
        let overflow = IpcFrame::new(2, session, IpcMessage::Stderr(vec![3, 4]));
        assert!(validator.accept(&overflow).is_err());

        let mut started = IpcEventValidator::new(session, 8).expect("validator");
        started.begin_workload().expect("begin");
        started
            .accept(&IpcFrame::new(
                1,
                session,
                IpcMessage::SpawnStarted { process_id: 77 },
            ))
            .expect("spawn started");
    }

    #[test]
    fn an_abandoned_workload_leaves_the_session_idle_and_accepts_nothing_more() {
        let session = SessionId::new_v4();
        let mut validator = IpcEventValidator::new(session, 8).expect("validator");
        validator.begin_workload().expect("begin");
        validator
            .accept(&IpcFrame::new(3, session, IpcMessage::Stdout(vec![1])))
            .expect("output");
        assert_eq!(validator.abandon_workload(), 4);
        validator.ensure_idle().expect("no workload is active");
        assert!(
            validator
                .accept(&IpcFrame::new(
                    5,
                    session,
                    IpcMessage::Exit { code: Some(0) }
                ))
                .is_err()
        );
    }

    #[test]
    fn validator_allows_sequential_workloads_but_not_concurrent_spawn() {
        let session = SessionId::new_v4();
        let mut validator = IpcEventValidator::new(session, 8).expect("validator");
        validator.begin_workload().expect("first begin");
        assert!(validator.begin_workload().is_err());
        validator
            .accept(&IpcFrame::new(1, session, IpcMessage::Stdout(vec![1])))
            .expect("first output");
        validator
            .accept(&IpcFrame::new(
                2,
                session,
                IpcMessage::Exit { code: Some(0) },
            ))
            .expect("first exit");
        validator.begin_workload().expect("second begin");
        validator
            .accept(&IpcFrame::new(3, session, IpcMessage::Stdout(vec![2, 3])))
            .expect("second output");
        validator
            .accept(&IpcFrame::new(
                4,
                session,
                IpcMessage::Exit { code: Some(0) },
            ))
            .expect("second exit");
    }
}
