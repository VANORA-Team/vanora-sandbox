//! Local macOS transport. Every command enters a fresh Seatbelt profile.
//! Other Unix hosts can build and check the adapter but cannot open a transport.
#![cfg(unix)]

/// Restrictions shared by the backend and the portable host report.
pub const LIMITATIONS: &[&str] = &[
    "Seatbelt inherits the host uid and cannot override system privacy restrictions.",
    "Detached descendants are identified by their inherited sandbox profile. There is no PID namespace or crash recovery.",
];

mod policy;
mod process;
mod proxy;
mod tree;

use agent_sandbox_core::{
    BackendCapabilities, BackendKind, Capability, Enforcement, HostError, HostErrorStage,
    HostTransport, LauncherKind, NetworkMode, ResolvedProfile, ResourcePolicy, RunOptions,
    SandboxEvent, SecurityAssurance, SecurityDomain, SecurityGuarantee, SecurityModel, SessionId,
    ToolDescriptor, WorkloadId,
};
use policy::Policy;
use process::{Launch, Process};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, TcpListener},
    path::Path,
    time::Duration,
};

type Result<T> = std::result::Result<T, HostError>;

fn denied(message: impl Into<String>) -> HostError {
    HostError::new(HostErrorStage::PolicyDenied, message)
}

fn unavailable(message: impl ToString) -> HostError {
    HostError::new(HostErrorStage::BackendUnavailable, message.to_string())
}

fn transport_error(message: impl ToString) -> HostError {
    HostError::new(HostErrorStage::Transport, message.to_string())
}

/// A transport binds one approved workspace and immutable resource policy.
pub struct MacosHostTransport {
    policy: Policy,
    sessions: BTreeMap<SessionId, Session>,
}

struct Session {
    network: NetworkMode,
    active: Option<Process>,
}

impl MacosHostTransport {
    pub fn open(workspace: &Path, read_only: bool, resources: &ResourcePolicy) -> Result<Self> {
        if !cfg!(target_os = "macos") || !Path::new(policy::SANDBOX_EXEC).is_file() {
            return Err(unavailable("macOS Seatbelt requires /usr/bin/sandbox-exec"));
        }
        Ok(Self {
            policy: Policy::new(workspace, read_only, resources)?,
            sessions: BTreeMap::new(),
        })
    }

    /// Exercise the real shell, not just the availability of sandbox-exec.
    pub fn probe(&self) -> Result<()> {
        self.probe_network(NetworkMode::Offline)
    }

    /// Use disposable, listening local sockets so a refused connection cannot
    /// be confused with the absence of an upstream service.
    pub fn probe_network(&self, mode: NetworkMode) -> Result<()> {
        let control = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(unavailable)?;
        let port = control.local_addr().map_err(unavailable)?.port();
        let script = r#"
            set -eu
            test -d "$HOME" && test -d "$TMPDIR" || exit 10
            printf test > "$TMPDIR/probe"
            test "$(cat "$TMPDIR/probe")" = test
            test -x /usr/bin/nc
            if /usr/bin/nc -n -z -G 1 127.0.0.1 "$1" 2>/dev/null; then
                test "$2" = direct
            else
                test "$2" != direct
            fi
            if test "$2" = proxy; then
                /usr/bin/nc -n -z -G 1 127.0.0.1 "${HTTPS_PROXY##*:}"
            fi
            printf seatbelt-ready
        "#;
        let kind = match mode {
            NetworkMode::Offline => "offline",
            NetworkMode::ProxyOnly => "proxy",
            NetworkMode::Unrestricted => "direct",
        };
        let argv = vec![
            "bash".into(),
            "-c".into(),
            script.into(),
            "probe".into(),
            port.to_string(),
            kind.into(),
        ];
        let mut child = Launch {
            policy: &self.policy,
            executable: Path::new("/bin/bash"),
            argv: &argv,
            cwd: &self.policy.workspace,
            environment: &BTreeMap::new(),
            tty: false,
            timeout: Some(Duration::from_secs(8)),
            network: mode,
            probe: true,
        }
        .start(&mut || false)?
        .ok_or_else(|| unavailable("Seatbelt probe cancelled"))?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        loop {
            match child.next()? {
                SandboxEvent::Stdout { bytes, .. } => stdout.extend(bytes),
                SandboxEvent::Stderr { bytes, .. } => stderr.extend(bytes),
                SandboxEvent::Exited { code: Some(0), .. } if stdout == b"seatbelt-ready" => {
                    return Ok(());
                }
                SandboxEvent::Exited { code, .. } => {
                    return Err(unavailable(format!(
                        "Seatbelt {kind} probe failed ({code:?}): {}",
                        String::from_utf8_lossy(&stderr)
                    )));
                }
                SandboxEvent::Failed { error, .. } => return Err(unavailable(error)),
                _ => {}
            }
        }
    }

    fn active(&mut self, id: SessionId) -> Result<&mut Process> {
        self.sessions
            .get_mut(&id)
            .and_then(|s| s.active.as_mut())
            .ok_or_else(|| transport_error("unknown or idle Seatbelt session"))
    }
}

impl HostTransport for MacosHostTransport {
    fn capabilities(&mut self) -> Result<BackendCapabilities> {
        self.probe()?;
        use Capability::*;
        let mut capabilities = vec![
            FilesystemWriteIsolation,
            ReadIsolation,
            ReadRoots,
            NetworkIsolation,
            ProcessTreeIsolation,
            Pseudoconsole,
        ];
        if !self.policy.read_only {
            capabilities.push(WriteRoots);
        }
        if self.probe_network(NetworkMode::ProxyOnly).is_ok() {
            capabilities.push(ProxyDomains);
        }
        if self.probe_network(NetworkMode::Unrestricted).is_ok() {
            capabilities.push(DirectNetwork);
        }
        let limitations: Vec<String> = LIMITATIONS.iter().map(|value| (*value).into()).collect();
        let guarantees = [
            (SecurityDomain::FilesystemRead, "Seatbelt read allowlist"),
            (
                SecurityDomain::FilesystemWrite,
                "Seatbelt writable roots and protected paths",
            ),
            (SecurityDomain::Network, "Seatbelt outbound socket policy"),
            (
                SecurityDomain::ProcessTree,
                "Dedicated process group and inherited Seatbelt identity",
            ),
        ]
        .into_iter()
        .map(|(domain, mechanism)| SecurityGuarantee {
            domain,
            assurance: SecurityAssurance::Partial,
            mechanism: mechanism.into(),
            limitations: limitations.clone(),
        })
        .collect();
        Ok(BackendCapabilities {
            backend: BackendKind::Macos,
            enforcement: Enforcement::Partial,
            capabilities,
            limitations,
            protocol_version: BackendCapabilities::PROTOCOL_VERSION,
            security: SecurityModel {
                model_version: SecurityModel::MODEL_VERSION,
                guarantees,
                fail_closed_boundaries: vec![
                    "Missing Seatbelt, unverified profile or changed root identity".into(),
                ],
            },
        })
    }

    fn resolve_profile(&mut self, profile: &str) -> Result<ResolvedProfile> {
        if profile != "workspace" {
            return Err(denied("Seatbelt supports only the workspace profile"));
        }
        Ok(ResolvedProfile {
            profile: profile.into(),
            policy_id: "seatbelt-v1".into(),
            policy_hash: self.policy.hash.clone(),
            allowed_environment: policy::ENVIRONMENT
                .iter()
                .map(|key| (*key).into())
                .collect(),
            environment_defaults: BTreeMap::new(),
            runtime_path: Vec::new(),
        })
    }

    fn resolve_tool(&mut self, profile: &str, name: &str) -> Result<ToolDescriptor> {
        self.resolve_profile(profile)?;
        Ok(ToolDescriptor {
            tool_id: name.into(),
            command_name: name.into(),
            absolute_executable: self.policy.tool(name)?,
            version: None,
            runtime_roots: Vec::new(),
            policy_compatible: true,
            prefix_args: Vec::new(),
            runtime_profile_id: None,
            launcher_kind: LauncherKind::Direct,
        })
    }

    fn create_session(
        &mut self,
        profile: &ResolvedProfile,
        options: &RunOptions,
    ) -> Result<SessionId> {
        if *profile != self.resolve_profile(&profile.profile)? {
            return Err(denied("Seatbelt policy changed"));
        }
        let network = options.network.unwrap_or(NetworkMode::Offline);
        if (network == NetworkMode::ProxyOnly) != !self.policy.resources.domains.is_empty() {
            return Err(denied(
                "proxy-only requires exact approved destinations and cannot be combined with another network mode",
            ));
        }
        if network != NetworkMode::Offline {
            self.probe_network(network)?;
        }
        let id = SessionId::new_v4();
        self.sessions.insert(
            id,
            Session {
                network,
                active: None,
            },
        );
        Ok(id)
    }

    fn spawn(
        &mut self,
        id: SessionId,
        tool: &ToolDescriptor,
        argv: &[String],
        cwd: &Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
    ) -> Result<WorkloadId> {
        self.spawn_unless(id, tool, argv, cwd, environment, tty, timeout, &mut || {
            false
        })?
        .ok_or_else(|| transport_error("unexpected cancellation"))
    }

    fn spawn_unless(
        &mut self,
        id: SessionId,
        tool: &ToolDescriptor,
        argv: &[String],
        cwd: &Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<WorkloadId>> {
        if argv.first() != Some(&tool.command_name)
            || *tool != self.resolve_tool("workspace", &tool.command_name)?
        {
            return Err(denied("unregistered Seatbelt executable"));
        }
        let session = self
            .sessions
            .get_mut(&id)
            .ok_or_else(|| transport_error("unknown Seatbelt session"))?;
        if session.active.is_some() {
            return Err(transport_error("Seatbelt session already active"));
        }
        session.active = Launch {
            policy: &self.policy,
            executable: &tool.absolute_executable,
            argv,
            cwd,
            environment,
            tty,
            timeout,
            network: session.network,
            probe: false,
        }
        .start(cancelled)?;
        Ok(session.active.as_ref().map(|active| active.id))
    }

    fn read_event(&mut self, id: SessionId) -> Result<SandboxEvent> {
        let event = self.active(id)?.next()?;
        if matches!(
            event,
            SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }
        ) {
            self.sessions
                .get_mut(&id)
                .expect("active session")
                .active
                .take();
        }
        Ok(event)
    }
    fn write_stdin(&mut self, id: SessionId, bytes: &[u8]) -> Result<()> {
        self.active(id)?.write(bytes)
    }
    fn close_stdin(&mut self, id: SessionId) -> Result<()> {
        self.active(id)?.close_stdin()
    }
    fn resize(&mut self, id: SessionId, rows: u16, cols: u16) -> Result<()> {
        self.active(id)?.resize(rows, cols)
    }
    fn terminate(&mut self, id: SessionId, _: &str) -> Result<()> {
        self.active(id)?.cancel();
        Ok(())
    }
    fn release_session(&mut self, id: SessionId) -> Result<()> {
        if let Some(mut process) = self.sessions.remove(&id).and_then(|s| s.active) {
            process.finish()?;
        }
        Ok(())
    }
    fn close(&mut self) -> Result<()> {
        let mut failure = None;
        for (_, session) in std::mem::take(&mut self.sessions) {
            if let Some(mut process) = session.active {
                if let Err(error) = process.finish() {
                    failure.get_or_insert(error);
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}
