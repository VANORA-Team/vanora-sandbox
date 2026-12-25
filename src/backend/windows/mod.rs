//! Windows restricted execution using Microsoft's MXC Rust SDK and ProcessContainer.

/// Restrictions shared by the backend and the portable host report.
pub const LIMITATIONS: &[&str] = &[
    "Commands can create repositories and settings folders in ordinary folders below a writable root",
    "Windows ALL_APPLICATION_PACKAGES may grant additional system access",
    "MXC cannot enforce a host proxy without private-network ingress",
    "Microsoft MXC may collect required diagnostic data outside the workload",
];

mod command;
mod image;
mod launcher;
mod network;
mod placeholder;
mod policy;
mod probe_cache;
mod process;

#[cfg(test)]
mod tests;

use std::{
    collections::BTreeMap,
    fmt::Display,
    fs,
    path::Path,
    sync::{Once, OnceLock},
    thread,
    time::Duration,
};

use crate::contract::{
    BackendCapabilities, BackendKind, Capability, Enforcement, HostError, HostErrorStage,
    HostTransport, NetworkMode, ResolvedProfile, ResourcePolicy, RunOptions, SandboxEvent,
    SecurityAssurance, SecurityDomain, SecurityGuarantee, SecurityModel, SessionId, ToolDescriptor,
    WorkloadId,
    command::{shell_argv, windows_command_shell_in},
};
use command::command_line;
use launcher::{Area, HostPaths};
use policy::Policy;
use process::Process;
pub use process::run_mxc_pty_if_requested;
use sha2::{Digest, Sha256};

const MXC_BOUNDARY: &str = "Microsoft mxc-sdk v1.2.0, native ProcessContainer only";

fn denied(reason: impl Display) -> HostError {
    HostError::new(HostErrorStage::PolicyDenied, reason.to_string())
}
fn unavailable(reason: impl Display) -> HostError {
    HostError::new(HostErrorStage::BackendUnavailable, reason.to_string())
}
/// Other programs can change the files between the walk and the launch. The
/// command has not started at that point, so [`settle`] can look again.
fn transient(mut error: HostError) -> HostError {
    error.retryable = true;
    error
}
fn settle<T>(mut attempt: impl FnMut() -> Result<T, HostError>) -> Result<T, HostError> {
    let mut seen = None;
    for _ in 0..2 {
        match attempt() {
            // The same obstacle twice is not a passing change.
            Err(error) if error.retryable && seen.as_ref() != Some(&error) => seen = Some(error),
            result => return result,
        }
    }
    attempt()
}

/// Each command gets a new PSEC instance and private home, including commands
/// that share a host transport or a network-mode session.
pub struct WindowsHostTransport {
    host: HostPaths,
    policy: Policy,
    sessions: BTreeMap<SessionId, Session>,
    verified: OnceLock<()>,
    direct: OnceLock<Result<(), HostError>>,
}
struct Session {
    network: NetworkMode,
    process: Option<Process>,
}

impl WindowsHostTransport {
    pub fn open(
        workspace: &Path,
        read_only: bool,
        resources: &ResourcePolicy,
    ) -> Result<Self, HostError> {
        let policy = Policy::new(workspace, read_only, resources)?;
        // The caches of a killed host can be large. Do not wait for them.
        static CLEANUP: Once = Once::new();
        CLEANUP.call_once(|| {
            let _ = thread::Builder::new().spawn(launcher::remove_abandoned_areas);
        });
        Ok(Self {
            host: HostPaths::open()?,
            policy,
            sessions: BTreeMap::new(),
            verified: OnceLock::new(),
            direct: OnceLock::new(),
        })
    }

    /// Validate the real request and exercise overlapping PSEC permissions in a
    /// disposable tree. Never use the user's files for destructive canaries.
    pub fn probe(&self) -> Result<(), HostError> {
        if self.verified.get().is_some() {
            return Ok(());
        }
        let shell = windows_command_shell_in(&self.host.system);
        let argv = shell_argv("powershell", "exit 0").map_err(denied)?;
        let baseline = settle(|| {
            self.policy.request(
                &self.host,
                command_line(&shell.to_string_lossy(), &argv),
                &self.policy.workspace,
                &BTreeMap::new(),
                NetworkMode::Offline,
                None,
            )
        })?;
        launcher::probe(&baseline.config.into_request()?)?;
        drop(baseline.guards);

        // A simple writable tree does not exercise write exceptions below
        // read-only grants. Keep the two validation results independent.
        let nested = !self.policy.read_only
            && self.policy.resources.read_roots.iter().any(|read| {
                std::iter::once(&self.policy.workspace)
                    .chain(&self.policy.resources.write_roots)
                    .any(|write| policy::within(write, read))
            });
        let kind = if nested { "nested" } else { "offline" };
        let name = format!("{kind}{}", self.policy.resources.layout.project_dir);
        probe_cache::verify(&name, || self.verify_paths(nested))?;
        let _ = self.verified.set(());
        Ok(())
    }

    fn verify_paths(&self, nested: bool) -> Result<(), HostError> {
        let area = Area::new([])?;
        fs::create_dir(area.work.join(".git")).map_err(unavailable)?;
        fs::write(area.work.join(r".git\config"), "ok").map_err(unavailable)?;
        fs::write(area.work.join("blocked"), "secret").map_err(unavailable)?;
        let mut resources = ResourcePolicy {
            layout: self.policy.resources.layout,
            deny_read: vec![area.work.join("blocked")],
            deny_write: vec![area.work.join("write-blocked")],
            ..Default::default()
        };
        // The Windows policy API takes separate lists. Verify read/write
        // precedence on this host before relying on a nested write grant.
        if nested {
            let sdk = area.work.join("sdk");
            let build = sdk.join("build");
            let frozen = build.join("frozen");
            fs::create_dir_all(&frozen).map_err(unavailable)?;
            fs::write(sdk.join("input"), "ok").map_err(unavailable)?;
            resources.read_roots = vec![sdk, frozen];
            resources.write_roots = vec![build];
        }
        let fixture = Policy::new(&area.work, false, &resources)?;
        // Windows can return a file's attributes without allowing its contents
        // to be read. Require E_ACCESSDENIED from an actual read of the canary.
        let script = r#"
            if ([IO.File]::ReadAllText('.git\config') -ne 'ok') { exit 2 }
            try { $null = [IO.File]::ReadAllText('blocked'); exit 3 }
            catch { if ($_.Exception.GetBaseException().HResult -ne -2147024891) { throw } }
            foreach ($path in @('blocked','.git\config','.git\new','write-blocked','__PROJECT_DIR__\new')) {
                try { [IO.File]::WriteAllText($path,'unsafe') }
                catch [UnauthorizedAccessException] { continue }
                [Console]::Error.WriteLine("MXC allowed a protected write to $path")
                exit 4
            }
            # The placeholder of a missing name must keep its place.
            foreach ($change in @(
                { [IO.File]::Delete('write-blocked') },
                { [IO.Directory]::Delete('__PROJECT_DIR__') },
                { [IO.Directory]::Move('__PROJECT_DIR__','moved') }
            )) {
                try { & $change }
                catch [UnauthorizedAccessException] { continue }
                catch [IO.IOException] { continue }
                [Console]::Error.WriteLine("MXC allowed a change to a placeholder:$change")
                exit 6
            }
            [IO.File]::WriteAllText('result','ok')
        "#;
        let mut script =
            script.replace("__PROJECT_DIR__", self.policy.resources.layout.project_dir);
        if nested {
            script.push_str(
                r#"
                [IO.File]::Copy('sdk\input','sdk\build\result')
                foreach ($path in @('sdk\input','sdk\build\frozen\new')) {
                    try { [IO.File]::WriteAllText($path,'unsafe'); exit 5 }
                    catch [UnauthorizedAccessException] {}
                }
            "#,
            );
        }
        script.push_str("\nexit 0");
        self.run_probe(&fixture, NetworkMode::Offline, &script)?;
        if fs::read(area.work.join("result")).as_deref().ok() != Some(&b"ok"[..]) {
            return Err(unavailable(
                "MXC protected-path probe did not write its result",
            ));
        }
        Ok(())
    }

    pub fn probe_network(&self, mode: NetworkMode) -> Result<(), HostError> {
        match mode {
            NetworkMode::Offline => self.probe(),
            NetworkMode::ProxyOnly => Err(denied(
                "MXC proxy-only requires unwanted private-network ingress",
            )),
            NetworkMode::Unrestricted => self
                .direct
                .get_or_init(|| {
                    // The optional direct probe never receives the user's workspace,
                    // configured tool roots, environment or input.
                    let area = Area::new([])?;
                    let fixture = Policy::new(&area.work, true, &ResourcePolicy::default())?;
                    self.run_probe(&fixture, mode, "exit 0")
                })
                .clone(),
        }
    }

    fn run_probe(
        &self,
        fixture: &Policy,
        mode: NetworkMode,
        script: &str,
    ) -> Result<(), HostError> {
        let shell = windows_command_shell_in(&self.host.system);
        // Keep the piped child alive until the host has read its primary token.
        let script =
            format!("$ErrorActionPreference='Stop'\n$null=[Console]::ReadLine()\n{script}");
        let args = shell_argv("powershell", script).map_err(denied)?;
        let timeout = Some(Duration::from_secs(30));
        let request = fixture.request(
            &self.host,
            command_line(&shell.to_string_lossy(), &args),
            &fixture.workspace,
            &BTreeMap::new(),
            mode,
            timeout,
        )?;
        // Network limits can be queried before the workspace is opened.
        // Always check the direct policy with the SDK, even on a cache hit.
        if mode == NetworkMode::Unrestricted {
            launcher::probe(&request.config.clone().into_request()?)?;
            return probe_cache::verify("direct", || self.check_process(request, mode, timeout));
        }
        self.check_process(request, mode, timeout)
    }

    fn check_process(
        &self,
        request: launcher::Request,
        mode: NetworkMode,
        timeout: Option<Duration>,
    ) -> Result<(), HostError> {
        let mut check = Process::start(&self.host, request, false, timeout).map_err(unavailable)?;
        let SandboxEvent::Started { process_id, .. } = check.next().map_err(unavailable)? else {
            return Err(unavailable("MXC probe did not report its process ID"));
        };
        network::verify(process_id, mode)?;
        check.close_input();
        let mut diagnostics = Vec::new();
        loop {
            match check.next().map_err(unavailable)? {
                SandboxEvent::Stderr { bytes, .. } => diagnostics.extend(bytes),
                SandboxEvent::Exited { code: Some(0), .. } => return Ok(()),
                SandboxEvent::Failed { error, .. } => return Err(unavailable(error)),
                SandboxEvent::Exited { code, .. } => {
                    return Err(unavailable(format!(
                        "Windows PowerShell or MXC failed the {mode:?} probe ({code:?}): {}",
                        String::from_utf8_lossy(&diagnostics)
                    )));
                }
                _ => {}
            }
        }
    }

    fn active(&mut self, id: SessionId) -> Result<&mut Process, HostError> {
        self.sessions
            .get_mut(&id)
            .and_then(|s| s.process.as_mut())
            .ok_or_else(|| denied("no active MXC process"))
    }
}

impl HostTransport for WindowsHostTransport {
    fn capabilities(&mut self) -> Result<BackendCapabilities, HostError> {
        self.probe()?;
        let mut capabilities = vec![
            Capability::ReadRoots,
            Capability::WriteRoots,
            Capability::FilesystemWriteIsolation,
            Capability::ReadIsolation,
            Capability::NetworkIsolation,
            Capability::ProcessTreeIsolation,
        ];
        if self.probe_network(NetworkMode::Unrestricted).is_ok() {
            capabilities.push(Capability::DirectNetwork);
        }
        if process::pty_available() {
            capabilities.push(Capability::Pseudoconsole);
        }
        Ok(BackendCapabilities {
            backend: BackendKind::Windows,
            enforcement: Enforcement::Partial,
            capabilities,
            protocol_version: BackendCapabilities::PROTOCOL_VERSION,
            limitations: LIMITATIONS.iter().map(|value| (*value).into()).collect(),
            security: SecurityModel {
                model_version: SecurityModel::MODEL_VERSION,
                guarantees: [
                    (
                        SecurityDomain::Identity,
                        SecurityAssurance::Strong,
                        "Windows Process Security Environment",
                    ),
                    (
                        SecurityDomain::FilesystemRead,
                        SecurityAssurance::Partial,
                        "PSEC grants, denies and Windows package ACLs",
                    ),
                    (
                        SecurityDomain::FilesystemWrite,
                        SecurityAssurance::Partial,
                        "PSEC protected paths and read-only trees",
                    ),
                    (
                        SecurityDomain::Network,
                        SecurityAssurance::Strong,
                        "WFP, deny ingress and host loopback",
                    ),
                    (
                        SecurityDomain::ProcessTree,
                        SecurityAssurance::Strong,
                        "kill-on-close job object",
                    ),
                ]
                .into_iter()
                .map(|(domain, assurance, mechanism)| SecurityGuarantee {
                    domain,
                    assurance,
                    mechanism: mechanism.into(),
                    limitations: Vec::new(),
                })
                .collect(),
                fail_closed_boundaries: vec![MXC_BOUNDARY.into()],
            },
        })
    }

    fn resolve_profile(&mut self, profile: &str) -> Result<ResolvedProfile, HostError> {
        if profile != "workspace" {
            return Err(denied("unknown MXC workspace profile"));
        }
        let binding = serde_json::to_vec(&(
            &self.policy.workspace,
            self.policy.read_only,
            &self.policy.resources,
            // ResourcePolicy omits both host-only settings from serialization.
            self.policy.resources.layout.project_dir,
            &self.policy.resources.managed_checkout,
        ))
        .map_err(denied)?;
        Ok(ResolvedProfile {
            profile: profile.into(),
            policy_hash: format!("{:x}", Sha256::digest(binding)),
            allowed_environment: [
                "GIT_CONFIG_COUNT",
                "GIT_CONFIG_KEY_0",
                "GIT_CONFIG_VALUE_0",
                "GIT_CONFIG_KEY_1",
                "GIT_CONFIG_VALUE_1",
                "GIT_CONFIG_NOSYSTEM",
                "GIT_CONFIG_GLOBAL",
                "GIT_TERMINAL_PROMPT",
                "GIT_PAGER",
                "PAGER",
                "PATHEXT",
                "CI",
                "LANG",
                "LC_ALL",
                "RUSTUP_HOME",
                "CARGO_NET_OFFLINE",
                "NPM_CONFIG_OFFLINE",
                "PYTHONNOUSERSITE",
                "PYTHONUNBUFFERED",
                "TERM",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            environment_defaults: BTreeMap::new(),
            runtime_path: self.policy.paths(&self.host),
        })
    }

    fn resolve_tool(&mut self, profile: &str, name: &str) -> Result<ToolDescriptor, HostError> {
        if profile != "workspace" || name.is_empty() || name.contains(['/', '\\', ':', '\0']) {
            return Err(denied("expected a registered tool name"));
        }
        let lower = name.to_ascii_lowercase();
        let base = lower.strip_suffix(".exe").unwrap_or(&lower);
        let executable = self
            .policy
            .paths(&self.host)
            .into_iter()
            .map(|root| root.join(format!("{base}.exe")))
            .find(|path| path.is_file())
            .ok_or_else(|| {
                HostError::new(
                    HostErrorStage::ToolNotFound,
                    format!("missing Windows tool: {name}"),
                )
            })?;
        Ok(ToolDescriptor {
            command_name: name.into(),
            absolute_executable: policy::canonical(&executable)?,
            policy_compatible: true,
        })
    }

    fn create_session(
        &mut self,
        profile: &ResolvedProfile,
        options: &RunOptions,
    ) -> Result<SessionId, HostError> {
        let network = options.network.unwrap_or(NetworkMode::Offline);
        self.probe_network(network)?;
        if self.resolve_profile(&profile.profile)?.policy_hash != profile.policy_hash {
            return Err(denied("MXC policy changed"));
        }
        self.policy.cwd(&options.cwd)?;
        let id = SessionId::new_v4();
        self.sessions.insert(
            id,
            Session {
                network,
                process: None,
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
        env: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
    ) -> Result<WorkloadId, HostError> {
        self.spawn_unless(id, tool, argv, cwd, env, tty, timeout, &mut || false)?
            .ok_or_else(|| denied("cancelled before launch"))
    }
    fn spawn_unless(
        &mut self,
        id: SessionId,
        tool: &ToolDescriptor,
        argv: &[String],
        cwd: &Path,
        env: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<WorkloadId>, HostError> {
        if cancelled() {
            return Ok(None);
        }
        self.probe()?;
        if self.resolve_tool("workspace", &tool.command_name)? != *tool {
            return Err(denied("MXC tool changed"));
        }
        let session = self
            .sessions
            .get_mut(&id)
            .ok_or_else(|| denied("unknown MXC session"))?;
        if session.process.is_some() {
            return Err(denied("MXC workload still active"));
        }
        let line = command_line(&tool.absolute_executable.to_string_lossy(), argv);
        let process = settle(|| {
            let request = self.policy.request(
                &self.host,
                line.clone(),
                cwd,
                env,
                session.network,
                timeout,
            )?;
            if cancelled() {
                return Ok(None);
            }
            Process::start(&self.host, request, tty, timeout).map(Some)
        })?;
        let Some(process) = process else {
            return Ok(None);
        };
        let id = process.id;
        session.process = Some(process);
        Ok(Some(id))
    }
    fn read_event(&mut self, id: SessionId) -> Result<SandboxEvent, HostError> {
        let event = self.active(id)?.next()?;
        if matches!(
            event,
            SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }
        ) {
            self.sessions
                .get_mut(&id)
                .expect("active session")
                .process
                .take();
        }
        Ok(event)
    }
    fn write_stdin(&mut self, id: SessionId, data: &[u8]) -> Result<(), HostError> {
        self.active(id)?.write(data)
    }
    fn close_stdin(&mut self, id: SessionId) -> Result<(), HostError> {
        self.active(id)?.close_input();
        Ok(())
    }
    fn resize(&mut self, id: SessionId, rows: u16, cols: u16) -> Result<(), HostError> {
        self.active(id)?.resize(rows, cols)
    }
    fn terminate(&mut self, id: SessionId, _reason: &str) -> Result<(), HostError> {
        self.active(id)?.cancel()
    }
    fn release_session(&mut self, id: SessionId) -> Result<(), HostError> {
        self.sessions.remove(&id);
        Ok(())
    }
    fn close(&mut self) -> Result<(), HostError> {
        self.sessions.clear();
        Ok(())
    }
}
