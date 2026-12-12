//! AppContainer workloads launched by the current user without machine setup.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use agent_sandbox_core::runtime::LauncherKind;
use agent_sandbox_core::{
    BackendCapabilities, BackendKind, Capability, Enforcement, HostError, HostErrorStage,
    HostTransport, NetworkMode, ResolvedProfile, RunOptions, SandboxEvent, SecurityAssurance,
    SecurityDomain, SecurityGuarantee, SecurityModel, SessionId, ToolDescriptor, WorkloadId,
};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

use super::acl::PackageGrant;
use super::coordinator::{EVERYONE_SID, RESTRICTED_CODE_SID, create_session_home, session_home};
use super::deny_write::{DenySentinels, write_git_ignore};
use super::local_group::session_capability_sid;
use super::{
    AppContainerProfile, JobLimits, OwnedHandle, ProcessSpec, RestrictedToken, RestrictedTokenSpec,
    SpawnedProcess, canonical_directory, wide, win32_error,
};
use crate::capability::SessionTemp;
use crate::error::{ErrorStage, SandboxError};
use crate::ipc::IpcMessage;
use crate::policy::{Policy, ProcessPolicy, is_same_or_child, normalize_windows_path};
use crate::runner_runtime::LocalWorkload;

const PROTECTED_ENTRIES: &[&str] = &[".git", ".env", ".vanora"];

// An AppContainer can read Windows PowerShell's binaries but lack a PSDrive
// for the system volume. Module discovery then fails even with PSModulePath
// set. Load the signed Windows PowerShell 5.1 assembly without resolving a
// filesystem path or granting the package access to the volume root.
const POWERSHELL_UTILITY: &str = concat!(
    "Import-Module -Assembly ([Reflection.Assembly]::Load(",
    "'Microsoft.PowerShell.Commands.Utility, Version=3.0.0.0, Culture=neutral, ",
    "PublicKeyToken=31bf3856ad364e35')) -ErrorAction Stop;",
);

/// One workspace served using the caller's own AppContainer profiles.
pub struct WindowsUserSandbox {
    workspace: String,
    system_root: PathBuf,
    tool_roots: Vec<String>,
    bash: Option<PathBuf>,
    read_only: bool,
    sessions: BTreeMap<SessionId, UserSession>,
}

impl WindowsUserSandbox {
    pub fn open(
        workspace: &Path,
        tool_roots: &[PathBuf],
        bash: Option<&Path>,
        read_only: bool,
    ) -> Result<Self, HostError> {
        let workspace = checked_directory(workspace)?;
        let rules = super::workspace_access::workspace_rules().map_err(configuration)?;
        if let Some(reason) = rules.refusal(&workspace) {
            return Err(denied(format!("cannot sandbox {workspace}: {reason}")));
        }
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let system_root = PathBuf::from(checked_directory(&system_root)?);
        let tool_roots = tool_roots
            .iter()
            .map(|path| checked_directory(path))
            .collect::<Result<Vec<_>, _>>()?;
        let user_profile = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .map(|path| normalized(&path))
            .transpose()?;
        for root in &tool_roots {
            if user_profile
                .as_ref()
                .is_some_and(|home| is_same_or_child(home, root))
            {
                return Err(denied("a tool root cannot contain an entire user profile"));
            }
        }
        Ok(Self {
            workspace,
            system_root,
            tool_roots,
            bash: bash.map(Path::to_path_buf),
            read_only,
            sessions: BTreeMap::new(),
        })
    }

    /// Checks profile creation and a suspended launch without touching the workspace.
    pub fn probe(&self) -> Result<(), HostError> {
        let profile = AppContainerProfile::create(Uuid::new_v4()).map_err(unavailable)?;
        let writes = WriteIdentity::new().map_err(unavailable)?;
        let executable = self.system_root.join(r"System32\cmd.exe");
        let path = normalized(&executable)?;
        let process = SpawnedProcess::spawn_suspended(
            &writes.token,
            &ProcessSpec {
                application_path: path.clone(),
                argv: vec![path],
                current_directory: normalized(&self.system_root)?,
                environment: vec![("SystemRoot".into(), self.system_root.display().to_string())],
                tty: false,
                desktop: None,
                job_limits: JobLimits::default(),
                app_container: Some(package_spec(&profile)),
            },
        )
        .map_err(unavailable)?;
        process.terminate_tree_and_wait(10_000).map_err(unavailable)
    }

    fn protected_policy(&self) -> Result<crate::PolicySnapshot, HostError> {
        use crate::policy::{EnvironmentPolicy, NetworkMode, NetworkPolicy};

        let root = Path::new(&self.workspace);
        let deny_write = PROTECTED_ENTRIES
            .iter()
            .map(|entry| normalized(&root.join(entry)))
            .collect::<Result<Vec<_>, _>>()?;
        Policy {
            workspace: self.workspace.clone(),
            read_roots: vec![self.workspace.clone()],
            write_roots: vec![self.workspace.clone()],
            deny_read: Vec::new(),
            deny_write,
            read_only: self.read_only,
            network: NetworkPolicy {
                mode: NetworkMode::Offline,
                proxy_ports: Vec::new(),
                allow_local_binding: false,
            },
            process: ProcessPolicy {
                tty: true,
                preserve_descendants: false,
                max_processes: 64,
                max_output_bytes: 64 * 1024 * 1024,
                timeout_ms: 3_600_000,
            },
            environment: EnvironmentPolicy { allow: Vec::new() },
        }
        .resolve()
        .map_err(configuration)
    }

    fn command_directory(&self, path: &Path) -> Result<String, HostError> {
        let directory = checked_directory(path)?;
        if !is_same_or_child(&directory, &self.workspace) {
            return Err(denied("working directory is outside the sandbox workspace"));
        }
        Ok(directory)
    }

    fn active(&mut self, id: SessionId) -> Result<&mut ActiveWorkload, HostError> {
        self.sessions
            .get_mut(&id)
            .and_then(|session| session.active.as_mut())
            .ok_or_else(|| {
                HostError::new(HostErrorStage::Transport, "no active AppContainer workload")
            })
    }
}

impl HostTransport for WindowsUserSandbox {
    fn capabilities(&mut self) -> Result<BackendCapabilities, HostError> {
        Ok(BackendCapabilities {
            backend: BackendKind::Windows,
            enforcement: Enforcement::Partial,
            capabilities: vec![
                Capability::FilesystemWriteIsolation,
                Capability::ReadIsolation,
                Capability::NetworkIsolation,
                Capability::ProcessTreeIsolation,
                Capability::Pseudoconsole,
            ],
            limitations: vec![
                "windows-appcontainer-platform-resource-grants".into(),
                "offline-only".into(),
            ],
            protocol_version: BackendCapabilities::PROTOCOL_VERSION,
            security: SecurityModel {
                model_version: SecurityModel::MODEL_VERSION,
                guarantees: [
                    (
                        SecurityDomain::Identity,
                        SecurityAssurance::Strong,
                        "per-session AppContainer SID",
                    ),
                    (
                        SecurityDomain::FilesystemWrite,
                        SecurityAssurance::Partial,
                        "AppContainer ACLs and a write-restricted token",
                    ),
                    (
                        SecurityDomain::FilesystemRead,
                        SecurityAssurance::Partial,
                        "AppContainer and explicit read grants",
                    ),
                    (
                        SecurityDomain::Network,
                        SecurityAssurance::Strong,
                        "AppContainer without network capabilities",
                    ),
                    (
                        SecurityDomain::ProcessTree,
                        SecurityAssurance::Strong,
                        "Windows Job object",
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
                fail_closed_boundaries: vec![
                    "verified AppContainer identity before process resume".into(),
                ],
            },
        })
    }

    fn resolve_profile(&mut self, profile: &str) -> Result<ResolvedProfile, HostError> {
        if profile != "workspace" {
            return Err(denied(
                "the AppContainer backend supports the workspace profile",
            ));
        }
        let mut allowed_environment: BTreeSet<String> = [
            "PATH",
            "PATHEXT",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_GLOBAL",
            "GIT_TERMINAL_PROMPT",
            "GIT_PAGER",
            "PAGER",
            "CI",
            "LANG",
            "LC_ALL",
            "CARGO_NET_OFFLINE",
            "CARGO_TARGET_DIR",
            "NPM_CONFIG_OFFLINE",
            "PYTHONNOUSERSITE",
            "PYTHONUNBUFFERED",
            "RUSTUP_HOME",
            "CARGO_HOME",
            "NPM_CONFIG_CACHE",
            "PIP_CACHE_DIR",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        for i in 0..agent_sandbox_core::command::MAX_GIT_SAFE_DIRECTORIES {
            allowed_environment.insert(format!("GIT_CONFIG_KEY_{i}"));
            allowed_environment.insert(format!("GIT_CONFIG_VALUE_{i}"));
        }
        Ok(ResolvedProfile {
            profile: profile.into(),
            policy_id: profile.into(),
            policy_hash: self.protected_policy()?.policy_hash,
            allowed_environment,
            environment_defaults: BTreeMap::new(),
            runtime_path: vec![self.system_root.join("System32")],
        })
    }

    fn resolve_tool(&mut self, _profile: &str, name: &str) -> Result<ToolDescriptor, HostError> {
        let system32 = self.system_root.join("System32");
        let path = match name {
            "cmd" => Some(system32.join("cmd.exe")),
            "powershell" => Some(system32.join(r"WindowsPowerShell\v1.0\powershell.exe")),
            "bash" => self.bash.clone(),
            _ => None,
        };
        let executable = path.filter(|path| path.is_file()).ok_or_else(|| {
            HostError::new(
                HostErrorStage::ToolNotFound,
                format!("unknown or missing Windows shell: {name}"),
            )
        })?;
        normalized(&executable)?;
        Ok(ToolDescriptor {
            tool_id: name.into(),
            command_name: name.into(),
            absolute_executable: executable,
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
    ) -> Result<SessionId, HostError> {
        if !matches!(options.network, None | Some(NetworkMode::Offline)) {
            return Err(denied(
                "the Windows AppContainer sandbox supports offline sessions",
            ));
        }
        self.command_directory(&options.cwd)?;
        let policy = self.protected_policy()?;
        if policy.policy_hash != profile.policy_hash {
            return Err(denied("the sandbox policy changed"));
        }
        let id = Uuid::new_v4();
        let profile = AppContainerProfile::create(id).map_err(unavailable)?;
        let writes = WriteIdentity::new().map_err(unavailable)?;
        let temp_root = checked_directory(&std::env::temp_dir())?;
        if is_same_or_child(&temp_root, &self.workspace) {
            return Err(denied(
                "the sandbox temporary directory must be outside the workspace",
            ));
        }
        let temp = SessionTemp::create(temp_root, id).map_err(configuration)?;
        create_session_home(temp.path()).map_err(configuration)?;
        if !self.read_only {
            let placeholders = policy
                .policy
                .deny_write
                .iter()
                .filter(|path| {
                    Path::new(path)
                        .symlink_metadata()
                        .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
                })
                .cloned()
                .collect::<Vec<_>>();
            write_git_ignore(&temp.path().join("home"), &placeholders).map_err(configuration)?;
        }
        let temp_path = normalized(temp.path())?;
        let _lock = lock_package_acls().map_err(configuration)?;
        for sid in [profile.sid(), &writes.allow] {
            super::apply_app_container_write_root(&temp_path, sid).map_err(configuration)?;
        }
        self.sessions.insert(
            id,
            UserSession {
                active: None,
                profile,
                writes,
                temp,
            },
        );
        Ok(id)
    }

    fn spawn(
        &mut self,
        id: SessionId,
        executable: &ToolDescriptor,
        argv: &[String],
        cwd: &Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
    ) -> Result<WorkloadId, HostError> {
        self.spawn_unless(
            id,
            executable,
            argv,
            cwd,
            environment,
            tty,
            timeout,
            &mut || false,
        )
        .map(|workload| workload.expect("not cancelled"))
    }

    fn spawn_unless(
        &mut self,
        id: SessionId,
        executable: &ToolDescriptor,
        argv: &[String],
        cwd: &Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<WorkloadId>, HostError> {
        if cancelled() {
            return Ok(None);
        }
        let cwd = self.command_directory(cwd)?;
        let policy = self.protected_policy()?;
        let session = self
            .sessions
            .get_mut(&id)
            .ok_or_else(|| denied("AppContainer session was closed"))?;
        if session.active.is_some() {
            return Err(denied(
                "the AppContainer session already has a running command",
            ));
        }
        let access = WorkspaceAccess::acquire(&policy, session, &self.tool_roots)?;
        if cancelled() {
            return Ok(None);
        }
        let mut environment = environment.clone();
        let temp = session.temp.path();
        environment
            .extend(session_home(temp).map(|(name, value)| (name.to_ascii_uppercase(), value)));
        environment.extend([
            ("TEMP".into(), temp.display().to_string()),
            ("TMP".into(), temp.display().to_string()),
            ("SYSTEMROOT".into(), self.system_root.display().to_string()),
            ("WINDIR".into(), self.system_root.display().to_string()),
            // Windows PowerShell discovers built-in cmdlets such as Write-Output
            // here. Never inherit the caller's user or third-party module paths.
            (
                "PSMODULEPATH".into(),
                self.system_root
                    .join(r"System32\WindowsPowerShell\v1.0\Modules")
                    .display()
                    .to_string(),
            ),
            (
                "COMSPEC".into(),
                self.system_root
                    .join(r"System32\cmd.exe")
                    .display()
                    .to_string(),
            ),
        ]);
        let application_path = normalized(&executable.absolute_executable)?;
        let mut args = vec![application_path.clone()];
        args.extend(argv.iter().skip(1).cloned());
        match args.as_mut_slice() {
            [_, options @ .., flag, script]
                if executable.tool_id == "powershell" && flag.eq_ignore_ascii_case("-Command") =>
            {
                script.insert_str(0, POWERSHELL_UTILITY);
                // Windows PowerShell's default STA pumps COM messages while the
                // pipeline thread waits. That wait can fail with E_ACCESSDENIED
                // in an AppContainer. Use a plain MTA wait for shell commands.
                if !options
                    .iter()
                    .any(|arg| arg.eq_ignore_ascii_case("-Sta") || arg.eq_ignore_ascii_case("-Mta"))
                {
                    args.insert(1, "-Mta".into());
                }
            }
            _ => {}
        }
        let process = SpawnedProcess::spawn_suspended(
            &session.writes.token,
            &ProcessSpec {
                application_path,
                argv: args,
                current_directory: cwd,
                environment: environment.into_iter().collect(),
                tty,
                desktop: None,
                job_limits: JobLimits::default(),
                app_container: Some(package_spec(&session.profile)),
            },
        )
        .map_err(start_failed)?;
        let child = process.access_check_token().map_err(start_failed)?;
        for grant in &access.protected {
            grant.verify_write_denied(&child).map_err(configuration)?;
        }
        if self.read_only {
            access
                .workspace
                .as_ref()
                .ok_or_else(|| denied("missing read-only workspace grant"))?
                .verify_write_denied(&child)
                .map_err(configuration)?;
        }
        if cancelled() {
            process
                .terminate_tree_and_wait(10_000)
                .map_err(start_failed)?;
            return Ok(None);
        }
        let mut process = process;
        process.resume().map_err(start_failed)?;
        let workload =
            LocalWorkload::new(process, tty, timeout.unwrap_or(Duration::from_secs(3600)))
                .map_err(start_failed)?;
        let id = workload.id();
        session.active = Some(ActiveWorkload { workload, access });
        Ok(Some(id))
    }

    fn read_event(&mut self, id: SessionId) -> Result<SandboxEvent, HostError> {
        let event = self
            .active(id)?
            .workload
            .next_event()
            .map_err(start_failed)?;
        if matches!(
            event,
            SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }
        ) {
            let session = self.sessions.get_mut(&id).expect("active session");
            if let Some(mut active) = session.active.take() {
                active.access.release().map_err(cleanup_failed)?;
            }
        }
        Ok(event)
    }

    fn write_stdin(&mut self, id: SessionId, bytes: &[u8]) -> Result<(), HostError> {
        self.active(id)?
            .workload
            .control(IpcMessage::Stdin(bytes.to_vec()))
            .map_err(start_failed)
    }

    fn close_stdin(&mut self, id: SessionId) -> Result<(), HostError> {
        self.active(id)?
            .workload
            .control(IpcMessage::CloseStdin)
            .map_err(start_failed)
    }

    fn resize(&mut self, id: SessionId, rows: u16, cols: u16) -> Result<(), HostError> {
        self.active(id)?
            .workload
            .control(IpcMessage::Resize { rows, cols })
            .map_err(start_failed)
    }

    fn terminate(&mut self, id: SessionId, reason: &str) -> Result<(), HostError> {
        self.active(id)?
            .workload
            .control(IpcMessage::Terminate {
                reason: reason.into(),
            })
            .map_err(start_failed)
    }

    fn release_session(&mut self, id: SessionId) -> Result<(), HostError> {
        let Some(session) = self.sessions.get_mut(&id) else {
            return Ok(());
        };
        if let Some(active) = &mut session.active {
            active.workload.stop().map_err(cleanup_failed)?;
            active.access.release().map_err(cleanup_failed)?;
            session.active = None;
        }
        session.profile.delete().map_err(cleanup_failed)?;
        self.sessions.remove(&id);
        Ok(())
    }

    fn close(&mut self) -> Result<(), HostError> {
        let mut first_error = None;
        for id in self.sessions.keys().copied().collect::<Vec<_>>() {
            if let Err(error) = self.release_session(id) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

struct UserSession {
    active: Option<ActiveWorkload>,
    profile: AppContainerProfile,
    writes: WriteIdentity,
    temp: SessionTemp,
}

/// The package controls AppContainer access. A separate write-restricted
/// token checks ordinary SIDs so an inherited package grant alone cannot
/// authorize writes to protected files. Neither SID names the host user.
struct WriteIdentity {
    token: RestrictedToken,
    allow: String,
    deny: String,
}

impl WriteIdentity {
    fn new() -> Result<Self, SandboxError> {
        // An existing AppContainer cannot switch to our fresh package identity.
        let current = unsafe {
            super::AppContainerIdentity::for_process(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
            )?
        };
        if current.sid.is_some() {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "AppContainer",
                "child cannot change AppContainer identity",
            ));
        }
        let user = super::control::current_process_sid()?;
        let allow = session_capability_sid(&user);
        let deny = session_capability_sid(&user);
        let token = RestrictedToken::from_current_process(&RestrictedTokenSpec {
            // As in the broker, keep access to Windows runtime devices and
            // restricted-code endpoints. Never grant them the workspace.
            restricting_sids: vec![
                allow.clone(),
                deny.clone(),
                RESTRICTED_CODE_SID.into(),
                EVERYONE_SID.into(),
            ],
            object_access_sids: vec![user, allow.clone()],
        })?;
        Ok(Self { token, allow, deny })
    }
}

struct ActiveWorkload {
    workload: LocalWorkload,
    access: WorkspaceAccess,
}

impl Drop for ActiveWorkload {
    fn drop(&mut self) {
        let _ = self.workload.stop();
    }
}

#[derive(Default)]
struct WorkspaceAccess {
    workspace: Option<PackageGrant>,
    protected: Vec<PackageGrant>,
    tools: Vec<PackageGrant>,
    placeholders: Vec<String>,
}

impl WorkspaceAccess {
    fn acquire(
        policy: &crate::PolicySnapshot,
        session: &UserSession,
        roots: &[String],
    ) -> Result<Self, HostError> {
        let _lock = lock_package_acls().map_err(configuration)?;
        let mut access = Self::default();
        let workspace = &policy.policy.workspace;
        let package = session.profile.sid();
        if !policy.policy.read_only {
            access.placeholders = sentinels().acquire(policy).map_err(configuration)?;
            let mut protected: BTreeSet<String> =
                policy.policy.deny_write.iter().cloned().collect();
            for metadata in
                crate::git_metadata::git_metadata_to_guard(Path::new(workspace), package)
                    .map_err(denied)?
            {
                use crate::git_metadata::GitMetadata;
                let path = match metadata {
                    GitMetadata::Directory(path) | GitMetadata::File(path) => path,
                };
                protected.insert(normalized(&path)?);
            }
            for path in protected {
                access.protected.push(
                    PackageGrant::deny_write(&path, &[package, &session.writes.deny])
                        .map_err(configuration)?,
                );
            }
        }
        for root in roots {
            if !is_same_or_child(root, workspace) {
                access
                    .tools
                    .push(PackageGrant::read(root, package).map_err(configuration)?);
            }
        }
        access.workspace = Some(
            if policy.policy.read_only {
                PackageGrant::read_only_workspace(workspace, &[package, &session.writes.deny])
            } else {
                PackageGrant::workspace(workspace, &[package, &session.writes.allow])
            }
            .map_err(configuration)?,
        );
        Ok(access)
    }

    fn release(&mut self) -> Result<(), SandboxError> {
        if self.workspace.is_none()
            && self.protected.is_empty()
            && self.tools.is_empty()
            && self.placeholders.is_empty()
        {
            return Ok(());
        }
        let _lock = lock_package_acls()?;
        // Revoke write access before removing any narrower write denials.
        if let Some(workspace) = &self.workspace {
            workspace.release()?;
            self.workspace = None;
        }
        for grants in [&mut self.protected, &mut self.tools] {
            while let Some(grant) = grants.last() {
                grant.release()?;
                grants.pop();
            }
        }
        sentinels().release(&std::mem::take(&mut self.placeholders))
    }
}

impl Drop for WorkspaceAccess {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

fn sentinels() -> &'static DenySentinels {
    static STATE: OnceLock<DenySentinels> = OnceLock::new();
    STATE.get_or_init(DenySentinels::default)
}

/// Serialize the DACL read/modify/write across independent Vanora processes.
struct PackageAclLock(OwnedHandle);

fn lock_package_acls() -> Result<PackageAclLock, SandboxError> {
    let name = wide(r"Local\AgentSandbox-AppContainerAclUpdate");
    let raw = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    let handle = unsafe { OwnedHandle::from_raw(raw, "CreateMutexW(AppContainer ACL)") }?;
    match unsafe { WaitForSingleObject(handle.raw(), 60_000) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(PackageAclLock(handle)),
        _ => Err(win32_error(
            ErrorStage::Acl,
            "WaitForSingleObject(AppContainer ACL)",
        )),
    }
}

impl Drop for PackageAclLock {
    fn drop(&mut self) {
        unsafe { ReleaseMutex(self.0.raw()) };
    }
}

fn package_spec(profile: &AppContainerProfile) -> super::AppContainerProcessSpec {
    super::AppContainerProcessSpec {
        sid: profile.sid().into(),
        less_privileged: false,
    }
}

fn checked_directory(path: &Path) -> Result<String, HostError> {
    let original = normalized(path)?;
    let actual = canonical_directory(Path::new(&original)).map_err(configuration)?;
    let actual = actual
        .to_str()
        .ok_or_else(|| HostError::configuration("Windows directory is not Unicode"))?;
    normalized(Path::new(actual.strip_prefix(r"\\?\").unwrap_or(actual)))
}

fn normalized(path: &Path) -> Result<String, HostError> {
    let text = path
        .to_str()
        .ok_or_else(|| HostError::configuration("Windows path is not Unicode"))?;
    let path = normalize_windows_path(text).map_err(configuration)?;
    if path.starts_with(r"\\") {
        return Err(denied(
            "Windows AppContainer paths must be on a local drive",
        ));
    }
    Ok(path)
}

fn denied(message: impl Into<String>) -> HostError {
    HostError::new(HostErrorStage::PolicyDenied, message)
}

fn unavailable(error: SandboxError) -> HostError {
    HostError::new(HostErrorStage::BackendUnavailable, error.to_string())
}

fn configuration(error: SandboxError) -> HostError {
    HostError::configuration(error.to_string())
}

fn start_failed(error: SandboxError) -> HostError {
    HostError::new(HostErrorStage::WorkloadStartFailed, error.to_string())
}

fn cleanup_failed(error: SandboxError) -> HostError {
    HostError::new(HostErrorStage::CleanupFailed, error.to_string())
}
