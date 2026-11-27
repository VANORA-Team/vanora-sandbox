use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use crate::api::SpawnRequest;
use crate::api::{Session, SessionId};
use crate::control::{ControlFrame, ControlMessage, ControlPeerIdentity, ControlReply};
use crate::coordinator::{CoordinatorConfig, ProvisionedSession, SessionProvisioner};
use crate::error::{ErrorStage, SandboxError};
use crate::ipc::IpcFrame;
use crate::policy::normalize_windows_path;
use crate::policy_catalog::{
    AuthorizedPolicyCatalog, ControlPlaneProtection, PolicyCatalog, PolicyReference,
    RuntimeProfileDescriptor, RuntimeStatus, SessionConstraints, WorkspaceChoice,
    WorkspaceDescriptor,
};
use crate::provisioning::ProvisioningState;
use crate::service_config::ProvisioningConfig;
use crate::service_host::ServiceApplication;
use crate::windows_backend::unprotect_machine;
use crate::windows_backend::{
    AccountPassword, LocalGroupCapabilityProvisioner, SandboxAccount, WfpBackend,
    WindowsCoordinatorBackend, WindowsCoordinatorConfig,
};
use crate::workspace::{OpenedWorkspace, WorkspaceCandidate, WorkspaceRegistry, WorkspaceRules};

pub struct ProvisionedServiceApplication {
    config: ProvisioningConfig,
    provisioner: Option<SessionProvisioner<WindowsCoordinatorBackend>>,
    /// Written only when a workspace is opened; every other request reads.
    catalog: RwLock<Option<AuthorizedPolicyCatalog>>,
    workspace_rules: Option<WorkspaceRules>,
    /// The folders opened as workspaces, as recorded in `workspaces.json`.
    /// Taken only while the catalog's write lock is held.
    opened: Mutex<WorkspaceRegistry>,
    /// The workspace groups' owner, kept to delete the group of a workspace
    /// whose folder went away.
    capability: Option<Arc<LocalGroupCapabilityProvisioner>>,
    sessions: Mutex<BTreeMap<SessionId, OwnedSession>>,
    /// Sessions being created, per caller SID, counted with the live ones
    /// against [`MAX_SESSIONS_PER_CALLER`].
    creating: Mutex<BTreeMap<String, usize>>,
    /// The sandbox account's SID, looked up on first use.
    account_sid: std::sync::OnceLock<Option<String>>,
}
struct OwnedSession {
    owner_sid: String,
    lease: ProvisionedSession,
}

impl ProvisionedServiceApplication {
    fn runtime_profiles(&self) -> Vec<agent_sandbox_core::RuntimeProfile> {
        self.config
            .runtime_profiles
            .iter()
            .cloned()
            .chain(
                self.config
                    .runtime_bundles
                    .iter()
                    .map(|bundle| bundle.profile.clone()),
            )
            .collect()
    }

    fn load_catalog(&self) -> Result<AuthorizedPolicyCatalog, SandboxError> {
        let bytes = super::read_trusted_file(&self.config.policy_catalog_path, 1024 * 1024)?;
        let catalog: PolicyCatalog = serde_json::from_slice(&bytes).map_err(|_| {
            SandboxError::new(
                ErrorStage::PolicyAuthorize,
                "PolicyCatalog",
                "invalid administrator policy catalog",
            )
        })?;
        let canonical = canonical_path;
        let mut read_protected = Vec::new();
        let source_path = self.config.source_path.as_ref().ok_or_else(|| {
            SandboxError::new(
                ErrorStage::PolicyAuthorize,
                "PolicyCatalog",
                "provisioning config source path is unavailable",
            )
        })?;
        read_protected.push(canonical(
            source_path
                .parent()
                .ok_or_else(|| service_error("provisioning config has no parent"))?,
        )?);
        for file in [
            &self.config.marker_path,
            &self.config.protected_password_path,
            &self.config.recovery_registry,
            &self.config.capability_registry,
            &self.config.service_state,
            &self.config.policy_catalog_path,
        ] {
            read_protected
                .push(canonical(file.parent().ok_or_else(|| {
                    service_error("protected state file has no parent")
                })?)?);
        }
        for root in &self.config.lpac_runtime_roots {
            read_protected.push(canonical(root)?);
        }
        read_protected.push(canonical(&self.config.temp_root)?);
        let image =
            std::env::current_exe().map_err(|_| service_error("cannot locate broker image"))?;
        let write_protected = vec![
            canonical(
                image
                    .parent()
                    .ok_or_else(|| service_error("broker image has no parent"))?,
            )?,
            canonical(
                self.config
                    .runner_path
                    .parent()
                    .ok_or_else(|| service_error("runner image has no parent"))?,
            )?,
        ];
        let catalog = catalog.resolve(&ControlPlaneProtection::new(
            read_protected,
            write_protected,
        )?)?;
        for snapshot in catalog.snapshots() {
            for root in std::iter::once(&snapshot.policy.workspace)
                .chain(&snapshot.policy.read_roots)
                .chain(&snapshot.policy.write_roots)
            {
                if canonical(std::path::Path::new(root))? != *root {
                    return Err(SandboxError::new(
                        ErrorStage::PolicyAuthorize,
                        "PolicyCatalog",
                        "registered allow roots must use existing canonical directories",
                    ));
                }
            }
        }
        Ok(catalog)
    }

    /// `workspaces.json`, next to the policy catalog.
    fn workspace_registry_path(&self) -> PathBuf {
        self.config
            .policy_catalog_path
            .with_file_name("workspaces.json")
    }

    /// Reads the record of opened workspaces and makes each one usable again
    /// whose folder still exists under its real path and still passes the
    /// rules. The others stay recorded, so uninstall still removes their
    /// grants. An unreadable record counts as empty.
    fn reopen_workspaces(
        &self,
        catalog: &mut AuthorizedPolicyCatalog,
        rules: &WorkspaceRules,
    ) -> WorkspaceRegistry {
        let path = self.workspace_registry_path();
        if !path.exists() {
            return WorkspaceRegistry::default();
        }
        let mut registry = super::read_trusted_file(&path, 1024 * 1024)
            .and_then(|bytes| WorkspaceRegistry::parse(&bytes))
            .unwrap_or_default();
        // Deleted checkouts and temporary folders took their grants with
        // them; their records would only grow the file.
        if registry.forget(workspace_folder_gone) {
            let _ = self.write_workspace_registry(&registry);
        }
        for opened in &registry.workspaces {
            if canonical_path(Path::new(&opened.path)).ok().as_ref() != Some(&opened.path) {
                continue;
            }
            if let Ok(grant) = catalog.reopen_workspace(opened, rules) {
                catalog.insert_workspace(grant);
            }
        }
        registry
    }

    /// Whether `workspaces.json` is absent or parses.
    fn workspace_registry_readable(&self) -> bool {
        let path = self.workspace_registry_path();
        !path.exists()
            || super::read_trusted_file(&path, 1024 * 1024)
                .and_then(|bytes| WorkspaceRegistry::parse(&bytes))
                .is_ok()
    }

    /// Opens a workspace for a checked [`ControlMessage::OpenWorkspace`], or
    /// returns the one that contains `cwd`.
    fn open_workspace(
        &self,
        peer: &ControlPeerIdentity,
        profile: &str,
        cwd: &str,
        candidates: &[WorkspaceCandidate],
    ) -> Result<WorkspaceDescriptor, SandboxError> {
        let rules = self
            .workspace_rules
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?;
        let cwd = normalize_windows_path(cwd)?;
        let decide = |catalog: &AuthorizedPolicyCatalog| {
            catalog.open_workspace(&peer.user_sid, profile, &cwd, candidates, rules)
        };
        if let WorkspaceChoice::Existing(found) = self.with_catalog(decide)? {
            return Ok(found);
        }
        // Decide again under the write lock: another connection may have
        // opened the same or an overlapping folder meanwhile.
        let mut guard = self
            .catalog
            .write()
            .map_err(|_| service_error("policy catalog lock is poisoned"))?;
        let catalog = guard
            .as_mut()
            .ok_or_else(|| service_error("policy catalog is unavailable"))?;
        // Workspaces whose folder is gone neither count against the bound of
        // open workspaces nor keep a containing folder from opening.
        let forgotten = catalog.forget_workspaces(workspace_folder_gone);
        let result = self.open_new_workspace(catalog, decide);
        drop(guard);
        // Their groups go too, outside the catalog lock: each is one more
        // group in the sandbox account's logon token, which Windows caps.
        self.delete_workspace_groups(&forgotten);
        result
    }

    fn open_new_workspace(
        &self,
        catalog: &mut AuthorizedPolicyCatalog,
        decide: impl Fn(&AuthorizedPolicyCatalog) -> Result<WorkspaceChoice, SandboxError>,
    ) -> Result<WorkspaceDescriptor, SandboxError> {
        let opened = match decide(catalog)? {
            WorkspaceChoice::Existing(found) => return Ok(found),
            WorkspaceChoice::New(opened) => *opened,
        };
        // Recorded before any session can grant access below it, so uninstall
        // finds every folder that may hold a grant.
        self.record_workspace(OpenedWorkspace {
            template: opened.template.clone(),
            user_sid: opened.user_sid.clone(),
            path: opened.snapshot.policy.workspace.clone(),
        })?;
        let descriptor = opened.descriptor();
        catalog.insert_workspace(opened);
        Ok(descriptor)
    }

    /// Deletes the groups of `workspaces`, whose folders are gone. Best
    /// effort: a group left behind is swept when the service next starts.
    fn delete_workspace_groups(&self, workspaces: &[String]) {
        let Some(capability) = &self.capability else {
            return;
        };
        for workspace in workspaces {
            if let Err(error) = capability.delete_workspace_group(workspace) {
                eprintln!("cannot delete the group of the removed workspace {workspace}: {error}");
            }
        }
    }

    fn record_workspace(&self, workspace: OpenedWorkspace) -> Result<(), SandboxError> {
        let mut opened = self
            .opened
            .lock()
            .map_err(|_| service_error("workspace registry lock is poisoned"))?;
        let mut next = opened.clone();
        let forgot = next.forget(workspace_folder_gone);
        if !next.record(workspace) && !forgot {
            return Ok(());
        }
        self.write_workspace_registry(&next)?;
        *opened = next;
        Ok(())
    }

    /// Replaces `workspaces.json` with `registry`, through a temporary file
    /// so a reader never sees half of it.
    fn write_workspace_registry(&self, registry: &WorkspaceRegistry) -> Result<(), SandboxError> {
        let path = self.workspace_registry_path();
        let staged = path.with_extension("json.tmp");
        std::fs::write(&staged, registry.to_json()?)
            .and_then(|()| std::fs::rename(&staged, &path))
            .map_err(|error| {
                let _ = std::fs::remove_file(&staged);
                service_error(format!("cannot record the opened workspace: {error}"))
            })
    }

    /// Gives the sandbox account the display languages of `caller_sid` (see
    /// [`super::ui_language`]). Best effort: a failure only leaves the
    /// account's messages in the language they had.
    fn follow_caller_ui_languages(&self, caller_sid: &str) {
        let account = self.account_sid.get_or_init(|| {
            super::lookup_local_account_sid(&self.config.account_name)
                .ok()
                .flatten()
        });
        let Some(account) = account else {
            return;
        };
        if let Err(error) = super::ui_language::follow_caller_ui_languages(caller_sid, account) {
            eprintln!(
                "sandbox-broker: the sandbox account keeps its display languages: {}",
                error.message
            );
        }
    }

    fn with_catalog<T>(
        &self,
        operation: impl FnOnce(&AuthorizedPolicyCatalog) -> Result<T, SandboxError>,
    ) -> Result<T, SandboxError> {
        let guard = self
            .catalog
            .read()
            .map_err(|_| service_error("policy catalog lock is poisoned"))?;
        operation(
            guard
                .as_ref()
                .ok_or_else(|| service_error("policy catalog is unavailable"))?,
        )
    }

    /// Whether `profile` is a policy listed for the caller.
    fn lists_profile(
        &self,
        peer: &ControlPeerIdentity,
        profile: &str,
    ) -> Result<bool, SandboxError> {
        self.with_catalog(|catalog| {
            Ok(!profile.trim().is_empty()
                && catalog
                    .list(&peer.user_sid)
                    .iter()
                    .any(|policy| policy.id == profile))
        })
    }

    pub fn from_config(config: ProvisioningConfig) -> Result<Self, SandboxError> {
        config.validate()?;
        Ok(Self {
            config,
            provisioner: None,
            sessions: Mutex::new(BTreeMap::new()),
            creating: Mutex::new(BTreeMap::new()),
            catalog: RwLock::new(None),
            workspace_rules: None,
            opened: Mutex::new(WorkspaceRegistry::default()),
            capability: None,
            account_sid: std::sync::OnceLock::new(),
        })
    }

    fn create_session_lease(
        &self,
        reference: &PolicyReference,
        constraints: &SessionConstraints,
        peer: &ControlPeerIdentity,
        agent_id: &str,
    ) -> Result<ProvisionedSession, SandboxError> {
        let snapshot =
            self.with_catalog(|catalog| catalog.authorize(reference, &peer.user_sid, constraints))?;
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .provision_policy(snapshot.policy, agent_id)
    }

    pub fn create_session(
        &self,
        reference: &PolicyReference,
        constraints: &SessionConstraints,
        peer: &ControlPeerIdentity,
        agent_id: &str,
    ) -> Result<Session, SandboxError> {
        peer.validate()?;
        let _slot = self.reserve_session_slot(&peer.user_sid)?;
        // Before the session's first process starts, which reads them.
        self.follow_caller_ui_languages(&peer.user_sid);
        let lease = self.create_session_lease(reference, constraints, peer, agent_id)?;
        let session = lease.session.clone();
        self.sessions
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?
            .insert(
                session.session_id,
                OwnedSession {
                    owner_sid: peer.user_sid.clone(),
                    lease,
                },
            );
        Ok(session)
    }

    /// Counts a session `caller` is about to create, refusing it when the
    /// caller already holds [`MAX_SESSIONS_PER_CALLER`]. Each session costs a
    /// logon, a runner process and a window station with its desktop, which
    /// come out of session 0's limited desktop heap, so without a limit one
    /// caller could exhaust it for every other.
    fn reserve_session_slot(&self, caller: &str) -> Result<SessionSlot<'_>, SandboxError> {
        let live = self
            .sessions
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?
            .values()
            .filter(|session| session.owner_sid == caller)
            .count();
        let mut creating = self
            .creating
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?;
        let pending = creating.entry(caller.to_owned()).or_default();
        if live + *pending >= MAX_SESSIONS_PER_CALLER {
            return Err(SandboxError::new(
                ErrorStage::SessionCreate,
                "SessionLimit",
                format!(
                    "this user already holds {MAX_SESSIONS_PER_CALLER} sandbox sessions; end some before starting more"
                ),
            ));
        }
        *pending += 1;
        Ok(SessionSlot {
            creating: &self.creating,
            caller: caller.to_owned(),
        })
    }

    pub fn release_session(&self, session_id: SessionId) -> Result<(), SandboxError> {
        let lease = self
            .sessions
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?
            .remove(&session_id)
            .ok_or_else(|| service_error("unknown service session"))?;
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .release(lease.lease)
    }

    pub fn get_status(&self, session_id: SessionId) -> Result<Session, SandboxError> {
        self.sessions
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?
            .get(&session_id)
            .map(|owned| owned.lease.session.clone())
            .ok_or_else(|| service_error("unknown service session"))
    }

    pub fn send_spawn(&self, request: SpawnRequest) -> Result<(), SandboxError> {
        if !self
            .sessions
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?
            .contains_key(&request.session_id)
        {
            return Err(service_error("unknown service session"));
        }
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .send_spawn(request)
    }

    pub fn read_event(&self, session_id: crate::api::SessionId) -> Result<IpcFrame, SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .read_event(session_id)
    }

    pub fn poll_event(&self, session_id: SessionId) -> Result<Option<IpcFrame>, SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .poll_event(session_id)
    }

    pub fn wait_event(
        &self,
        session_id: SessionId,
        wait: Duration,
    ) -> Result<Option<IpcFrame>, SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .wait_event(session_id, wait)
    }

    pub fn write_stdin(
        &self,
        session_id: crate::api::SessionId,
        bytes: Vec<u8>,
    ) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .write_stdin(session_id, bytes)
    }

    pub fn close_stdin(&self, session_id: crate::api::SessionId) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .close_stdin(session_id)
    }

    pub fn resize(
        &self,
        session_id: crate::api::SessionId,
        rows: u16,
        cols: u16,
    ) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .resize(session_id, rows, cols)
    }

    pub fn terminate_workload(
        &self,
        session_id: crate::api::SessionId,
        reason: &str,
    ) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .terminate_workload(session_id, reason)
    }

    pub fn handle_control_message(
        &self,
        peer: &ControlPeerIdentity,
        message: ControlMessage,
    ) -> Result<ControlReply, SandboxError> {
        peer.validate()?;
        if let Some(id) = message.session_id() {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_| service_error("session store is poisoned"))?;
            if !sessions
                .get(&id)
                .is_some_and(|owned| owned.owner_sid == peer.user_sid)
            {
                return Err(SandboxError::new(
                    ErrorStage::PolicyAuthorize,
                    "SessionOwner",
                    "session is not owned by this caller",
                ));
            }
        }
        match message {
            ControlMessage::Hello { .. } => Ok(ControlReply::HelloAccepted {
                protocol_version: crate::control::CONTROL_PROTOCOL_VERSION,
                features: crate::control::CONTROL_FEATURES
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect(),
            }),
            ControlMessage::ListPolicies => self
                .with_catalog(|catalog| Ok(catalog.list(&peer.user_sid)))
                .map(ControlReply::Policies),
            ControlMessage::ListTools { profile } => {
                if !self.lists_profile(peer, &profile)? {
                    return Err(SandboxError::new(
                        ErrorStage::PolicyAuthorize,
                        "ToolProfile",
                        "tool profile is not authorized",
                    ));
                }
                Ok(ControlReply::Tools(self.config.registered_tools.clone()))
            }
            ControlMessage::ResolveTool {
                profile,
                command_name,
            } => {
                if !self.lists_profile(peer, &profile)? {
                    return Err(SandboxError::new(
                        ErrorStage::PolicyAuthorize,
                        "ToolProfile",
                        "tool profile is not authorized",
                    ));
                }
                self.config
                    .registered_tools
                    .iter()
                    .find(|tool| tool.command_name.eq_ignore_ascii_case(&command_name))
                    .cloned()
                    .map(ControlReply::Tool)
                    .ok_or_else(|| {
                        SandboxError::new(
                            ErrorStage::PolicyResolve,
                            crate::host_client::REGISTERED_TOOL_API,
                            format!("the service has not registered the tool {command_name:?}"),
                        )
                    })
            }
            ControlMessage::ListRuntimeProfiles { profile } => {
                self.require_authorized_profile(peer, &profile)?;
                let descriptors = self
                    .runtime_profiles()
                    .iter()
                    .filter_map(|runtime| RuntimeProfileDescriptor::from_profile(runtime).ok())
                    .collect();
                Ok(ControlReply::RuntimeProfiles(descriptors))
            }
            ControlMessage::ResolveRuntime {
                profile,
                runtime_profile_id,
            } => {
                self.require_authorized_profile(peer, &profile)?;
                let runtime = self
                    .runtime_profiles()
                    .into_iter()
                    .find(|runtime| runtime.bundle_id == runtime_profile_id)
                    .ok_or_else(|| service_error("runtime profile was not found"))?;
                RuntimeProfileDescriptor::from_profile(&runtime)
                    .map(ControlReply::RuntimeProfile)
                    .map_err(|error| {
                        SandboxError::new(
                            ErrorStage::PolicyAuthorize,
                            "RuntimeProfile",
                            error.to_string(),
                        )
                    })
            }
            ControlMessage::GetRuntimeStatus { runtime_profile_id } => {
                if self.with_catalog(|catalog| Ok(catalog.list(&peer.user_sid).is_empty()))? {
                    return Err(SandboxError::new(
                        ErrorStage::PolicyAuthorize,
                        "RuntimeProfile",
                        "runtime discovery is not authorized for this caller",
                    ));
                }
                let runtime = self
                    .runtime_profiles()
                    .into_iter()
                    .find(|runtime| runtime.bundle_id == runtime_profile_id)
                    .ok_or_else(|| service_error("runtime profile was not found"))?;
                let descriptor =
                    RuntimeProfileDescriptor::from_profile(&runtime).map_err(|error| {
                        SandboxError::new(ErrorStage::Setup, "RuntimeProfile", error.to_string())
                    })?;
                Ok(ControlReply::RuntimeStatus(RuntimeStatus::from_descriptor(
                    &descriptor,
                )))
            }
            ControlMessage::CreateSession {
                agent_id,
                policy_ref,
                constraints,
            } => self
                .create_session(&policy_ref, &constraints, peer, &agent_id)
                .map(ControlReply::Session),
            ControlMessage::Spawn(request) => {
                self.send_spawn(request)?;
                Ok(ControlReply::Accepted)
            }
            ControlMessage::WriteStdin { session_id, bytes } => {
                self.write_stdin(session_id, bytes)?;
                Ok(ControlReply::Accepted)
            }
            ControlMessage::CloseStdin { session_id } => {
                self.close_stdin(session_id)?;
                Ok(ControlReply::Accepted)
            }
            ControlMessage::Resize {
                session_id,
                rows,
                cols,
            } => {
                self.resize(session_id, rows, cols)?;
                Ok(ControlReply::Accepted)
            }
            ControlMessage::Terminate { session_id, reason } => {
                self.terminate_workload(session_id, &reason)?;
                Ok(ControlReply::Accepted)
            }
            ControlMessage::GetStatus { session_id } => {
                self.get_status(session_id).map(ControlReply::Status)
            }
            // Wait briefly for the runner instead of answering NoEvent at
            // once, so a client can ask again immediately without spinning.
            // A client that asked gets output in hex; any other gets the JSON
            // array of numbers every client reads.
            ControlMessage::ReadEvent {
                session_id,
                hex_output,
            } => self.wait_event(session_id, READ_EVENT_WAIT).map(|event| {
                event.map_or(ControlReply::NoEvent, |mut frame| {
                    if let Some(message) = hex_output.then(|| frame.message.to_wire()).flatten() {
                        frame.message = message;
                    }
                    ControlReply::Event(frame)
                })
            }),
            ControlMessage::ReleaseSession { session_id } => {
                self.release_session(session_id)?;
                Ok(ControlReply::Accepted)
            }
            // The control transport checks the caller's access to the folders
            // first; a request that reaches the application unchecked came
            // from somewhere else and is refused.
            ControlMessage::OpenWorkspace { .. } => Err(SandboxError::new(
                ErrorStage::PolicyAuthorize,
                "Workspace",
                "a workspace request must be checked by the control transport",
            )),
            ControlMessage::CheckedWorkspace {
                profile,
                cwd,
                candidates,
            } => self
                .open_workspace(peer, &profile, &cwd, &candidates)
                .map(ControlReply::Workspace),
        }
    }

    fn require_authorized_profile(
        &self,
        peer: &ControlPeerIdentity,
        profile: &str,
    ) -> Result<(), SandboxError> {
        if !self.lists_profile(peer, profile)? {
            return Err(SandboxError::new(
                ErrorStage::PolicyAuthorize,
                "RuntimeProfile",
                "runtime profile is not authorized",
            ));
        }
        Ok(())
    }
}

impl ServiceApplication for ProvisionedServiceApplication {
    fn health_check(&self) -> Result<(), SandboxError> {
        self.provisioner
            .as_ref()
            .ok_or_else(|| service_error("service application is not ready"))?
            .health_check()
    }
    fn start(&mut self) -> Result<(), SandboxError> {
        if self.provisioner.is_some() {
            return Err(service_error("service application is already started"));
        }
        let mut catalog = self.load_catalog()?;
        let rules = super::workspace_access::workspace_rules()?;
        let opened = self.reopen_workspaces(&mut catalog, &rules);
        for bundle in &self.config.runtime_bundles {
            bundle
                .verify_files()
                .map_err(|error| SandboxError::new(ErrorStage::Setup, "RuntimeBundle", error))?;
        }
        // All authority validation precedes account/profile or per-session state.
        super::read_trusted_file(&self.config.marker_path, 65536)?;
        let _runner_guard = super::open_trusted_file(&self.config.runner_path)?;
        let setup =
            ProvisioningState::load_trusted(&self.config.marker_path, &self.config.runner_path)?;
        let protected =
            super::read_trusted_file(&self.config.protected_password_path, 1024 * 1024)?;
        let password = unprotect_machine(&protected, &[])?;
        let password = AccountPassword::from_utf8(password.as_slice())?;
        let account = SandboxAccount {
            username: self.config.account_name.clone(),
            domain: self.config.account_domain.clone(),
        };
        let account_token = account.logon_batch_secret(&password)?;
        account_token.load_profile(
            &self
                .config
                .service_state
                .with_extension("profile-lease.json"),
        )?;
        super::ensure_account_profile_guard(
            &account_token.profile_directory()?,
            account_token.sid(),
        )?;
        let capability = Arc::new(LocalGroupCapabilityProvisioner::with_registry(
            self.config.account_name.clone(),
            account_token.sid().to_owned(),
            &self.config.capability_registry,
        )?);
        // Groups of workspaces the service no longer knows, such as folders
        // deleted while it was stopped or before it deleted groups at all,
        // stop growing the account's logon token. An unreadable record of
        // opened workspaces would make every opened one look unknown, so
        // nothing is swept then.
        if self.workspace_registry_readable() {
            let known = catalog
                .snapshots()
                .map(|snapshot| snapshot.policy.workspace.clone())
                .chain(
                    opened
                        .workspaces
                        .iter()
                        .map(|workspace| workspace.path.clone()),
                )
                .collect::<Vec<_>>();
            if let Err(error) = capability.retain_workspace_groups(known.iter().map(String::as_str))
            {
                eprintln!("cannot sweep the groups of removed workspaces: {error}");
            }
        }
        let firewall = WfpBackend::new(self.config.firewall_group.clone())?;
        // Diagnostics only: an administrator creates the flag file to log
        // session phase timings next to the service state.
        if let Some(state) = self.config.recovery_registry.parent() {
            if state.join("phase-timing.enabled").exists() {
                crate::phase_timing::configure(&state.join("phase-timing.log"));
            }
        }
        self.capability = Some(Arc::clone(&capability));
        let coordinator = WindowsCoordinatorBackend::new(
            account_token,
            firewall,
            capability,
            WindowsCoordinatorConfig {
                recovery_registry: Some(self.config.recovery_registry.clone()),
                service_state: None, // Service host is the single lifecycle marker publisher.
                runtime_version: self.config.runtime_version.clone(),
                read_isolation_backend: self.config.read_isolation_backend,
                read_isolation_interval_ms: self.config.read_isolation_interval_ms,
                lpac_runtime_roots: self.config.lpac_runtime_roots.clone(),
                app_container_less_privileged: self.config.app_container_less_privileged,
                ..WindowsCoordinatorConfig::default()
            },
        )
        .with_session_logon(account, protected);
        coordinator.startup(&setup, &BTreeSet::new())?;
        let mut limitations = CoordinatorConfig::default().limitations;
        limitations.push(
            match self.config.read_isolation_backend {
                crate::read_isolation::ReadIsolationBackendKind::SnapshotAcl => {
                    "read-roots-not-confined"
                }
                crate::read_isolation::ReadIsolationBackendKind::AppContainer => {
                    "app-container-platform-read-grants"
                }
                crate::read_isolation::ReadIsolationBackendKind::Mxc => "mxc-provider-required",
            }
            .into(),
        );
        if self.config.read_isolation_backend
            == crate::read_isolation::ReadIsolationBackendKind::SnapshotAcl
        {
            // Everyone is a restricting SID of the workload token (see the
            // coordinator's create_runtime).
            limitations.push("world-writable-objects-writable".into());
        }
        limitations.push("shared-account-is-not-mutual-isolation".into());
        let provisioner = SessionProvisioner::new(
            setup,
            CoordinatorConfig {
                limitations,
                temp_root: Some(self.config.temp_root.to_string_lossy().into_owned()),
                ..CoordinatorConfig::default()
            },
            coordinator,
        );
        self.provisioner = Some(provisioner);
        *self
            .catalog
            .get_mut()
            .map_err(|_| service_error("policy catalog lock is poisoned"))? = Some(catalog);
        self.workspace_rules = Some(rules);
        *self
            .opened
            .get_mut()
            .map_err(|_| service_error("workspace registry lock is poisoned"))? = opened;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), SandboxError> {
        if let Ok(catalog) = self.catalog.get_mut() {
            catalog.take();
        }
        let Some(provisioner) = self.provisioner.take() else {
            return Ok(());
        };
        let mut first_error = None;
        let active = provisioner
            .backend_active_session_ids()
            .map_err(|error| {
                first_error.get_or_insert(error);
            })
            .unwrap_or_default();
        for session_id in active {
            if let Err(error) = provisioner.backend_terminate(session_id, "service shutdown", 5_000)
            {
                first_error.get_or_insert(error);
            }
        }
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.clear();
        }
        if let Err(error) = provisioner.shutdown() {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(()), Err)
    }

    fn handle_control(
        &self,
        peer: &ControlPeerIdentity,
        frame: ControlFrame,
    ) -> Result<ControlReply, SandboxError> {
        self.handle_control_message(peer, frame.message)
    }

    fn release_abandoned_session(
        &self,
        peer: &ControlPeerIdentity,
        session_id: SessionId,
    ) -> Result<(), SandboxError> {
        let owned_by_peer = self
            .sessions
            .lock()
            .map_err(|_| service_error("service session store is poisoned"))?
            .get(&session_id)
            .is_some_and(|owned| owned.owner_sid == peer.user_sid);
        if !owned_by_peer {
            // Already released, or never this caller's.
            return Ok(());
        }
        // Cleanup terminates the runner's process tree before releasing any
        // capability, ACL or network rule.
        self.release_session(session_id)
    }
}

/// How long one ReadEvent request waits for a runner event before replying
/// NoEvent. Bounded so the host client can enforce its own timeout and the
/// broker notices a vanished client within this interval.
const READ_EVENT_WAIT: Duration = Duration::from_millis(500);

/// Whether the workspace folder `path` is gone: its drive is there and the
/// folder is not. A folder on a drive that is missing, such as a removed USB
/// drive, may come back, and one the service cannot check may still exist;
/// neither counts as gone.
fn workspace_folder_gone(path: &str) -> bool {
    let path = Path::new(path);
    let drive_present = path.ancestors().last().is_some_and(Path::is_dir);
    drive_present
        && std::fs::metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// Sessions one caller may hold at once. Vanora keeps at most a few per
/// executor (one per running command, two idle per mode), so this leaves room
/// for many parallel subagents while bounding what one user can take from
/// session 0's desktop heap.
const MAX_SESSIONS_PER_CALLER: usize = 32;

/// A session being created, counted until it is stored or fails.
struct SessionSlot<'a> {
    creating: &'a Mutex<BTreeMap<String, usize>>,
    caller: String,
}

impl Drop for SessionSlot<'_> {
    fn drop(&mut self) {
        let mut creating = self
            .creating
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pending) = creating.get_mut(&self.caller) {
            *pending = pending.saturating_sub(1);
            if *pending == 0 {
                creating.remove(&self.caller);
            }
        }
    }
}

fn service_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "ProvisionedServiceApplication", message)
}

/// The real path of the existing directory `path`, normalized. Fails for a
/// path with a junction or link on it.
fn canonical_path(path: &Path) -> Result<String, SandboxError> {
    let directory = super::canonical_directory(path)?;
    normalize_windows_path(
        directory
            .to_str()
            .ok_or_else(|| service_error("protected path is not Unicode"))?,
    )
}
