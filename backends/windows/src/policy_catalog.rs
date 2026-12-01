//! Admin-authored grants are immutable authority. A client references a grant
//! and may lower scalar budgets; it never supplies paths, SIDs or ACL policy.
use crate::error::{ErrorStage, SandboxError};
use crate::policy::{
    NetworkMode, Policy, PolicySnapshot, is_same_or_child, normalize_windows_path,
};
use crate::workspace::{
    MAX_OPENED_WORKSPACES, OpenedWorkspace, WorkspaceCandidate, WorkspaceRules,
};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
pub const POLICY_CATALOG_VERSION: u32 = 1;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyReference {
    pub id: String,
    pub hash: String,
}
impl PolicyReference {
    pub fn validate(&self) -> Result<(), SandboxError> {
        if !valid_id(&self.id)
            || self.hash.len() != 64
            || !self.hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(denied("invalid policy reference"));
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConstraints {
    #[serde(default)]
    pub read_roots: Option<Vec<String>>,
    #[serde(default)]
    pub write_roots: Option<Vec<String>>,
    pub max_processes: Option<u32>,
    pub max_output_bytes: Option<u64>,
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub disable_local_binding: bool,
    pub environment_allow: Option<Vec<String>>,
    /// Makes the session read-only (see [`Policy::read_only`]).
    ///
    /// Sent only when set: a broker from before this field refuses a frame
    /// that carries it, and must keep accepting every other session. A client
    /// that wants a read-only session first checks that the broker's `Hello`
    /// reply lists [`crate::control::FEATURE_READ_ONLY`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyGrant {
    pub id: String,
    pub allowed_user_sids: Vec<String>,
    pub policy: Policy,
    /// Supplies defaults for opening workspaces without authorizing its placeholder paths.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub template_only: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCatalog {
    pub schema_version: u32,
    pub policies: Vec<PolicyGrant>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDescriptor {
    pub id: String,
    pub hash: String,
}

/// Administrator-registered executable. It is loaded only from trusted
/// provisioning state; an Agent cannot add roots or alter these fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredTool {
    pub tool_id: String,
    pub command_name: String,
    pub absolute_executable: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub runtime_roots: Vec<String>,
    #[serde(default = "default_policy_compatible")]
    pub policy_compatible: bool,
    #[serde(default)]
    pub prefix_args: Vec<String>,
    #[serde(default)]
    pub runtime_profile_id: Option<String>,
    #[serde(default)]
    pub launcher_kind: agent_sandbox_core::LauncherKind,
}

/// Stable, redacted runtime projection exposed through the authenticated
/// control protocol.  Absolute executable paths and native authority are
/// deliberately omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLauncherProjection {
    pub command_name: String,
    pub executable_name: String,
    #[serde(default)]
    pub prefix_args: Vec<String>,
    #[serde(default)]
    pub kind: agent_sandbox_core::LauncherKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProfileDescriptor {
    pub runtime_profile_id: String,
    pub version: String,
    pub manifest_hash: String,
    pub runtime_root_identities: Vec<String>,
    pub launchers: Vec<RuntimeLauncherProjection>,
    pub available: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeStatus {
    pub runtime_profile_id: String,
    pub version: String,
    pub manifest_hash: String,
    pub available: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

impl RegisteredTool {
    pub fn validate(&self) -> Result<(), SandboxError> {
        let valid_text =
            |value: &str| !value.trim().is_empty() && !value.contains(['\0', '\r', '\n']);
        if !valid_text(&self.tool_id)
            || !valid_text(&self.command_name)
            || !valid_text(&self.absolute_executable)
            || !std::path::Path::new(&self.absolute_executable).is_absolute()
        {
            return Err(denied("registered tool has invalid identity or executable"));
        }
        for root in &self.runtime_roots {
            if !valid_text(root) || !std::path::Path::new(root).is_absolute() {
                return Err(denied("registered tool runtime root must be absolute"));
            }
        }
        if self.prefix_args.iter().any(|arg| !valid_text(arg)) {
            return Err(denied("registered tool launcher prefix is invalid"));
        }
        self.launcher_kind
            .prepare_argv(
                std::path::Path::new(&self.absolute_executable),
                &self.prefix_args,
                std::slice::from_ref(&self.command_name),
            )
            .map_err(|_| denied("invalid registered command launcher"))?;
        if self
            .runtime_profile_id
            .as_deref()
            .is_some_and(|id| !valid_text(id))
        {
            return Err(denied("registered tool runtime profile id is invalid"));
        }
        Ok(())
    }
}

impl RuntimeProfileDescriptor {
    pub fn from_profile(
        profile: &agent_sandbox_core::RuntimeProfile,
    ) -> Result<Self, SandboxError> {
        profile.validate().map_err(|message| denied(&message))?;
        let runtime_root_identities = profile
            .runtime_roots
            .iter()
            .map(|root| {
                let digest = sha2::Sha256::digest(root.to_string_lossy().as_bytes());
                digest.iter().map(|byte| format!("{byte:02x}")).collect()
            })
            .collect();
        let launchers = profile
            .launcher_rules
            .iter()
            .map(|rule| RuntimeLauncherProjection {
                command_name: rule.command_name.clone(),
                executable_name: rule
                    .executable
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("<invalid>")
                    .to_owned(),
                prefix_args: rule.prefix_args.clone(),
                kind: rule.kind,
            })
            .collect();
        Ok(Self {
            runtime_profile_id: profile.bundle_id.clone(),
            version: profile.version.clone(),
            manifest_hash: profile.manifest_hash.clone(),
            runtime_root_identities,
            launchers,
            available: true,
            reason: None,
        })
    }

    pub fn unavailable(
        profile_id: impl Into<String>,
        version: impl Into<String>,
        manifest_hash: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            runtime_profile_id: profile_id.into(),
            version: version.into(),
            manifest_hash: manifest_hash.into(),
            runtime_root_identities: Vec::new(),
            launchers: Vec::new(),
            available: false,
            reason: Some(reason.into()),
        }
    }
}

impl RuntimeStatus {
    pub fn from_descriptor(value: &RuntimeProfileDescriptor) -> Self {
        Self {
            runtime_profile_id: value.runtime_profile_id.clone(),
            version: value.version.clone(),
            manifest_hash: value.manifest_hash.clone(),
            available: value.available,
            reason: value.reason.clone(),
        }
    }
}

fn default_policy_compatible() -> bool {
    true
}
#[derive(Debug, Clone, Default)]
pub struct ControlPlaneProtection {
    read_forbidden: Vec<String>,
    write_forbidden: Vec<String>,
}
impl ControlPlaneProtection {
    pub fn new(
        read_forbidden: Vec<String>,
        write_forbidden: Vec<String>,
    ) -> Result<Self, SandboxError> {
        let normalize = |paths: Vec<String>| {
            paths
                .into_iter()
                .map(|path| normalize_windows_path(&path))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Self {
            read_forbidden: normalize(read_forbidden)?,
            write_forbidden: normalize(write_forbidden)?,
        })
    }
    fn verify(&self, snapshot: &PolicySnapshot) -> Result<(), SandboxError> {
        let overlaps = |root: &str, blocked: &[String]| {
            blocked
                .iter()
                .any(|path| is_same_or_child(root, path) || is_same_or_child(path, root))
        };
        for root in &snapshot.policy.read_roots {
            if overlaps(root, &self.read_forbidden) {
                return Err(denied("catalog read grant overlaps protected broker state"));
            }
        }
        for root in &snapshot.policy.write_roots {
            if overlaps(root, &self.read_forbidden) || overlaps(root, &self.write_forbidden) {
                return Err(denied("catalog write grant overlaps the control plane"));
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone)]
struct ResolvedGrant {
    snapshot: PolicySnapshot,
    allowed_user_sids: BTreeSet<String>,
    template_only: bool,
    /// The published grant this one was derived from, for a workspace opened
    /// at run time; `None` for a grant the administrator published.
    template: Option<String>,
}
#[derive(Debug, Clone)]
pub struct AuthorizedPolicyCatalog {
    grants: BTreeMap<String, ResolvedGrant>,
    protection: ControlPlaneProtection,
}

/// A workspace a caller may create sessions in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceDescriptor {
    /// The policy to reference in `CreateSession`.
    pub id: String,
    pub hash: String,
    /// The workspace folder, normalized.
    pub workspace: String,
}

/// What [`AuthorizedPolicyCatalog::open_workspace`] decided.
#[derive(Debug, Clone)]
pub enum WorkspaceChoice {
    /// A workspace of the caller already contains the working directory.
    Existing(WorkspaceDescriptor),
    /// A folder to open: the grant to insert with
    /// [`AuthorizedPolicyCatalog::insert_workspace`] once it is recorded.
    New(Box<OpenedGrant>),
}

/// The derived grant of a folder being opened.
#[derive(Debug, Clone)]
pub struct OpenedGrant {
    pub id: String,
    pub template: String,
    pub user_sid: String,
    pub snapshot: PolicySnapshot,
}

impl OpenedGrant {
    pub fn descriptor(&self) -> WorkspaceDescriptor {
        WorkspaceDescriptor {
            id: self.id.clone(),
            hash: self.snapshot.policy_hash.clone(),
            workspace: self.snapshot.policy.workspace.clone(),
        }
    }
}
impl PolicyCatalog {
    pub fn resolve(
        self,
        protection: &ControlPlaneProtection,
    ) -> Result<AuthorizedPolicyCatalog, SandboxError> {
        if self.schema_version != POLICY_CATALOG_VERSION || self.policies.len() > 128 {
            return Err(denied("unsupported or oversized policy catalog"));
        }
        let mut grants = BTreeMap::new();
        for grant in self.policies {
            if !valid_id(&grant.id)
                || grant.allowed_user_sids.is_empty()
                || grant.allowed_user_sids.len() > 64
            {
                return Err(denied("invalid catalog grant identity"));
            }
            let mut callers = BTreeSet::new();
            for sid in grant.allowed_user_sids {
                crate::firewall::validate_sid(&sid)?;
                if !callers.insert(sid) {
                    return Err(denied("duplicate catalog principal"));
                }
            }
            if grant.policy.read_roots.len() > 64
                || grant.policy.write_roots.len() > 64
                || grant.policy.deny_read.len() > 256
                || grant.policy.deny_write.len() > 256
            {
                return Err(denied("catalog grant has excessive paths"));
            }
            let snapshot = grant.policy.resolve()?;
            if snapshot.policy.process.preserve_descendants {
                return Err(denied(
                    "detached descendants are not supported by this service",
                ));
            }
            for root in std::iter::once(&snapshot.policy.workspace)
                .chain(&snapshot.policy.read_roots)
                .chain(&snapshot.policy.write_roots)
            {
                if root.contains(['*', '?']) {
                    return Err(denied("allow roots must be concrete paths"));
                }
            }
            if !grant.template_only {
                protection.verify(&snapshot)?;
            }
            if grants
                .insert(
                    grant.id,
                    ResolvedGrant {
                        snapshot,
                        allowed_user_sids: callers,
                        template_only: grant.template_only,
                        template: None,
                    },
                )
                .is_some()
            {
                return Err(denied("duplicate catalog policy ID"));
            }
        }
        Ok(AuthorizedPolicyCatalog {
            grants,
            protection: protection.clone(),
        })
    }
}
impl AuthorizedPolicyCatalog {
    pub fn permits_profile(&self, user_sid: &str, profile: Option<&str>) -> bool {
        self.grants.iter().any(|(id, grant)| {
            profile.is_none_or(|profile| profile == id)
                && grant.allowed_user_sids.contains(user_sid)
        })
    }

    pub fn list(&self, user_sid: &str) -> Vec<PolicyDescriptor> {
        self.grants
            .iter()
            .filter(|(_, grant)| !grant.template_only && grant.allowed_user_sids.contains(user_sid))
            .map(|(id, grant)| PolicyDescriptor {
                id: id.clone(),
                hash: grant.snapshot.policy_hash.clone(),
            })
            .collect()
    }
    pub fn authorize(
        &self,
        reference: &PolicyReference,
        user_sid: &str,
        constraints: &SessionConstraints,
    ) -> Result<PolicySnapshot, SandboxError> {
        reference.validate()?;
        let grant = self
            .grants
            .get(&reference.id)
            .filter(|grant| !grant.template_only && grant.allowed_user_sids.contains(user_sid))
            .ok_or_else(|| denied("policy is not authorized for this caller"))?;
        if !grant
            .snapshot
            .policy_hash
            .eq_ignore_ascii_case(&reference.hash)
        {
            return Err(denied("policy reference hash is stale or mismatched"));
        }
        let mut policy = grant.snapshot.policy.clone();
        if let Some(roots) = &constraints.read_roots {
            let roots = roots
                .iter()
                .map(|root| normalize_windows_path(root))
                .collect::<Result<Vec<_>, _>>()?;
            if roots.is_empty()
                || roots.iter().any(|root| {
                    !grant
                        .snapshot
                        .policy
                        .read_roots
                        .iter()
                        .any(|allowed| is_same_or_child(root, allowed))
                })
            {
                return Err(denied("read_roots may only narrow registered read roots"));
            }
            let mut roots = roots;
            if !roots
                .iter()
                .any(|root| is_same_or_child(&policy.workspace, root))
            {
                roots.push(policy.workspace.clone());
            }
            policy.read_roots = roots;
        }
        if let Some(roots) = &constraints.write_roots {
            let roots = roots
                .iter()
                .map(|root| normalize_windows_path(root))
                .collect::<Result<Vec<_>, _>>()?;
            if roots.is_empty()
                || roots.iter().any(|root| {
                    !grant
                        .snapshot
                        .policy
                        .write_roots
                        .iter()
                        .any(|allowed| is_same_or_child(root, allowed))
                })
            {
                return Err(denied("write_roots may only narrow registered write roots"));
            }
            let mut roots = roots;
            if !roots
                .iter()
                .any(|root| is_same_or_child(&policy.workspace, root))
            {
                roots.push(policy.workspace.clone());
            }
            policy.write_roots = roots;
        }
        if let Some(value) = constraints.max_processes {
            if value == 0 || value > policy.process.max_processes {
                return Err(denied("max_processes may only be lowered"));
            }
            policy.process.max_processes = value;
        }
        if let Some(value) = constraints.max_output_bytes {
            if value == 0 || value > policy.process.max_output_bytes {
                return Err(denied("max_output_bytes may only be lowered"));
            }
            policy.process.max_output_bytes = value;
        }
        if let Some(value) = constraints.timeout_ms {
            if value == 0 || value > policy.process.timeout_ms {
                return Err(denied("timeout_ms may only be lowered"));
            }
            policy.process.timeout_ms = value;
        }
        if constraints.offline {
            policy.network.mode = NetworkMode::Offline;
            policy.network.proxy_ports.clear();
            policy.network.allow_local_binding = false;
        }
        if constraints.disable_local_binding {
            policy.network.allow_local_binding = false;
        }
        if let Some(names) = &constraints.environment_allow {
            if names.iter().any(|name| {
                !policy
                    .environment
                    .allow
                    .iter()
                    .any(|approved| approved.eq_ignore_ascii_case(name))
            }) {
                return Err(denied("environment access may only be narrowed"));
            }
            policy.environment.allow = names.clone();
        }
        // Stricter only: a caller cannot make a read-only grant writable.
        if constraints.read_only {
            policy.read_only = true;
        }
        policy.resolve()
    }
    pub fn snapshots(&self) -> impl Iterator<Item = &PolicySnapshot> {
        self.grants
            .values()
            .filter(|grant| !grant.template_only)
            .map(|grant| &grant.snapshot)
    }

    /// Decides the workspace of a command that `user_sid` runs in `cwd` under
    /// `profile`, a published policy.
    ///
    /// The innermost workspace of `profile`, or of a grant derived from it,
    /// that contains `cwd` wins. Otherwise the first candidate that may be
    /// opened becomes a new workspace: it must contain `cwd`, the transport
    /// must have found that the caller may change its permissions, and it
    /// must pass `rules` and overlap no workspace of the caller.
    ///
    /// The error says why `cwd` itself was refused, then why each other
    /// candidate was, such as "C:\Users\me cannot be a sandbox workspace: it
    /// is a whole user profile". Paths are named as the caller wrote them.
    pub fn open_workspace(
        &self,
        user_sid: &str,
        profile: &str,
        cwd: &str,
        candidates: &[WorkspaceCandidate],
        rules: &WorkspaceRules,
    ) -> Result<WorkspaceChoice, SandboxError> {
        let template = self.published(profile, user_sid)?;
        let normalized_cwd = normalize_windows_path(cwd)?;
        if let Some(found) = self.workspace_containing(user_sid, profile, &normalized_cwd) {
            return Ok(WorkspaceChoice::Existing(found));
        }
        let mut own = None;
        let mut others = Vec::new();
        for candidate in candidates {
            let path = normalize_windows_path(&candidate.path);
            let reason = match &path {
                Err(error) => error.message.clone(),
                Ok(path) => {
                    let refusal = if is_same_or_child(&normalized_cwd, path) {
                        candidate.refusal.clone().or_else(|| rules.refusal(path))
                    } else {
                        Some("it does not contain the working directory".to_owned())
                    };
                    match refusal {
                        Some(reason) => reason,
                        None => match self.derive_workspace(profile, template, user_sid, path) {
                            Ok(opened) => return Ok(WorkspaceChoice::New(Box::new(opened))),
                            Err(error) => error.message,
                        },
                    }
                }
            };
            if path.as_ref().is_ok_and(|path| *path == normalized_cwd) {
                own = Some(reason);
            } else {
                others.push(format!("nor can {}: {reason}", candidate.path));
            }
        }
        let reasons = std::iter::once(own.unwrap_or_else(|| "no folder was proposed".into()))
            .chain(others)
            .collect::<Vec<_>>();
        Err(denied(format!(
            "{cwd} cannot be a sandbox workspace: {}",
            reasons.join("; ")
        )))
    }

    /// Derives the grant of a folder recorded as opened, as the service does
    /// when it starts. The caller checks first that the folder still exists
    /// under its real path.
    pub fn reopen_workspace(
        &self,
        opened: &OpenedWorkspace,
        rules: &WorkspaceRules,
    ) -> Result<OpenedGrant, SandboxError> {
        let template = self.published(&opened.template, &opened.user_sid)?;
        let path = normalize_windows_path(&opened.path)?;
        if let Some(reason) = rules.refusal(&path) {
            return Err(denied(reason));
        }
        self.derive_workspace(&opened.template, template, &opened.user_sid, &path)
    }

    /// Makes an opened workspace usable: it is listed and authorized for its
    /// caller from now on.
    pub fn insert_workspace(&mut self, opened: OpenedGrant) {
        self.grants.insert(
            opened.id,
            ResolvedGrant {
                snapshot: opened.snapshot,
                allowed_user_sids: BTreeSet::from([opened.user_sid]),
                template_only: false,
                template: Some(opened.template),
            },
        );
    }

    /// Drops the opened workspaces whose folder `gone` says no longer exists,
    /// so they stop counting against [`MAX_OPENED_WORKSPACES`]. Published
    /// policies stay. A session already running in one keeps its snapshot.
    ///
    /// Returns the forgotten folders that no remaining grant uses, normalized
    /// and each once. The caller deletes their workspace groups: every
    /// workspace adds one group to the sandbox account's logon, and a new
    /// workspace per subagent worktree would otherwise grow the account's
    /// token until Windows refuses to log it on.
    pub fn forget_workspaces(&mut self, gone: impl Fn(&str) -> bool) -> Vec<String> {
        let mut forgotten = BTreeSet::new();
        self.grants.retain(|_, grant| {
            let keep = grant.template.is_none() || !gone(&grant.snapshot.policy.workspace);
            if !keep {
                forgotten.insert(grant.snapshot.policy.workspace.clone());
            }
            keep
        });
        // The group belongs to the folder, not to the grant: another caller's
        // workspace or a published policy may still name the same folder.
        forgotten.retain(|workspace| {
            !self
                .grants
                .values()
                .any(|grant| !grant.template_only && grant.snapshot.policy.workspace == *workspace)
        });
        forgotten.into_iter().collect()
    }

    /// A grant the administrator published for `user_sid`.
    fn published(&self, id: &str, user_sid: &str) -> Result<&ResolvedGrant, SandboxError> {
        self.grants
            .get(id)
            .filter(|grant| grant.template.is_none() && grant.allowed_user_sids.contains(user_sid))
            .ok_or_else(|| denied("workspace profile is not a published policy of this caller"))
    }

    fn workspace_containing(
        &self,
        user_sid: &str,
        profile: &str,
        cwd: &str,
    ) -> Option<WorkspaceDescriptor> {
        self.grants
            .iter()
            .filter(|(id, grant)| {
                !grant.template_only
                    && grant.allowed_user_sids.contains(user_sid)
                    && (id.as_str() == profile || grant.template.as_deref() == Some(profile))
                    && is_same_or_child(cwd, &grant.snapshot.policy.workspace)
            })
            .max_by_key(|(_, grant)| grant.snapshot.policy.workspace.len())
            .map(|(id, grant)| WorkspaceDescriptor {
                id: id.clone(),
                hash: grant.snapshot.policy_hash.clone(),
                workspace: grant.snapshot.policy.workspace.clone(),
            })
    }

    /// The published policy of `template_id` with `path` in place of its
    /// workspace: every root and deny entry below the published workspace
    /// moves below `path`, the others stay.
    fn derive_workspace(
        &self,
        template_id: &str,
        template: &ResolvedGrant,
        user_sid: &str,
        path: &str,
    ) -> Result<OpenedGrant, SandboxError> {
        if self
            .grants
            .values()
            .filter(|grant| grant.template.is_some())
            .count()
            >= MAX_OPENED_WORKSPACES
        {
            return Err(denied(
                "the sandbox has opened as many workspaces as it keeps; reinstall it to start over",
            ));
        }
        let callers = self
            .grants
            .values()
            .filter(|grant| !grant.template_only && grant.allowed_user_sids.contains(user_sid))
            .map(|grant| &grant.snapshot.policy);
        // A folder inside a workspace runs its commands in that workspace
        // (see `workspace_containing`); it never becomes one of its own.
        if let Some(outer) = callers
            .clone()
            .find(|policy| is_same_or_child(path, &policy.workspace))
        {
            return Err(denied(format!(
                "it overlaps the workspace {}",
                outer.workspace
            )));
        }
        // A folder that contains workspaces may become one, as when a project
        // is opened after one of its subfolders was. It shares their files,
        // so it keeps each of their denies below it: its sessions can write
        // or read nothing that the inner workspaces' sessions may not.
        let nested = callers
            .filter(|policy| is_same_or_child(&policy.workspace, path))
            .collect::<Vec<_>>();
        let below = |paths: &mut Vec<String>, denies: &[String]| {
            paths.extend(
                denies
                    .iter()
                    .filter(|deny| is_same_or_child(deny, path) && deny.as_str() != path)
                    .cloned(),
            );
        };
        let published = &template.snapshot.policy;
        let rebase = |paths: &[String]| {
            paths
                .iter()
                .map(|value| rebase_path(value, &published.workspace, path))
                .collect::<Vec<_>>()
        };
        let mut policy = published.clone();
        policy.workspace = path.to_owned();
        policy.read_roots = rebase(&published.read_roots);
        policy.write_roots = rebase(&published.write_roots);
        policy.deny_read = rebase(&published.deny_read);
        policy.deny_write = rebase(&published.deny_write);
        for inner in nested {
            below(&mut policy.deny_read, &inner.deny_read);
            below(&mut policy.deny_write, &inner.deny_write);
        }
        let snapshot = policy.resolve()?;
        if std::iter::once(&snapshot.policy.workspace)
            .chain(&snapshot.policy.read_roots)
            .chain(&snapshot.policy.write_roots)
            .any(|root| root.contains(['*', '?']))
        {
            return Err(denied("allow roots must be concrete paths"));
        }
        self.protection.verify(&snapshot)?;
        let digest = sha2::Sha256::digest(path.as_bytes());
        let id = format!(
            "{template_id}.{}",
            digest[..8]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        if !valid_id(&id) {
            return Err(denied("workspace profile name is too long to derive from"));
        }
        Ok(OpenedGrant {
            id,
            template: template_id.to_owned(),
            user_sid: user_sid.to_owned(),
            snapshot,
        })
    }
}

/// `path` moved from below `from` to below `to`; unchanged when it is not
/// below `from`. All three are normalized policy paths.
fn rebase_path(path: &str, from: &str, to: &str) -> String {
    if !is_same_or_child(path, from) {
        return path.to_owned();
    }
    let rest = path[from.len()..].trim_start_matches('\\');
    if rest.is_empty() {
        to.to_owned()
    } else {
        format!("{to}\\{rest}")
    }
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}
fn denied(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::PolicyAuthorize, "PolicyCatalog", message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{EnvironmentPolicy, NetworkPolicy, ProcessPolicy};
    fn input() -> PolicyCatalog {
        PolicyCatalog {
            schema_version: 1,
            policies: vec![PolicyGrant {
                id: "repo".into(),
                template_only: false,
                allowed_user_sids: vec!["S-1-5-21-1-2-3-1001".into()],
                policy: Policy {
                    workspace: r"C:\Repo".into(),
                    read_roots: vec![r"C:\Repo".into()],
                    write_roots: vec![r"C:\Repo".into()],
                    deny_read: vec![],
                    deny_write: vec![],
                    read_only: false,
                    network: NetworkPolicy {
                        mode: NetworkMode::ProxyOnly,
                        proxy_ports: vec![18080],
                        allow_local_binding: true,
                    },
                    process: ProcessPolicy {
                        tty: false,
                        preserve_descendants: false,
                        max_processes: 8,
                        max_output_bytes: 4096,
                        timeout_ms: 60000,
                    },
                    environment: EnvironmentPolicy {
                        allow: vec!["PATH".into(), "TEMP".into()],
                    },
                },
            }],
        }
    }
    const SID: &str = "S-1-5-21-1-2-3-1001";
    #[test]
    fn principal_reference_and_hash_are_required() {
        let catalog = input().resolve(&ControlPlaneProtection::default()).unwrap();
        let listed = catalog.list(SID);
        assert_eq!(listed.len(), 1);
        assert!(catalog.list("S-1-5-21-9").is_empty());
        let reference = PolicyReference {
            id: listed[0].id.clone(),
            hash: listed[0].hash.clone(),
        };
        assert!(
            catalog
                .authorize(&reference, "S-1-5-21-9", &SessionConstraints::default())
                .is_err()
        );
        let mut wrong = reference.clone();
        wrong.hash = "0".repeat(64);
        assert!(
            catalog
                .authorize(&wrong, SID, &SessionConstraints::default())
                .is_err()
        );
        wrong.id = "unregistered".into();
        assert!(
            catalog
                .authorize(&wrong, SID, &SessionConstraints::default())
                .is_err()
        );
        assert_eq!(
            catalog
                .authorize(&reference, SID, &SessionConstraints::default())
                .unwrap()
                .policy_hash,
            reference.hash
        );
    }
    #[test]
    fn constraints_reduce_permissions_and_change_effective_hash() {
        let catalog = input().resolve(&ControlPlaneProtection::default()).unwrap();
        let descriptor = catalog.list(SID).remove(0);
        let reference = PolicyReference {
            id: descriptor.id,
            hash: descriptor.hash,
        };
        let narrowed = catalog
            .authorize(
                &reference,
                SID,
                &SessionConstraints {
                    read_roots: None,
                    write_roots: None,
                    max_processes: Some(2),
                    timeout_ms: Some(1000),
                    max_output_bytes: Some(512),
                    offline: true,
                    disable_local_binding: true,
                    environment_allow: Some(vec!["TEMP".into()]),
                    read_only: false,
                },
            )
            .unwrap();
        assert_ne!(narrowed.policy_hash, reference.hash);
        assert_eq!(narrowed.policy.workspace, r"C:\REPO");
        assert_eq!(narrowed.policy.process.max_processes, 2);
        assert!(narrowed.policy.network.proxy_ports.is_empty());
        assert!(!narrowed.policy.network.allow_local_binding);
        assert_eq!(narrowed.policy.environment.allow, ["TEMP"]);
        let root_narrowed = catalog
            .authorize(
                &reference,
                SID,
                &SessionConstraints {
                    read_roots: Some(vec![r"C:\Repo\src".into()]),
                    write_roots: Some(vec![r"C:\Repo\out".into()]),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            root_narrowed.policy.read_roots,
            [r"C:\REPO", r"C:\REPO\SRC"]
        );
        assert_eq!(
            root_narrowed.policy.write_roots,
            [r"C:\REPO", r"C:\REPO\OUT"]
        );
        assert!(
            catalog
                .authorize(
                    &reference,
                    SID,
                    &SessionConstraints {
                        read_roots: Some(vec![r"C:\Other".into()]),
                        ..Default::default()
                    },
                )
                .is_err()
        );
        for constraints in [
            SessionConstraints {
                max_processes: Some(9),
                ..Default::default()
            },
            SessionConstraints {
                timeout_ms: Some(60001),
                ..Default::default()
            },
            SessionConstraints {
                max_output_bytes: Some(4097),
                ..Default::default()
            },
            SessionConstraints {
                max_processes: Some(0),
                ..Default::default()
            },
            SessionConstraints {
                environment_allow: Some(vec!["SECRET".into()]),
                ..Default::default()
            },
        ] {
            assert!(catalog.authorize(&reference, SID, &constraints).is_err());
        }
    }
    #[test]
    fn read_only_is_a_constraint_that_cannot_be_undone() {
        let catalog = input().resolve(&ControlPlaneProtection::default()).unwrap();
        let descriptor = catalog.list(SID).remove(0);
        let reference = PolicyReference {
            id: descriptor.id,
            hash: descriptor.hash,
        };
        let read_only = catalog
            .authorize(
                &reference,
                SID,
                &SessionConstraints {
                    read_only: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(read_only.policy.read_only);
        // Its own identity: a session is never reused across the two modes.
        assert_ne!(read_only.policy_hash, reference.hash);
        assert_eq!(read_only.policy.write_roots, [r"C:\REPO"]);

        // A grant the administrator made read-only stays read-only.
        let mut published = input();
        published.policies[0].policy.read_only = true;
        let catalog = published
            .resolve(&ControlPlaneProtection::default())
            .unwrap();
        let descriptor = catalog.list(SID).remove(0);
        let snapshot = catalog
            .authorize(
                &PolicyReference {
                    id: descriptor.id,
                    hash: descriptor.hash,
                },
                SID,
                &SessionConstraints::default(),
            )
            .unwrap();
        assert!(snapshot.policy.read_only);
    }

    #[test]
    fn an_unset_read_only_constraint_is_not_sent() {
        // A broker from before the field refuses unknown fields.
        let json = serde_json::to_value(SessionConstraints::default()).unwrap();
        assert!(json.get("read_only").is_none());
        let json = serde_json::to_value(SessionConstraints {
            read_only: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(json["read_only"], true);
    }

    #[test]
    fn control_plane_cannot_be_registered_as_workspace_or_read_grant() {
        let protection = ControlPlaneProtection::new(
            vec![r"C:\Service\state".into()],
            vec![r"C:\Service\bin".into()],
        )
        .unwrap();
        for path in [
            r"C:\Service",
            r"C:\Service\state",
            r"C:\Service\state\child",
            r"C:\Service\bin",
        ] {
            let mut catalog = input();
            catalog.policies[0].policy.workspace = path.into();
            catalog.policies[0].policy.read_roots = vec![path.into()];
            catalog.policies[0].policy.write_roots = vec![path.into()];
            assert!(catalog.resolve(&protection).is_err());
        }
        let mut catalog = input();
        catalog.policies[0]
            .policy
            .read_roots
            .push(r"C:\Service\state".into());
        assert!(catalog.resolve(&protection).is_err());
        let mut catalog = input();
        catalog.policies[0].policy.workspace = r"C:\Service\state-sibling".into();
        catalog.policies[0].policy.read_roots = vec![r"C:\Service\state-sibling".into()];
        catalog.policies[0].policy.write_roots = catalog.policies[0].policy.read_roots.clone();
        assert!(catalog.resolve(&protection).is_ok());
    }

    fn rules() -> WorkspaceRules {
        WorkspaceRules {
            profiles: r"C:\USERS".into(),
            system: vec![r"C:\WINDOWS".into()],
        }
    }

    /// The published `repo` policy as the installer writes it: the workspace,
    /// the Windows folder to read, and the workspace's `.env` denied.
    fn published() -> AuthorizedPolicyCatalog {
        let mut catalog = input();
        let policy = &mut catalog.policies[0].policy;
        policy.read_roots.push(r"C:\Windows".into());
        policy.deny_write = vec![r"C:\Repo\.env".into()];
        catalog
            .resolve(
                &ControlPlaneProtection::new(vec![r"C:\Service\state".into()], vec![]).unwrap(),
            )
            .unwrap()
    }

    fn candidate(path: &str) -> WorkspaceCandidate {
        WorkspaceCandidate {
            path: path.into(),
            refusal: None,
        }
    }

    fn open(
        catalog: &AuthorizedPolicyCatalog,
        cwd: &str,
        candidates: &[WorkspaceCandidate],
    ) -> Result<WorkspaceChoice, SandboxError> {
        catalog.open_workspace(SID, "repo", cwd, candidates, &rules())
    }

    #[test]
    fn rebase_moves_only_paths_below_the_workspace() {
        assert_eq!(
            rebase_path(r"C:\REPO\.ENV", r"C:\REPO", r"D:\W"),
            r"D:\W\.ENV"
        );
        assert_eq!(rebase_path(r"C:\REPO", r"C:\REPO", r"D:\W"), r"D:\W");
        assert_eq!(
            rebase_path(r"C:\REPOSITORY", r"C:\REPO", r"D:\W"),
            r"C:\REPOSITORY"
        );
        assert_eq!(
            rebase_path(r"C:\WINDOWS", r"C:\REPO", r"D:\W"),
            r"C:\WINDOWS"
        );
    }

    #[test]
    fn a_workspace_template_only_grants_access_after_opening_a_real_workspace() {
        let template = r"C:\Service\workspace-template";
        let mut source = input();
        let grant = &mut source.policies[0];
        grant.template_only = true;
        grant.policy.workspace = template.into();
        grant.policy.read_roots = vec![template.into()];
        grant.policy.write_roots = vec![template.into()];
        grant.policy.deny_write = vec![format!(r"{template}\.env")];
        let reference = PolicyReference {
            id: grant.id.clone(),
            hash: grant.policy.resolve().unwrap().policy_hash,
        };
        let protection = ControlPlaneProtection::new(vec![r"C:\Service".into()], vec![]).unwrap();
        let mut catalog = source.resolve(&protection).unwrap();
        assert!(catalog.permits_profile(SID, Some("repo")));
        assert!(catalog.list(SID).is_empty());
        assert!(catalog.snapshots().next().is_none());
        assert!(
            catalog
                .authorize(&reference, SID, &SessionConstraints::default())
                .is_err()
        );
        assert!(open(&catalog, template, &[candidate(template)]).is_err());

        let workspace = r"D:\Vanora";
        let WorkspaceChoice::New(opened) =
            open(&catalog, workspace, &[candidate(workspace)]).unwrap()
        else {
            panic!("opening the first workspace must derive its own policy");
        };
        assert_eq!(opened.snapshot.policy.deny_write, [r"D:\VANORA\.ENV"]);
        catalog.insert_workspace(*opened);
        assert_eq!(catalog.list(SID).len(), 1);
        assert!(matches!(
            open(&catalog, workspace, &[]),
            Ok(WorkspaceChoice::Existing(_))
        ));
    }

    #[test]
    fn a_folder_in_a_workspace_uses_it_and_another_folder_is_opened() {
        let mut catalog = published();
        let Ok(WorkspaceChoice::Existing(found)) =
            open(&catalog, r"C:\REPO\SRC", &[candidate(r"C:\Repo\src")])
        else {
            panic!("the published workspace contains the folder");
        };
        assert_eq!(found.id, "repo");
        assert_eq!(found.workspace, r"C:\REPO");

        let Ok(WorkspaceChoice::New(opened)) = open(
            &catalog,
            r"C:\OTHER\APP",
            &[candidate(r"C:\Other"), candidate(r"C:\Other\app")],
        ) else {
            panic!("the first candidate is opened");
        };
        let policy = &opened.snapshot.policy;
        assert_eq!(policy.workspace, r"C:\OTHER");
        assert_eq!(policy.read_roots, [r"C:\OTHER", r"C:\WINDOWS"]);
        assert_eq!(policy.write_roots, [r"C:\OTHER"]);
        assert_eq!(policy.deny_write, [r"C:\OTHER\.ENV"]);
        // Everything else is the published policy's.
        let template = &catalog.grants["repo"].snapshot.policy;
        assert_eq!(policy.network, template.network);
        assert_eq!(policy.process, template.process);
        assert_eq!(policy.environment, template.environment);
        assert!(opened.id.starts_with("repo.") && valid_id(&opened.id));

        let descriptor = opened.descriptor();
        catalog.insert_workspace(*opened);
        assert!(
            catalog
                .list(SID)
                .iter()
                .any(|policy| policy.id == descriptor.id)
        );
        assert!(catalog.list("S-1-5-21-9").is_empty());
        let reference = PolicyReference {
            id: descriptor.id.clone(),
            hash: descriptor.hash.clone(),
        };
        assert!(
            catalog
                .authorize(&reference, SID, &SessionConstraints::default())
                .is_ok()
        );
        assert!(
            catalog
                .authorize(&reference, "S-1-5-21-9", &SessionConstraints::default())
                .is_err()
        );
        // A later command below it gets the same workspace.
        let Ok(WorkspaceChoice::Existing(found)) = open(&catalog, r"C:\OTHER\APP\SUB", &[]) else {
            panic!("the opened workspace contains the folder");
        };
        assert_eq!(found, descriptor);
        // An opened workspace is no template for further ones.
        assert!(
            catalog
                .open_workspace(
                    SID,
                    &descriptor.id,
                    r"C:\THIRD",
                    &[candidate(r"C:\Third")],
                    &rules()
                )
                .is_err()
        );
    }

    #[test]
    fn refused_candidates_fall_back_and_are_explained() {
        let mut catalog = published();
        // A whole profile is refused; the folder below it is opened instead.
        let Ok(WorkspaceChoice::New(opened)) = open(
            &catalog,
            r"C:\USERS\ALICE\PROJECT",
            &[
                candidate(r"C:\Users\Alice"),
                candidate(r"C:\Users\Alice\project"),
            ],
        ) else {
            panic!("the second candidate is opened");
        };
        assert_eq!(opened.snapshot.policy.workspace, r"C:\USERS\ALICE\PROJECT");

        let locked = WorkspaceCandidate {
            path: r"C:\Locked".into(),
            refusal: Some("you may not change its permissions".into()),
        };
        let error = open(&catalog, r"C:\LOCKED", &[locked]).unwrap_err();
        assert!(
            error.message.contains("you may not change its permissions"),
            "{}",
            error.message
        );
        for (cwd, path) in [
            // It does not contain the working directory.
            (r"C:\ELSEWHERE", r"C:\Other"),
            (r"C:\WINDOWS\TEMP", r"C:\Windows\Temp"),
            (r"C:\", r"C:\"),
            // The broker's own state.
            (r"C:\SERVICE\STATE\X", r"C:\Service\state\x"),
        ] {
            assert!(open(&catalog, cwd, &[candidate(path)]).is_err(), "{path}");
        }
        assert!(open(&catalog, r"C:\OTHER", &[]).is_err());

        // A folder that contains a workspace would share its files.
        catalog.insert_workspace(*opened);
        let error = open(&catalog, r"C:\USERS\ALICE\X", &[]).unwrap_err();
        assert!(error.message.contains("no folder"), "{}", error.message);
        for (cwd, path) in [
            (r"C:\DATA", r"C:\Data"),
            (r"C:\USERS\ALICE\PROJECTS", r"C:\Users\Alice\projects"),
        ] {
            assert!(open(&catalog, cwd, &[candidate(path)]).is_ok(), "{path}");
        }
        let mut nested = published();
        let Ok(WorkspaceChoice::New(inner)) =
            open(&nested, r"C:\OTHER\APP", &[candidate(r"C:\Other\app")])
        else {
            panic!("the inner folder is opened");
        };
        nested.insert_workspace(*inner);
        // The folder that contains it is opened too, and keeps its denies.
        let Ok(WorkspaceChoice::New(outer)) = open(&nested, r"C:\OTHER", &[candidate(r"C:\Other")])
        else {
            panic!("the outer folder is opened");
        };
        assert_eq!(
            outer.snapshot.policy.deny_write,
            [r"C:\OTHER\.ENV", r"C:\OTHER\APP\.ENV"]
        );
        nested.insert_workspace(*outer);
        // The inner folder still runs in its own workspace, the innermost.
        let Ok(WorkspaceChoice::Existing(found)) = open(&nested, r"C:\OTHER\APP\SRC", &[]) else {
            panic!("the inner workspace contains the folder");
        };
        assert_eq!(found.workspace, r"C:\OTHER\APP");
        // A folder inside a workspace never becomes one of its own.
        let recorded = OpenedWorkspace {
            template: "repo".into(),
            user_sid: SID.into(),
            path: r"C:\OTHER\LIB".into(),
        };
        let error = nested.reopen_workspace(&recorded, &rules()).unwrap_err();
        assert!(error.message.contains("overlaps"), "{}", error.message);

        // Only a caller of the published policy may open workspaces from it.
        assert!(
            catalog
                .open_workspace(
                    "S-1-5-21-9",
                    "repo",
                    r"C:\OTHER",
                    &[candidate(r"C:\Other")],
                    &rules()
                )
                .is_err()
        );
    }

    #[test]
    fn a_refusal_names_the_folder_as_written_and_each_reason() {
        let catalog = published();
        let refuse = |cwd: &str, candidates: &[WorkspaceCandidate]| {
            catalog
                .open_workspace(SID, "repo", cwd, candidates, &rules())
                .unwrap_err()
                .message
        };
        assert_eq!(
            refuse(r"C:\Users\Alice", &[candidate(r"C:\Users\Alice")]),
            r"C:\Users\Alice cannot be a sandbox workspace: it is a whole user profile"
        );
        // The repository root is proposed first; the folder itself is named first.
        assert_eq!(
            refuse(
                r"C:\Users\Alice\AppData\x",
                &[
                    candidate(r"C:\Users\Alice"),
                    candidate(r"C:\Users\Alice\AppData\x")
                ]
            ),
            r"C:\Users\Alice\AppData\x cannot be a sandbox workspace: the profile's AppData folder holds credentials or program state; nor can C:\Users\Alice: it is a whole user profile"
        );
    }

    #[test]
    fn recorded_workspaces_reopen_with_the_same_identity_and_rules() {
        let catalog = published();
        let recorded = OpenedWorkspace {
            template: "repo".into(),
            user_sid: SID.into(),
            path: r"C:\OTHER".into(),
        };
        let reopened = catalog.reopen_workspace(&recorded, &rules()).unwrap();
        let Ok(WorkspaceChoice::New(opened)) =
            open(&catalog, r"C:\OTHER", &[candidate(r"C:\Other")])
        else {
            panic!("the folder is opened");
        };
        assert_eq!(reopened.id, opened.id);
        assert_eq!(reopened.snapshot.policy_hash, opened.snapshot.policy_hash);
        for path in [r"C:\Users\Alice", r"C:\Repo\inner"] {
            let recorded = OpenedWorkspace {
                path: path.into(),
                ..recorded.clone()
            };
            assert!(
                catalog.reopen_workspace(&recorded, &rules()).is_err(),
                "{path}"
            );
        }
        let recorded = OpenedWorkspace {
            template: "missing".into(),
            ..recorded
        };
        assert!(catalog.reopen_workspace(&recorded, &rules()).is_err());
    }

    #[test]
    fn forgotten_workspaces_are_returned_once_no_grant_uses_their_folder() {
        let mut catalog = published();
        let mut ids = Vec::new();
        for path in [r"C:\GONE", r"C:\SHARED", r"C:\KEPT"] {
            let Ok(WorkspaceChoice::New(opened)) = open(&catalog, path, &[candidate(path)]) else {
                panic!("{path} is opened");
            };
            ids.push(opened.id.clone());
            catalog.insert_workspace(*opened);
        }
        // Another policy names the same folder, so its group must stay.
        let shared = ResolvedGrant {
            template: None,
            ..catalog.grants[&ids[1]].clone()
        };
        catalog.grants.insert("published-shared".into(), shared);

        fn gone(paths: &'static [&'static str]) -> impl Fn(&str) -> bool {
            move |path| paths.contains(&path)
        }
        assert_eq!(
            catalog.forget_workspaces(gone(&[r"C:\GONE", r"C:\SHARED"])),
            [r"C:\GONE"]
        );
        assert!(!catalog.grants.contains_key(&ids[0]));
        assert!(!catalog.grants.contains_key(&ids[1]));
        assert!(catalog.forget_workspaces(gone(&[r"C:\GONE"])).is_empty());
        // Published policies are never forgotten.
        assert!(catalog.forget_workspaces(gone(&[r"C:\REPO"])).is_empty());
        assert!(catalog.grants.contains_key("repo"));
        assert_eq!(catalog.forget_workspaces(gone(&[r"C:\KEPT"])), [r"C:\KEPT"]);
    }
}
