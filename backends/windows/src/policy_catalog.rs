//! Admin-authored grants are immutable authority. A client references a grant
//! and may lower scalar budgets; it never supplies paths, SIDs or ACL policy.
use crate::error::{ErrorStage, SandboxError};
use crate::policy::{
    NetworkMode, Policy, PolicySnapshot, is_same_or_child, normalize_windows_path,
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
    pub launcher_kind: agent_sandbox_frontend::LauncherKind,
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
    pub kind: agent_sandbox_frontend::LauncherKind,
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
        profile: &agent_sandbox_frontend::RuntimeProfile,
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
}
#[derive(Debug, Clone)]
pub struct AuthorizedPolicyCatalog {
    grants: BTreeMap<String, ResolvedGrant>,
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
            protection.verify(&snapshot)?;
            if grants
                .insert(
                    grant.id,
                    ResolvedGrant {
                        snapshot,
                        allowed_user_sids: callers,
                    },
                )
                .is_some()
            {
                return Err(denied("duplicate catalog policy ID"));
            }
        }
        Ok(AuthorizedPolicyCatalog { grants })
    }
}
impl AuthorizedPolicyCatalog {
    pub fn list(&self, user_sid: &str) -> Vec<PolicyDescriptor> {
        self.grants
            .iter()
            .filter(|(_, grant)| grant.allowed_user_sids.contains(user_sid))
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
            .filter(|grant| grant.allowed_user_sids.contains(user_sid))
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
        self.grants.values().map(|grant| &grant.snapshot)
    }
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}
fn denied(message: &str) -> SandboxError {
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
}
