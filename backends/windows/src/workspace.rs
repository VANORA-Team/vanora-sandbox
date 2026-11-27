//! Workspaces opened at run time.
//!
//! The installer publishes a policy for one folder. A caller may run commands
//! in another folder: the broker then opens that folder as a workspace of its
//! own, with a policy derived from the published one (see
//! [`crate::policy_catalog::AuthorizedPolicyCatalog::open_workspace`]). This
//! module holds the rules such a folder must meet and the record of the
//! folders the broker opened, which uninstall reads to remove their grants.
//!
//! Who may open a folder is decided by the control transport with the caller's
//! own token: the caller must be allowed to change the folder's permissions,
//! so the broker grants nothing the caller could not grant itself. The rules
//! here are the second check, and keep folders out that the caller may change
//! but that must never become writable for sandboxed commands.

use serde::{Deserialize, Serialize};

use crate::error::{ErrorStage, SandboxError};
use crate::policy::is_same_or_child;

pub const WORKSPACE_REGISTRY_VERSION: u32 = 1;

/// How many folders the broker opens before it refuses more. Each one keeps
/// its grants until uninstall, so the bound keeps uninstall and the catalog
/// small. Folders that are gone do not count (see
/// [`WorkspaceRegistry::forget`]).
pub const MAX_OPENED_WORKSPACES: usize = 256;

/// How many records `workspaces.json` may hold. More than the folders that
/// can be open at once: a record outlives its grant while its folder is
/// refused or not under its real path, and uninstall still needs it then.
/// A larger record is refused as corrupt, which loses every record.
pub const MAX_RECORDED_WORKSPACES: usize = 4 * MAX_OPENED_WORKSPACES;

/// Folders inside a profile that hold credentials, another program's state,
/// or programs and scripts the user later runs outside the sandbox, as paths
/// below the profile compared without regard to case. A workspace may not be
/// one of them, lie inside one, or contain one: its grant would let sandboxed
/// commands plant code the user runs. A component ending in `*` matches every
/// folder name it starts, for the OneDrive folder Windows may move Documents
/// into (`OneDrive`, `OneDrive - Contoso`).
const PROFILE_PROTECTED: &[&str] = &[
    "AppData",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".config",
    ".pki",
    ".vanora",
    // Cargo keeps registry tokens in credentials.toml and its bin folder is
    // on PATH; rustup's toolchains are what cargo and rustc run.
    ".cargo",
    ".rustup",
    // PowerShell runs the profile scripts here at every start.
    r"Documents\PowerShell",
    r"Documents\WindowsPowerShell",
    r"OneDrive*\Documents\PowerShell",
    r"OneDrive*\Documents\WindowsPowerShell",
    // Folders that installers put on PATH, so a program planted there runs
    // in place of the one the user meant.
    r".local\bin",
    "scoop",
    r".dotnet\tools",
    r"go\bin",
    // Build tools' credentials and what every build loads: Maven's
    // settings.xml and repository, Gradle's init scripts, NuGet's packages
    // with their MSBuild targets.
    ".m2",
    ".gradle",
    ".nuget",
    // Editor extensions run as the user whenever the editor starts.
    ".vscode",
];

/// Folders inside a protected profile folder that hold only checkouts a
/// program made for sandboxed work, so the folders below them may be
/// workspaces: Vanora's isolated subagent worktrees. A workspace there is
/// granted its own folder only; the credentials and state beside it stay out
/// of reach, as for any other workspace.
const PROFILE_WORKTREES: &[(&str, &str)] = &[(".vanora", "subagent-worktrees")];

/// A folder a caller asked to open, and whether the control transport found
/// that the caller may change its permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceCandidate {
    pub path: String,
    /// Why the caller may not grant access to the folder, or `None` when it
    /// may: its permissions allow the caller to change them, and the path is
    /// the folder's real path, not reached through a junction or link.
    pub refusal: Option<String>,
}

/// Where a workspace may not be, apart from the broker's own folders, which
/// [`crate::policy_catalog::ControlPlaneProtection`] covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRules {
    /// The folder holding the user profiles, such as `C:\USERS`. Normalized.
    pub profiles: String,
    /// The Windows folder, the Program Files folders and ProgramData.
    /// Normalized.
    pub system: Vec<String>,
}

impl WorkspaceRules {
    /// Why `path`, a normalized policy path, cannot be a workspace, or `None`
    /// when it can.
    pub fn refusal(&self, path: &str) -> Option<String> {
        if path.len() <= 3 || path.as_bytes().get(1) != Some(&b':') {
            return Some("a workspace must be a folder on a local drive, below its root".into());
        }
        if let Some(system) = self
            .system
            .iter()
            .find(|system| is_same_or_child(path, system) || is_same_or_child(system, path))
        {
            return Some(format!("it overlaps the system folder {system}"));
        }
        if is_same_or_child(&self.profiles, path) {
            return Some(format!(
                "it contains the user profiles folder {}",
                self.profiles
            ));
        }
        let parts = path
            .strip_prefix(self.profiles.as_str())
            .and_then(|rest| rest.strip_prefix('\\'))
            .map(|rest| rest.split('\\').collect::<Vec<_>>());
        match parts.as_deref() {
            Some([_]) => Some("it is a whole user profile".into()),
            // Strictly below a worktrees folder: the folder itself holds
            // every checkout and is no workspace.
            Some([_, folder, worktrees, _, ..])
                if PROFILE_WORKTREES.iter().any(|(parent, child)| {
                    parent.eq_ignore_ascii_case(folder) && child.eq_ignore_ascii_case(worktrees)
                }) =>
            {
                None
            }
            Some([_, below @ ..]) => protected_refusal(below),
            _ => None,
        }
    }
}

/// Why a workspace at `below`, its components below the profile, touches a
/// [`PROFILE_PROTECTED`] folder, or `None` when it touches none.
fn protected_refusal(below: &[&str]) -> Option<String> {
    PROFILE_PROTECTED.iter().find_map(|protected| {
        let patterns = protected.split('\\').collect::<Vec<_>>();
        let shared = below
            .iter()
            .zip(&patterns)
            .take_while(|(part, pattern)| component_matches(pattern, part))
            .count();
        // Named as written above, with the folder found for a `*` component.
        let name = || {
            patterns
                .iter()
                .enumerate()
                .map(|(index, pattern)| match below.get(index) {
                    Some(part) if pattern.ends_with('*') => *part,
                    _ => *pattern,
                })
                .collect::<Vec<_>>()
                .join("\\")
        };
        if shared == patterns.len() {
            Some(format!(
                "the profile's {} folder holds credentials or program state",
                name()
            ))
        } else if shared == below.len() {
            Some(format!(
                "it contains the profile's {} folder, which holds credentials or program state",
                name()
            ))
        } else {
            None
        }
    })
}

/// Whether the folder name `part` matches `pattern`, a [`PROFILE_PROTECTED`]
/// component.
fn component_matches(pattern: &str, part: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => part
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix)),
        None => pattern.eq_ignore_ascii_case(part),
    }
}

/// A folder the broker opened as a workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenedWorkspace {
    /// The published policy the workspace's policy is derived from.
    pub template: String,
    /// The caller that opened it, the only one allowed to use it.
    pub user_sid: String,
    /// The folder, normalized.
    pub path: String,
}

/// `state\workspaces.json`: every folder the broker opened, so that their
/// grants survive a restart of the service and uninstall can remove them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRegistry {
    pub schema_version: u32,
    pub workspaces: Vec<OpenedWorkspace>,
}

impl Default for WorkspaceRegistry {
    fn default() -> Self {
        Self {
            schema_version: WORKSPACE_REGISTRY_VERSION,
            workspaces: Vec::new(),
        }
    }
}

impl WorkspaceRegistry {
    pub fn parse(bytes: &[u8]) -> Result<Self, SandboxError> {
        let registry: Self = serde_json::from_slice(bytes)
            .map_err(|error| registry_error(format!("invalid workspace registry: {error}")))?;
        if registry.schema_version != WORKSPACE_REGISTRY_VERSION {
            return Err(registry_error("unsupported workspace registry version"));
        }
        if registry.workspaces.len() > MAX_RECORDED_WORKSPACES {
            return Err(registry_error("workspace registry is oversized"));
        }
        Ok(registry)
    }

    /// Drops the records of folders that `gone` says no longer exist, such as
    /// deleted checkouts and temporary folders. Their grants went with the
    /// folder, so uninstall has nothing left to remove there. Returns whether
    /// a record was dropped.
    pub fn forget(&mut self, gone: impl Fn(&str) -> bool) -> bool {
        let before = self.workspaces.len();
        self.workspaces.retain(|opened| !gone(&opened.path));
        self.workspaces.len() != before
    }

    pub fn to_json(&self) -> Result<Vec<u8>, SandboxError> {
        serde_json::to_vec_pretty(self)
            .map_err(|error| registry_error(format!("cannot encode workspace registry: {error}")))
    }

    /// Adds `workspace` unless it is recorded already. Returns whether the
    /// registry changed.
    pub fn record(&mut self, workspace: OpenedWorkspace) -> bool {
        if self.workspaces.contains(&workspace) {
            return false;
        }
        self.workspaces.push(workspace);
        true
    }
}

fn registry_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::PolicyAuthorize, "WorkspaceRegistry", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> WorkspaceRules {
        WorkspaceRules {
            profiles: r"C:\USERS".into(),
            system: vec![
                r"C:\WINDOWS".into(),
                r"C:\PROGRAM FILES".into(),
                r"C:\PROGRAM FILES (X86)".into(),
                r"C:\PROGRAMDATA".into(),
            ],
        }
    }

    #[test]
    fn project_folders_are_accepted() {
        for path in [
            r"C:\DATA\CODES\REPO",
            r"C:\USERS\ALICE\SOURCE\REPO",
            r"C:\USERS\ALICE\PROJECT",
            r"D:\WORK",
            // Not the protected folder itself, only a name that starts like it.
            r"C:\USERS\ALICE\.SSH-NOTES",
            // An isolated subagent's checkout below Vanora's worktrees folder.
            r"C:\USERS\ALICE\.VANORA\SUBAGENT-WORKTREES\REPO-1A2B\RUN-3\WORKTREE",
            r"C:\USERS\ALICE\.VANORA\SUBAGENT-WORKTREES\REPO-1A2B",
            // Beside a protected folder, not in or around it.
            r"C:\USERS\ALICE\DOCUMENTS\GITHUB\REPO",
            r"C:\USERS\ALICE\ONEDRIVE\PROJECTS\REPO",
            r"C:\USERS\ALICE\GO\SRC\GITHUB.COM\ALICE\TOOL",
            r"C:\USERS\ALICE\.CARGO-PROJECTS\REPO",
        ] {
            assert_eq!(rules().refusal(path), None, "{path}");
        }
    }

    #[test]
    fn credential_and_autorun_folders_are_refused_in_and_around_them() {
        for path in [
            r"C:\USERS\ALICE\.CARGO",
            r"C:\USERS\ALICE\.CARGO\REGISTRY\SRC\INDEX\CRATE-1.0.0",
            r"C:\USERS\ALICE\.RUSTUP\TOOLCHAINS\STABLE",
            r"C:\USERS\ALICE\DOCUMENTS\POWERSHELL",
            r"C:\USERS\ALICE\DOCUMENTS\WINDOWSPOWERSHELL\MODULES\TOOL",
            r"C:\USERS\ALICE\ONEDRIVE - CONTOSO\DOCUMENTS\POWERSHELL",
            r"C:\USERS\ALICE\.LOCAL\BIN",
            r"C:\USERS\ALICE\SCOOP\APPS\NODEJS",
            r"C:\USERS\ALICE\.DOTNET\TOOLS",
            r"C:\USERS\ALICE\GO\BIN",
            r"C:\USERS\ALICE\.M2\REPOSITORY",
            r"C:\USERS\ALICE\.GRADLE\INIT.D",
            r"C:\USERS\ALICE\.NUGET\PACKAGES",
            r"C:\USERS\ALICE\.VSCODE\EXTENSIONS",
            r"C:\USERS\ALICE\.DOCKER",
            r"C:\USERS\ALICE\.KUBE",
            r"C:\USERS\ALICE\.GNUPG",
            r"C:\USERS\ALICE\.AZURE",
            r"C:\USERS\ALICE\.CONFIG\GCLOUD",
            // Folders whose grant would reach a protected folder below them.
            r"C:\USERS\ALICE\DOCUMENTS",
            r"C:\USERS\ALICE\ONEDRIVE",
            r"C:\USERS\ALICE\ONEDRIVE\DOCUMENTS",
            r"C:\USERS\ALICE\.LOCAL",
            r"C:\USERS\ALICE\GO",
        ] {
            assert!(rules().refusal(path).is_some(), "{path}");
        }
        assert_eq!(
            rules().refusal(r"C:\USERS\ALICE\.CARGO\BIN").as_deref(),
            Some("the profile's .cargo folder holds credentials or program state")
        );
        assert_eq!(
            rules()
                .refusal(r"C:\USERS\ALICE\ONEDRIVE - CONTOSO\DOCUMENTS\POWERSHELL\PROFILE")
                .as_deref(),
            Some(
                r"the profile's ONEDRIVE - CONTOSO\Documents\PowerShell folder holds credentials or program state"
            )
        );
        assert_eq!(
            rules().refusal(r"C:\USERS\ALICE\DOCUMENTS").as_deref(),
            Some(
                r"it contains the profile's Documents\PowerShell folder, which holds credentials or program state"
            )
        );
    }

    #[test]
    fn only_folders_below_the_worktrees_folder_are_let_out_of_the_protected_one() {
        for path in [
            r"C:\USERS\ALICE\.VANORA",
            r"C:\USERS\ALICE\.VANORA\SUBAGENT-WORKTREES",
            r"C:\USERS\ALICE\.VANORA\AGENT",
            r"C:\USERS\ALICE\.VANORA\SESSIONS\SUBAGENT-WORKTREES\X",
            r"C:\USERS\ALICE\.SSH\SUBAGENT-WORKTREES\X",
            r"C:\USERS\ALICE\APPDATA\SUBAGENT-WORKTREES\X",
        ] {
            assert!(rules().refusal(path).is_some(), "{path}");
        }
    }

    #[test]
    fn roots_profiles_and_system_folders_are_refused() {
        for path in [
            r"C:\",
            r"\\SERVER\SHARE\REPO",
            r"C:\USERS",
            r"C:\USERS\ALICE",
            r"C:\USERS\ALICE\APPDATA",
            r"C:\USERS\ALICE\APPDATA\ROAMING\TOOL",
            r"C:\USERS\ALICE\.SSH",
            r"C:\USERS\ALICE\.VANORA\AGENT",
            r"C:\USERS\ALICE\.CONFIG\GH",
            r"C:\WINDOWS",
            r"C:\WINDOWS\TEMP\REPO",
            r"C:\PROGRAM FILES\TOOL",
            r"C:\PROGRAMDATA\VANORA\SANDBOX",
        ] {
            assert!(rules().refusal(path).is_some(), "{path}");
        }
    }

    #[test]
    fn registry_round_trips_and_records_once() {
        let mut registry = WorkspaceRegistry::default();
        let opened = OpenedWorkspace {
            template: "workspace".into(),
            user_sid: "S-1-5-21-1-2-3-1001".into(),
            path: r"C:\DATA\REPO".into(),
        };
        assert!(registry.record(opened.clone()));
        assert!(!registry.record(opened));
        let parsed = WorkspaceRegistry::parse(&registry.to_json().unwrap()).unwrap();
        assert_eq!(parsed, registry);

        assert!(WorkspaceRegistry::parse(br#"{"schema_version":2,"workspaces":[]}"#).is_err());
        assert!(
            WorkspaceRegistry::parse(br#"{"schema_version":1,"workspaces":[],"extra":1}"#).is_err()
        );
    }

    #[test]
    fn records_of_gone_folders_are_forgotten_and_more_than_the_open_bound_parse() {
        let opened = |path: &str| OpenedWorkspace {
            template: "workspace".into(),
            user_sid: "S-1-5-21-1-2-3-1001".into(),
            path: path.into(),
        };
        let mut registry = WorkspaceRegistry::default();
        for path in [r"C:\KEPT", r"C:\GONE\A", r"C:\GONE\B"] {
            registry.record(opened(path));
        }
        assert!(registry.forget(|path| path.starts_with(r"C:\GONE")));
        assert_eq!(registry.workspaces, [opened(r"C:\KEPT")]);
        assert!(!registry.forget(|_| false));

        // A record that outgrew the bound of open folders is still read, so
        // uninstall finds every folder it names.
        let mut large = WorkspaceRegistry::default();
        for index in 0..=MAX_OPENED_WORKSPACES {
            large.record(opened(&format!(r"C:\W\{index}")));
        }
        let parsed = WorkspaceRegistry::parse(&large.to_json().unwrap()).unwrap();
        assert_eq!(parsed.workspaces.len(), MAX_OPENED_WORKSPACES + 1);
    }
}
