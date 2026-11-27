//! Linux sandbox policy: the user's configuration file and its resolution
//! into an immutable, hashed policy for one workspace.
//!
//! There is no administrator catalog on Linux. The bridge runs as the user,
//! so the authority is the user's own configuration file, which a sandboxed
//! command can neither read nor write: it lives under the user's home folder,
//! which every session hides. A caller can only narrow the resolved policy
//! (see [`ResolvedPolicy::narrow`]), never widen it.

use agent_sandbox_core::{NetworkMode, NetworkPolicy, Policy, ProcessLimits, SessionConstraints};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// Directories hidden behind an empty, read-only tmpfs in every session. The
/// workspace, write roots and read roots inside them are bound back. The
/// user's home folder and `XDG_RUNTIME_DIR` are added when they lie
/// elsewhere.
pub const DEFAULT_HIDDEN_ROOTS: &[&str] = &["/home", "/root", "/run", "/mnt", "/media"];

/// Environment names a workload may receive. Mirrors the Windows
/// provisioner's list, with the Windows-only names replaced by their POSIX
/// counterparts.
pub const DEFAULT_ENVIRONMENT_ALLOW: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "TEMP",
    "TMP",
    "NPM_CONFIG_CACHE",
    "NPM_CONFIG_USERCONFIG",
    "NPM_CONFIG_GLOBALCONFIG",
    "NPM_CONFIG_PREFIX",
    "NPM_CONFIG_UPDATE_NOTIFIER",
    "NPM_CONFIG_FUND",
    "NPM_CONFIG_AUDIT",
    "NPM_CONFIG_OFFLINE",
    "NPM_CONFIG_LOGLEVEL",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "CARGO_TARGET_DIR",
    "CARGO_NET_OFFLINE",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_TERMINAL_PROMPT",
    "GIT_PAGER",
    "PAGER",
    "CI",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_KEY_0",
    "GIT_CONFIG_VALUE_0",
    "GIT_CONFIG_KEY_1",
    "GIT_CONFIG_VALUE_1",
    "PIP_CACHE_DIR",
    "PYTHONUSERBASE",
    "PYTHONNOUSERSITE",
    "PYTHONUNBUFFERED",
];

/// Folders under the home folder that hold credentials. A read root may lie
/// inside one of them only if the user names it exactly (for example
/// `~/.local/share/pnpm`), never contain one.
pub const SENSITIVE_HOME_PATHS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".config",
    ".local/share/keyrings",
    ".mozilla",
    ".vanora",
];

/// Programs a command may name first, looked up in [`TOOL_SEARCH_DIRS`]
/// unless the configuration maps them to an absolute path.
pub const DEFAULT_TOOLS: &[&str] = &["bash", "sh", "dash", "zsh", "git", "node", "python3"];
pub const TOOL_SEARCH_DIRS: &[&str] = &["/usr/local/bin", "/usr/bin", "/bin"];

pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The name of the only profile. The bridge sends it as `profile`.
pub const PROFILE: &str = "workspace";

fn default_deny_write() -> Vec<String> {
    vec![".env".into()]
}
fn default_hidden_roots() -> Vec<String> {
    DEFAULT_HIDDEN_ROOTS
        .iter()
        .map(|value| (*value).into())
        .collect()
}
/// RLIMIT_NPROC counts threads, not processes, so the default is higher than
/// the Windows Job object's process limit of 128.
fn default_max_processes() -> u32 {
    4096
}
fn default_max_output_bytes() -> u64 {
    64 * 1024 * 1024
}
fn default_timeout_ms() -> u64 {
    30 * 60 * 1000
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigNetwork {
    /// A private network namespace with only a loopback interface.
    #[default]
    Offline,
    /// The host network. Only then does a request with `network_access`
    /// get the network.
    Unrestricted,
}

/// `~/.config/vanora/sandbox/linux-policy.json`. Every field is optional.
/// Relative paths are resolved against the workspace; `~/` against the
/// user's home folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinuxPolicyConfig {
    /// Fixes the workspace. When absent, the bridge request decides it.
    #[serde(default)]
    pub workspace: Option<String>,
    /// Extra read-only folders inside hidden folders, such as tool roots
    /// under the home folder (`~/.cargo/bin`, `~/.nvm`).
    #[serde(default)]
    pub read_roots: Vec<String>,
    /// Extra writable folders besides the workspace.
    #[serde(default)]
    pub write_roots: Vec<String>,
    #[serde(default = "default_hidden_roots")]
    pub hidden_roots: Vec<String>,
    #[serde(default)]
    pub deny_read: Vec<String>,
    #[serde(default = "default_deny_write")]
    pub deny_write: Vec<String>,
    #[serde(default)]
    pub network: ConfigNetwork,
    #[serde(default = "default_max_processes")]
    pub max_processes: u32,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Replaces [`DEFAULT_ENVIRONMENT_ALLOW`] when present.
    #[serde(default)]
    pub environment_allow: Option<Vec<String>>,
    /// Command name to absolute executable. Adds to, or overrides, the
    /// default tools.
    #[serde(default)]
    pub tools: BTreeMap<String, String>,
}

impl Default for LinuxPolicyConfig {
    fn default() -> Self {
        serde_json::from_str("{}").expect("empty policy config is valid")
    }
}

impl LinuxPolicyConfig {
    pub fn from_json(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|error| format!("invalid sandbox policy file: {error}"))
    }

    /// Reads `path`; a missing file means the defaults.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_json(&text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(format!(
                "cannot read sandbox policy file {}: {error}",
                path.display()
            )),
        }
    }
}

/// Facts about the host the policy is resolved against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostContext {
    pub home: PathBuf,
    pub runtime_dir: Option<PathBuf>,
    /// Sandbox state: session folders, journals, quarantine. It must stay
    /// outside everything a session can write.
    pub state_dir: PathBuf,
    /// Files whose contents grant authority (the policy file itself).
    pub protected_files: Vec<PathBuf>,
}

impl HostContext {
    pub fn from_environment(
        state_dir: PathBuf,
        protected_files: Vec<PathBuf>,
    ) -> Result<Self, String> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|home| home.is_absolute())
            .ok_or("HOME must be an absolute path")?;
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute());
        Ok(Self {
            home: normalize(&home)?,
            runtime_dir: runtime_dir.map(|dir| normalize(&dir)).transpose()?,
            state_dir: normalize(&state_dir)?,
            protected_files: protected_files
                .iter()
                .map(|path| normalize(path))
                .collect::<Result<_, _>>()?,
        })
    }
}

/// An immutable policy for one workspace. Paths are absolute and lexically
/// normalized; symbolic links are resolved later, when a session's mounts are
/// planned, because their targets can change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPolicy {
    pub policy: Policy,
    pub hidden_roots: Vec<PathBuf>,
    pub tools: BTreeMap<String, PathBuf>,
    /// The network a request with `network_access` may have.
    pub network_ceiling: NetworkMode,
    pub hash: String,
}

impl ResolvedPolicy {
    pub fn resolve(
        config: &LinuxPolicyConfig,
        workspace: &Path,
        host: &HostContext,
    ) -> Result<Self, String> {
        let workspace = match &config.workspace {
            Some(fixed) => expand(fixed, None, &host.home)?,
            None => normalize(workspace)?,
        };
        let resolve_list = |values: &[String]| -> Result<Vec<PathBuf>, String> {
            let mut paths = values
                .iter()
                .map(|value| expand(value, Some(&workspace), &host.home))
                .collect::<Result<Vec<_>, _>>()?;
            paths.sort();
            paths.dedup();
            Ok(paths)
        };
        let mut write_roots = resolve_list(&config.write_roots)?;
        write_roots.push(workspace.clone());
        write_roots.sort();
        write_roots.dedup();
        let mut read_roots = resolve_list(&config.read_roots)?;
        read_roots.push(workspace.clone());
        read_roots.sort();
        read_roots.dedup();
        let deny_read = resolve_list(&config.deny_read)?;
        let deny_write = resolve_list(&config.deny_write)?;
        let mut hidden_roots = resolve_list(&config.hidden_roots)?;
        hidden_roots.push(host.home.clone());
        hidden_roots.extend(host.runtime_dir.clone());
        hidden_roots.sort();
        hidden_roots.dedup();

        if workspace == Path::new("/") {
            return Err("the workspace must not be the root folder".into());
        }
        for root in &write_roots {
            if root == Path::new("/") {
                return Err("a write root must not be the root folder".into());
            }
            // Writing the home folder itself would let a command plant
            // `~/.bashrc` for the user's next shell.
            if is_same_or_child(&host.home, root) {
                return Err(format!(
                    "write root {} contains the home folder {}",
                    root.display(),
                    host.home.display()
                ));
            }
            if is_same_or_child(&host.state_dir, root) {
                return Err(format!(
                    "write root {} contains the sandbox state folder",
                    root.display()
                ));
            }
            if let Some(file) = host
                .protected_files
                .iter()
                .find(|file| is_same_or_child(file, root))
            {
                return Err(format!(
                    "write root {} contains the sandbox policy file {}",
                    root.display(),
                    file.display()
                ));
            }
        }
        // A read root brings a hidden folder back into view, so one that
        // contains the home folder, the agent's own configuration (which sits
        // next to its credentials) or a credential store re-exposes them.
        for root in &read_roots {
            if root == Path::new("/") || is_same_or_child(&host.home, root) {
                return Err(format!(
                    "read root {} contains the home folder; list tool folders such as ~/.cargo/bin instead",
                    root.display()
                ));
            }
            if is_same_or_child(&host.state_dir, root) {
                return Err(format!(
                    "read root {} contains the sandbox state folder",
                    root.display()
                ));
            }
            if let Some(file) = host
                .protected_files
                .iter()
                .find(|file| is_same_or_child(file, root))
            {
                return Err(format!(
                    "read root {} contains the sandbox configuration {}",
                    root.display(),
                    file.display()
                ));
            }
            if let Some(secret) = SENSITIVE_HOME_PATHS
                .iter()
                .map(|path| host.home.join(path))
                .find(|secret| is_same_or_child(secret, root))
            {
                return Err(format!(
                    "read root {} contains {}, which holds credentials; list a narrower tool folder",
                    root.display(),
                    secret.display()
                ));
            }
        }
        for root in &hidden_roots {
            if root == Path::new("/") {
                return Err("the root folder cannot be hidden".into());
            }
        }
        for deny in &deny_write {
            if !is_glob(deny) && write_roots.iter().any(|root| is_same_or_child(root, deny)) {
                return Err(format!(
                    "denyWrite removes the workspace or a write root: {}",
                    deny.display()
                ));
            }
        }
        for deny in &deny_read {
            if !is_glob(deny)
                && read_roots
                    .iter()
                    .chain(write_roots.iter())
                    .any(|root| is_same_or_child(root, deny))
            {
                return Err(format!(
                    "denyRead removes the workspace or a read root: {}",
                    deny.display()
                ));
            }
            if is_glob(deny) {
                return Err(format!(
                    "denyRead takes exact paths, not patterns: {}",
                    deny.display()
                ));
            }
        }
        if config.max_processes == 0 || config.max_output_bytes == 0 || config.timeout_ms == 0 {
            return Err("maxProcesses, maxOutputBytes and timeoutMs must be non-zero".into());
        }

        let mut environment_allow = config.environment_allow.clone().unwrap_or_else(|| {
            DEFAULT_ENVIRONMENT_ALLOW
                .iter()
                .map(|value| (*value).into())
                .collect()
        });
        for name in &mut environment_allow {
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err(format!("environment name is invalid: {name}"));
            }
            *name = name.to_ascii_uppercase();
        }
        environment_allow.sort();
        environment_allow.dedup();

        let mut tools = BTreeMap::new();
        for name in DEFAULT_TOOLS {
            if let Some(path) = find_tool(name) {
                tools.insert((*name).to_owned(), path);
            }
        }
        for (name, path) in &config.tools {
            if !valid_command_name(name) {
                return Err(format!("tool name is invalid: {name}"));
            }
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(format!("tool {name} must name an absolute path"));
            }
            tools.insert(name.clone(), normalize(&path)?);
        }

        let network_ceiling = match config.network {
            ConfigNetwork::Offline => NetworkMode::Offline,
            ConfigNetwork::Unrestricted => NetworkMode::Unrestricted,
        };
        let text = |paths: &[PathBuf]| {
            paths
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        let policy = Policy {
            workspace: workspace.to_string_lossy().into_owned(),
            read_roots: text(&read_roots),
            write_roots: text(&write_roots),
            deny_read: text(&deny_read),
            deny_write: text(&deny_write),
            network: NetworkPolicy {
                mode: network_ceiling,
                proxy_ports: Vec::new(),
                allow_local_binding: true,
            },
            process: ProcessLimits {
                max_processes: config.max_processes,
                max_output_bytes: config.max_output_bytes,
                timeout_ms: config.timeout_ms,
                tty: false,
            },
            environment_allow,
        };
        Self::seal(policy, hidden_roots, tools, network_ceiling)
    }

    /// Builds a policy from a frontend [`Policy`] supplied inline through the
    /// [`agent_sandbox_core::SandboxBackend`] API. The same validation
    /// applies as for the configuration file.
    pub fn from_inline(policy: &Policy, host: &HostContext) -> Result<Self, String> {
        let config = LinuxPolicyConfig {
            workspace: Some(policy.workspace.clone()),
            read_roots: policy.read_roots.clone(),
            write_roots: policy.write_roots.clone(),
            hidden_roots: default_hidden_roots(),
            deny_read: policy.deny_read.clone(),
            deny_write: policy.deny_write.clone(),
            network: match policy.network.mode {
                NetworkMode::Unrestricted => ConfigNetwork::Unrestricted,
                // A proxy is not implemented; fail closed to offline.
                NetworkMode::Offline | NetworkMode::ProxyOnly => ConfigNetwork::Offline,
            },
            max_processes: policy.process.max_processes,
            max_output_bytes: policy.process.max_output_bytes,
            timeout_ms: policy.process.timeout_ms,
            environment_allow: Some(policy.environment_allow.clone()),
            tools: BTreeMap::new(),
        };
        Self::resolve(&config, Path::new(&policy.workspace), host)
    }

    fn seal(
        policy: Policy,
        hidden_roots: Vec<PathBuf>,
        tools: BTreeMap<String, PathBuf>,
        network_ceiling: NetworkMode,
    ) -> Result<Self, String> {
        #[derive(Serialize)]
        struct Projection<'a> {
            schema: u32,
            policy: &'a Policy,
            hidden_roots: &'a [PathBuf],
            tools: &'a BTreeMap<String, PathBuf>,
            network_ceiling: NetworkMode,
        }
        let bytes = serde_json::to_vec(&Projection {
            schema: 1,
            policy: &policy,
            hidden_roots: &hidden_roots,
            tools: &tools,
            network_ceiling,
        })
        .map_err(|error| format!("cannot serialize policy: {error}"))?;
        let hash = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self {
            policy,
            hidden_roots,
            tools,
            network_ceiling,
            hash,
        })
    }

    pub fn workspace(&self) -> PathBuf {
        PathBuf::from(&self.policy.workspace)
    }

    pub fn paths(values: &[String]) -> Vec<PathBuf> {
        values.iter().map(PathBuf::from).collect()
    }

    /// Applies caller constraints. Each one may only make the policy
    /// stricter; anything that would widen it is refused.
    pub fn narrow(&self, constraints: &SessionConstraints) -> Result<Self, String> {
        let mut policy = self.policy.clone();
        let subset = |requested: &Option<Vec<String>>,
                      granted: &[String],
                      label: &str|
         -> Result<Option<Vec<String>>, String> {
            let Some(requested) = requested else {
                return Ok(None);
            };
            let mut narrowed = Vec::new();
            for root in requested {
                let root = normalize(Path::new(root))?;
                if !granted
                    .iter()
                    .any(|grant| is_same_or_child(&root, Path::new(grant)))
                {
                    return Err(format!(
                        "{label} root is outside the policy: {}",
                        root.display()
                    ));
                }
                narrowed.push(root.to_string_lossy().into_owned());
            }
            narrowed.sort();
            narrowed.dedup();
            Ok(Some(narrowed))
        };
        if let Some(roots) = subset(&constraints.read_roots, &policy.read_roots, "read")? {
            policy.read_roots = roots;
        }
        if let Some(mut roots) = subset(&constraints.write_roots, &policy.write_roots, "write")? {
            // The workspace stays writable; a session without it is useless
            // and the frontend contract keeps it covered.
            if !roots.contains(&policy.workspace) {
                roots.push(policy.workspace.clone());
                roots.sort();
            }
            policy.write_roots = roots;
        }
        let lower = |current: &mut u64, requested: Option<u64>| {
            if let Some(value) = requested.filter(|value| *value > 0) {
                *current = (*current).min(value);
            }
        };
        if let Some(value) = constraints.max_processes.filter(|value| *value > 0) {
            policy.process.max_processes = policy.process.max_processes.min(value);
        }
        lower(
            &mut policy.process.max_output_bytes,
            constraints.max_output_bytes,
        );
        lower(&mut policy.process.timeout_ms, constraints.timeout_ms);
        let mut ceiling = self.network_ceiling;
        if constraints.offline {
            ceiling = NetworkMode::Offline;
            policy.network.mode = NetworkMode::Offline;
        }
        if constraints.disable_local_binding {
            policy.network.allow_local_binding = false;
        }
        if let Some(allow) = &constraints.environment_allow {
            policy
                .environment_allow
                .retain(|name| allow.iter().any(|value| value.eq_ignore_ascii_case(name)));
        }
        Self::seal(
            policy,
            self.hidden_roots.clone(),
            self.tools.clone(),
            ceiling,
        )
    }

    /// The same policy with no write roots: the workspace and the policy's
    /// other write roots stay visible but read-only. The session's private
    /// `/tmp` is all a command can write.
    pub fn read_only(&self) -> Result<Self, String> {
        let mut policy = self.policy.clone();
        policy.write_roots.clear();
        Self::seal(
            policy,
            self.hidden_roots.clone(),
            self.tools.clone(),
            self.network_ceiling,
        )
    }

    /// The network a session gets for a requested mode: the request, capped
    /// by the policy. `ProxyOnly` is not implemented and becomes offline.
    pub fn effective_network(&self, requested: Option<NetworkMode>) -> NetworkMode {
        match (self.network_ceiling, requested) {
            (NetworkMode::Unrestricted, Some(NetworkMode::Unrestricted)) => {
                NetworkMode::Unrestricted
            }
            (NetworkMode::Unrestricted, None) => NetworkMode::Unrestricted,
            _ => NetworkMode::Offline,
        }
    }

    pub fn resolve_tool(&self, name: &str) -> Result<PathBuf, String> {
        if !valid_command_name(name) {
            return Err(format!("command must be a registered tool name: {name}"));
        }
        self.tools
            .get(name)
            .cloned()
            .ok_or_else(|| format!("tool is not registered: {name}"))
    }
}

fn find_tool(name: &str) -> Option<PathBuf> {
    TOOL_SEARCH_DIRS.iter().find_map(|dir| {
        let candidate = Path::new(dir).join(name);
        let canonical = std::fs::canonicalize(&candidate).ok()?;
        canonical.is_file().then_some(candidate)
    })
}

pub fn valid_command_name(value: &str) -> bool {
    !value.is_empty()
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+'))
}

/// Expands `~/` and resolves a relative path against `base`.
fn expand(value: &str, base: Option<&Path>, home: &Path) -> Result<PathBuf, String> {
    if value.contains(['\0', '\r', '\n']) {
        return Err("policy path contains a control character".into());
    }
    let path = if value == "~" {
        home.to_path_buf()
    } else if let Some(rest) = value.strip_prefix("~/") {
        home.join(rest)
    } else {
        let path = PathBuf::from(value);
        match (path.is_absolute(), base) {
            (true, _) => path,
            (false, Some(base)) => base.join(path),
            (false, None) => return Err(format!("policy path must be absolute: {value}")),
        }
    };
    normalize(&path)
}

/// Lexical normalization: absolute, no `.` or `..`, no control characters.
pub fn normalize(path: &Path) -> Result<PathBuf, String> {
    let text = path.to_string_lossy();
    if text.contains(['\0', '\r', '\n']) {
        return Err("path contains a control character".into());
    }
    if !path.is_absolute() {
        return Err(format!("path must be absolute: {}", path.display()));
    }
    let mut result = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                result.pop();
            }
            Component::Normal(part) => result.push(part),
        }
    }
    Ok(result)
}

pub fn is_same_or_child(path: &Path, root: &Path) -> bool {
    path.starts_with(root)
}

pub fn is_glob(path: &Path) -> bool {
    path.to_string_lossy().contains(['*', '?'])
}

/// `*` matches any run of characters, `/` included; `?` matches one.
/// Matching is case-sensitive, like Linux file names.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    let (pattern, value) = (pattern.as_bytes(), value.as_bytes());
    let (mut p, mut v) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while v < value.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == value[v]) {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some((p, v));
            p += 1;
        } else if let Some((star_p, star_v)) = star {
            p = star_p + 1;
            v = star_v + 1;
            star = Some((star_p, star_v + 1));
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

// The fixtures are Unix paths, which are not absolute on Windows, where the
// workspace's tests also run.
#[cfg(all(test, unix))]
// Tests change one field of a default policy at a time.
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;

    fn host() -> HostContext {
        HostContext {
            home: "/home/u".into(),
            runtime_dir: Some("/run/user/1000".into()),
            state_dir: "/home/u/.local/state/vanora/sandbox".into(),
            protected_files: vec!["/home/u/.config/vanora/sandbox/linux-policy.json".into()],
        }
    }

    #[test]
    fn defaults_cover_workspace_home_and_env() {
        let policy = ResolvedPolicy::resolve(
            &LinuxPolicyConfig::default(),
            Path::new("/home/u/proj"),
            &host(),
        )
        .unwrap();
        assert_eq!(policy.policy.workspace, "/home/u/proj");
        assert_eq!(policy.policy.write_roots, vec!["/home/u/proj"]);
        assert_eq!(policy.policy.deny_write, vec!["/home/u/proj/.env"]);
        assert!(policy.hidden_roots.contains(&PathBuf::from("/home/u")));
        assert!(
            policy
                .hidden_roots
                .contains(&PathBuf::from("/run/user/1000"))
        );
        assert_eq!(policy.network_ceiling, NetworkMode::Offline);
        assert_eq!(policy.hash.len(), 64);
        assert!(
            policy
                .policy
                .environment_allow
                .contains(&"PATH".to_string())
        );
    }

    #[test]
    fn hash_is_deterministic_and_tracks_changes() {
        let config = LinuxPolicyConfig::default();
        let a = ResolvedPolicy::resolve(&config, Path::new("/home/u/proj"), &host()).unwrap();
        let b = ResolvedPolicy::resolve(&config, Path::new("/home/u/./proj"), &host()).unwrap();
        let c = ResolvedPolicy::resolve(&config, Path::new("/home/u/other"), &host()).unwrap();
        assert_eq!(a.hash, b.hash);
        assert_ne!(a.hash, c.hash);
    }

    #[test]
    fn refuses_write_roots_that_expose_home_state_or_policy() {
        for workspace in ["/home/u", "/home", "/"] {
            assert!(
                ResolvedPolicy::resolve(
                    &LinuxPolicyConfig::default(),
                    Path::new(workspace),
                    &host()
                )
                .is_err(),
                "{workspace}"
            );
        }
        let mut config = LinuxPolicyConfig::default();
        config.write_roots = vec!["~/.local".into()];
        assert!(ResolvedPolicy::resolve(&config, Path::new("/home/u/proj"), &host()).is_err());
        config.write_roots = vec!["~/.config/vanora".into()];
        assert!(ResolvedPolicy::resolve(&config, Path::new("/home/u/proj"), &host()).is_err());
    }

    #[test]
    fn refuses_denies_that_remove_roots_and_unknown_fields() {
        let mut config = LinuxPolicyConfig::default();
        config.deny_write = vec![".".into()];
        assert!(ResolvedPolicy::resolve(&config, Path::new("/home/u/proj"), &host()).is_err());
        let mut config = LinuxPolicyConfig::default();
        config.deny_read = vec!["/home".into()];
        assert!(ResolvedPolicy::resolve(&config, Path::new("/home/u/proj"), &host()).is_err());
        assert!(LinuxPolicyConfig::from_json(r#"{"surprise":true}"#).is_err());
        let parsed = LinuxPolicyConfig::from_json(
            r#"{"readRoots":["~/.cargo/bin"],"denyWrite":[".env","*.pem"],"network":"unrestricted"}"#,
        )
        .unwrap();
        let policy = ResolvedPolicy::resolve(&parsed, Path::new("/srv/proj"), &host()).unwrap();
        assert!(
            policy
                .policy
                .read_roots
                .contains(&"/home/u/.cargo/bin".to_string())
        );
        assert!(
            policy
                .policy
                .deny_write
                .contains(&"/srv/proj/*.pem".to_string())
        );
        assert_eq!(policy.network_ceiling, NetworkMode::Unrestricted);
    }

    #[test]
    fn read_roots_cannot_expose_home_credentials_or_configuration() {
        for root in [
            "~",
            "/home",
            "/",
            "~/.cargo",
            "~/.config",
            "~/.local",
            "~/.local/share",
            "~/.vanora",
            "~/.ssh",
            "~/.local/state",
        ] {
            let mut config = LinuxPolicyConfig::default();
            config.read_roots = vec![root.into()];
            assert!(
                ResolvedPolicy::resolve(&config, Path::new("/srv/proj"), &host()).is_err(),
                "{root} must be refused"
            );
        }
        let mut config = LinuxPolicyConfig::default();
        config.read_roots = vec![
            "~/.cargo/bin".into(),
            "~/.rustup".into(),
            "~/.nvm/versions/node/v22".into(),
            "~/.local/share/pnpm".into(),
            "~/.local/bin".into(),
        ];
        ResolvedPolicy::resolve(&config, Path::new("/srv/proj"), &host()).unwrap();
    }

    #[test]
    fn narrowing_only_tightens() {
        let mut config = LinuxPolicyConfig::default();
        config.network = ConfigNetwork::Unrestricted;
        config.write_roots = vec!["/srv/cache".into()];
        let policy = ResolvedPolicy::resolve(&config, Path::new("/srv/proj"), &host()).unwrap();
        let narrowed = policy
            .narrow(&SessionConstraints {
                write_roots: Some(vec!["/srv/proj/sub".into()]),
                timeout_ms: Some(1000),
                offline: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            narrowed.policy.write_roots,
            vec!["/srv/proj", "/srv/proj/sub"]
        );
        assert_eq!(narrowed.policy.process.timeout_ms, 1000);
        assert_eq!(
            narrowed.effective_network(Some(NetworkMode::Unrestricted)),
            NetworkMode::Offline
        );
        assert_ne!(narrowed.hash, policy.hash);
        assert!(
            policy
                .narrow(&SessionConstraints {
                    write_roots: Some(vec!["/etc".into()]),
                    ..Default::default()
                })
                .is_err()
        );
        let wider = policy
            .narrow(&SessionConstraints {
                timeout_ms: Some(u64::MAX),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            wider.policy.process.timeout_ms,
            policy.policy.process.timeout_ms
        );
    }

    #[test]
    fn read_only_drops_every_write_root_and_changes_the_hash() {
        let mut config = LinuxPolicyConfig::default();
        config.write_roots = vec!["/srv/cache".into()];
        let policy = ResolvedPolicy::resolve(&config, Path::new("/srv/proj"), &host()).unwrap();
        let read_only = policy.read_only().unwrap();
        assert!(read_only.policy.write_roots.is_empty());
        assert_eq!(read_only.policy.workspace, "/srv/proj");
        assert!(read_only.policy.read_roots.contains(&"/srv/proj".into()));
        assert_ne!(read_only.hash, policy.hash);
        assert_eq!(read_only.read_only().unwrap().hash, read_only.hash);
    }

    #[test]
    fn network_requests_are_capped_by_policy() {
        let offline =
            ResolvedPolicy::resolve(&LinuxPolicyConfig::default(), Path::new("/srv/p"), &host())
                .unwrap();
        assert_eq!(
            offline.effective_network(Some(NetworkMode::Unrestricted)),
            NetworkMode::Offline
        );
        let mut config = LinuxPolicyConfig::default();
        config.network = ConfigNetwork::Unrestricted;
        let online = ResolvedPolicy::resolve(&config, Path::new("/srv/p"), &host()).unwrap();
        assert_eq!(
            online.effective_network(Some(NetworkMode::Offline)),
            NetworkMode::Offline
        );
        assert_eq!(
            online.effective_network(Some(NetworkMode::ProxyOnly)),
            NetworkMode::Offline
        );
        assert_eq!(
            online.effective_network(Some(NetworkMode::Unrestricted)),
            NetworkMode::Unrestricted
        );
    }

    #[test]
    fn tools_are_names_not_paths() {
        let mut config = LinuxPolicyConfig::default();
        config
            .tools
            .insert("mytool".into(), "/opt/tool/bin/mytool".into());
        let policy = ResolvedPolicy::resolve(&config, Path::new("/srv/p"), &host()).unwrap();
        assert_eq!(
            policy.resolve_tool("mytool").unwrap(),
            PathBuf::from("/opt/tool/bin/mytool")
        );
        assert!(policy.resolve_tool("/usr/bin/bash").is_err());
        assert!(policy.resolve_tool("../bash").is_err());
        assert!(policy.resolve_tool("not-registered").is_err());
        config.tools.insert("rel".into(), "bin/rel".into());
        assert!(ResolvedPolicy::resolve(&config, Path::new("/srv/p"), &host()).is_err());
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("/w/*.pem", "/w/a.pem"));
        assert!(glob_match("/w/*.pem", "/w/sub/a.pem"));
        assert!(!glob_match("/w/*.pem", "/w/a.PEM"));
        assert!(glob_match("/w/.env.*", "/w/.env.local"));
        assert!(!glob_match("/w/.env.*", "/w/.env"));
        assert!(glob_match("/w/?.key", "/w/a.key"));
        assert!(!glob_match("/w/?.key", "/w/ab.key"));
        assert!(glob_match("*", ""));
    }
}
