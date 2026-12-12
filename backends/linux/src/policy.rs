//! Linux sandbox policy: the user's configuration file and its resolution
//! into an immutable, hashed policy for one workspace.
//!
//! There is no administrator catalog on Linux. The bridge runs as the user,
//! so the authority is the user's own configuration file, which a sandboxed
//! command can neither read nor write: it lives under the user's home folder,
//! which every session hides. A caller can only narrow the resolved policy
//! (see [`ResolvedPolicy::narrow`]), never widen it.

use agent_sandbox_core::{
    NetworkMode, NetworkPolicy, NetworkTarget, Policy, ProcessLimits, SessionConstraints,
};
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::ErrorKind;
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

/// Credential and configuration paths below the home folder. Bind roots
/// cannot overlap them; list separate tool folders such as `~/.cargo/bin`.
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
    vec![".env".into(), ".vanora".into()]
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
    /// A private network namespace with access to a managed HTTP proxy.
    ProxyOnly,
    /// The host network. Only then does a request with `network_access`
    /// get the host network.
    Unrestricted,
}

fn deserialize_proxy_domains<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Domains;

    impl<'de> Visitor<'de> for Domains {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map of managed proxy domains to actions with unique keys")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut domains = BTreeMap::new();
            while let Some((domain, action)) = map.next_entry::<String, String>()? {
                if domains.insert(domain, action).is_some() {
                    return Err(M::Error::custom("duplicate managed proxy domain key"));
                }
            }
            Ok(domains)
        }
    }

    deserializer.deserialize_map(Domains)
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
    /// Domain patterns and their `allow` or `deny` actions for `proxy-only`.
    #[serde(default, deserialize_with = "deserialize_proxy_domains")]
    pub proxy_domains: BTreeMap<String, String>,
    /// Allows the managed proxy to reach explicitly allowed host loopback
    /// destinations. This does not restrict an unrestricted host network.
    #[serde(default)]
    pub allow_local_binding: bool,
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
    /// outside the roots a session binds back into view.
    pub state_dir: PathBuf,
    /// Files whose contents grant authority (the policy and Vanora settings).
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

    fn bind_boundaries<'a>(
        &self,
        managed_workspace: Option<&'a ManagedWorkspace>,
    ) -> BindBoundaries<'a> {
        use Boundary::*;
        let mut paths = vec![(self.home.clone(), Home), (self.state_dir.clone(), State)];
        paths.extend(
            self.protected_files
                .iter()
                .cloned()
                .map(|path| (path, Config)),
        );
        for &path in SENSITIVE_HOME_PATHS {
            let kind = if path == ".vanora" {
                ApplicationData
            } else {
                Credentials
            };
            paths.push((self.home.join(path), kind));
        }
        // A host can also store a checkout inside project-local data. Protect
        // that directory against grants for its siblings and parents.
        if let Some(managed) = managed_workspace
            && managed.data_dir != self.home.join(".vanora")
        {
            paths.push((managed.data_dir.clone(), ApplicationData));
        }
        BindBoundaries {
            paths,
            managed_workspace,
        }
    }

    pub(crate) fn canonical_bind_boundaries<'a>(
        &self,
        managed_workspace: Option<&'a ManagedWorkspace>,
    ) -> Result<BindBoundaries<'a>, String> {
        let mut boundaries = self.bind_boundaries(managed_workspace);
        let mut canonical = Vec::new();
        for (path, kind) in &boundaries.paths {
            let target = canonical_boundary(path)?;
            if target == *path {
                continue;
            }
            // Protect the name as well as the target if the last component
            // is a link under an aliased parent directory.
            if let Some((parent, name)) = path.parent().zip(path.file_name()) {
                let location = canonical_boundary(parent)?.join(name);
                if location != *path && location != target {
                    canonical.push((location, *kind));
                }
            }
            canonical.push((target, *kind));
        }
        boundaries.paths.extend(canonical);
        Ok(boundaries)
    }
}

#[derive(Clone, Copy)]
enum Boundary {
    Home,
    State,
    Config,
    Credentials,
    ApplicationData,
}

pub(crate) struct BindBoundaries<'a> {
    paths: Vec<(PathBuf, Boundary)>,
    managed_workspace: Option<&'a ManagedWorkspace>,
}

impl BindBoundaries<'_> {
    pub(crate) fn check(&self, root: &Path, kind: &str) -> Result<(), String> {
        if root == Path::new("/") {
            return Err(format!("the {kind} must not be the root folder"));
        }
        if ["/tmp", "/var/tmp", "/var", "/run"]
            .iter()
            .any(|dir| root == Path::new(dir))
            || ["/dev", "/proc", "/sys", "/linux-sandbox-runner"]
                .iter()
                .any(|dir| root.starts_with(dir))
        {
            return Err(format!(
                "the {kind} {} overlaps a reserved sandbox path",
                root.display()
            ));
        }
        for (path, boundary) in &self.paths {
            let contains = is_same_or_child(path, root);
            // Only the selected workspace may be bound back below the
            // application's data directory. All other boundaries still apply.
            if matches!(boundary, Boundary::ApplicationData)
                && self
                    .managed_workspace
                    .is_some_and(|managed| managed.root == root && managed.data_dir == *path)
            {
                continue;
            }
            // Narrow roots inside the home are allowed, but nothing can
            // contain or sit inside state, authority files or credentials.
            if contains || (!matches!(boundary, Boundary::Home) && is_same_or_child(root, path)) {
                let label = match boundary {
                    Boundary::Home => "home folder",
                    Boundary::State => "sandbox state folder",
                    Boundary::Config => "sandbox configuration",
                    Boundary::Credentials | Boundary::ApplicationData => "home credential path",
                };
                return Err(format!(
                    "{kind} {} overlaps the {label} {}",
                    root.display(),
                    path.display()
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn check_resolved(
        &self,
        lexical: &Path,
        canonical: &Path,
        kind: &str,
    ) -> Result<(), String> {
        self.check(lexical, kind)?;
        if canonical != lexical {
            if self
                .managed_workspace
                .is_some_and(|managed| managed.root == lexical || managed.root == canonical)
            {
                return Err("managed workspace must not use an alias".into());
            }
            self.check(canonical, kind).map_err(|error| {
                format!(
                    "{} resolves to a forbidden path: {error}",
                    lexical.display()
                )
            })?;
        }
        Ok(())
    }
}

/// A boundary can be absent (e.g. the optional policy file or credentials).
/// Resolve as much as exists so the absent suffix is still protected at its
/// canonical location. An existing but unresolvable link is not an absence.
fn canonical_boundary(path: &Path) -> Result<PathBuf, String> {
    let missing = |error: &std::io::Error| {
        matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
    };
    for prefix in path.ancestors() {
        match std::fs::canonicalize(prefix) {
            Ok(canonical) if prefix == path => return Ok(canonical),
            Ok(canonical) => {
                return Ok(canonical.join(path.strip_prefix(prefix).expect("ancestor")));
            }
            Err(error) => {
                // A dangling link also returns NotFound from canonicalize.
                if missing(&error)
                    && std::fs::symlink_metadata(prefix).is_err_and(|error| missing(&error))
                {
                    continue;
                }
                return Err(format!(
                    "cannot resolve host boundary {}: {error}",
                    prefix.display()
                ));
            }
        }
    }
    Err(format!("cannot resolve host boundary {}", path.display()))
}

/// The single mount the host selected inside a protected data directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ManagedWorkspace {
    pub(crate) root: PathBuf,
    data_dir: PathBuf,
}

/// An immutable policy for one workspace. Paths are absolute and lexically
/// normalized; symbolic links are resolved later, when a session's mounts are
/// planned, because their targets can change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPolicy {
    pub policy: Policy,
    // Only the trusted in-process host can grant this exception. It is
    // bound to the selected workspace, never to the whole checkout.
    #[serde(skip)]
    managed_workspace: Option<ManagedWorkspace>,
    pub hidden_roots: Vec<PathBuf>,
    pub tools: BTreeMap<String, PathBuf>,
    /// The network mode the trusted policy permits a request to use.
    pub network_ceiling: NetworkMode,
    #[serde(deserialize_with = "deserialize_proxy_domains")]
    pub proxy_domains: BTreeMap<String, String>,
    #[serde(default)]
    pub proxy_targets: Vec<NetworkTarget>,
    pub hash: String,
}

impl ResolvedPolicy {
    pub fn resolve(
        config: &LinuxPolicyConfig,
        workspace: &Path,
        host: &HostContext,
    ) -> Result<Self, String> {
        Self::resolve_with_checkout(config, workspace, host, None)
    }

    fn resolve_with_checkout(
        config: &LinuxPolicyConfig,
        workspace: &Path,
        host: &HostContext,
        checkout: Option<&Path>,
    ) -> Result<Self, String> {
        let requested = workspace;
        let workspace = match &config.workspace {
            Some(fixed) => expand(fixed, None, &host.home)?,
            None => normalize(workspace)?,
        };
        let managed_workspace = if let Some(checkout) = checkout {
            if requested != workspace {
                return Err("managed workspace must name the requested canonical path".into());
            }
            agent_sandbox_core::validate_managed_workspace(checkout, &workspace)?.map(|data_dir| {
                ManagedWorkspace {
                    root: workspace.clone(),
                    data_dir: data_dir.to_owned(),
                }
            })
        } else {
            None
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
        let boundaries = host.bind_boundaries(managed_workspace.as_ref());
        for root in &write_roots {
            boundaries.check(root, "write root")?;
        }
        for root in &read_roots {
            boundaries.check(root, "read root")?;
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
            ConfigNetwork::ProxyOnly => NetworkMode::ProxyOnly,
            ConfigNetwork::Unrestricted => NetworkMode::Unrestricted,
        };
        if network_ceiling != NetworkMode::ProxyOnly && !config.proxy_domains.is_empty() {
            return Err("proxyDomains requires proxy-only network access".into());
        }
        let proxy_domains = config.proxy_domains.clone();
        if network_ceiling == NetworkMode::ProxyOnly {
            #[cfg(target_os = "linux")]
            agent_sandbox_core::managed_proxy::ProxyPolicy {
                domains: proxy_domains.clone(),
                allow_local_binding: config.allow_local_binding,
                ..Default::default()
            }
            .validate()?;
            #[cfg(not(target_os = "linux"))]
            return Err("managed proxy network access requires Linux".into());
        }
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
                allow_local_binding: config.allow_local_binding,
            },
            process: ProcessLimits {
                max_processes: config.max_processes,
                max_output_bytes: config.max_output_bytes,
                timeout_ms: config.timeout_ms,
                tty: false,
            },
            environment_allow,
        };
        Self::seal(
            policy,
            hidden_roots,
            tools,
            network_ceiling,
            proxy_domains,
            Vec::new(),
            managed_workspace,
        )
    }

    /// The trusted host supplies only the grants for this instance. Combine
    /// them before resolving denials, and bind the exact proxy targets to the
    /// same policy hash used for session creation and reuse.
    #[cfg(target_os = "linux")]
    pub(crate) fn for_host(
        mut config: LinuxPolicyConfig,
        workspace: &Path,
        host: &HostContext,
        read_only: bool,
        resources: &agent_sandbox_core::ResourcePolicy,
    ) -> Result<Self, String> {
        if read_only && !resources.write_roots.is_empty() {
            return Err("a read-only sandbox cannot grant additional write roots".into());
        }
        fn exact(path: &Path) -> Result<String, String> {
            if !path.is_absolute() || is_glob(path) || normalize(path)? != path {
                return Err(format!(
                    "expected an absolute, exact path: {}",
                    path.display()
                ));
            }
            path.to_str()
                .map(String::from)
                .ok_or_else(|| "sandbox grants require UTF-8 paths".into())
        }
        fn directory(root: &Path) -> Result<String, String> {
            if !root.is_dir() || !std::fs::canonicalize(root).is_ok_and(|path| path == root) {
                return Err(format!(
                    "grant must identify an existing canonical directory: {}",
                    root.display()
                ));
            }
            exact(root)
        }
        for root in resources.tool_roots.iter().chain(&resources.read_roots) {
            config.read_roots.push(directory(root)?);
        }
        for root in &resources.write_roots {
            config.write_roots.push(directory(root)?);
        }
        for path in &resources.deny_read {
            config.deny_read.push(exact(path)?);
        }
        for path in &resources.deny_write {
            config.deny_write.push(exact(path)?);
        }
        if let Some(checkout) = &resources.managed_checkout {
            directory(checkout)?;
            directory(workspace)?;
        }
        let mut resolved = Self::resolve_with_checkout(
            &config,
            workspace,
            host,
            resources.managed_checkout.as_deref(),
        )?;
        if read_only {
            resolved = resolved.read_only()?;
        }
        if resources.domains.is_empty() {
            return Ok(resolved);
        }
        if resolved.network_ceiling != NetworkMode::ProxyOnly {
            return Err("the Linux policy does not permit managed proxy domains".into());
        }
        let mut targets = resources.domains.clone();
        targets.sort();
        targets.dedup();
        agent_sandbox_core::managed_proxy::ProxyPolicy {
            domains: resolved.proxy_domains.clone(),
            allow_local_binding: config.allow_local_binding,
            targets: targets.clone(),
            authorization: None,
        }
        .validate()?;
        Self::seal(
            resolved.policy,
            resolved.hidden_roots,
            resolved.tools,
            resolved.network_ceiling,
            resolved.proxy_domains,
            targets,
            resolved.managed_workspace,
        )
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
                NetworkMode::Offline => ConfigNetwork::Offline,
                NetworkMode::ProxyOnly => {
                    return Err("proxy-only network access requires a trusted Linux policy".into());
                }
            },
            proxy_domains: BTreeMap::new(),
            allow_local_binding: false,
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
        proxy_domains: BTreeMap<String, String>,
        proxy_targets: Vec<NetworkTarget>,
        managed_workspace: Option<ManagedWorkspace>,
    ) -> Result<Self, String> {
        #[derive(Serialize)]
        struct Projection<'a> {
            schema: u32,
            policy: &'a Policy,
            hidden_roots: &'a [PathBuf],
            tools: &'a BTreeMap<String, PathBuf>,
            network_ceiling: NetworkMode,
            proxy_domains: &'a BTreeMap<String, String>,
            proxy_targets: &'a [NetworkTarget],
            #[serde(skip_serializing_if = "Option::is_none")]
            managed_workspace: Option<&'a ManagedWorkspace>,
        }
        let bytes = serde_json::to_vec(&Projection {
            schema: 3,
            policy: &policy,
            hidden_roots: &hidden_roots,
            tools: &tools,
            network_ceiling,
            proxy_domains: &proxy_domains,
            proxy_targets: &proxy_targets,
            managed_workspace: managed_workspace.as_ref(),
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
            proxy_domains,
            proxy_targets,
            managed_workspace,
            hash,
        })
    }

    pub fn workspace(&self) -> PathBuf {
        PathBuf::from(&self.policy.workspace)
    }

    pub(crate) fn managed_workspace(&self) -> Option<&ManagedWorkspace> {
        self.managed_workspace
            .as_ref()
            .filter(|managed| managed.root == Path::new(&self.policy.workspace))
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
            if ceiling == NetworkMode::Unrestricted {
                return Err("cannot disable local binding on the unrestricted host network".into());
            }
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
            self.proxy_domains.clone(),
            self.proxy_targets.clone(),
            self.managed_workspace.clone(),
        )
    }

    /// The same policy with no write roots: the workspace and the policy's
    /// other write roots stay visible but read-only. The session's private
    /// `/tmp` is all a command can write.
    pub fn read_only(&self) -> Result<Self, String> {
        let mut policy = self.policy.clone();
        policy.read_roots.append(&mut policy.write_roots);
        policy.read_roots.sort();
        policy.read_roots.dedup();
        Self::seal(
            policy,
            self.hidden_roots.clone(),
            self.tools.clone(),
            self.network_ceiling,
            self.proxy_domains.clone(),
            self.proxy_targets.clone(),
            self.managed_workspace.clone(),
        )
    }

    /// Uses the trusted mode by default. An explicit request for a different
    /// mode stays offline: neither kind of network access implies the other.
    pub fn effective_network(&self, requested: Option<NetworkMode>) -> NetworkMode {
        match requested {
            None => self.network_ceiling,
            Some(mode) if mode == self.network_ceiling => mode,
            Some(_) => NetworkMode::Offline,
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
        assert_eq!(
            policy.policy.deny_write,
            vec!["/home/u/proj/.env", "/home/u/proj/.vanora"]
        );
        assert!(policy.hidden_roots.contains(&PathBuf::from("/home/u")));
        assert!(
            policy
                .hidden_roots
                .contains(&PathBuf::from("/run/user/1000"))
        );
        assert_eq!(policy.network_ceiling, NetworkMode::Offline);
        assert!(policy.proxy_domains.is_empty());
        assert!(!policy.policy.network.allow_local_binding);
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
            "~/.ssh/profiles",
            "~/.local/state",
            "~/.local/state/vanora/sandbox/sessions",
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
    fn duplicate_proxy_domains_are_rejected() {
        let error = LinuxPolicyConfig::from_json(
            r#"{"network":"proxy-only","proxyDomains":{"example.org":"allow","example\u002eorg":"deny"}}"#,
        )
        .unwrap_err();
        assert!(
            error.contains("duplicate managed proxy domain key"),
            "{error}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proxy_domains_are_validated_and_sealed() {
        let workspace = Path::new("/srv/p");
        let resolve = |text| {
            let config = LinuxPolicyConfig::from_json(text)?;
            ResolvedPolicy::resolve(&config, workspace, &host())
        };
        let policy = resolve(
            r#"{"network":"proxy-only","proxyDomains":{"example.org":"allow","*.example.net":"deny"}}"#,
        )
        .unwrap();
        let reordered = resolve(
            r#"{"network":"proxy-only","proxyDomains":{"*.example.net":"deny","example.org":"allow"}}"#,
        )
        .unwrap();
        let changed = resolve(
            r#"{"network":"proxy-only","proxyDomains":{"*.example.net":"deny","example.org":"deny"}}"#,
        )
        .unwrap();
        assert_eq!(policy.proxy_domains["example.org"], "allow");
        assert_eq!(policy.hash, reordered.hash);
        assert_ne!(policy.hash, changed.hash);
        assert!(!policy.policy.network.allow_local_binding);
        assert_eq!(policy.effective_network(None), NetworkMode::ProxyOnly);
        for (text, reason) in [
            (
                r#"{"network":"proxy-only","proxyDomains":{"https://example.org":"allow"}}"#,
                "invalid managed proxy domain pattern",
            ),
            (
                r#"{"network":"proxy-only","proxyDomains":{"example.org":"other"}}"#,
                "invalid managed proxy domain action",
            ),
            (
                r#"{"network":"unrestricted","proxyDomains":{"example.org":"deny"}}"#,
                "proxyDomains requires proxy-only",
            ),
        ] {
            let error = resolve(text).unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
        assert!(ResolvedPolicy::from_inline(&policy.policy, &host()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn narrowing_and_read_only_preserve_proxy_domains() {
        let config = LinuxPolicyConfig::from_json(
            r#"{"network":"proxy-only","proxyDomains":{"localhost":"allow"},"allowLocalBinding":true}"#,
        )
        .unwrap();
        let policy = ResolvedPolicy::resolve(&config, Path::new("/srv/p"), &host()).unwrap();
        assert!(policy.policy.network.allow_local_binding);
        let read_only = policy.read_only().unwrap();
        assert_eq!(read_only.proxy_domains, policy.proxy_domains);
        assert_eq!(read_only.network_ceiling, NetworkMode::ProxyOnly);
        assert!(read_only.policy.network.allow_local_binding);

        let narrowed = read_only
            .narrow(&SessionConstraints {
                disable_local_binding: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(narrowed.proxy_domains, policy.proxy_domains);
        assert_eq!(narrowed.network_ceiling, NetworkMode::ProxyOnly);
        assert!(!narrowed.policy.network.allow_local_binding);
        assert_ne!(narrowed.hash, read_only.hash);

        let offline = narrowed
            .narrow(&SessionConstraints {
                offline: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(offline.proxy_domains, policy.proxy_domains);
        assert_eq!(
            offline.effective_network(Some(NetworkMode::ProxyOnly)),
            NetworkMode::Offline
        );
    }

    #[test]
    fn cannot_disable_local_binding_on_the_host_network() {
        let config = LinuxPolicyConfig::from_json(r#"{"network":"unrestricted"}"#).unwrap();
        let policy = ResolvedPolicy::resolve(&config, Path::new("/srv/p"), &host()).unwrap();
        let mut constraints = SessionConstraints {
            disable_local_binding: true,
            ..Default::default()
        };
        assert!(policy.narrow(&constraints).is_err());
        constraints.offline = true;
        let narrowed = policy.narrow(&constraints).unwrap();
        assert_eq!(narrowed.network_ceiling, NetworkMode::Offline);
        assert!(!narrowed.policy.network.allow_local_binding);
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

    #[test]
    fn read_only_demotes_extra_write_roots_to_read_roots() {
        let config = LinuxPolicyConfig {
            write_roots: vec!["/home/user/shared-cache".into(), "/srv/extra".into()],
            ..LinuxPolicyConfig::default()
        };
        let policy = ResolvedPolicy::resolve(&config, Path::new("/srv/p"), &host()).unwrap();
        let ro = policy.read_only().unwrap();
        assert!(ro.policy.write_roots.is_empty());
        assert!(
            ro.policy
                .read_roots
                .iter()
                .any(|root| root == "/home/user/shared-cache")
        );
        assert!(ro.policy.read_roots.iter().any(|root| root == "/srv/extra"));
        assert_eq!(ro.read_only().unwrap().hash, ro.hash);
    }
}
