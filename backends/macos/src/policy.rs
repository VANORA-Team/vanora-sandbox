//! Compile trusted root identities into SBPL. Only fixed rule forms and generated
//! parameter names enter the source. Paths travel as separate sandbox-exec arguments.

use super::{Result, denied, unavailable};
use agent_sandbox_core::{HostError, HostErrorStage, NetworkMode, ResourcePolicy};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Component, Path, PathBuf},
    process::Command,
};

pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
const BIN: &[&str] = &[
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/local/bin",
    "/opt/homebrew/bin",
];
const SYSTEM: &[&str] = &[
    "/System",
    "/usr/lib",
    "/usr/share",
    "/usr/libexec",
    "/private/var/db/dyld",
    "/Library/Apple",
    "/Library/Developer",
    "/Applications/Xcode.app",
    "/opt/homebrew/Cellar",
    "/usr/local/Cellar",
    "/usr/local/lib",
    "/opt/homebrew/lib",
];
pub const ENVIRONMENT: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "CI",
    "PAGER",
    "GIT_PAGER",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_KEY_0",
    "GIT_CONFIG_KEY_1",
    "GIT_CONFIG_VALUE_0",
    "GIT_CONFIG_VALUE_1",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_TERMINAL_PROMPT",
    "PYTHONNOUSERSITE",
    "PYTHONUNBUFFERED",
    "NPM_CONFIG_OFFLINE",
    "CARGO_NET_OFFLINE",
];

/// A marker pair lets the supervisor identify descendants after setsid. Both
/// names are random siblings outside the command's writable directories.
pub struct Private {
    pub root: PathBuf,
    pub control: PathBuf,
    pub blocked: PathBuf,
    pub gate: PathBuf,
}

impl Private {
    pub fn create() -> Result<Self> {
        let parent = fs::canonicalize("/tmp").map_err(unavailable)?;
        let unique = || uuid::Uuid::new_v4().simple().to_string();
        let root = parent.join(format!("vanora-seatbelt-{}", unique()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(unavailable)?;
        let private = Self {
            control: root.join(unique()),
            blocked: root.join(unique()),
            gate: root.join("gate"),
            root,
        };
        for name in ["home", "cache", "tmp"] {
            fs::create_dir(private.root.join(name)).map_err(unavailable)?;
        }
        for file in [&private.blocked, &private.control] {
            fs::write(file, b"marker\n").map_err(unavailable)?;
        }
        Ok(private)
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub struct Policy {
    pub workspace: PathBuf,
    pub read_only: bool,
    pub resources: ResourcePolicy,
    pub hash: String,
    roots: BTreeMap<PathBuf, File>,
    tools: Vec<PathBuf>,
}

fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .filter(|s| !s.contains(['\0', '\n', '\r']))
        .ok_or_else(|| denied("Seatbelt paths must be UTF-8 and contain no line breaks"))
}

fn canonical(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(denied(
            "Seatbelt requires absolute paths without parent traversal",
        ));
    }
    let actual = path.canonicalize().map_err(|error| {
        denied(format!(
            "cannot resolve sandbox root {}: {error}",
            path.display()
        ))
    })?;
    path_text(&actual)?;
    Ok(actual)
}

fn denial_path(path: &Path) -> Result<PathBuf> {
    let mut parent = path;
    while !parent.try_exists().map_err(unavailable)? {
        parent = parent
            .parent()
            .ok_or_else(|| denied("invalid protected path"))?;
    }
    let tail = path.strip_prefix(parent).map_err(unavailable)?;
    if tail
        .components()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(denied("invalid protected path suffix"));
    }
    let mut value = canonical(parent)?;
    if !tail.as_os_str().is_empty() {
        value.push(tail);
    }
    Ok(value)
}

impl Policy {
    pub fn new(workspace: &Path, read_only: bool, requested: &ResourcePolicy) -> Result<Self> {
        if read_only && !requested.write_roots.is_empty() {
            return Err(denied(
                "read-only mode cannot grant additional write access",
            ));
        }
        let mut roots = BTreeMap::new();
        let home = std::env::var_os("HOME").and_then(|p| PathBuf::from(p).canonicalize().ok());
        let mut bind = |path: &Path| -> Result<PathBuf> {
            let path = canonical(path)?;
            if !path.is_dir()
                || path.parent().is_none()
                || matches!(
                    path.to_str(),
                    Some(
                        "/Users"
                            | "/private"
                            | "/private/tmp"
                            | "/private/var"
                            | "/Volumes"
                            | "/System/Volumes/Data"
                    )
                )
                || home.as_ref().is_some_and(|home| home.starts_with(&path))
                || path.components().any(|part| {
                    matches!(
                        part.as_os_str()
                            .to_str()
                            .map(str::to_ascii_lowercase)
                            .as_deref(),
                        Some(".git" | ".env" | ".ssh" | ".aws" | ".gnupg" | ".kube" | "keychains")
                    )
                })
            {
                return Err(denied(
                    "Seatbelt cannot grant a broad, sensitive or non-directory root",
                ));
            }
            roots.insert(path.clone(), File::open(&path).map_err(unavailable)?);
            Ok(path)
        };
        let workspace = bind(workspace)?;
        let mut resources = requested.clone();
        for root in resources
            .tool_roots
            .iter_mut()
            .chain(&mut resources.read_roots)
            .chain(&mut resources.write_roots)
        {
            *root = bind(root)?;
        }
        for root in resources
            .deny_read
            .iter_mut()
            .chain(&mut resources.deny_write)
        {
            *root = denial_path(root)?;
        }
        let mut tools = BIN.iter().map(PathBuf::from).collect::<Vec<_>>();
        tools.extend(resources.tool_roots.iter().cloned());
        if tools
            .iter()
            .any(|path| path.as_os_str().as_encoded_bytes().contains(&b':'))
        {
            return Err(denied("a tool root cannot contain the PATH separator"));
        }
        let mut hash = Sha256::new();
        hash.update(format!(
            "seatbelt-v1:{workspace:?}:{read_only}:{resources:?}"
        ));
        for file in roots.values() {
            let meta = file.metadata().map_err(unavailable)?;
            hash.update(meta.dev().to_be_bytes());
            hash.update(meta.ino().to_be_bytes());
        }
        let policy = Self {
            workspace,
            resources,
            read_only,
            roots,
            tools,
            hash: format!("{:x}", hash.finalize()),
        };
        policy.validate()?;
        if !policy.resources.domains.is_empty() {
            super::proxy::policy(&policy.resources.domains)
                .validate()
                .map_err(denied)?;
        }
        Ok(policy)
    }

    fn writable(&self) -> impl Iterator<Item = &PathBuf> {
        self.resources
            .write_roots
            .iter()
            .chain((!self.read_only).then_some(&self.workspace))
    }

    pub fn validate(&self) -> Result<()> {
        for (path, file) in &self.roots {
            let held = file.metadata().map_err(unavailable)?;
            let now = fs::symlink_metadata(path).map_err(unavailable)?;
            if !now.is_dir()
                || (held.dev(), held.ino()) != (now.dev(), now.ino())
                || canonical(path)? != *path
            {
                return Err(denied("Seatbelt root identity changed"));
            }
            if self
                .resources
                .deny_read
                .iter()
                .any(|deny| path.starts_with(deny))
            {
                return Err(denied("requested root is inside a hidden path"));
            }
        }
        for root in self.writable() {
            if self
                .resources
                .read_roots
                .iter()
                .chain(&self.tools)
                .chain(&self.resources.deny_write)
                .any(|r| root.starts_with(r))
                || SYSTEM.iter().any(|s| root.starts_with(s))
            {
                return Err(denied("write access conflicts with a protected root"));
            }
        }
        Ok(())
    }

    pub fn tool(&self, name: &str) -> Result<PathBuf> {
        if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
            return Err(denied("Seatbelt expects a registered tool name"));
        }
        for directory in &self.tools {
            let path = directory.join(name);
            if path
                .metadata()
                .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
            {
                let resolved = canonical(&path)?;
                if self.tools.iter().any(|p| resolved.starts_with(p))
                    || SYSTEM.iter().any(|s| resolved.starts_with(s))
                {
                    return Ok(path);
                }
            }
        }
        Err(HostError::new(
            HostErrorStage::ToolNotFound,
            format!("{name} is not in the Seatbelt tool roots"),
        ))
    }

    pub fn command(
        &self,
        cwd: &Path,
        env: &BTreeMap<String, String>,
        private: &Private,
        network: NetworkMode,
        proxy_port: Option<u16>,
        tty: bool,
    ) -> Result<Command> {
        self.validate()?;
        let cwd = canonical(cwd)?;
        if !cwd.is_dir() || !cwd.starts_with(&self.workspace) {
            return Err(denied(
                "working directory must be inside the Seatbelt workspace",
            ));
        }
        let mut profile = Profile {
            source: include_str!("base.sbpl").to_string(),
            command: Command::new(SANDBOX_EXEC),
        };
        profile.command.env_clear().current_dir(cwd);
        for (key, value) in env {
            if !ENVIRONMENT.contains(&key.as_str()) {
                return Err(denied(format!("environment variable not allowed: {key}")));
            }
            profile.command.env(key, value);
        }
        profile
            .command
            .env(
                "PATH",
                std::env::join_paths(&self.tools).map_err(unavailable)?,
            )
            .env("HOME", private.root.join("home"))
            .env("TMPDIR", private.root.join("tmp"))
            .env("TMP", private.root.join("tmp"))
            .env("TEMP", private.root.join("tmp"))
            .env("XDG_CACHE_HOME", private.root.join("cache"))
            .env("SHELL", "/bin/bash");
        profile.param("CONTROL", &private.control)?;
        profile.param("BLOCKED", &private.blocked)?;
        profile.param("GATE", &private.gate)?;
        if tty {
            profile.source.push_str("(allow file-ioctl (regex #\"^/dev/ttys[0-9]+$\"))\n(allow file-read* file-write-data (literal \"/dev/tty\"))\n");
        }
        match (network, proxy_port) {
            (NetworkMode::Offline, None) => {}
            (NetworkMode::ProxyOnly, Some(port)) => {
                profile.param("PROXY", Path::new(&format!("localhost:{port}")))?;
                profile
                    .source
                    .push_str("(allow network-outbound (remote tcp (param \"PROXY\")))\n");
            }
            (NetworkMode::Unrestricted, None) => {
                profile.source.push_str(
                    r#"
(allow network-outbound (remote ip "*:*"))
(allow mach-lookup
    (global-name "com.apple.networkd")
    (global-name "com.apple.SystemConfiguration.DNSConfiguration")
    (global-name "com.apple.SystemConfiguration.configd")
    (global-name "com.apple.mDNSResponder"))
"#,
                );
            }
            _ => return Err(denied("Seatbelt proxy endpoint mismatch")),
        }
        if network != NetworkMode::Offline {
            profile.source.push_str(
                r#"
(allow mach-lookup (global-name "com.apple.trustd") (global-name "com.apple.trustd.agent"))
"#,
            );
        }
        let mut ancestors = BTreeSet::new();
        let mut readonly = self.tools.clone();
        readonly.extend(SYSTEM.iter().map(PathBuf::from));
        readonly.extend(self.resources.read_roots.iter().cloned());
        let mut anchors = BTreeSet::new();
        for (i, path) in std::iter::once(&self.workspace)
            .chain(&readonly)
            .chain(&self.resources.write_roots)
            .enumerate()
        {
            profile.rule("allow file-read* file-map-executable", "subpath", path)?;
            ancestors.extend(path.ancestors().skip(1).map(Path::to_path_buf));
            if i == 0
                || self.resources.write_roots.contains(path)
                || self.resources.read_roots.contains(path)
            {
                inspect_tree(path, &mut anchors)?;
            }
        }
        for ancestor in ancestors {
            profile.rule("allow file-read-metadata", "literal", &ancestor)?;
        }
        for name in ["home", "cache", "tmp"] {
            profile.rule(
                "allow file-read* file-map-executable file-write*",
                "subpath",
                &private.root.join(name),
            )?;
        }
        for path in self.writable() {
            profile.rule("allow file-write*", "subpath", path)?;
            anchors.insert(path.clone());
        }
        for path in readonly.iter().chain(&self.resources.deny_write) {
            profile.protect(path, "deny file-write*", self.writable(), &mut anchors)?;
        }
        for path in &self.resources.deny_read {
            profile.protect(
                path,
                "deny file-read* file-map-executable file-write* process-exec",
                self.writable(),
                &mut anchors,
            )?;
        }
        for anchor in anchors {
            profile.rule("deny file-write-unlink", "literal", &anchor)?;
        }
        profile.source.push_str(r#"
(deny file-write* (regex #"/[.]([gG][iI][tT]|[eE][nN][vV]([.][^/]*)?|[vV][aA][nN][oO][rR][aA])(/|$)"))
(deny file-read* file-write* file-map-executable process-exec
    (regex #"/[.]([eE][nN][vV]([.][^/]*)?|[sS][sS][hH]|[aA][wW][sS]|[gG][nN][uU][pP][gG]|[kK][uU][bB][eE])(/|$)"))
"#);
        profile.command.arg("-p").arg(profile.source);
        Ok(profile.command)
    }
}

// A path-based policy cannot distinguish two pre-existing hard links to the
// same inode. Refuse such grants before launch. Keep ancestors of protected
// entries in place so renaming their parents cannot move them past a deny.
fn inspect_tree(root: &Path, anchors: &mut BTreeSet<PathBuf>) -> Result<()> {
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).map_err(unavailable)? {
            let entry = entry.map_err(unavailable)?;
            let meta = entry.metadata().map_err(unavailable)?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if matches!(
                name.as_str(),
                ".git" | ".env" | ".vanora" | ".aws" | ".ssh" | ".gnupg" | ".kube"
            ) || name.starts_with(".env.")
            {
                anchors.extend(
                    dir.ancestors()
                        .take_while(|p| p.starts_with(root))
                        .map(PathBuf::from),
                );
            } else if meta.is_file() && meta.nlink() > 1 {
                return Err(denied(format!(
                    "Seatbelt cannot isolate hard-linked file {}",
                    path.display()
                )));
            } else if meta.is_dir() {
                dirs.push(path);
            }
        }
    }
    Ok(())
}

struct Profile {
    source: String,
    command: Command,
}

impl Profile {
    fn param(&mut self, key: &str, path: &Path) -> Result<()> {
        let mut assignment = OsString::from(format!("{key}="));
        assignment.push(path_text(path)?);
        self.command.arg("-D").arg(assignment);
        Ok(())
    }
    fn rule(&mut self, operation: &str, filter: &str, path: &Path) -> Result<()> {
        let key = format!("P{}", self.source.len());
        self.param(&key, path)?;
        self.source
            .push_str(&format!("({operation} ({filter} (param \"{key}\")))\n"));
        Ok(())
    }
    fn protect<'a>(
        &mut self,
        path: &Path,
        operation: &str,
        writable: impl Iterator<Item = &'a PathBuf>,
        anchors: &mut BTreeSet<PathBuf>,
    ) -> Result<()> {
        self.rule(operation, "literal", path)?;
        self.rule(operation, "subpath", path)?;
        for root in writable {
            anchors.extend(
                path.ancestors()
                    .skip(1)
                    .take_while(|p| p.starts_with(root))
                    .map(PathBuf::from),
            );
        }
        Ok(())
    }
}
