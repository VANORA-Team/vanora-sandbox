//! Compile trusted root identities into SBPL. Only fixed rule forms and generated
//! parameter names enter the source. Paths travel as separate sandbox-exec arguments.

use super::{Result, denied, unavailable};
use crate::contract::{HostError, HostErrorStage, NetworkMode, ResourcePolicy};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::Command,
    time::Duration,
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
    // The /System/Volumes/Data alias must never make the data volume
    // readable as part of the system runtime.
    "/System/Library",
    "/System/Applications",
    "/System/Cryptexes",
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
    // Homebrew programs load their libraries through the links in here,
    // which lead into the Cellar.
    "/opt/homebrew/opt",
    "/usr/local/opt",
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
        let root = parent.join(format!("agent-sandbox-seatbelt-{}", unique()));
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
        let resolved = canonical(workspace)?;
        let managed_data = if let Some(checkout) = &requested.managed_checkout {
            if resolved != workspace || canonical(checkout)? != *checkout {
                return Err(denied("managed checkout paths must not use aliases"));
            }
            Some(
                crate::contract::validate_managed_workspace(checkout, workspace, requested.layout)
                    .map_err(denied)?,
            )
        } else {
            None
        };
        let mut bind = |path: PathBuf, is_workspace: bool| -> Result<PathBuf> {
            // A managed checkout only authorizes the selected workspace.
            // Extra grants cannot expose its surrounding application data.
            if !is_workspace
                && managed_data
                    .is_some_and(|data| data.starts_with(&path) || path.starts_with(data))
            {
                return Err(denied("additional grant covers managed checkout data"));
            }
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
                    if part
                        .as_os_str()
                        .eq_ignore_ascii_case(requested.layout.project_dir)
                    {
                        return !is_workspace || managed_data.is_none();
                    }
                    matches!(
                        part.as_os_str()
                            .to_str()
                            .map(str::to_ascii_lowercase)
                            .as_deref(),
                        Some(".git" | ".ssh" | ".aws" | ".gnupg" | ".kube" | "keychains")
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
        let workspace = bind(resolved, true)?;
        let mut resources = requested.clone();
        for root in resources
            .tool_roots
            .iter_mut()
            .chain(&mut resources.read_roots)
            .chain(&mut resources.write_roots)
        {
            *root = bind(canonical(root)?, false)?;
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
            if self.resources.read_roots.contains(root)
                || self
                    .tools
                    .iter()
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
            // The host may have GIT_CONFIG_VALUE_n entries containing
            // credentials. Only the facade's bounded safe.directory pairs
            // below may cross this boundary.
            if !key.starts_with("GIT_CONFIG_KEY_") && !key.starts_with("GIT_CONFIG_VALUE_") {
                profile.command.env(key, value);
            }
        }
        let count = env
            .get("GIT_CONFIG_COUNT")
            .map_or("0", String::as_str)
            .parse::<usize>()
            .map_err(|_| denied("invalid Git configuration count"))?;
        if count > crate::contract::command::MAX_GIT_SAFE_DIRECTORIES {
            return Err(denied("too many Git safe directories"));
        }
        for index in 0..count {
            let key = format!("GIT_CONFIG_KEY_{index}");
            let value = format!("GIT_CONFIG_VALUE_{index}");
            if env.get(&key).map(String::as_str) != Some("safe.directory")
                || !env.get(&value).is_some_and(|v| {
                    !v.contains('*')
                        && canonical(Path::new(v)).is_ok_and(|p| self.workspace.starts_with(p))
                })
            {
                return Err(denied(
                    "only absolute Git safe.directory entries are permitted",
                ));
            }
            profile
                .command
                .env(key, "safe.directory")
                .env(&value, &env[&value]);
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
        profile.rule("allow file-read-metadata", "literal", &private.root)?;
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
                // The macOS resolver uses a Unix socket. Proxy clients leave
                // DNS to the host and must not reach this socket themselves.
                profile.source.push_str(
                    r#"
(allow network-outbound (remote ip "*:*") (literal "/private/var/run/mDNSResponder"))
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
        let mut anchors = BTreeSet::new();
        for path in self.roots.keys().chain(&readonly) {
            profile.rule(
                "allow file-read* file-map-executable process-exec",
                "subpath",
                path,
            )?;
            ancestors.extend(path.ancestors().skip(1).map(Path::to_path_buf));
        }
        // Inspect each grant separately so a hard link across an access
        // boundary cannot be counted twice as part of the enclosing grant.
        let mut boundaries = readonly.clone();
        boundaries.extend(self.roots.keys().cloned());
        boundaries.extend(self.resources.deny_write.iter().cloned());
        boundaries.extend(self.resources.deny_read.iter().cloned());
        let mut metadata = GitMetadata::default();
        for path in self.roots.keys() {
            inspect_tree(
                path,
                self.resources.layout.project_dir,
                &boundaries,
                &mut anchors,
                &mut metadata,
            )?;
        }
        for ancestor in ancestors {
            profile.rule("allow file-read-metadata", "literal", &ancestor)?;
        }
        for name in ["home", "cache", "tmp"] {
            profile.rule(
                "allow file-read* file-map-executable process-exec file-write*",
                "subpath",
                &private.root.join(name),
            )?;
        }
        // Seatbelt applies later matching rules first. Order ordinary grants
        // from parent to child and leave all mandatory denials until last.
        let mut grants: Vec<_> = self
            .writable()
            .map(|root| (root, true))
            .chain(self.resources.read_roots.iter().map(|root| (root, false)))
            .collect();
        grants.sort_by_key(|(root, _)| root.components().count());
        for (path, writable) in grants {
            if writable {
                profile.rule("allow file-write*", "subpath", path)?;
                anchors.insert(path.clone());
            } else {
                profile.protect(path, "deny file-write*", self.writable(), &mut anchors)?;
            }
        }
        for path in &metadata.missing {
            // The rules below deny every `.git` name, so a command cannot
            // create a target with one in its path.
            if self.writable().any(|r| path.starts_with(r))
                && !path.iter().any(|name| name.eq_ignore_ascii_case(".git"))
            {
                return Err(denied(format!(
                    "a Git worktree names {} as its metadata, which does not exist and could be created by a command; repair or remove its .git file",
                    path.display()
                )));
            }
        }
        for path in &metadata.directories {
            if self.writable().any(|r| r.starts_with(path))
                || metadata.linked_files.iter().any(|p| p.starts_with(path))
            {
                return Err(denied("Git metadata overlaps a grant or hard link"));
            }
            if self.writable().any(|r| path.starts_with(r)) {
                profile.protect(path, "deny file-write*", self.writable(), &mut anchors)?;
            }
        }
        // HostLayout admits only ASCII identifiers. Encode letters as
        // case-insensitive classes and keep all filesystem paths in parameters.
        let mut settings = String::from("[.]");
        for ch in self.resources.layout.project_dir[1..].chars() {
            if ch.is_ascii_lowercase() {
                settings.push_str(&format!("[{ch}{}]", ch.to_ascii_uppercase()));
            } else {
                settings.push(ch);
            }
        }
        for path in self.writable() {
            // Host checkouts may already live under the settings directory.
            // Match only configuration below the authorized root, without
            // ever embedding a user path in a regular expression.
            let key = format!("W{}", profile.source.len());
            profile.param(&key, path)?;
            let prefix = "/[^/]+".repeat(path.components().count() - 1);
            profile.source.push_str(&format!(
                r#"
(deny file-write* (require-all (subpath (param "{key}"))
    (regex #"^{prefix}(/[^/]+)*/{settings}(/|$)")))
"#
            ));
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
        profile.source.push_str(
            r#"
(deny file-write* (regex #"/[.][gG][iI][tT](/|$)"))
(deny file-read* file-write* file-map-executable process-exec
    (regex #"/[.]([sS][sS][hH]|[aA][wW][sS]|[gG][nN][uU][pP][gG]|[kK][uU][bB][eE])(/|$)"))
"#,
        );
        profile.command.arg("-p").arg(profile.source);
        Ok(profile.command)
    }
}

/// How often a grant is inspected while something in it vanishes. The growing
/// pauses in between give a build or a deletion about five seconds to finish.
const MAX_INSPECTIONS: u32 = 10;

fn inspect_tree(
    root: &Path,
    project_dir: &str,
    boundaries: &[PathBuf],
    anchors: &mut BTreeSet<PathBuf>,
    git: &mut GitMetadata,
) -> Result<()> {
    // What is gone may have moved to a folder that was inspected before, so
    // only an inspection that has seen everything counts.
    for attempt in 0..MAX_INSPECTIONS {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(5 << attempt));
        }
        let mut found = GitMetadata::default();
        if inspect_tree_once(root, project_dir, boundaries, anchors, &mut found)? {
            git.directories.extend(found.directories);
            git.missing.extend(found.missing);
            git.linked_files.extend(found.linked_files);
            return Ok(());
        }
    }
    Err(unavailable(format!(
        "{} keeps changing during Seatbelt preflight",
        root.display()
    )))
}

// Hard links must all belong to the same grant. Cargo, for example, commonly
// links target/debug/foo to target/debug/deps/foo-<hash>. An alias across a
// read-only or hidden subtree cannot safely be granted.
//
// Returns false when a file or folder vanished before it could be inspected.
fn inspect_tree_once(
    root: &Path,
    project_dir: &str,
    boundaries: &[PathBuf],
    anchors: &mut BTreeSet<PathBuf>,
    git: &mut GitMetadata,
) -> Result<bool> {
    let device = root.metadata().map_err(unavailable)?.dev();
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let mut links = BTreeMap::new();
    let mut complete = true;
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                complete = false;
                continue;
            }
            // Another user closed it. A command runs as this user, so it can
            // neither open it up nor enter it, which the lookup of "." shows.
            Err(e)
                if e.kind() == ErrorKind::PermissionDenied
                    && dir.symlink_metadata().is_ok_and(|meta| meta.uid() != uid)
                    && dir.join(".").symlink_metadata().is_err() =>
            {
                continue;
            }
            Err(e) => {
                return Err(unavailable(format!(
                    "cannot inspect {}: {e}",
                    dir.display()
                )));
            }
        };
        for entry in entries {
            let (meta, entry) = match entry.and_then(|entry| Ok((entry.metadata()?, entry))) {
                Ok(found) => found,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    complete = false;
                    continue;
                }
                Err(e) => return Err(unavailable(e)),
            };
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if meta.dev() != device {
                return Err(denied("Seatbelt cannot safely include a nested volume"));
            }
            let protected = name == ".git" || name == project_dir;
            if protected && meta.is_symlink() {
                return Err(denied("protected entries must not be symbolic links"));
            }
            if name == ".git" && meta.is_file() {
                git.inspect(&path)?;
            }
            if boundaries.contains(&path)
                || protected
                || matches!(name.as_str(), ".aws" | ".ssh" | ".gnupg" | ".kube")
            {
                anchors.extend(
                    dir.ancestors()
                        .take_while(|p| p.starts_with(root))
                        .map(PathBuf::from),
                );
            } else if meta.is_file() && meta.nlink() > 1 {
                git.linked_files.push(path);
                let (count, total) = links.entry(meta.ino()).or_insert((0_u64, meta.nlink()));
                if *total != meta.nlink() {
                    return Err(denied("file links changed during Seatbelt preflight"));
                }
                *count += 1;
            } else if meta.is_dir() {
                dirs.push(path);
            }
        }
    }
    if complete && links.values().any(|(count, total)| count != total) {
        return Err(denied(
            "Seatbelt cannot isolate a hard link across resource boundaries",
        ));
    }
    Ok(complete)
}

#[derive(Default)]
struct GitMetadata {
    directories: BTreeSet<PathBuf>,
    /// Targets of pointer files that do not exist.
    missing: Vec<PathBuf>,
    linked_files: Vec<PathBuf>,
}

impl GitMetadata {
    // A worktree or submodule may put its metadata in an ordinary directory
    // with no ".git" component. Protect the common directory as well.
    fn inspect(&mut self, file: &Path) -> Result<()> {
        if let Some(target) = self.pointer(file, "gitdir:")? {
            if let Some(common) = self.pointer(&target.join("commondir"), "")? {
                self.directories.insert(common);
            }
            self.directories.insert(target);
        }
        Ok(())
    }

    fn pointer(&mut self, file: &Path, prefix: &str) -> Result<Option<PathBuf>> {
        let handle = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(file)
        {
            Ok(handle) => handle,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && prefix.is_empty() => {
                return Ok(None);
            }
            Err(e) => return Err(unavailable(e)),
        };
        if !handle.metadata().map_err(unavailable)?.is_file() {
            return Err(denied("invalid Git pointer file"));
        }
        let mut value = String::new();
        handle
            .take(65537)
            .read_to_string(&mut value)
            .map_err(unavailable)?;
        if value.len() > 65536 {
            return Err(denied("oversized Git pointer file"));
        }
        let Some(target) = value.trim().strip_prefix(prefix).map(str::trim) else {
            return Ok(None);
        };
        if target.is_empty() || target.contains(['\0', '\r', '\n']) {
            return Err(denied("invalid Git pointer target"));
        }
        let path = file.parent().expect("Git file parent").join(target);
        let path = match path.canonicalize() {
            Ok(path) => path,
            // A worktree that was moved, or created on another system, can
            // name a folder that does not exist here.
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                self.missing.push(missing_path(&path)?);
                return Ok(None);
            }
            Err(e) => return Err(unavailable(e)),
        };
        if !path.is_dir() {
            return Err(denied("invalid Git metadata directory"));
        }
        Ok(Some(path))
    }
}

/// Where a missing `path` would be created: the part that exists is resolved,
/// and the rest must be plain names, not a link without a target.
fn missing_path(path: &Path) -> Result<PathBuf> {
    let mut existing = PathBuf::new();
    let mut parts = path.components();
    while let Some(part) = parts.next() {
        let next = existing.join(part);
        match next.canonicalize() {
            Ok(next) => existing = next,
            Err(_)
                if next.symlink_metadata().is_err()
                    && parts.clone().all(|p| matches!(p, Component::Normal(_))) =>
            {
                return Ok(next.join(parts.as_path()));
            }
            Err(e) => {
                return Err(unavailable(format!(
                    "cannot resolve the Git pointer target {}: {e}",
                    path.display()
                )));
            }
        }
    }
    Err(unavailable(
        "a Git pointer changed during Seatbelt preflight",
    ))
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
