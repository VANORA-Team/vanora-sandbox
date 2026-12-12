//! Translate the immutable host policy into an MXC 1.0.0 one-shot request.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf, Prefix},
    time::Duration,
};

use agent_sandbox_core::{
    HostError, NetworkMode, ResourcePolicy, environment::private_session_paths,
};
use serde_json::json;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle,
};

use super::{
    denied,
    launcher::{Area, Helper, Request},
};

fn local(path: &Path) -> Result<PathBuf, HostError> {
    let text = path
        .to_str()
        .ok_or_else(|| denied("MXC paths must be Unicode"))?;
    let path = Path::new(text.strip_prefix(r"\\?\").unwrap_or(text));
    if !matches!(path.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))
        || !path.is_absolute()
        || path.parent().is_none()
        || path.components().skip(2).any(|part| {
            !matches!(part, Component::Normal(_))
                || part.as_os_str().to_str().is_none_or(|name| {
                    name.contains([':', '*', '?', '\0']) || name.ends_with([' ', '.'])
                })
        })
    {
        return Err(denied(
            "MXC requires an absolute local non-root path without aliases, alternate streams or globs",
        ));
    }
    Ok(path.to_owned())
}

pub fn canonical(path: &Path) -> Result<PathBuf, HostError> {
    let path = local(path)?;
    let resolved = local(&fs::canonicalize(&path).map_err(denied)?)?;
    if !within(&path, &resolved) || !within(&resolved, &path) {
        return Err(denied(format!(
            "MXC path resolves through a junction or alias: {}",
            path.display()
        )));
    }
    Ok(resolved)
}

pub fn within(path: &Path, root: &Path) -> bool {
    let key = |p: &Path| {
        p.to_string_lossy()
            .replace('/', r"\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    let a = key(path);
    let b = key(root);
    a == b || a.starts_with(&format!(r"{b}\"))
}

fn inspect(path: &Path, hold: bool) -> Result<File, HostError> {
    let sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | if hold { 0 } else { FILE_SHARE_DELETE };
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(sharing)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|err| denied(format!("cannot bind {}: {err}", path.display())))?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(denied(io::Error::last_os_error()));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.nNumberOfLinks > 1 {
        return Err(denied(format!(
            "MXC cannot isolate a reparse point or hard-link alias: {}",
            path.display()
        )));
    }
    Ok(file)
}

pub fn lock_directory(path: &Path) -> Result<File, HostError> {
    let file = inspect(&canonical(path)?, true)?;
    if !file.metadata().map_err(denied)?.is_dir() {
        return Err(denied("expected a directory"));
    }
    Ok(file)
}

pub struct Policy {
    pub workspace: PathBuf,
    pub resources: ResourcePolicy,
    pub read_only: bool,
    _guards: Vec<File>,
}

impl Policy {
    pub fn new(
        workspace: &Path,
        read_only: bool,
        resources: &ResourcePolicy,
    ) -> Result<Self, HostError> {
        if !resources.domains.is_empty() {
            return Err(denied(
                "MXC proxy-only would permit private-network ingress",
            ));
        }
        if read_only && !resources.write_roots.is_empty() {
            return Err(denied("extra writes in a read-only session"));
        }
        let workspace = canonical(workspace)?;
        let mut resources = resources.clone();
        let mut guards = Vec::new();
        for path in resources
            .read_roots
            .iter_mut()
            .chain(&mut resources.write_roots)
            .chain(&mut resources.tool_roots)
        {
            *path = canonical(path)?;
        }
        for path in resources
            .deny_read
            .iter_mut()
            .chain(&mut resources.deny_write)
        {
            *path = local(path)?;
        }
        let home = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .ok_or_else(|| denied("Windows profile unavailable"))?;
        for path in std::iter::once(&workspace)
            .chain(&resources.read_roots)
            .chain(&resources.tool_roots)
            .chain(&resources.write_roots)
        {
            if within(&home, path)
                || resources
                    .deny_read
                    .iter()
                    .any(|blocked| within(path, blocked))
            {
                return Err(denied(
                    "MXC grant conflicts with a blocked path or covers the whole user profile",
                ));
            }
            guards.push(lock_directory(path)?);
        }
        for path in resources
            .write_roots
            .iter()
            .chain((!read_only).then_some(&workspace))
        {
            if resources
                .deny_write
                .iter()
                .chain(&resources.read_roots)
                .chain(&resources.tool_roots)
                .any(|blocked| within(path, blocked))
                || path.components().any(|part| {
                    PROTECTED
                        .iter()
                        .any(|entry| part.as_os_str().eq_ignore_ascii_case(entry))
                })
            {
                return Err(denied("write grant inside a protected path"));
            }
        }
        Ok(Self {
            workspace,
            resources,
            read_only,
            _guards: guards,
        })
    }

    pub fn cwd(&self, path: &Path) -> Result<PathBuf, HostError> {
        let cwd = canonical(path)?;
        if !cwd.is_dir()
            || !within(&cwd, &self.workspace)
            || self
                .resources
                .deny_read
                .iter()
                .any(|path| within(&cwd, path))
        {
            return Err(denied(
                "working directory is outside the permitted workspace",
            ));
        }
        Ok(cwd)
    }

    pub fn paths(&self, helper: &Helper) -> Vec<PathBuf> {
        let system = helper.system.join("System32");
        let mut paths = vec![system.clone(), system.join(r"WindowsPowerShell\v1.0")];
        for tool in &self.resources.tool_roots {
            paths.extend(
                [tool.clone(), tool.join("bin"), tool.join("cmd")]
                    .into_iter()
                    .filter(|p| p.is_dir()),
            );
        }
        // Only retain host PATH entries already covered by a granted tool root
        // or a system program installation. Never turn PATH into a new grant.
        let mut allowed = self.resources.tool_roots.clone();
        for key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(path) = std::env::var_os(key) {
                allowed.push(path.into());
            }
        }
        for path in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
            if path.is_absolute()
                && allowed.iter().any(|root| within(&path, root))
                && !paths.contains(&path)
            {
                if let Ok(resolved) = canonical(&path) {
                    paths.push(resolved);
                }
            }
        }
        paths
    }

    pub fn request(
        &self,
        helper: &Helper,
        line: String,
        cwd: &Path,
        env: &BTreeMap<String, String>,
        network: NetworkMode,
        timeout: Option<Duration>,
    ) -> Result<Request, HostError> {
        let cwd = self.cwd(cwd)?;
        let r = &self.resources;
        let mut write = r.write_roots.clone();
        let mut read = r.read_roots.clone();
        read.extend(r.tool_roots.iter().cloned());
        if self.read_only {
            read.push(self.workspace.clone());
        } else {
            write.push(self.workspace.clone());
        }
        if write.iter().any(|root| {
            within(&helper.executable, root)
                || within(root, &helper.system)
                || within(&helper.system, root)
        }) {
            return Err(denied(
                "MXC installation and system directories must be outside writable roots",
            ));
        }
        let mut blocked = r.deny_read.iter().cloned().collect::<BTreeSet<_>>();
        let mut protected = r.deny_write.iter().cloned().collect::<BTreeSet<_>>();
        let mut guards = vec![lock_directory(&cwd)?];
        for root in &write {
            scan(root, &mut protected, &mut guards)?;
        }
        for path in protected {
            if write.iter().any(|root| within(root, &path)) {
                return Err(denied("a nested grant overrides a protected entry"));
            }
            if !write.iter().any(|root| within(&path, root))
                || blocked.iter().any(|root| within(&path, root))
            {
                continue;
            }
            match fs::symlink_metadata(&path) {
                Ok(_) => {
                    let path = canonical(&path)?;
                    guards.push(inspect(&path, true)?);
                    read.push(path);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    blocked.insert(path);
                }
                Err(error) => return Err(denied(error)),
            }
        }
        for path in &blocked {
            if path.try_exists().map_err(denied)? {
                guards.push(inspect(&canonical(path)?, true)?);
            }
        }
        let area = Area::new(&[read.as_slice(), write.as_slice()].concat())?;
        if blocked
            .iter()
            .chain(&r.deny_write)
            .any(|path| within(&area.work, path))
        {
            return Err(denied("MXC private directory overlaps a denied root"));
        }
        let env = self.environment(helper, &area, env)?;
        let request_path = area.root.join("request.json");
        blocked.insert(request_path);
        write.push(area.work.clone());
        let egress = match network {
            NetworkMode::Offline => "deny",
            NetworkMode::Unrestricted => "allow",
            NetworkMode::ProxyOnly => {
                return Err(denied(
                    "MXC cannot restrict ingress while allowing a host proxy",
                ));
            }
        };
        let ms = timeout
            .map(|t| u32::try_from(t.as_millis().max(1)).map_err(denied))
            .transpose()?
            .unwrap_or(0);
        // Windows PowerShell loads Win32k during DLL initialization. Keep
        // desktop objects isolated and deny clipboard, system changes and
        // input injection independently of the Win32k switch.
        let config = json!({
            "version":"1.0.0","containment":"processcontainer",
            "lifecycle":{"destroyOnExit":true,"preservePolicy":false},
            "process":{"commandLine":line,"cwd":cwd,"env":env,"inheritDefaultEnv":false,"timeout":ms},
            "filesystem":{"readwritePaths":write,"readonlyPaths":read,"deniedPaths":blocked},
            "network":{"egress":{"default":egress},"ingress":{"default":"deny","hostLoopback":"deny"}},
            "fallback":{"allowDaclMutation":false},
            "ui":{"disable":false,"clipboard":"none","injection":false},
            "processContainer":{"ui":{"isolation":"container","desktopSystemControl":false,"systemSettings":"none","ime":false}}
        });
        area.seal(config, guards)
    }

    fn environment(
        &self,
        helper: &Helper,
        area: &Area,
        env: &BTreeMap<String, String>,
    ) -> Result<Vec<String>, HostError> {
        let mut values = env.clone();
        values.extend(private_session_paths(&area.work));
        if let Some(home) = env.get("RUSTUP_HOME") {
            if self
                .resources
                .tool_roots
                .iter()
                .any(|p| within(Path::new(home), p))
            {
                values.insert(
                    "RUSTUP_HOME".into(),
                    canonical(Path::new(home))?.display().to_string(),
                );
            }
        }
        let count = values
            .get("GIT_CONFIG_COUNT")
            .map_or(Ok(0), |n| n.parse::<usize>())
            .map_err(denied)?;
        if count > agent_sandbox_core::command::MAX_GIT_SAFE_DIRECTORIES {
            return Err(denied("too many Git trust entries"));
        }
        for i in 0..count {
            let root = values
                .get(&format!("GIT_CONFIG_VALUE_{i}"))
                .ok_or_else(|| denied("missing Git root"))?;
            if values
                .get(&format!("GIT_CONFIG_KEY_{i}"))
                .map(String::as_str)
                != Some("safe.directory")
                || root.contains('*')
                || {
                    let repo = canonical(Path::new(root))?;
                    !(within(&self.workspace, &repo) || within(&repo, &self.workspace))
                }
            {
                return Err(denied("Git trust must name an exact approved repository"));
            }
        }
        // Shell capture can contain unrelated GIT_CONFIG_VALUE_* data even
        // when the caller explicitly zeroed GIT_CONFIG_COUNT.
        for i in count..agent_sandbox_core::command::MAX_GIT_SAFE_DIRECTORIES {
            values.remove(&format!("GIT_CONFIG_KEY_{i}"));
            values.remove(&format!("GIT_CONFIG_VALUE_{i}"));
        }
        values.insert("GIT_CONFIG_COUNT".into(), count.to_string());
        let system = helper.system.join("System32");
        let home = area.work.join("home");
        for (key, path) in [
            ("TEMP", area.work.join("tmp")),
            ("TMP", area.work.join("tmp")),
            ("HOME", home.clone()),
            ("USERPROFILE", home.clone()),
            ("LOCALAPPDATA", home.join(r"AppData\Local")),
            ("APPDATA", home.join(r"AppData\Roaming")),
            ("SYSTEMROOT", helper.system.clone()),
            ("WINDIR", helper.system.clone()),
            ("COMSPEC", system.join("cmd.exe")),
            (
                "PSMODULEPATH",
                system.join(r"WindowsPowerShell\v1.0\Modules"),
            ),
        ] {
            values.insert(key.into(), path.display().to_string());
        }
        values.insert(
            "PATH".into(),
            std::env::join_paths(self.paths(helper))
                .map_err(denied)?
                .to_string_lossy()
                .into_owned(),
        );
        Ok(values
            .into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect())
    }
}

const PROTECTED: [&str; 3] = [".git", ".env", ".vanora"];

/// Walk all existing subdirectories. A depth or time cutoff here would
/// silently make nested repositories writable. Do not follow reparse points.
fn scan(
    root: &Path,
    protected: &mut BTreeSet<PathBuf>,
    guards: &mut Vec<File>,
) -> Result<(), HostError> {
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        protected.extend(PROTECTED.map(|name| dir.join(name)));
        for entry in fs::read_dir(&dir).map_err(denied)? {
            let entry = entry.map_err(denied)?;
            let path = entry.path();
            let metadata = entry.metadata().map_err(denied)?;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(denied(format!(
                    "cannot secure a reparse point: {}",
                    path.display()
                )));
            }
            if PROTECTED
                .iter()
                .any(|name| entry.file_name().eq_ignore_ascii_case(name))
            {
                guards.push(lock_directory(&dir)?);
                if entry.file_name().eq_ignore_ascii_case(".git") && metadata.is_file() {
                    guards.push(inspect(&path, true)?);
                    if let Some(target) = pointer(&path, "gitdir:")? {
                        if let Some(common) = pointer(&target.join("commondir"), "")? {
                            protected.insert(common);
                        }
                        protected.insert(target);
                    }
                }
            } else if metadata.is_dir() {
                pending.push(path);
            } else {
                inspect(&path, false)?;
            }
        }
    }
    Ok(())
}

fn pointer(file: &Path, prefix: &str) -> Result<Option<PathBuf>, HostError> {
    if !file.try_exists().map_err(denied)? {
        return Ok(None);
    }
    let guard = inspect(file, true)?;
    if guard.metadata().map_err(denied)?.len() > 65536 {
        return Err(denied("oversized Git pointer"));
    }
    let text = fs::read_to_string(file).map_err(denied)?;
    let Some(target) = text
        .trim()
        .strip_prefix(prefix)
        .map(str::trim)
        .filter(|p| !p.is_empty())
    else {
        return Ok(None);
    };
    // A worktree pointer is untrusted. Reject device/UNC names before
    // touching the target and never perform an ambient network lookup.
    let path =
        std::path::absolute(file.parent().expect("Git entry").join(target)).map_err(denied)?;
    let resolved = canonical(&path)?;
    if !resolved.is_dir() {
        return Err(denied("invalid Git metadata directory"));
    }
    Ok(Some(resolved))
}
