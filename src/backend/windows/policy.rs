//! Bind the approved roots and prepare inputs for a single MXC command.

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

use crate::contract::{HostError, NetworkMode, ResourcePolicy, environment::private_session_paths};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx,
};

use super::{
    denied,
    launcher::{Area, HostPaths, LaunchConfig, Request},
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

fn path_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', r"\")
        .trim_end_matches('\\')
        .to_lowercase()
}

pub fn within(path: &Path, root: &Path) -> bool {
    let a = path_key(path);
    let b = path_key(root);
    a == b || a.starts_with(&format!(r"{b}\"))
}

fn open_entry(path: &Path, hold: bool) -> Result<(File, u32), HostError> {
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
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(denied(format!(
            "cannot secure a reparse point: {}",
            path.display()
        )));
    }
    Ok((file, info.nNumberOfLinks))
}

fn pin_entry(path: &Path) -> Result<File, HostError> {
    let (file, links) = open_entry(path, true)?;
    if links > 1 {
        return Err(denied(format!(
            "MXC cannot isolate a hard-link alias of a protected path: {}",
            path.display()
        )));
    }
    Ok(file)
}

pub fn lock_directory(path: &Path) -> Result<File, HostError> {
    let file = pin_entry(&canonical(path)?)?;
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
        let managed_data = if let Some(checkout) = &mut resources.managed_checkout {
            *checkout = canonical(checkout)?;
            Some(
                crate::contract::validate_managed_workspace(checkout, &workspace, resources.layout)
                    .map_err(denied)?,
            )
        } else {
            None
        };
        for path in resources
            .read_roots
            .iter_mut()
            .chain(&mut resources.write_roots)
            .chain(&mut resources.tool_roots)
        {
            *path = canonical(path)?;
            if managed_data.is_some_and(|data| within(path, data) || within(data, path)) {
                return Err(denied("additional grant overlaps managed checkout data"));
            }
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
                .read_roots
                .iter()
                .any(|read| within(path, read) && within(read, path))
                || resources
                    .deny_write
                    .iter()
                    .chain(&resources.tool_roots)
                    .any(|blocked| within(path, blocked))
                || (managed_data.is_none() || path != &workspace)
                    && path.components().any(|part| {
                        [".git", resources.layout.project_dir]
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

    pub fn paths(&self, host: &HostPaths) -> Vec<PathBuf> {
        let system = host.system.join("System32");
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
        host: &HostPaths,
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
        if write
            .iter()
            .any(|root| within(root, &host.system) || within(&host.system, root))
        {
            return Err(denied(
                "the Windows directory must be outside writable roots",
            ));
        }
        let mut blocked = r.deny_read.iter().cloned().collect::<BTreeSet<_>>();
        let mut protected = r.deny_write.iter().cloned().collect::<BTreeSet<_>>();
        // ConPTY re-enters the host image. Protect the file without refusing
        // writes to the workspace containing it.
        protected.insert(host.executable.clone());
        let mut guards = vec![lock_directory(&cwd)?];
        let mut hard_links = HardLinks::default();
        // Scan each writable tree only once. MXC still receives every grant
        // so a read-only subtree can have a more specific write exception.
        write.sort_by_key(|root| root.components().count());
        for (index, root) in write.iter().enumerate() {
            if !write[..index].iter().any(|parent| within(root, parent)) {
                scan(
                    root,
                    r.layout.project_dir,
                    &mut protected,
                    &mut guards,
                    &mut hard_links,
                )?;
            }
        }
        // A read-only checkout may keep its metadata in a writable grant.
        // Check just the root entry without walking SDK or tool directories.
        if !write.is_empty() {
            for root in &read {
                let entry = root.join(".git");
                match fs::symlink_metadata(&entry) {
                    Ok(_) => protect_git_metadata(&entry, &mut protected, &mut guards)?,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(denied(error)),
                }
            }
        }
        hard_links.check(&write, &read, blocked.iter().chain(&protected))?;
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
                    guards.push(pin_entry(&path)?);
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
                guards.push(pin_entry(&canonical(path)?)?);
            }
        }
        let area = Area::new(read.iter().chain(&write))?;
        if blocked
            .iter()
            .chain(&r.deny_write)
            .any(|path| within(&area.work, path))
        {
            return Err(denied("MXC private directory overlaps a denied root"));
        }
        write.push(area.work.clone());
        let config = LaunchConfig {
            command: line,
            cwd: unicode_path(cwd)?,
            environment: self.environment(host, &area, env)?,
            timeout_ms: timeout
                .map(|t| u32::try_from(t.as_millis().max(1)).map_err(denied))
                .transpose()?,
            readwrite_paths: write
                .into_iter()
                .map(unicode_path)
                .collect::<Result<_, _>>()?,
            readonly_paths: read
                .into_iter()
                .map(unicode_path)
                .collect::<Result<_, _>>()?,
            denied_paths: blocked
                .into_iter()
                .map(unicode_path)
                .collect::<Result<_, _>>()?,
            network,
        };
        area.bind(config, guards)
    }

    fn environment(
        &self,
        host: &HostPaths,
        area: &Area,
        env: &BTreeMap<String, String>,
    ) -> Result<Vec<(String, String)>, HostError> {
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
        if count > crate::contract::command::MAX_GIT_SAFE_DIRECTORIES {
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
        for i in count..crate::contract::command::MAX_GIT_SAFE_DIRECTORIES {
            values.remove(&format!("GIT_CONFIG_KEY_{i}"));
            values.remove(&format!("GIT_CONFIG_VALUE_{i}"));
        }
        values.insert("GIT_CONFIG_COUNT".into(), count.to_string());
        let system = host.system.join("System32");
        let home = area.work.join("home");
        for (key, path) in [
            ("TEMP", area.work.join("tmp")),
            ("TMP", area.work.join("tmp")),
            ("HOME", home.clone()),
            ("USERPROFILE", home.clone()),
            ("LOCALAPPDATA", home.join(r"AppData\Local")),
            ("APPDATA", home.join(r"AppData\Roaming")),
            ("SYSTEMROOT", host.system.clone()),
            ("WINDIR", host.system.clone()),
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
            std::env::join_paths(self.paths(host))
                .map_err(denied)?
                .to_string_lossy()
                .into_owned(),
        );
        Ok(values.into_iter().collect())
    }
}

fn unicode_path(path: PathBuf) -> Result<String, HostError> {
    path.into_os_string()
        .into_string()
        .map_err(|_| denied("MXC paths must be Unicode"))
}

#[derive(Default)]
struct HardLinks(BTreeMap<(u64, [u8; 16]), LinkGroup>);

struct LinkGroup {
    total: u32,
    paths: BTreeSet<PathBuf>,
}

impl HardLinks {
    fn record(&mut self, path: PathBuf, file: &File, total: u32) -> Result<(), HostError> {
        // The full file ID identifies an object on NTFS and ReFS.
        let mut info = FILE_ID_INFO::default();
        // SAFETY: The file handle is live and the buffer matches FileIdInfo.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                (&raw mut info).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        } == 0
        {
            return Err(denied(format!(
                "cannot identify hard link {}: {}",
                path.display(),
                io::Error::last_os_error()
            )));
        }
        let group = self
            .0
            .entry((info.VolumeSerialNumber, info.FileId.Identifier))
            .or_insert_with(|| LinkGroup {
                total,
                paths: BTreeSet::new(),
            });
        if group.total != total {
            return Err(denied(format!(
                "hard links changed during MXC preflight: {}",
                path.display()
            )));
        }
        group.paths.insert(path);
        Ok(())
    }

    fn check<'a>(
        self,
        write: &[PathBuf],
        read: &[PathBuf],
        protected: impl Iterator<Item = &'a PathBuf>,
    ) -> Result<(), HostError> {
        if self.0.is_empty() {
            return Ok(());
        }
        let protected: BTreeSet<_> = protected.map(|path| path_key(path)).collect();
        // MXC permissions apply to names. Require every name of the file to
        // be accounted for and writable under the effective policy.
        for group in self.0.into_values() {
            if group.paths.len() != group.total as usize
                || group.paths.iter().any(|path| {
                    path.ancestors()
                        .any(|parent| protected.contains(&path_key(parent)))
                        || read.iter().filter(|root| within(path, root)).any(|root| {
                            !write.iter().any(|grant| {
                                within(path, grant) && within(grant, root) && !within(root, grant)
                            })
                        })
                })
            {
                let path = group.paths.first().expect("observed hard link");
                return Err(denied(format!(
                    "MXC cannot account for every hard link within writable paths: {}",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

/// Walk all existing subdirectories. A depth or time cutoff here would
/// silently make nested repositories writable. Do not follow reparse points.
fn scan(
    root: &Path,
    project_dir: &str,
    protected: &mut BTreeSet<PathBuf>,
    guards: &mut Vec<File>,
    hard_links: &mut HardLinks,
) -> Result<(), HostError> {
    let names = [".git", project_dir];
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        protected.extend(names.map(|name| dir.join(name)));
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
            if names
                .iter()
                .any(|name| entry.file_name().eq_ignore_ascii_case(name))
            {
                guards.push(lock_directory(&dir)?);
                if entry.file_name().eq_ignore_ascii_case(".git") {
                    protect_git_metadata(&path, protected, guards)?;
                }
            } else if metadata.is_dir() {
                pending.push(path);
            } else {
                let (file, total) = open_entry(&path, false)?;
                if total > 1 {
                    hard_links.record(path, &file, total)?;
                }
            }
        }
    }
    Ok(())
}

fn protect_git_metadata(
    entry: &Path,
    protected: &mut BTreeSet<PathBuf>,
    guards: &mut Vec<File>,
) -> Result<(), HostError> {
    let guard = pin_entry(entry)?;
    let directory = if guard.metadata().map_err(denied)?.is_dir() {
        entry.to_owned()
    } else {
        let Some(target) = pointer(entry, "gitdir:", &guard)? else {
            return Ok(());
        };
        protected.insert(target.clone());
        target
    };
    guards.push(guard);
    // Both a real .git directory and a linked gitdir can share metadata.
    let common = directory.join("commondir");
    match fs::symlink_metadata(&common) {
        Ok(_) => {
            let guard = pin_entry(&common)?;
            if let Some(target) = pointer(&common, "", &guard)? {
                protected.insert(target);
            }
            guards.push(guard);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(denied(error)),
    }
    Ok(())
}

fn pointer(file: &Path, prefix: &str, guard: &File) -> Result<Option<PathBuf>, HostError> {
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
