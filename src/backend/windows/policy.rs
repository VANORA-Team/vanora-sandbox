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
    sync::{Condvar, Mutex, PoisonError},
    thread,
    time::Duration,
};

use crate::contract::{
    HostError, NetworkMode, ResourcePolicy,
    environment::private_session_paths,
    git_index::{Entrance, entrance, submodule_folders},
};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, NTSTATUS, STATUS_DELETE_PENDING},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx,
    },
};

use super::{
    denied, image,
    launcher::{Area, HostPaths, LaunchConfig, Request},
    placeholder, transient,
};

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn RtlGetLastNtStatus() -> NTSTATUS;
}

/// Whether a lookup failed because the entry no longer exists. This must
/// directly follow the failed call.
///
/// A deleted entry stays listed until its last handle closes. Until then
/// Windows answers `ERROR_ACCESS_DENIED`, as for a real denial. Only the
/// native status of the call tells the two apart.
fn vanished(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
            // SAFETY: The function only reads the status of the calling thread.
            && unsafe { RtlGetLastNtStatus() } == STATUS_DELETE_PENDING
}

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
    resolve(path)?.ok_or_else(|| missing(path))
}

fn missing(path: &Path) -> HostError {
    denied(format!("{} does not exist", path.display()))
}

/// The canonical path, or `None` if nothing exists there.
fn resolve(path: &Path) -> Result<Option<PathBuf>, HostError> {
    let path = local(path)?;
    let resolved = match fs::canonicalize(&path) {
        Ok(resolved) => local(&resolved)?,
        Err(error) if vanished(&error) => return Ok(None),
        Err(error) => return Err(denied(error)),
    };
    if !within(&path, &resolved) || !within(&resolved, &path) {
        return Err(denied(format!(
            "MXC path resolves through a junction or alias: {}",
            path.display()
        )));
    }
    Ok(Some(resolved))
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

/// `None` means that the entry no longer exists.
fn open_entry(path: &Path, hold: bool) -> Result<Option<(File, u32)>, HostError> {
    let sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | if hold { 0 } else { FILE_SHARE_DELETE };
    let file = match OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(sharing)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if vanished(&error) => return Ok(None),
        Err(error) => {
            return Err(denied(format!("cannot bind {}: {error}", path.display())));
        }
    };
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
    Ok(Some((file, info.nNumberOfLinks)))
}

fn pin_entry(path: &Path) -> Result<Option<File>, HostError> {
    let Some((file, links)) = open_entry(path, true)? else {
        return Ok(None);
    };
    if links > 1 {
        return Err(denied(format!(
            "MXC cannot isolate a hard-link alias of a protected path: {}",
            path.display()
        )));
    }
    Ok(Some(file))
}

fn pin_directory(path: &Path) -> Result<Option<File>, HostError> {
    let Some(path) = resolve(path)? else {
        return Ok(None);
    };
    let Some(file) = pin_entry(&path)? else {
        return Ok(None);
    };
    if !file.metadata().map_err(denied)?.is_dir() {
        return Err(denied("expected a directory"));
    }
    Ok(Some(file))
}

pub fn lock_directory(path: &Path) -> Result<File, HostError> {
    pin_directory(path)?.ok_or_else(|| missing(path))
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
        let blocked = r.deny_read.iter().cloned().collect::<BTreeSet<_>>();
        let mut protected: Protected = r
            .deny_write
            .iter()
            .map(|path| (path.clone(), Missing::File))
            .collect();
        // ConPTY re-enters the host image. Protect the file without refusing
        // writes to the workspace containing it. Terminals then start a copy,
        // also from a read-only workspace that commands could write to before.
        protected.insert(host.executable.clone(), Missing::File);
        for root in &write {
            for name in [".git", r.layout.project_dir] {
                protected.insert(root.join(name), Missing::Folder);
            }
        }
        if write
            .iter()
            .chain([&self.workspace])
            .any(|root| within(&host.executable, root))
        {
            image::expose();
        }
        let mut guards = vec![lock_directory(&cwd)?];
        let mut hard_links = HardLinks::default();
        // Scan each writable tree only once. MXC still receives every grant
        // so a read-only subtree can have a more specific write exception.
        write.sort_by_key(|root| root.components().count());
        for (index, root) in write.iter().enumerate() {
            if write[..index].iter().any(|parent| within(root, parent)) {
                continue;
            }
            for entry in scan(root, r.layout.project_dir, &mut hard_links)? {
                // The open folder also keeps the ones above it in place.
                guards.extend(pin_directory(entry.parent().expect("entry of a folder"))?);
                if entry
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case(".git"))
                {
                    protect_git_metadata(&entry, &mut protected, &mut guards)?;
                }
                protected.entry(entry).or_insert(Missing::Nothing);
            }
            for folder in submodule_folders(root).map_err(denied)? {
                // A root in there has a protected `.git` of its own.
                if write.iter().any(|root| within(root, &folder)) {
                    continue;
                }
                match entrance(root, &folder) {
                    // The walk has found the repository itself.
                    Ok(None | Some(Entrance::Repository(_))) => {}
                    Ok(Some(Entrance::Entry(path) | Entrance::Missing(path))) => {
                        protected.insert(path, Missing::Folder);
                    }
                    Err((path, error)) => {
                        return Err(denied(format!(
                            "cannot inspect {}: {error}",
                            path.display()
                        )));
                    }
                }
            }
        }
        // A read-only checkout may keep its metadata in a writable grant.
        // Check just the root entry without walking SDK or tool directories.
        if !write.is_empty() {
            for root in &read {
                protect_git_metadata(&root.join(".git"), &mut protected, &mut guards)?;
            }
        }
        hard_links.check(&write, &read, blocked.iter().chain(protected.keys()))?;
        let area = Area::new(read.iter().chain(&write))?;
        // Nothing can change below a protected folder. Look up parents by key
        // instead of comparing every pair.
        let mut covered: BTreeSet<_> = blocked.iter().map(|path| path_key(path)).collect();
        let mut read_only = Vec::new();
        let mut placeholders = Vec::new();
        for (path, missing) in protected {
            if write.iter().any(|root| within(root, &path)) {
                return Err(denied("a nested grant overrides a protected entry"));
            }
            if !write.iter().any(|root| within(&path, root)) || is_covered(&path, &covered) {
                continue;
            }
            if missing != Missing::Nothing && may_be_placeholder(&path)? {
                placeholders.push((path.clone(), missing == Missing::Folder));
            }
            covered.insert(path_key(&path));
            read_only.push((path, missing));
        }
        for path in &blocked {
            if write.iter().any(|root| within(path, root))
                && !path
                    .parent()
                    .is_some_and(|parent| is_covered(parent, &covered))
                && may_be_placeholder(path)?
            {
                placeholders.push((path.clone(), false));
            }
        }
        placeholder::take(&area.root, &placeholders)?;
        for (path, missing) in read_only {
            if let Some((guard, path)) = pin_entry(&path)?.zip(resolve(&path)?) {
                guards.push(guard);
                read.push(path);
            } else if missing != Missing::Nothing {
                return Err(transient(denied(format!(
                    "{} disappeared during MXC preflight",
                    path.display()
                ))));
            }
        }
        for path in &blocked {
            if let Some(path) = resolve(path)? {
                guards.extend(pin_entry(&path)?);
            }
        }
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

/// The entries that commands cannot change.
type Protected = BTreeMap<PathBuf, Missing>;

/// What takes the place of a protected entry that does not exist. MXC refuses
/// to create a denied name, but not to rename something to it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Missing {
    /// The walk has found the entry. If it is gone, nothing needs protection.
    Nothing,
    /// The policy names the path, which may be meant for a file.
    File,
    Folder,
}

fn is_covered(path: &Path, covered: &BTreeSet<String>) -> bool {
    path.ancestors()
        .any(|parent| covered.contains(&path_key(parent)))
}

/// Whether the entry is missing, or as empty as the placeholder of another
/// command, which has to stay as long as this one runs.
fn may_be_placeholder(path: &Path) -> Result<bool, HostError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            Ok(fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none()))
        }
        Ok(metadata) => Ok(metadata.len() == 0),
        Err(error) if vanished(&error) => Ok(true),
        Err(error) => Err(denied(error)),
    }
}

fn unicode_path(path: PathBuf) -> Result<String, HostError> {
    path.into_os_string()
        .into_string()
        .map_err(|_| denied("MXC paths must be Unicode"))
}

/// The full file ID identifies an object on NTFS and ReFS.
pub type FileId = (u64, [u8; 16]);

pub fn file_id(file: &File) -> io::Result<FileId> {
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
        return Err(io::Error::last_os_error());
    }
    Ok((info.VolumeSerialNumber, info.FileId.Identifier))
}

fn link_id(path: &Path, file: &File) -> Result<FileId, HostError> {
    file_id(file).map_err(|error| {
        denied(format!(
            "cannot identify hard link {}: {error}",
            path.display()
        ))
    })
}

#[derive(Default)]
struct HardLinks(BTreeMap<FileId, LinkGroup>);

struct LinkGroup {
    /// `None` if the walk has seen different numbers.
    total: Option<usize>,
    paths: BTreeSet<PathBuf>,
}

impl LinkGroup {
    fn complete(&self) -> bool {
        self.total == Some(self.paths.len())
    }

    /// Look at the recorded names again. Files can be deleted or replaced
    /// during the walk, so its numbers can come from different moments.
    fn recount(&mut self, id: FileId) -> Result<(), HostError> {
        let mut total = 0;
        for path in std::mem::take(&mut self.paths) {
            let Some((file, links)) = open_entry(&path, false)? else {
                continue;
            };
            if link_id(&path, &file)? == id {
                total = links as usize;
                self.paths.insert(path);
            } else if links > 1 {
                return Err(transient(denied(format!(
                    "hard links changed during MXC preflight: {}",
                    path.display()
                ))));
            }
        }
        // A file with a single name is not an alias.
        if total == 1 {
            total = 0;
            self.paths.clear();
        }
        self.total = Some(total);
        Ok(())
    }
}

impl HardLinks {
    fn record(&mut self, id: FileId, path: PathBuf, total: usize) {
        let group = self.0.entry(id).or_insert_with(|| LinkGroup {
            total: Some(total),
            paths: BTreeSet::new(),
        });
        group.total = group.total.filter(|known| *known == total);
        group.paths.insert(path);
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
        for (id, mut group) in self.0 {
            if !group.complete() {
                group.recount(id)?;
            }
            if !group.complete()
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
                let error = denied(format!(
                    "MXC cannot account for every hard link within writable paths: {}",
                    path.display()
                ));
                // A build can add a name to a folder that the walk has left.
                return Err(if group.complete() {
                    error
                } else {
                    transient(error)
                });
            }
        }
        Ok(())
    }
}

/// Finds the existing repositories and settings folders below `root`, and the
/// files with several names.
///
/// Walk all existing subdirectories. A depth or time cutoff here would
/// silently make nested repositories writable. Do not follow reparse points.
/// Other programs can delete entries meanwhile. What has gone needs no rule.
///
/// Counting the names of a file means opening it, which takes most of the
/// time. Windows can do that for several files at once.
fn scan(
    root: &Path,
    project_dir: &str,
    hard_links: &mut HardLinks,
) -> Result<Vec<PathBuf>, HostError> {
    #[derive(Default)]
    struct Progress {
        pending: Vec<PathBuf>,
        /// Folders being read. They can still add others.
        active: usize,
        found: Vec<PathBuf>,
        error: Option<HostError>,
    }
    let progress = Mutex::new((
        Progress {
            pending: vec![root.to_owned()],
            ..Default::default()
        },
        hard_links,
    ));
    let changed = Condvar::new();
    let work = || {
        let mut state = progress.lock().unwrap_or_else(PoisonError::into_inner);
        while state.0.error.is_none() {
            let Some(dir) = state.0.pending.pop() else {
                if state.0.active == 0 {
                    break;
                }
                state = changed.wait(state).unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            state.0.active += 1;
            drop(state);
            let contents = read_folder(&dir, dir == root, project_dir);
            state = progress.lock().unwrap_or_else(PoisonError::into_inner);
            let (progress, hard_links) = &mut *state;
            progress.active -= 1;
            match contents {
                Ok(contents) => {
                    progress.pending.extend(contents.folders);
                    progress.found.extend(contents.protected);
                    for (id, path, total) in contents.links {
                        hard_links.record(id, path, total);
                    }
                }
                Err(error) => progress.error = Some(error),
            }
            changed.notify_all();
        }
    };
    let threads = thread::available_parallelism().map_or(1, |count| count.get().min(8));
    thread::scope(|scope| {
        for _ in 1..threads {
            scope.spawn(work);
        }
        work();
    });
    let (progress, _) = progress
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    match progress.error {
        Some(error) => Err(error),
        None => Ok(progress.found),
    }
}

#[derive(Default)]
struct Contents {
    folders: Vec<PathBuf>,
    protected: Vec<PathBuf>,
    links: Vec<(FileId, PathBuf, usize)>,
}

fn read_folder(dir: &Path, is_root: bool, project_dir: &str) -> Result<Contents, HostError> {
    let mut contents = Contents::default();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if vanished(&error) && !is_root => return Ok(contents),
        Err(error) => return Err(denied(error)),
    };
    for entry in entries {
        let entry = entry.map_err(denied)?;
        let path = entry.path();
        let metadata = entry.metadata().map_err(denied)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(denied(format!(
                "cannot secure a reparse point: {}",
                path.display()
            )));
        }
        if [".git", project_dir]
            .iter()
            .any(|name| entry.file_name().eq_ignore_ascii_case(name))
        {
            contents.protected.push(path);
        } else if metadata.is_dir() {
            contents.folders.push(path);
        } else if let Some((file, total)) = open_entry(&path, false)? {
            if total > 1 {
                contents
                    .links
                    .push((link_id(&path, &file)?, path, total as usize));
            }
        }
    }
    Ok(contents)
}

fn protect_git_metadata(
    entry: &Path,
    protected: &mut Protected,
    guards: &mut Vec<File>,
) -> Result<(), HostError> {
    let Some(guard) = pin_entry(entry)? else {
        return Ok(());
    };
    let directory = if guard.metadata().map_err(denied)?.is_dir() {
        entry.to_owned()
    } else {
        let Some(target) = pointer(entry, "gitdir:", &guard)? else {
            return Ok(());
        };
        protected.insert(target.clone(), Missing::Folder);
        target
    };
    guards.push(guard);
    // Both a real .git directory and a linked gitdir can share metadata.
    let common = directory.join("commondir");
    if let Some(guard) = pin_entry(&common)? {
        if let Some(target) = pointer(&common, "", &guard)? {
            protected.insert(target, Missing::Folder);
        }
        guards.push(guard);
    }
    Ok(())
}

/// The directory to protect because Git finds metadata through `file`.
fn pointer(file: &Path, prefix: &str, guard: &File) -> Result<Option<PathBuf>, HostError> {
    if guard.metadata().map_err(denied)?.len() > 65536 {
        return Err(denied("oversized Git pointer"));
    }
    let text = match fs::read_to_string(file) {
        Ok(text) => text,
        Err(error) if vanished(&error) => return Ok(None),
        Err(error) => return Err(denied(error)),
    };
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
    let Some(resolved) = resolve(&path)? else {
        return first_missing(&path).map(Some);
    };
    if !resolved.is_dir() {
        return Err(denied("invalid Git metadata directory"));
    }
    Ok(Some(resolved))
}

/// A worktree or submodule can point to a repository that was moved, deleted
/// or left on another machine. A command must not create the repository in its
/// place, because Git on the host would then trust its configuration. The first
/// missing folder on the way gets a placeholder.
fn first_missing(path: &Path) -> Result<PathBuf, HostError> {
    let mut missing = path;
    while let (Some(parent), Some(name)) = (missing.parent(), missing.file_name()) {
        match fs::canonicalize(parent) {
            Ok(mut existing) => {
                // A file in this place must not make room for a folder.
                if existing.is_dir() {
                    existing.push(name);
                }
                // A folder on a network drive is outside every grant.
                return Ok(local(&existing).unwrap_or_else(|_| path.to_owned()));
            }
            Err(error) if vanished(&error) => missing = parent,
            Err(error) => return Err(denied(error)),
        }
    }
    Ok(missing.to_owned())
}
