//! Turns a resolved policy into Bubblewrap mounts, against the current
//! state of the file system.
//!
//! Symbolic links are resolved here, on the host, so every path in the plan
//! is canonical. Mount sources are pinned with openat2 before Bubblewrap
//! starts. PID 1 verifies the resulting view before forking the workload.

use super::policy::{HostContext, ResolvedPolicy, glob_match, is_glob, normalize};
use super::spec::MountOp;
use crate::contract::NetworkMode;
use std::collections::{BTreeSet, VecDeque};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

/// Lexical roots paired with their canonical form for one filesystem view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roots {
    /// Empty in a read-only session.
    pub write: Vec<(PathBuf, PathBuf)>,
    read: Vec<(PathBuf, PathBuf)>,
    /// The canonical workspace. A write root, except in a read-only session.
    pub workspace: PathBuf,
    pub(crate) workspace_lexical: PathBuf,
    host: HostContext,
}

impl Roots {
    pub fn resolve(policy: &ResolvedPolicy, host: &HostContext) -> Result<Self, String> {
        let managed_workspace = policy.managed_workspace();
        let boundaries = host.canonical_bind_boundaries(managed_workspace)?;
        let canonical_root = |root: &Path, kind: &str| -> Result<PathBuf, String> {
            let canonical = std::fs::canonicalize(root)
                .map_err(|error| format!("{kind} {} is not usable: {error}", root.display()))?;
            if !canonical.is_dir() {
                return Err(format!("{kind} {} is not a folder", root.display()));
            }
            boundaries.check_resolved(root, &canonical, kind)?;
            if kind == "write root"
                && managed_workspace.is_none_or(|managed| managed.root != root)
                && canonical
                    .iter()
                    .any(|name| name == ".git" || name == host.layout.project_dir || name == ".env")
            {
                return Err(format!(
                    "write root {} is inside a protected path",
                    canonical.display()
                ));
            }
            if kind == "write root"
                && [
                    "/usr", "/etc", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
                ]
                .iter()
                .any(|path| canonical.starts_with(path))
            {
                return Err(format!(
                    "write root {} overlaps the system runtime",
                    canonical.display()
                ));
            }
            Ok(canonical)
        };
        let mut write = Vec::new();
        for root in ResolvedPolicy::paths(&policy.policy.write_roots) {
            let canonical = canonical_root(&root, "write root")?;
            write.push((root, canonical));
        }
        let workspace_lexical = policy.workspace();
        let workspace = match write
            .iter()
            .find(|(lexical, _)| *lexical == workspace_lexical)
        {
            Some((_, canonical)) => canonical.clone(),
            // A read-only session. The workspace is bound over a hidden
            // folder like a write root, so the same checks apply.
            None => canonical_root(&workspace_lexical, "workspace")?,
        };
        let mut read = Vec::new();
        for root in ResolvedPolicy::paths(&policy.policy.read_roots) {
            if let Some(canonical) = canonical_existing(&root)? {
                if write.iter().any(|(_, path)| *path == canonical) {
                    return Err(format!(
                        "conflicting read and write roots at {}",
                        canonical.display()
                    ));
                }
                read.push((root, canonical));
            }
        }
        let roots = Self {
            write,
            read,
            workspace,
            workspace_lexical,
            host: host.clone(),
        };
        for path in ResolvedPolicy::paths(&policy.policy.deny_write) {
            let deny = roots.rebase(&path);
            if roots.write.iter().any(|(_, root)| {
                root.ancestors().any(|ancestor| {
                    if is_glob(&deny) {
                        glob_match(&deny.to_string_lossy(), &ancestor.to_string_lossy())
                    } else {
                        ancestor == deny
                    }
                })
            }) {
                return Err(format!(
                    "write root conflicts with denyWrite {}",
                    deny.display()
                ));
            }
        }
        for path in ResolvedPolicy::paths(&policy.policy.deny_read) {
            let deny = roots.rebase(&path);
            if roots
                .write
                .iter()
                .chain(&roots.read)
                .any(|(_, root)| root.starts_with(&deny))
            {
                return Err(format!("grant conflicts with denyRead {}", deny.display()));
            }
        }
        Ok(roots)
    }

    /// Rebase a lexical denial using the most specific root.
    pub fn rebase(&self, path: &Path) -> PathBuf {
        let workspace = (self.workspace_lexical.clone(), self.workspace.clone());
        self.write
            .iter()
            .chain(&self.read)
            .chain(std::iter::once(&workspace))
            .filter(|(lexical, _)| path.starts_with(lexical))
            .max_by_key(|(lexical, _)| lexical.components().count())
            .map(|(lexical, canonical)| {
                let tail = path.strip_prefix(lexical).expect("prefix");
                if tail.as_os_str().is_empty() {
                    canonical.clone()
                } else {
                    canonical.join(tail)
                }
            })
            .unwrap_or_else(|| path.to_path_buf())
    }

    fn writable(&self, path: &Path) -> bool {
        self.write.iter().any(|(_, write)| {
            path.starts_with(write)
                && !self
                    .read
                    .iter()
                    .any(|(_, read)| read.starts_with(write) && path.starts_with(read))
        })
    }

    /// A path a command may set as its working directory, in canonical form.
    pub fn working_directory(&self, cwd: &Path) -> Result<PathBuf, String> {
        let canonical = std::fs::canonicalize(cwd)
            .map_err(|error| format!("cwd {} is not usable: {error}", cwd.display()))?;
        if !canonical.is_dir() {
            return Err(format!("cwd {} is not a folder", cwd.display()));
        }
        let visible = self
            .write
            .iter()
            .chain(&self.read)
            .any(|(_, root)| canonical.starts_with(root));
        if !visible {
            return Err(format!(
                "cwd {} is outside the workspace and the policy's roots",
                cwd.display()
            ));
        }
        Ok(canonical)
    }
}

/// The protected entries under writable roots as they are on disk right now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DenyScan {
    /// Existing objects that get a read-only bind.
    pub existing: Vec<PathBuf>,
    /// Missing exact paths whose parent folder exists: they get a
    /// placeholder while a command runs.
    pub placeable: Vec<PathBuf>,
    /// Existing exact paths. One may be another session's
    /// placeholder, which that session removes when its command ends; the
    /// placeholder step adopts it so it stays while this command runs.
    pub existing_exact: Vec<PathBuf>,
    /// Canonical patterns, matched against canonical paths.
    pub patterns: Vec<String>,
}

impl DenyScan {
    pub fn scan(policy: &ResolvedPolicy, roots: &Roots) -> Result<Self, String> {
        let mut scan = Self::default();
        // A read-only session can write nothing on the host, so there is
        // nothing to protect and no placeholder to put in the workspace.
        if roots.write.is_empty() {
            return Ok(scan);
        }
        let git_existing = collect_git_paths(roots)?;
        // An empty user deny list cannot turn off the mandatory protections.
        // Guard absent names at every writable root for the command lifetime.
        let mut exact: Vec<_> = roots
            .write
            .iter()
            .flat_map(|(_, root)| {
                [".git", ".env", roots.host.layout.project_dir].map(|name| root.join(name))
            })
            .collect();
        // A missing denyRead target also needs a stable mount point for
        // the read mask. Otherwise the command could create it after launch.
        for deny in ResolvedPolicy::paths(&policy.policy.deny_write)
            .into_iter()
            .chain(ResolvedPolicy::paths(&policy.policy.deny_read))
        {
            if is_glob(&deny) {
                scan.patterns
                    .push(roots.rebase(&deny).to_string_lossy().into_owned());
            } else {
                let path = roots.rebase(&deny);
                if roots.writable(&path) {
                    exact.push(path);
                }
            }
        }
        exact.sort();
        exact.dedup();
        for path in exact {
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(format!(
                        "protected path {} is a symbolic link; replace it with a file or folder",
                        path.display()
                    ));
                }
                Ok(_) => {
                    scan.existing_exact.push(path.clone());
                    scan.existing.push(path);
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    let parent_exists = path
                        .parent()
                        .and_then(|parent| std::fs::symlink_metadata(parent).ok())
                        .is_some_and(|metadata| metadata.is_dir());
                    if !parent_exists {
                        return Err(format!(
                            "cannot enforce an exact denial without a parent directory: {}",
                            path.display()
                        ));
                    }
                    scan.placeable.push(path);
                }
                Err(error) => {
                    return Err(format!("cannot inspect {}: {error}", path.display()));
                }
            }
        }
        scan.existing.extend(git_existing);
        scan.existing.sort();
        scan.existing.dedup();
        if !scan.patterns.is_empty() {
            let matches = scan.pattern_matches(roots, &scan.existing)?;
            scan.existing.extend(matches);
            scan.existing.sort();
            scan.existing.dedup();
        }
        Ok(scan)
    }

    /// Files and folders below the write roots that match a pattern.
    /// Symbolic links are neither followed nor reported: a link carries no
    /// content of its own.
    ///
    /// Walking is the cost of a pattern, paid twice per command, so the walk
    /// skips what cannot hold a new match: a folder outside every pattern's
    /// literal start (`certs/*.pem` walks `certs` only), and the contents of
    /// a folder in `read_only` or of a matching folder, which are mounted
    /// read-only as a whole.
    pub fn pattern_matches(
        &self,
        roots: &Roots,
        read_only: &[PathBuf],
    ) -> Result<BTreeSet<PathBuf>, String> {
        let mut found = BTreeSet::new();
        if self.patterns.is_empty() {
            return Ok(found);
        }
        let read_only: BTreeSet<&PathBuf> = read_only.iter().collect();
        let prefixes: Vec<&str> = self
            .patterns
            .iter()
            .map(|pattern| &pattern[..pattern.find(['*', '?']).unwrap_or(pattern.len())])
            .collect();
        // Every path below `dir` starts with `dir/`, and every match with its
        // pattern's literal start, so a match below `dir` needs one of the
        // two to start with the other.
        let reachable = |dir: &Path| {
            let mut inside = dir.to_string_lossy().into_owned();
            inside.push('/');
            prefixes
                .iter()
                .any(|prefix| inside.starts_with(prefix) || prefix.starts_with(inside.as_str()))
        };
        let mut pending: Vec<PathBuf> = roots
            .write
            .iter()
            .map(|(_, root)| root.clone())
            .filter(|root| reachable(root))
            .collect();
        while let Some(dir) = pending.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) if error.kind() == ErrorKind::PermissionDenied => continue,
                Err(error) => return Err(format!("cannot list {}: {error}", dir.display())),
            };
            for entry in entries {
                let entry =
                    entry.map_err(|error| format!("cannot list {}: {error}", dir.display()))?;
                let path = entry.path();
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if file_type.is_symlink() || !roots.writable(&path) {
                    continue;
                }
                let text = path.to_string_lossy();
                if self
                    .patterns
                    .iter()
                    .any(|pattern| glob_match(pattern, &text))
                {
                    found.insert(path);
                } else if file_type.is_dir() && !read_only.contains(&path) && reachable(&path) {
                    pending.push(path);
                }
            }
        }
        Ok(found)
    }

    /// New matches for denyWrite patterns are quarantined after execution.
    pub fn created_since(&self, roots: &Roots) -> Result<Vec<PathBuf>, String> {
        let before: BTreeSet<&PathBuf> = self.existing.iter().collect();
        let mut created: Vec<PathBuf> = self
            .pattern_matches(roots, &self.existing)?
            .into_iter()
            .filter(|path| !before.contains(path))
            .collect();
        // A folder that is moved away takes its contents with it.
        created.sort();
        let mut outermost: Vec<PathBuf> = Vec::new();
        for path in created {
            if !outermost.iter().any(|parent| path.starts_with(parent)) {
                outermost.push(path);
            }
        }
        Ok(outermost)
    }
}

/// The mount plan for one command, in the order the runner applies it:
/// hidden folders, binds (parents first), read-only protections, then
/// `denyRead` masks, which win over everything before them.
pub fn plan_mounts(
    policy: &ResolvedPolicy,
    roots: &Roots,
    deny: &DenyScan,
    network: NetworkMode,
) -> Result<Vec<MountOp>, String> {
    let mut hidden: Vec<PathBuf> = Vec::new();
    for root in &policy.hidden_roots {
        match canonical_existing(root)? {
            Some(path) if path.is_dir() => {
                if path == Path::new("/") {
                    return Err(format!("hidden root {} resolves to /", root.display()));
                }
                hidden.push(path);
            }
            _ => {}
        }
    }
    hidden.sort();
    hidden.dedup();
    let mut outer_hidden: Vec<PathBuf> = Vec::new();
    for path in hidden {
        if !outer_hidden.iter().any(|parent| path.starts_with(parent)) {
            outer_hidden.push(path);
        }
    }
    // Resolve the host's boundaries again at plan time: a configuration or
    // credential path can change even when a canonical bind source has not.
    let boundaries = roots
        .host
        .canonical_bind_boundaries(policy.managed_workspace())?;
    let mut binds = Vec::new();
    for (lexical, path) in &roots.write {
        boundaries.check_resolved(lexical, path, "write root")?;
        binds.push((path.clone(), true));
    }
    // A read-only session binds the workspace too: it may sit below a hidden
    // folder or below /tmp, which the session's private one covers.
    if !binds.iter().any(|(root, _)| *root == roots.workspace) {
        boundaries.check_resolved(&roots.workspace_lexical, &roots.workspace, "workspace")?;
        binds.push((roots.workspace.clone(), false));
    }
    // Every grant needs its own pin. A read-only ancestor may have a
    // writable child with another read-only grant below it.
    for (lexical, path) in &roots.read {
        boundaries.check_resolved(lexical, path, "read root")?;
        binds.push((path.clone(), false));
    }
    if network == NetworkMode::Unrestricted {
        // Name resolution needs the resolver configuration, which on many
        // systems is a link into /run.
        for file in ["/etc/resolv.conf", "/etc/hosts"] {
            if let Some(path) = canonical_existing(Path::new(file))? {
                boundaries.check_resolved(Path::new(file), &path, "resolver configuration")?;
                binds.push((path, false));
            }
        }
    }
    binds.sort_by(|a, b| {
        a.0.components()
            .count()
            .cmp(&b.0.components().count())
            .then_with(|| a.0.cmp(&b.0))
    });
    binds.dedup_by(|a, b| a.0 == b.0);
    reject_mount_aliases(&binds)?;

    let mut plan: Vec<MountOp> = outer_hidden
        .iter()
        .map(|target| MountOp::Hide {
            target: target.clone(),
        })
        .collect();
    plan.extend(
        binds
            .into_iter()
            .map(|(path, writable)| MountOp::Bind { path, writable }),
    );
    plan.extend(
        deny.existing
            .iter()
            .chain(deny.placeable.iter())
            .map(|path| MountOp::ReadOnly { path: path.clone() }),
    );
    for path in ResolvedPolicy::paths(&policy.policy.deny_read) {
        let path = roots.rebase(&path);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!(
                    "denyRead path {} is a symbolic link",
                    path.display()
                ));
            }
            Ok(metadata) => {
                // A read mask cannot protect aliases in other readable mounts.
                inspect_protected_links(
                    &path,
                    |_| false,
                    |file, _| Err(format!("protected file {} has hard links", file.display())),
                )?;
                plan.push(if metadata.is_dir() {
                    MountOp::Hide { target: path }
                } else {
                    MountOp::HideFile { target: path }
                });
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot inspect {}: {error}", path.display())),
        }
    }
    Ok(plan)
}

/// Bubblewrap binds recursively. An existing mount at or below an
/// authorized directory could otherwise expose an unrelated filesystem
/// (including a second view of a protected subtree) under that grant.
fn reject_mount_aliases(binds: &[(PathBuf, bool)]) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let roots: Vec<_> = binds
        .iter()
        .map(|(root, _)| root)
        .filter(|root| root.is_dir())
        .collect();
    let table = std::fs::read("/proc/self/mountinfo")
        .map_err(|error| format!("cannot inspect sandbox mount aliases: {error}"))?;
    for line in table
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let name = line
            .split(|byte| *byte == b' ')
            .nth(4)
            .ok_or("invalid Linux mountinfo entry")?;
        // mountinfo encodes whitespace and backslashes as octal escapes.
        let mut bytes = Vec::with_capacity(name.len());
        let mut chars = name.iter().copied();
        while let Some(byte) = chars.next() {
            if byte == b'\\' {
                let mut value = 0u8;
                for _ in 0..3 {
                    let digit = chars
                        .next()
                        .filter(|byte| (b'0'..=b'7').contains(byte))
                        .ok_or("invalid Linux mountinfo escape")?;
                    value = (value << 3) | (digit - b'0');
                }
                bytes.push(value);
            } else {
                bytes.push(byte);
            }
        }
        let mounted = Path::new(std::ffi::OsStr::from_bytes(&bytes));
        if roots.iter().any(|root| mounted.starts_with(root)) {
            return Err(format!(
                "sandbox grant contains a mount at {}",
                mounted.display()
            ));
        }
    }
    Ok(())
}

const MAX_GITDIR_POINTER_BYTES: u64 = 64 * 1024;
const MAX_GITMODULES_BYTES: u64 = 256 * 1024;
const MAX_GITMODULES_DEPTH: usize = 4;
const MAX_GITMODULES_ENTRIES: usize = 512;
/// Every real directory below a writable root must be considered, including
/// build caches and undeclared submodules. A time or depth cutoff would make
/// the ability to modify metadata depend on unrelated files in the checkout.
fn collect_git_paths(roots: &Roots) -> Result<Vec<PathBuf>, String> {
    let write_roots: Vec<PathBuf> = roots
        .write
        .iter()
        .map(|(_, canonical)| canonical.clone())
        .collect();
    let mut found = Vec::new();
    for root in &write_roots {
        collect_gitmodules_entries(root, &write_roots, &mut found)?;
        walk_writable(root, |entry| {
            let name = entry.file_name();
            if name == ".git" {
                inspect_git_entry(&entry.path(), &write_roots, &mut found)
                    .map_err(io::Error::other)?;
            } else if name == ".env" || name == roots.host.layout.project_dir {
                found.push(entry.path());
            } else {
                return Ok(true);
            }
            Ok(false)
        })?;
    }
    // A separately granted checkout can keep its Git metadata in a
    // writable root even when the checkout itself is mounted read-only.
    for (_, path) in &roots.read {
        if path.is_dir() && !write_roots.iter().any(|root| path.starts_with(root)) {
            inspect_git_entry(&path.join(".git"), &write_roots, &mut found)?;
        }
    }
    Ok(without_covered_git_paths(found))
}

fn inspect_git_entry(
    dot_git: &Path,
    write_roots: &[PathBuf],
    found: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let metadata = match std::fs::symlink_metadata(dot_git) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("cannot inspect {}: {error}", dot_git.display())),
    };
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "protected path {} is a symbolic link",
            dot_git.display()
        ));
    }
    if write_roots.iter().any(|root| dot_git.starts_with(root)) {
        found.push(dot_git.to_path_buf());
    }
    let directory = if metadata.is_dir() {
        dot_git.to_path_buf()
    } else if metadata.is_file() {
        let Some(target) = git_pointer(dot_git, "gitdir: ")? else {
            return Ok(());
        };
        target
    } else {
        return Err(format!("invalid Git entry {}", dot_git.display()));
    };
    // Resolve the common directory even when the per-worktree directory
    // is outside the writable grants. The two can be on different mounts.
    let common = git_pointer(&directory.join("commondir"), "")?;
    for target in std::iter::once(directory).chain(common) {
        if write_roots.iter().any(|root| root.starts_with(&target)) {
            return Err(format!(
                "write root overlaps Git metadata {}",
                target.display()
            ));
        }
        if target != dot_git && write_roots.iter().any(|root| target.starts_with(root)) {
            found.push(target);
        }
    }
    Ok(())
}

fn git_pointer(file: &Path, prefix: &str) -> Result<Option<PathBuf>, String> {
    let failed = |error| format!("cannot inspect Git pointer {}: {error}", file.display());
    let handle = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(file)
    {
        Ok(handle) => handle,
        Err(error) if error.kind() == ErrorKind::NotFound && prefix.is_empty() => return Ok(None),
        Err(error) => return Err(failed(error)),
    };
    if !handle.metadata().map_err(failed)?.is_file() {
        return Err(format!("invalid Git pointer {}", file.display()));
    }
    let mut contents = String::new();
    handle
        .take(MAX_GITDIR_POINTER_BYTES + 1)
        .read_to_string(&mut contents)
        .map_err(failed)?;
    if contents.len() as u64 > MAX_GITDIR_POINTER_BYTES {
        return Err(format!("oversized Git pointer {}", file.display()));
    }
    // Spaces on either end of a Git path can name a different directory.
    let Some(target) = contents.trim_end_matches(['\r', '\n']).strip_prefix(prefix) else {
        return Ok(None);
    };
    if target.is_empty() {
        return Err(format!("empty Git pointer {}", file.display()));
    }
    let path = file.parent().expect("Git pointer parent").join(target);
    // Check the original traversal before folding '..' so a symlink cannot
    // redirect it to a different directory than the one we protect.
    let directory = super::namespaces::open_path(&path).map_err(failed)?;
    if !directory.metadata().map_err(failed)?.is_dir() {
        return Err(format!("invalid Git metadata directory {}", path.display()));
    }
    Ok(Some(normalize(&path)?))
}

fn collect_gitmodules_entries(
    root: &Path,
    write_roots: &[PathBuf],
    found: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let mut queue = VecDeque::from([(root.to_path_buf(), 0usize)]);
    let mut visited = BTreeSet::from([root.to_path_buf()]);
    let mut processed = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        let gitmodules = dir.join(".gitmodules");
        let Ok(metadata) = std::fs::symlink_metadata(&gitmodules) else {
            continue;
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_GITMODULES_BYTES
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&gitmodules) else {
            continue;
        };
        for relative in parse_gitmodules_paths(&text) {
            if processed >= MAX_GITMODULES_ENTRIES {
                return Ok(());
            }
            processed += 1;
            let Some(sub_dir) = resolve_submodule_dir(&dir, &relative, write_roots) else {
                continue;
            };
            inspect_git_entry(&sub_dir.join(".git"), write_roots, found)?;
            if depth < MAX_GITMODULES_DEPTH && visited.insert(sub_dir.clone()) {
                queue.push_back((sub_dir, depth + 1));
            }
        }
    }
    Ok(())
}

/// Resolves a relative submodule directory inside `write_roots` without leaving
/// symlink components in the returned path (which the runner's `openat2`
/// rejects with `ELOOP`).
fn resolve_submodule_dir(base: &Path, relative: &Path, write_roots: &[PathBuf]) -> Option<PathBuf> {
    let candidate = base.join(relative);
    let mut current = base.to_path_buf();
    let mut saw_symlink = false;
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return None;
        };
        current.push(part);
        let metadata = std::fs::symlink_metadata(&current).ok()?;
        if metadata.file_type().is_symlink() {
            saw_symlink = true;
            break;
        }
        if !metadata.is_dir() {
            return None;
        }
    }
    let resolved = if saw_symlink {
        let canonical = std::fs::canonicalize(&candidate).ok()?;
        if !canonical.is_dir() {
            return None;
        }
        canonical
    } else {
        candidate
    };
    write_roots
        .iter()
        .any(|root| resolved != *root && resolved.starts_with(root))
        .then_some(resolved)
}

/// Extracts sanitized relative `path = ...` values from `[submodule ...]`
/// sections of a `.gitmodules` file.
fn parse_gitmodules_paths(text: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut in_submodule = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(after_open) = line.strip_prefix('[') {
            if let Some(close) = after_open.find(']') {
                let header = after_open[..close].trim();
                in_submodule = header
                    .split(|ch: char| ch.is_ascii_whitespace() || ch == '"')
                    .next()
                    .is_some_and(|section| section.eq_ignore_ascii_case("submodule"));
            }
            continue;
        }
        if !in_submodule {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("path") {
            continue;
        }
        let Some(parsed) = parse_git_config_value(value) else {
            continue;
        };
        if let Some(relative) = sanitize_relative_path(&parsed) {
            paths.push(relative);
            if paths.len() >= MAX_GITMODULES_ENTRIES {
                break;
            }
        }
    }
    paths
}

fn parse_git_config_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => return (!out.is_empty()).then_some(out),
                '\\' => {
                    let escaped = chars.next()?;
                    out.push(escaped);
                }
                _ => out.push(ch),
            }
        }
        return None;
    }
    let without_comment = trimmed
        .split_once(['#', ';'])
        .map_or(trimmed, |(value, _)| value)
        .trim_end();
    (!without_comment.is_empty()).then(|| without_comment.to_owned())
}

fn sanitize_relative_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains(['\0', '\r', '\n']) {
        return None;
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return None;
    }
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!clean.as_os_str().is_empty()).then_some(clean)
}

/// Visit entries outside protected subtrees. The visitor returns whether to
/// descend and can see an entry twice if a concurrent rename causes a rescan.
fn walk_writable(
    root: &Path,
    mut visit: impl FnMut(&std::fs::DirEntry) -> io::Result<bool>,
) -> Result<(), String> {
    let mut pending = vec![root.to_path_buf()];
    let mut restarted = false;
    while let Some(dir) = pending.pop() {
        let mut scan = || -> io::Result<()> {
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                if visit(&entry)? && entry.file_type()?.is_dir() {
                    pending.push(entry.path());
                }
            }
            Ok(())
        };
        match scan() {
            Ok(()) => {}
            // A build or worktree cleanup may have moved a queued directory.
            // Rescan from the root to find a renamed subtree at its new path.
            Err(error) if !restarted && error.kind() == ErrorKind::NotFound => {
                restarted = true;
                pending.clear();
                pending.push(root.to_path_buf());
            }
            Err(error) => {
                return Err(format!(
                    "cannot inspect writable folder {}: {error}",
                    dir.display()
                ));
            }
        }
    }
    Ok(())
}

/// A read-only bind only protects that name. Local Git clones often share
/// objects with a repository outside the sandbox. Check whether another
/// name for the same inode actually occurs in a writable part of the view.
pub(super) fn check_write_aliases(mounts: &[MountOp], session_tmp: &Path) -> Result<(), String> {
    let writable: BTreeSet<&Path> = mounts
        .iter()
        .filter_map(|mount| match mount {
            MountOp::Bind {
                path,
                writable: true,
            } => Some(path.as_path()),
            _ => None,
        })
        .chain([session_tmp])
        .collect();
    let mut protected = BTreeSet::new();
    let mut linked = BTreeSet::new();
    for mount in mounts {
        let (path, grant) = match mount {
            MountOp::ReadOnly { path } => (path, false),
            MountOp::Bind {
                path,
                writable: false,
            } => (path, true),
            _ => continue,
        };
        protected.insert(path.as_path());
        // A nested write bind carves out an ordinary read grant, but never
        // a mandatory protection. Inspect each writable region separately.
        inspect_protected_links(
            path,
            |p| grant && writable.contains(p),
            |_, meta| {
                linked.insert((meta.dev(), meta.ino()));
                Ok(())
            },
        )?;
    }
    if linked.is_empty() {
        return Ok(());
    }
    for root in writable {
        walk_writable(root, |entry| {
            let path = entry.path();
            if protected.contains(path.as_path()) {
                return Ok(false);
            }
            let meta = entry.metadata()?;
            if meta.is_file() && linked.contains(&(meta.dev(), meta.ino())) {
                return Err(io::Error::other(format!(
                    "writable hard link to a protected file at {}",
                    path.display()
                )));
            }
            Ok(meta.is_dir())
        })?;
    }
    Ok(())
}

fn inspect_protected_links(
    path: &Path,
    skip: impl Fn(&Path) -> bool,
    mut on_link: impl FnMut(&Path, &std::fs::Metadata) -> Result<(), String>,
) -> Result<(), String> {
    super::namespaces::open_path(path)
        .map_err(|error| format!("cannot pin protected path {}: {error}", path.display()))?;
    let mut pending = vec![path.to_path_buf()];
    while let Some(current) = pending.pop() {
        let failed = |error| {
            format!(
                "cannot inspect protected path {}: {error}",
                current.display()
            )
        };
        let metadata = std::fs::symlink_metadata(&current).map_err(failed)?;
        if current == path && metadata.file_type().is_symlink() {
            return Err(format!(
                "protected path {} is a symbolic link",
                path.display()
            ));
        }
        if metadata.is_file() && metadata.nlink() > 1 {
            on_link(&current, &metadata)?;
        }
        if metadata.is_dir() {
            for entry in std::fs::read_dir(&current).map_err(failed)? {
                let path = entry.map_err(failed)?.path();
                if !skip(&path) {
                    pending.push(path);
                }
            }
        }
    }
    Ok(())
}

/// Sorts and deduplicates `found`, omitting entries already inside a protected
/// directory (for example `.git/modules/sub` when `.git` is already mounted
/// read-only recursively).
fn without_covered_git_paths(mut found: Vec<PathBuf>) -> Vec<PathBuf> {
    found.sort();
    found.dedup();
    let dirs: Vec<PathBuf> = found
        .iter()
        .filter(|path| std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()))
        .cloned()
        .collect();
    found.retain(|path| !dirs.iter().any(|dir| path != dir && path.starts_with(dir)));
    found
}

fn canonical_existing(path: &Path) -> Result<Option<PathBuf>, String> {
    match std::fs::canonicalize(path) {
        Ok(path) => Ok(Some(path)),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(None)
        }
        // A root the user cannot read is invisible either way.
        Err(error) if error.kind() == ErrorKind::PermissionDenied => Ok(None),
        Err(error) => Err(format!("cannot resolve {}: {error}", path.display())),
    }
}

#[cfg(all(test, unix))]
// Tests change one field of a default policy at a time.
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::super::policy::LinuxPolicyConfig;
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("sandbox-plan-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn setup(config: LinuxPolicyConfig) -> (Temp, ResolvedPolicy, Roots) {
        let temp = Temp::new();
        let home = temp.0.join("home/u");
        let workspace = home.join("proj");
        fs::create_dir_all(workspace.join(".git")).unwrap();
        fs::create_dir_all(home.join(".cargo/bin")).unwrap();
        let host = HostContext {
            layout: crate::HostLayout::default(),
            home: home.clone(),
            runtime_dir: None,
            state_dir: home.join(".local/state/agent-sandbox"),
            protected_files: vec![home.join(".config/agent-sandbox/linux-policy.json")],
        };
        let mut config = config;
        config.hidden_roots = vec![temp.0.join("home").to_string_lossy().into_owned()];
        let policy = ResolvedPolicy::resolve(&config, &workspace, &host).unwrap();
        let roots = Roots::resolve(&policy, &host).unwrap();
        (temp, policy, roots)
    }

    #[test]
    fn missing_git_is_guarded_while_submodules_and_nested_git_are_protected() {
        let mut config = LinuxPolicyConfig::default();
        config.deny_write = vec![".env".into()];
        let (temp, policy, roots) = setup(config);
        let workspace = temp.0.join("home/u/proj");

        // Reserve all three protected names before a command can create them.
        fs::remove_dir_all(workspace.join(".git")).unwrap();
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        assert!(deny.existing.is_empty());
        assert_eq!(
            deny.placeable,
            vec![
                workspace.join(".agent-sandbox"),
                workspace.join(".env"),
                workspace.join(".git")
            ]
        );

        // Re-create top-level `.git` with a submodule declared in `.gitmodules`,
        // an uninitialized submodule, a quoted submodule path, a custom gitdir
        // inside the workspace, and an undeclared nested repository.
        fs::create_dir_all(workspace.join(".git/modules/sub")).unwrap();
        fs::create_dir_all(workspace.join("sub")).unwrap();
        fs::write(workspace.join("sub/.git"), "gitdir: ../.git/modules/sub\n").unwrap();
        fs::create_dir_all(workspace.join("libs/my sub/.git")).unwrap();
        fs::create_dir_all(workspace.join("uninit")).unwrap();
        fs::create_dir_all(workspace.join("vendor/lib/.git")).unwrap();
        fs::create_dir_all(workspace.join("custom-meta/repo")).unwrap();
        fs::create_dir_all(workspace.join("work")).unwrap();
        fs::write(workspace.join("work/.git"), "gitdir: ../custom-meta/repo\n").unwrap();
        fs::write(
            workspace.join(".gitmodules"),
            r#"
[submodule "sub"]
    path = sub
    url = https://example.invalid/sub.git
[submodule "quoted"]
    path = "libs/my sub"
[submodule "uninit"]
    path = uninit
[submodule "escape"]
    path = ../outside
"#,
        )
        .unwrap();

        let deny = DenyScan::scan(&policy, &roots).unwrap();
        assert_eq!(
            deny.existing,
            vec![
                workspace.join(".git"),
                workspace.join("custom-meta/repo"),
                workspace.join("libs/my sub/.git"),
                workspace.join("sub/.git"),
                workspace.join("vendor/lib/.git"),
                workspace.join("work/.git"),
            ]
        );
        // Uninitialized submodule `.git` is never turned into a placeholder.
        assert!(!deny.placeable.contains(&workspace.join("uninit/.git")));
        assert!(!deny.existing_exact.contains(&workspace.join("sub/.git")));

        // A symlinked submodule `.git` fails closed.
        fs::remove_file(workspace.join("sub/.git")).unwrap();
        symlink("/etc/hostname", workspace.join("sub/.git")).unwrap();
        assert!(
            DenyScan::scan(&policy, &roots)
                .unwrap_err()
                .contains("symbolic link")
        );
    }

    #[test]
    fn planned_binds_respect_canonical_host_config_locations() {
        let temp = Temp::new();
        let home = temp.0.join("home");
        let workspace = home.join("workspace");
        let config_dir = home.join("config");
        let settings_dir = home.join("settings");
        let optional_dir = home.join("optional");
        for dir in [&workspace, &config_dir, &settings_dir, &optional_dir] {
            fs::create_dir_all(dir).unwrap();
        }
        let home_alias = temp.0.join("home-alias");
        symlink(&home, &home_alias).unwrap();
        let settings_file = settings_dir.join("sandbox.json");
        fs::write(&settings_file, b"{}").unwrap();
        symlink(&settings_file, config_dir.join("sandbox.json")).unwrap();
        let host = HostContext {
            layout: crate::HostLayout::default(),
            home,
            runtime_dir: None,
            state_dir: temp.0.join("state"),
            protected_files: vec![
                home_alias.join("optional/missing/linux-policy.json"),
                home_alias.join("config/sandbox.json"),
            ],
        };
        for dir in [&optional_dir, &config_dir, &settings_dir] {
            let config = LinuxPolicyConfig {
                read_roots: vec![dir.to_string_lossy().into_owned()],
                ..Default::default()
            };
            let policy = ResolvedPolicy::resolve(&config, &workspace, &host).unwrap();
            let roots = Roots::resolve(&policy, &host).unwrap();
            let error = plan_mounts(&policy, &roots, &DenyScan::default(), NetworkMode::Offline)
                .unwrap_err();
            assert!(
                error.contains("read root") && error.contains("sandbox configuration"),
                "{error}"
            );

            let config = LinuxPolicyConfig {
                write_roots: vec![dir.to_string_lossy().into_owned()],
                ..Default::default()
            };
            let policy = ResolvedPolicy::resolve(&config, &workspace, &host).unwrap();
            let error = Roots::resolve(&policy, &host).unwrap_err();
            assert!(
                error.contains("write root") && error.contains("sandbox configuration"),
                "{error}"
            );
        }
    }

    #[test]
    fn canonical_read_only_workspaces_cannot_overlap_home_credentials_or_state() {
        let temp = Temp::new();
        let home = temp.0.join("home");
        let home_alias = temp.0.join("home-alias");
        fs::create_dir(&home).unwrap();
        symlink(&home, &home_alias).unwrap();
        let host = HostContext {
            layout: crate::HostLayout::default(),
            home: home_alias.clone(),
            runtime_dir: None,
            state_dir: home_alias.join("state"),
            protected_files: vec![],
        };
        for (dir, label) in [
            (".ssh/profiles", "home credential path"),
            ("state/sessions", "sandbox state folder"),
        ] {
            let workspace = home.join(dir);
            fs::create_dir_all(&workspace).unwrap();
            let policy = ResolvedPolicy::resolve(&LinuxPolicyConfig::default(), &workspace, &host)
                .unwrap()
                .read_only()
                .unwrap();
            let error = Roots::resolve(&policy, &host).unwrap_err();
            assert!(
                error.contains("workspace") && error.contains(label),
                "{error}"
            );
        }
    }

    // Only a host-created checkout can cross the data directory boundary.
    // Exercise the final mount plan, including the workspace's read bind.
    #[test]
    fn managed_checkout_exposes_only_the_selected_workspace() {
        use crate::contract::ResourcePolicy;

        let (_temp, _, roots) = setup(LinuxPolicyConfig::default());
        let host = &roots.host;
        let data = host.home.join(".agent-sandbox");
        let checkout = data.join("tasks/run/checkout");
        let workspace = checkout.join("src");
        fs::create_dir_all(workspace.join(".agent-sandbox")).unwrap();
        let resources = ResourcePolicy {
            managed_checkout: Some(checkout.clone()),
            ..Default::default()
        };
        let plan = |root: &Path, read_only, resources: &ResourcePolicy| {
            let policy = ResolvedPolicy::for_host(
                LinuxPolicyConfig::default(),
                root,
                host,
                read_only,
                resources,
            )?;
            let roots = Roots::resolve(&policy, host)?;
            let deny = DenyScan::scan(&policy, &roots)?;
            plan_mounts(&policy, &roots, &deny, NetworkMode::Offline)
        };
        for read_only in [false, true] {
            let mounts = plan(&workspace, read_only, &resources).unwrap();
            let visible: Vec<_> = mounts
                .iter()
                .filter_map(|op| match op {
                    MountOp::Bind { path, writable } => Some((path, *writable)),
                    _ => None,
                })
                .collect();
            assert_eq!(visible, [(&workspace, !read_only)]);
            if !read_only {
                assert!(mounts.contains(&MountOp::ReadOnly {
                    path: workspace.join(".agent-sandbox"),
                }));
            }
        }
        let alias = checkout.join("link");
        symlink(&workspace, &alias).unwrap();
        for root in [data, workspace.join(".agent-sandbox"), alias] {
            assert!(
                plan(&root, false, &resources).is_err(),
                "{}",
                root.display()
            );
        }
        let mut extra = resources.clone();
        extra.read_roots.push(checkout.clone());
        assert!(plan(&workspace, false, &extra).is_err());
        let untrusted = serde_json::json!({ "managedCheckout": checkout });
        let decoded = serde_json::from_value::<ResourcePolicy>(untrusted).unwrap_or_default();
        assert!(plan(&workspace, true, &decoded).is_err());

        // A checkout can also live outside the application's data directory.
        // The grant for its selected workspace must not expose the whole checkout.
        let external = host.home.join("tasks/checkout");
        let selected = external.join("src");
        fs::create_dir_all(&selected).unwrap();
        let mut delegated = ResourcePolicy {
            managed_checkout: Some(external.clone()),
            ..Default::default()
        };
        plan(&selected, false, &delegated).unwrap();
        delegated.read_roots.push(external);
        assert!(plan(&selected, false, &delegated).is_err());

        // A credential alias introduced after approval still takes priority.
        symlink(&workspace, host.home.join(".ssh")).unwrap();
        assert!(plan(&workspace, false, &resources).is_err());
    }

    #[test]
    fn patterns_report_new_matches_for_quarantine() {
        let mut config = LinuxPolicyConfig::default();
        config.deny_write = vec![".env".into(), "*.pem".into(), "missing/.env".into()];
        let (temp, policy, roots) = setup(config);
        let workspace = temp.0.join("home/u/proj");
        fs::write(workspace.join("old.pem"), b"x").unwrap();
        // An exact denial cannot wait until after the command has run.
        assert!(DenyScan::scan(&policy, &roots).is_err());
        fs::create_dir(workspace.join("missing")).unwrap();
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        assert!(deny.existing.contains(&workspace.join("old.pem")));
        assert!(deny.placeable.contains(&workspace.join("missing/.env")));
        fs::create_dir_all(workspace.join("sub")).unwrap();
        fs::write(workspace.join("sub/new.pem"), b"x").unwrap();
        assert_eq!(
            deny.created_since(&roots).unwrap(),
            vec![workspace.join("sub/new.pem")]
        );
    }

    #[test]
    fn pattern_walk_skips_what_cannot_hold_a_new_match() {
        let mut config = LinuxPolicyConfig::default();
        config.deny_write = vec!["certs/*.pem".into(), "*.key".into()];
        let (temp, policy, roots) = setup(config);
        let workspace = temp.0.join("home/u/proj");
        for dir in ["certs/deep", "other", "vault.key", ".git/objects"] {
            fs::create_dir_all(workspace.join(dir)).unwrap();
        }
        for file in [
            "certs/a.pem",
            "certs/deep/b.pem",
            "other/c.pem",
            "other/d.key",
            "vault.key/inner.key",
            ".git/objects/e.key",
        ] {
            fs::write(workspace.join(file), b"x").unwrap();
        }
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        // `.git` and a matching folder are read-only as a whole, so nothing
        // inside them is listed; `other/c.pem` is outside `certs`.
        assert_eq!(
            deny.existing,
            [
                "certs/a.pem",
                "certs/deep/b.pem",
                ".git",
                "other/d.key",
                "vault.key"
            ]
            .map(|path| workspace.join(path))
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
        );
        fs::write(workspace.join("other/f.pem"), b"x").unwrap();
        fs::write(workspace.join("certs/deep/g.pem"), b"x").unwrap();
        assert_eq!(
            deny.created_since(&roots).unwrap(),
            vec![workspace.join("certs/deep/g.pem")]
        );
    }

    #[test]
    fn working_directory_must_be_visible() {
        let (temp, _, roots) = setup(LinuxPolicyConfig::default());
        let workspace = temp.0.join("home/u/proj");
        assert_eq!(roots.working_directory(&workspace).unwrap(), workspace);
        assert!(roots.working_directory(&temp.0.join("home/u")).is_err());
    }

    #[test]
    fn read_roots_below_tmp_are_bound_read_only_over_private_tmp() {
        let external_tmp =
            Temp(PathBuf::from("/tmp").join(format!("sandbox-plan-ro-{}", uuid::Uuid::new_v4())));
        fs::create_dir_all(&external_tmp.0).unwrap();
        let canonical_ro = fs::canonicalize(&external_tmp.0).unwrap();

        let mut config = LinuxPolicyConfig::default();
        config.read_roots = vec![canonical_ro.to_string_lossy().into_owned()];
        let (_temp, policy, roots) = setup(config);
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        let plan = plan_mounts(&policy, &roots, &deny, NetworkMode::Offline).unwrap();
        assert!(
            plan.contains(&MountOp::Bind {
                path: canonical_ro,
                writable: false,
            }),
            "read root below /tmp must receive an explicit read-only bind: {plan:?}"
        );
    }
}
