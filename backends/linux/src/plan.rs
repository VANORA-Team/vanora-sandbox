//! Turns a resolved policy into the runner's mount plan, against the current
//! state of the file system.
//!
//! Symbolic links are resolved here, on the host, so every path in the plan
//! is canonical. The runner then refuses to follow any symbolic link while it
//! mounts, so a link a command plants between planning and mounting makes the
//! next command fail instead of redirecting a mount.

use crate::policy::{HostContext, ResolvedPolicy, glob_match, is_glob, normalize};
use crate::spec::MountOp;
use agent_sandbox_core::NetworkMode;
use std::collections::{BTreeSet, VecDeque};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

/// Lexical write roots paired with their canonical form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roots {
    /// Empty in a read-only session.
    pub write: Vec<(PathBuf, PathBuf)>,
    /// The canonical workspace. A write root, except in a read-only session.
    pub workspace: PathBuf,
    pub(crate) workspace_lexical: PathBuf,
    host: HostContext,
}

impl Roots {
    pub fn resolve(policy: &ResolvedPolicy, host: &HostContext) -> Result<Self, String> {
        let boundaries = host.canonical_bind_boundaries()?;
        let canonical_root = |root: &Path, kind: &str| -> Result<PathBuf, String> {
            let canonical = std::fs::canonicalize(root)
                .map_err(|error| format!("{kind} {} is not usable: {error}", root.display()))?;
            if !canonical.is_dir() {
                return Err(format!("{kind} {} is not a folder", root.display()));
            }
            boundaries.check_resolved(root, &canonical, kind)?;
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
        Ok(Self {
            write,
            workspace,
            workspace_lexical,
            host: host.clone(),
        })
    }

    /// Moves a lexical path below a write root or the workspace onto the
    /// root's canonical path. Other paths are returned unchanged.
    pub fn rebase(&self, path: &Path) -> PathBuf {
        let workspace = (self.workspace_lexical.clone(), self.workspace.clone());
        self.write
            .iter()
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

    /// A path a command may set as its working directory, in canonical form.
    pub fn working_directory(
        &self,
        policy: &ResolvedPolicy,
        cwd: &Path,
    ) -> Result<PathBuf, String> {
        let canonical = std::fs::canonicalize(cwd)
            .map_err(|error| format!("cwd {} is not usable: {error}", cwd.display()))?;
        if !canonical.is_dir() {
            return Err(format!("cwd {} is not a folder", cwd.display()));
        }
        let visible = self
            .write
            .iter()
            .any(|(_, root)| canonical.starts_with(root))
            || ResolvedPolicy::paths(&policy.policy.read_roots)
                .iter()
                .filter_map(|root| std::fs::canonicalize(root).ok())
                .any(|root| canonical.starts_with(root));
        if !visible {
            return Err(format!(
                "cwd {} is outside the workspace and the policy's roots",
                cwd.display()
            ));
        }
        Ok(canonical)
    }
}

/// The `denyWrite` entries as they are on disk right now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DenyScan {
    /// Existing objects that get a read-only bind.
    pub existing: Vec<PathBuf>,
    /// Missing exact paths whose parent folder exists: they get a
    /// placeholder while a command runs.
    pub placeable: Vec<PathBuf>,
    /// Missing exact paths without a parent folder: quarantined if a
    /// command creates them.
    pub unplaceable: Vec<PathBuf>,
    /// Existing exact paths (`.git` excluded). One may be another session's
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
        let top_git = roots.workspace.join(".git");
        // Always protect `<workspace>/.vanora` alongside `denyWrite` so even a
        // custom policy cannot leave project MCP/LSP/plugin config writable.
        let mut exact = vec![roots.workspace.join(".vanora")];
        for deny in ResolvedPolicy::paths(&policy.policy.deny_write) {
            if is_glob(&deny) {
                scan.patterns
                    .push(roots.rebase(&deny).to_string_lossy().into_owned());
            } else {
                exact.push(roots.rebase(&deny));
            }
        }
        exact.sort();
        exact.dedup();
        for path in exact {
            let is_git = path == top_git || git_existing.contains(&path);
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(format!(
                        "protected path {} is a symbolic link; replace it with a file or folder",
                        path.display()
                    ));
                }
                Ok(_) => {
                    if !is_git {
                        scan.existing_exact.push(path.clone());
                    }
                    scan.existing.push(path);
                }
                // Without a repository there is nothing to keep read-only, and
                // placing an empty `.git` file breaks git tools in non-git folders.
                Err(error) if error.kind() == ErrorKind::NotFound && is_git => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    let parent_exists = path
                        .parent()
                        .and_then(|parent| std::fs::symlink_metadata(parent).ok())
                        .is_some_and(|metadata| metadata.is_dir());
                    if parent_exists {
                        scan.placeable.push(path);
                    } else {
                        scan.unplaceable.push(path);
                    }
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
                if file_type.is_symlink() {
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

    /// Objects a command created that the policy denies: new pattern
    /// matches, and exact paths that could get no placeholder.
    pub fn created_since(&self, roots: &Roots) -> Result<Vec<PathBuf>, String> {
        let before: BTreeSet<&PathBuf> = self.existing.iter().collect();
        let mut created: Vec<PathBuf> = self
            .pattern_matches(roots, &self.existing)?
            .into_iter()
            .filter(|path| !before.contains(path))
            .collect();
        for path in &self.unplaceable {
            if std::fs::symlink_metadata(path).is_ok() {
                created.push(path.clone());
            }
        }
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
    let is_hidden = |path: &Path| outer_hidden.iter().any(|root| path.starts_with(root));
    // `/tmp` and `/var/tmp` are replaced with the session's private temp folder
    // before the plan runs, so explicit read roots below them need a read-only
    // bind just like paths beneath hidden folders.
    let mut masked_tmp_roots: Vec<PathBuf> = Vec::new();
    for tmp in [Path::new("/tmp"), Path::new("/var/tmp")] {
        masked_tmp_roots.push(tmp.to_path_buf());
        if let Some(canonical) = canonical_existing(tmp)? {
            masked_tmp_roots.push(canonical);
        }
    }
    masked_tmp_roots.sort();
    masked_tmp_roots.dedup();
    let is_masked_by_tmp = |path: &Path| {
        masked_tmp_roots
            .iter()
            .any(|root| path != root && path.starts_with(root))
    };

    // Resolve the host's boundaries again at plan time: a configuration or
    // credential path can change even when a canonical bind source has not.
    let boundaries = roots.host.canonical_bind_boundaries()?;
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
    let mut add_read_bind = |root: &Path, kind: &str| -> Result<(), String> {
        if let Some(path) = canonical_existing(root)? {
            boundaries.check_resolved(root, &path, kind)?;
            let covered = binds.iter().any(|(root, _)| path.starts_with(root));
            if (is_hidden(&path) || is_masked_by_tmp(&path)) && !covered {
                binds.push((path, false));
            }
        }
        Ok(())
    };
    for root in ResolvedPolicy::paths(&policy.policy.read_roots) {
        add_read_bind(&root, "read root")?;
    }
    if network == NetworkMode::Unrestricted {
        // Name resolution needs the resolver configuration, which on many
        // systems is a link into /run.
        for file in ["/etc/resolv.conf", "/etc/hosts"] {
            add_read_bind(Path::new(file), "resolver configuration")?;
        }
    }
    binds.sort_by(|a, b| {
        a.0.components()
            .count()
            .cmp(&b.0.components().count())
            .then_with(|| a.0.cmp(&b.0))
    });
    binds.dedup_by(|a, b| a.0 == b.0);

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
            Ok(metadata) if metadata.is_dir() => plan.push(MountOp::Hide { target: path }),
            Ok(_) => plan.push(MountOp::HideFile { target: path }),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot inspect {}: {error}", path.display())),
        }
    }
    Ok(plan)
}

const MAX_GITDIR_POINTER_BYTES: u64 = 64 * 1024;
const MAX_GITMODULES_BYTES: u64 = 256 * 1024;
const MAX_GITMODULES_DEPTH: usize = 4;
const MAX_GITMODULES_ENTRIES: usize = 512;
const NESTED_GIT_MAX_DEPTH: usize = 4;
const NESTED_GIT_MAX_ENTRIES: usize = 10_000;
const NESTED_GIT_BUDGET: Duration = Duration::from_millis(50);

/// Directories skipped during the bounded nested `.git` scan so per-command
/// planning stays fast on large workspaces. Declared submodules are still
/// discovered directly via `.gitmodules`.
const SKIPPED_GIT_SCAN_DIRS: &[&str] = &[
    ".git",
    ".vanora",
    "node_modules",
    "bower_components",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".gradle",
    ".next",
    ".turbo",
    ".cache",
];

/// Collects existing `.git` directories, gitfiles, and in-workspace `gitdir:`
/// targets across the write roots: top-level `.git`, submodules declared in
/// `.gitmodules` (including nested `.gitmodules`), and shallow nested `.git`
/// entries found within a bounded walk.
fn collect_git_paths(roots: &Roots) -> Result<Vec<PathBuf>, String> {
    let write_roots: Vec<PathBuf> = roots
        .write
        .iter()
        .map(|(_, canonical)| canonical.clone())
        .collect();
    let mut found = Vec::new();
    for root in &write_roots {
        inspect_git_entry(&root.join(".git"), &write_roots, true, &mut found)?;
        collect_gitmodules_entries(root, &write_roots, &mut found)?;
        collect_nested_git_entries(root, &write_roots, &mut found);
    }
    Ok(without_covered_git_paths(found))
}

fn inspect_git_entry(
    dot_git: &Path,
    write_roots: &[PathBuf],
    strict: bool,
    found: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let metadata = match std::fs::symlink_metadata(dot_git) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) if !strict => return Ok(()),
        Err(error) => return Err(format!("cannot inspect {}: {error}", dot_git.display())),
    };
    if metadata.file_type().is_symlink() {
        if strict {
            return Err(format!(
                "protected path {} is a symbolic link; replace it with a file or folder",
                dot_git.display()
            ));
        }
        return Ok(());
    }
    found.push(dot_git.to_path_buf());
    if metadata.is_file() && metadata.len() <= MAX_GITDIR_POINTER_BYTES {
        if let Some(target) = resolve_gitdir_target(dot_git, write_roots, strict)? {
            found.push(target);
        }
    }
    Ok(())
}

/// Resolves a `gitdir: <path>` gitfile target if it points to an existing
/// location inside one of `write_roots`. Targets outside `write_roots` are
/// already under the host's read-only bind.
fn resolve_gitdir_target(
    dot_git: &Path,
    write_roots: &[PathBuf],
    strict: bool,
) -> Result<Option<PathBuf>, String> {
    let Ok(contents) = std::fs::read_to_string(dot_git) else {
        return Ok(None);
    };
    let Some(target) = contents.trim().strip_prefix("gitdir:").map(str::trim) else {
        return Ok(None);
    };
    if target.is_empty() || target.contains(['\0', '\r', '\n']) {
        return Ok(None);
    }
    let base = dot_git.parent().unwrap_or_else(|| Path::new("/"));
    let Ok(normalized) = normalize(&base.join(target)) else {
        return Ok(None);
    };
    let Some(containing_root) = write_roots
        .iter()
        .find(|root| normalized != **root && normalized.starts_with(root))
    else {
        return Ok(None);
    };
    if !has_no_symlinks_between(containing_root, &normalized) {
        if strict {
            return Err(format!(
                "protected path {} traverses a symbolic link; replace it with a file or folder",
                normalized.display()
            ));
        }
        return Ok(None);
    }
    match std::fs::symlink_metadata(&normalized) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            if strict {
                return Err(format!(
                    "protected path {} is a symbolic link; replace it with a file or folder",
                    normalized.display()
                ));
            }
            Ok(None)
        }
        Ok(_) => Ok(Some(normalized)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) if !strict => Ok(None),
        Err(error) => Err(format!("cannot inspect {}: {error}", normalized.display())),
    }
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
            inspect_git_entry(&sub_dir.join(".git"), write_roots, true, found)?;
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

/// Bounded breadth-first scan for nested `.git` directories or gitfiles not
/// declared in `.gitmodules` (such as vendored or nested repositories).
fn collect_nested_git_entries(root: &Path, write_roots: &[PathBuf], found: &mut Vec<PathBuf>) {
    let started = Instant::now();
    let mut entries = 0usize;
    let mut queue = VecDeque::from([(root.to_path_buf(), 0usize)]);
    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(listing) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in listing {
            entries += 1;
            if entries > NESTED_GIT_MAX_ENTRIES || started.elapsed() > NESTED_GIT_BUDGET {
                return;
            }
            let Ok(entry) = entry else {
                continue;
            };
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            if name == ".git" {
                if depth > 0 {
                    let _ = inspect_git_entry(&entry.path(), write_roots, false, found);
                }
                continue;
            }
            if file_type.is_dir()
                && depth < NESTED_GIT_MAX_DEPTH
                && !name
                    .to_str()
                    .is_some_and(|text| SKIPPED_GIT_SCAN_DIRS.contains(&text))
            {
                queue.push_back((entry.path(), depth + 1));
            }
        }
    }
}

/// Whether every directory component strictly between `root` and `target` is a
/// real directory rather than a symbolic link.
fn has_no_symlinks_between(root: &Path, target: &Path) -> bool {
    let Ok(relative) = target.strip_prefix(root) else {
        return false;
    };
    let mut current = root.to_path_buf();
    let components: Vec<_> = relative.components().collect();
    if components.len() <= 1 {
        return true;
    }
    for component in &components[..components.len() - 1] {
        let Component::Normal(part) = component else {
            return false;
        };
        current.push(part);
        let Ok(metadata) = std::fs::symlink_metadata(&current) else {
            return false;
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return false;
        }
    }
    true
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
    use super::*;
    use crate::policy::LinuxPolicyConfig;
    use std::fs;
    use std::os::unix::fs::symlink;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("vanora-plan-{}", uuid::Uuid::new_v4()));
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
            home: home.clone(),
            runtime_dir: None,
            state_dir: home.join(".local/state/vanora/sandbox"),
            protected_files: vec![home.join(".config/vanora/sandbox/linux-policy.json")],
        };
        let mut config = config;
        config.hidden_roots = vec![temp.0.join("home").to_string_lossy().into_owned()];
        let policy = ResolvedPolicy::resolve(&config, &workspace, &host).unwrap();
        let roots = Roots::resolve(&policy, &host).unwrap();
        (temp, policy, roots)
    }

    #[test]
    fn plan_hides_home_binds_workspace_and_protects_git_and_env() {
        let mut config = LinuxPolicyConfig::default();
        config.read_roots = vec!["~/.cargo/bin".into(), "~/.optional-tools/bin".into()];
        let (temp, policy, roots) = setup(config);
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        let workspace = temp.0.join("home/u/proj");
        assert_eq!(deny.existing, vec![workspace.join(".git")]);
        assert_eq!(
            deny.placeable,
            vec![workspace.join(".env"), workspace.join(".vanora")]
        );
        let plan = plan_mounts(&policy, &roots, &deny, NetworkMode::Offline).unwrap();
        assert_eq!(
            plan,
            vec![
                MountOp::Hide {
                    target: temp.0.join("home")
                },
                MountOp::Bind {
                    path: workspace.clone(),
                    writable: true
                },
                MountOp::Bind {
                    path: temp.0.join("home/u/.cargo/bin"),
                    writable: false
                },
                MountOp::ReadOnly {
                    path: workspace.join(".git")
                },
                MountOp::ReadOnly {
                    path: workspace.join(".env")
                },
                MountOp::ReadOnly {
                    path: workspace.join(".vanora")
                },
            ]
        );
    }

    #[test]
    fn vanora_directory_is_protected_whether_existing_missing_or_unlisted() {
        // Missing `.vanora` gets a placeholder and read-only mount, even when
        // custom `denyWrite` omits it.
        let mut config = LinuxPolicyConfig::default();
        config.deny_write = vec![];
        let (temp, policy, roots) = setup(config);
        let workspace = temp.0.join("home/u/proj");
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        assert_eq!(deny.placeable, vec![workspace.join(".vanora")]);
        let plan = plan_mounts(&policy, &roots, &deny, NetworkMode::Offline).unwrap();
        assert!(plan.contains(&MountOp::ReadOnly {
            path: workspace.join(".vanora")
        }));

        // Existing `.vanora` directory gets a direct read-only mount (no placeholder).
        fs::create_dir_all(workspace.join(".vanora/plugins")).unwrap();
        fs::write(workspace.join(".vanora/mcp.json"), b"{}").unwrap();
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        assert!(deny.existing.contains(&workspace.join(".vanora")));
        assert!(!deny.placeable.contains(&workspace.join(".vanora")));
        let plan = plan_mounts(&policy, &roots, &deny, NetworkMode::Offline).unwrap();
        assert!(plan.contains(&MountOp::ReadOnly {
            path: workspace.join(".vanora")
        }));

        // Symlinked `.vanora` fails closed.
        fs::remove_dir_all(workspace.join(".vanora")).unwrap();
        symlink("/etc", workspace.join(".vanora")).unwrap();
        assert!(
            DenyScan::scan(&policy, &roots)
                .unwrap_err()
                .contains("symbolic link")
        );
    }

    #[test]
    fn missing_git_creates_no_placeholder_while_submodules_and_nested_git_are_protected() {
        let mut config = LinuxPolicyConfig::default();
        config.deny_write = vec![".env".into()];
        let (temp, policy, roots) = setup(config);
        let workspace = temp.0.join("home/u/proj");

        // Non-git workspace: missing top-level `.git` must not get a placeholder.
        fs::remove_dir_all(workspace.join(".git")).unwrap();
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        assert!(deny.existing.is_empty());
        assert_eq!(
            deny.placeable,
            vec![workspace.join(".env"), workspace.join(".vanora")]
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
    fn a_read_only_plan_binds_the_workspace_read_only_and_places_nothing() {
        let mut config = LinuxPolicyConfig::default();
        config.read_roots = vec!["~/.cargo/bin".into()];
        config.deny_read = vec!["secret.txt".into()];
        let (temp, policy, _) = setup(config);
        let workspace = temp.0.join("home/u/proj");
        fs::write(workspace.join("secret.txt"), b"x").unwrap();
        let host = HostContext {
            home: temp.0.join("home/u"),
            runtime_dir: None,
            state_dir: temp.0.join("home/u/.local/state/vanora/sandbox"),
            protected_files: vec![],
        };
        let policy = policy.read_only().unwrap();
        let roots = Roots::resolve(&policy, &host).unwrap();
        assert!(roots.write.is_empty());
        assert_eq!(roots.workspace, workspace);
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        assert_eq!(deny, DenyScan::default());
        assert_eq!(
            roots.working_directory(&policy, &workspace).unwrap(),
            workspace
        );
        let plan = plan_mounts(&policy, &roots, &deny, NetworkMode::Offline).unwrap();
        assert_eq!(
            plan,
            vec![
                MountOp::Hide {
                    target: temp.0.join("home")
                },
                MountOp::Bind {
                    path: workspace.clone(),
                    writable: false
                },
                MountOp::Bind {
                    path: temp.0.join("home/u/.cargo/bin"),
                    writable: false
                },
                MountOp::HideFile {
                    target: workspace.join("secret.txt")
                },
            ]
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

    #[test]
    fn symlinked_protected_paths_fail_closed() {
        let (temp, policy, roots) = setup(LinuxPolicyConfig::default());
        let workspace = temp.0.join("home/u/proj");
        symlink("/etc/hostname", workspace.join(".env")).unwrap();
        assert!(
            DenyScan::scan(&policy, &roots)
                .unwrap_err()
                .contains("symbolic link")
        );
    }

    #[test]
    fn patterns_report_new_matches_for_quarantine() {
        let mut config = LinuxPolicyConfig::default();
        config.deny_write = vec![".env".into(), "*.pem".into(), "missing/.env".into()];
        let (temp, policy, roots) = setup(config);
        let workspace = temp.0.join("home/u/proj");
        fs::write(workspace.join("old.pem"), b"x").unwrap();
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        assert!(deny.existing.contains(&workspace.join("old.pem")));
        assert_eq!(deny.unplaceable, vec![workspace.join("missing/.env")]);
        fs::create_dir_all(workspace.join("sub")).unwrap();
        fs::write(workspace.join("sub/new.pem"), b"x").unwrap();
        fs::create_dir_all(workspace.join("missing")).unwrap();
        fs::write(workspace.join("missing/.env"), b"x").unwrap();
        assert_eq!(
            deny.created_since(&roots).unwrap(),
            vec![
                workspace.join("missing/.env"),
                workspace.join("sub/new.pem")
            ]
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
    fn deny_read_masks_files_and_folders_last() {
        let mut config = LinuxPolicyConfig::default();
        config.deny_read = vec!["secrets".into(), "key.txt".into()];
        let (temp, policy, roots) = setup(config);
        let workspace = temp.0.join("home/u/proj");
        fs::create_dir_all(workspace.join("secrets")).unwrap();
        fs::write(workspace.join("key.txt"), b"k").unwrap();
        let deny = DenyScan::scan(&policy, &roots).unwrap();
        let plan = plan_mounts(&policy, &roots, &deny, NetworkMode::Offline).unwrap();
        let tail = &plan[plan.len() - 2..];
        assert_eq!(
            tail,
            [
                MountOp::HideFile {
                    target: workspace.join("key.txt")
                },
                MountOp::Hide {
                    target: workspace.join("secrets")
                },
            ]
        );
    }

    #[test]
    fn working_directory_must_be_visible() {
        let (temp, policy, roots) = setup(LinuxPolicyConfig::default());
        let workspace = temp.0.join("home/u/proj");
        assert_eq!(
            roots.working_directory(&policy, &workspace).unwrap(),
            workspace
        );
        assert!(
            roots
                .working_directory(&policy, &temp.0.join("home/u"))
                .is_err()
        );
    }

    #[test]
    fn read_roots_below_tmp_are_bound_read_only_over_private_tmp() {
        let external_tmp =
            Temp(PathBuf::from("/tmp").join(format!("vanora-plan-ro-{}", uuid::Uuid::new_v4())));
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
