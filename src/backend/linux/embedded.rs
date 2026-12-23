//! Linux runner dispatch and staging for hosts that embed the launcher.
//!
//! Call [`init`] at the beginning of `main`. When the host executable is
//! outside all writable roots, Bubblewrap uses it directly. Otherwise a
//! verified copy is staged atomically in the private sandbox state directory.

use std::{
    ffi::OsStr,
    fs::{File, Permissions},
    io::{self, Read, Write},
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use super::{LinuxSandboxConfig, namespaces_available, plan::Roots};
use crate::contract::{HostError, HostErrorStage, NetworkMode, ResourcePolicy};
use rustix::fs::{
    Access, AtFlags, FlockOperation, Mode, OFlags, accessat, flock, mkdirat, open, openat,
    renameat, unlinkat,
};
use sha2::{Digest, Sha256};

const RUNNER_NAME: &str = "linux-sandbox-runner";
const DIR_MODE: u32 = 0o700;
const RUNNER_MODE: u32 = 0o500;
const MODE_MASK: u32 = 0o7777;

static BUILTIN_LINUX_RUNNER: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Eq, PartialEq)]
struct CachedExeDigest {
    path: PathBuf,
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    digest: [u8; 32],
    hex: String,
}

static EXE_DIGEST_CACHE: Mutex<Option<CachedExeDigest>> = Mutex::new(None);

/// The folder of the staged copy this process uses, locked for as long as it
/// runs, so that another process does not remove the copy as an old one.
static STAGED_VERSION: Mutex<Option<File>> = Mutex::new(None);

/// Call before starting any threads. Bubblewrap invokes the embedded runner
/// as PID 1, which needs to fork from a single-threaded process.
pub fn init() {
    if std::env::args_os()
        .next()
        .map(PathBuf::from)
        .is_some_and(|arg0| arg0.file_name() == Some(OsStr::new(RUNNER_NAME)))
    {
        std::process::exit(super::runner::main());
    }
    BUILTIN_LINUX_RUNNER.store(true, Ordering::Relaxed);
}

/// Whether this process registered its executable as a sandbox runner.
pub fn registered() -> bool {
    BUILTIN_LINUX_RUNNER.load(Ordering::Relaxed)
}

pub fn requires_file_confinement(layout: crate::HostLayout) -> Result<bool, HostError> {
    let config = LinuxSandboxConfig::from_environment(layout).map_err(HostError::configuration)?;
    let bytes = match std::fs::read(config.policy_file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(HostError::configuration(error.to_string())),
    };
    // Check only configured denials. Metadata protection is added later by
    // the confined executor and does not require the host to select it.
    #[derive(Default, serde::Deserialize)]
    #[serde(default, rename_all = "camelCase")]
    struct ExplicitDenials {
        deny_read: Vec<String>,
        deny_write: Vec<String>,
    }
    let policy: ExplicitDenials = serde_json::from_slice(&bytes)
        .map_err(|error| HostError::configuration(error.to_string()))?;
    Ok(!policy.deny_read.is_empty() || !policy.deny_write.is_empty())
}

/// Policy identity is independent of the process-local readiness cache.
/// Changing the protected directory, policy path or policy contents invalidates approval.
pub fn policy_version(layout: crate::HostLayout) -> Result<String, HostError> {
    let config = LinuxSandboxConfig::from_environment(layout).map_err(HostError::configuration)?;
    let mut hash = Sha256::new();
    hash.update(layout.project_dir.as_bytes());
    hash.update([0]);
    hash.update(config.policy_file.as_os_str().as_encoded_bytes());
    hash.update([0]);
    match std::fs::read(&config.policy_file) {
        Ok(bytes) => hash.update(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(HostError::configuration(format!(
                "cannot read Linux sandbox policy: {error}"
            )));
        }
    }
    Ok(hex_digest(&hash.finalize().into()))
}

/// Check policy and platform support without opening state or copying the
/// executable. The real Bubblewrap probe runs under the current host policy.
pub fn probe_builtin(
    workspace: &Path,
    read_only: bool,
    resources: &ResourcePolicy,
) -> Result<(), HostError> {
    let exe = current_executable()?;
    let config =
        LinuxSandboxConfig::from_environment(resources.layout).map_err(HostError::configuration)?;
    let (_, roots) = config.policy_and_roots(workspace, read_only, resources)?;
    if exe_in_write_roots(&exe, &roots)? {
        probe_state_prefix(&config.state_dir).map_err(HostError::configuration)?;
    }
    check_executable_file(&exe)?;
    namespaces_available()
        .map_err(|message| HostError::new(HostErrorStage::BackendUnavailable, message))?;
    Ok(())
}

/// Resolve network policy independently of whether the host embeds its launcher.
pub fn network_limits(
    workspace: &Path,
    read_only: bool,
    resources: &ResourcePolicy,
    limit: Option<NetworkMode>,
    requested: NetworkMode,
) -> Result<crate::NetworkLimits, HostError> {
    let config =
        LinuxSandboxConfig::from_environment(resources.layout).map_err(HostError::configuration)?;
    config.network_limits(workspace, read_only, resources, limit, requested)
}

/// Stage the multicall binary if any writable root contains the original.
pub fn builtin_runner(
    workspace: &Path,
    read_only: bool,
    resources: &ResourcePolicy,
) -> Result<PathBuf, HostError> {
    let exe = current_executable()?;
    let config =
        LinuxSandboxConfig::from_environment(resources.layout).map_err(HostError::configuration)?;
    let (_, roots) = config.policy_and_roots(workspace, read_only, resources)?;
    check_executable_file(&exe)?;
    if !exe_in_write_roots(&exe, &roots)? {
        return Ok(exe);
    }
    stage_executable(&exe, &config.state_dir).map_err(HostError::configuration)
}

fn current_executable() -> Result<PathBuf, HostError> {
    if !registered() {
        return Err(HostError::configuration(
            "call agent_sandbox::init() at program startup before using the sandbox",
        ));
    }
    std::env::current_exe().map_err(|error| {
        HostError::configuration(format!("cannot locate the current executable: {error}"))
    })
}

fn check_executable_file(path: &Path) -> Result<(), HostError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        HostError::configuration(format!(
            "sandbox runner {} is not usable: {error}",
            path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(HostError::configuration(format!(
            "sandbox runner {} is not a file",
            path.display()
        )));
    }
    if metadata.mode() & 0o111 == 0 {
        return Err(HostError::configuration(format!(
            "sandbox runner {} is not executable",
            path.display()
        )));
    }
    Ok(())
}

fn exe_in_write_roots(exe: &Path, roots: &Roots) -> Result<bool, HostError> {
    let canonical = std::fs::canonicalize(exe).map_err(|error| {
        HostError::configuration(format!(
            "sandbox runner {} is not usable: {error}",
            exe.display()
        ))
    })?;
    let location = exe
        .parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok());
    Ok(roots.write.iter().any(|(lexical, root)| {
        canonical.starts_with(root)
            || exe.starts_with(lexical)
            || location.as_ref().is_some_and(|dir| dir.starts_with(root))
    }))
}

fn probe_state_prefix(state: &Path) -> Result<(), String> {
    open_runtime(state, false).map(|_| ())
}

fn digest_executable(exe: &Path) -> Result<CachedExeDigest, String> {
    let file = File::open(exe)
        .map_err(|error| format!("cannot read sandbox runner {}: {error}", exe.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect sandbox runner {}: {error}", exe.display()))?;
    let (dev, ino, len, mtime, mtime_nsec) = (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
    );
    if let Some(cached) = EXE_DIGEST_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .filter(|cached| {
            cached.path == exe
                && cached.dev == dev
                && cached.ino == ino
                && cached.len == len
                && cached.mtime == mtime
                && cached.mtime_nsec == mtime_nsec
        })
    {
        return Ok(cached.clone());
    }
    let (copied, digest) = hash_reader(&mut io::BufReader::new(file))
        .map_err(|error| format!("cannot hash sandbox runner {}: {error}", exe.display()))?;
    if copied == 0 || copied != len {
        return Err(format!(
            "sandbox runner {} changed while hashing",
            exe.display()
        ));
    }
    let hex = hex_digest(&digest);
    let entry = CachedExeDigest {
        path: exe.to_path_buf(),
        dev,
        ino,
        len,
        mtime,
        mtime_nsec,
        digest,
        hex,
    };
    *EXE_DIGEST_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(entry.clone());
    Ok(entry)
}

fn hash_reader(reader: &mut impl Read) -> io::Result<(u64, [u8; 32])> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        total += n as u64;
    }
    Ok((total, hasher.finalize().into()))
}

fn hex_digest(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;

    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn stage_executable(exe: &Path, state: &Path) -> Result<PathBuf, String> {
    let image = digest_executable(exe)?;
    let runtime = open_runtime(state, true)?.expect("create mode opens or errors");
    let runtime_path = state.join("runtime");
    let version_path = runtime_path.join(&image.hex);
    let target_path = version_path.join(RUNNER_NAME);
    let failed = |error: io::Error| {
        format!(
            "cannot prepare sandbox runner {}: {error}",
            target_path.display()
        )
    };
    // Lock the directory of all copies so that concurrent first launches and
    // removals serialize without creating a separate lockfile that could be
    // pre-seeded.
    lock_dir(&runtime, FlockOperation::LockExclusive).map_err(failed)?;
    let version =
        child_dir(&runtime, &version_path, true, true)?.expect("create mode opens or errors");
    let result = (|| -> io::Result<()> {
        if !staged_matches(&version, &image)? {
            publish_copy(exe, &version, &image)?;
        }
        accessat(
            version.as_fd(),
            RUNNER_NAME,
            Access::EXEC_OK,
            AtFlags::EACCESS | AtFlags::SYMLINK_NOFOLLOW,
        )?;
        lock_dir(&version, FlockOperation::LockShared)
    })();
    result.map_err(failed)?;
    *STAGED_VERSION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(version);
    remove_unused_copies(&runtime, &runtime_path, &image.hex);
    Ok(target_path)
}

/// Every build of the host has its own digest, so without this each one would
/// leave a full copy behind. A copy whose folder another process has locked is
/// in use. Failures only cost space, and the next staging tries again.
fn remove_unused_copies(runtime: &File, runtime_path: &Path, current: &str) {
    let Ok(entries) = std::fs::read_dir(runtime_path) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| {
            *name != current && name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
        }) else {
            continue;
        };
        let flags = OFlags::RDONLY | OFlags::DIRECTORY;
        let Ok(version) = open_at(runtime, name, flags, Mode::empty()) else {
            continue;
        };
        if lock_dir(&version, FlockOperation::NonBlockingLockExclusive).is_ok() {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn staged_matches(dir: &File, image: &CachedExeDigest) -> io::Result<bool> {
    let entry = match open_at(dir, RUNNER_NAME, OFlags::PATH, Mode::empty()) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let existing = entry.metadata()?;
    let uid = rustix::process::geteuid().as_raw();
    if !existing.is_file()
        || existing.uid() != uid
        || existing.nlink() != 1
        || existing.mode() & 0o7022 != 0
    {
        return Err(io::Error::other(
            "cache entry must be a singly linked, user-owned regular file with safe permissions",
        ));
    }
    if existing.mode() & MODE_MASK != RUNNER_MODE || existing.len() != image.len {
        return Ok(false);
    }
    let file = open_at(
        dir,
        RUNNER_NAME,
        OFlags::RDONLY | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let opened = file.metadata()?;
    if (opened.dev(), opened.ino()) != (existing.dev(), existing.ino()) {
        return Err(io::Error::other("cache entry changed during verification"));
    }
    let (size, digest) = hash_reader(&mut file.take(image.len + 1))?;
    Ok(size == image.len && digest == image.digest)
}

fn publish_copy(exe: &Path, dir: &File, image: &CachedExeDigest) -> io::Result<()> {
    let temp = format!(".staging-{}", uuid::Uuid::new_v4().simple());
    let mut dst = open_at(
        dir,
        &temp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::from_raw_mode(0o600),
    )?;
    let result = (|| -> io::Result<()> {
        let mut src = io::BufReader::new(File::open(exe)?);
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut written = 0u64;
        loop {
            let n = src.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
            dst.write_all(&buffer[..n])?;
            written += n as u64;
        }
        let digest: [u8; 32] = hasher.finalize().into();
        if written != image.len || digest != image.digest {
            return Err(io::Error::other("sandbox runner changed while staging"));
        }
        dst.set_permissions(Permissions::from_mode(RUNNER_MODE))?;
        dst.sync_all()?;
        // Close the writer before exposing the executable name.
        drop(dst);
        renameat(dir.as_fd(), &temp, dir.as_fd(), RUNNER_NAME).map_err(io::Error::from)?;
        dir.sync_all()
    })();
    if result.is_err() {
        let _ = unlinkat(dir.as_fd(), &temp, AtFlags::empty());
    }
    result
}

fn open_runtime(state: &Path, create: bool) -> Result<Option<File>, String> {
    if !state.is_absolute() || state == Path::new("/") {
        return Err("sandbox state must be an absolute path other than /".into());
    }
    let mut prefix = PathBuf::from("/");
    let mut dir = File::from(
        open(
            &prefix,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("cannot open /: {error}"))?,
    );
    check_dir(&dir, &prefix, false)?;
    for name in state.iter().skip(1) {
        prefix.push(name);
        let Some(child) = child_dir(&dir, &prefix, create, prefix == state)? else {
            return Ok(None);
        };
        dir = child;
    }
    for name in ["sessions", "quarantine"] {
        child_dir(&dir, &state.join(name), false, true)?;
    }
    child_dir(&dir, &state.join("runtime"), create, true)
}

fn child_dir(
    parent: &File,
    path: &Path,
    create: bool,
    private: bool,
) -> Result<Option<File>, String> {
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| format!("invalid directory name in {}", path.display()))?;
    let open_child = || {
        open_at(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
    };
    let dir = match open_child() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            match mkdirat(parent.as_fd(), name, Mode::from_raw_mode(DIR_MODE)) {
                Ok(()) => {}
                Err(error) => {
                    let error = io::Error::from(error);
                    if error.kind() != io::ErrorKind::AlreadyExists {
                        return Err(format!("cannot create {}: {error}", path.display()));
                    }
                }
            }
            open_child()
        }
        result => result,
    }
    .map_err(|error| {
        format!(
            "cannot open {} without following links: {error}",
            path.display()
        )
    })?;
    check_dir(&dir, path, private)?;
    Ok(Some(dir))
}

fn check_dir(dir: &File, path: &Path, private: bool) -> Result<(), String> {
    let metadata = dir
        .metadata()
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
    let uid = rustix::process::geteuid().as_raw();
    let mode = metadata.mode() & MODE_MASK;
    if private {
        if metadata.uid() != uid || mode != DIR_MODE {
            return Err(format!(
                "sandbox directory {} must be owned by the effective user and have mode 0700",
                path.display()
            ));
        }
    } else if (metadata.uid() != 0 && metadata.uid() != uid)
        || (mode & 0o022 != 0 && mode & 0o1000 == 0)
    {
        return Err(format!("unsafe sandbox state ancestor {}", path.display()));
    }
    Ok(())
}

fn open_at(parent: &File, name: &str, flags: OFlags, mode: Mode) -> io::Result<File> {
    openat(
        parent.as_fd(),
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map(File::from)
    .map_err(io::Error::from)
}

fn lock_dir(dir: &File, operation: FlockOperation) -> io::Result<()> {
    loop {
        match flock(dir.as_fd(), operation) {
            Ok(()) => return Ok(()),
            Err(error) => {
                let error = io::Error::from(error);
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::{DirBuilderExt, symlink};

    fn private_temp() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(DIR_MODE)).unwrap();
        let canonical = fs::canonicalize(dir.path()).unwrap();
        (dir, canonical)
    }

    #[test]
    fn stages_reuses_and_repairs_runner_copy_without_following_links() {
        let (_dir, root) = private_temp();
        let exe = root.join("host");
        let bytes = b"#!/bin/sh\nexit 0\n";
        fs::write(&exe, bytes).unwrap();
        fs::set_permissions(&exe, Permissions::from_mode(0o700)).unwrap();

        let state = root.join("missing/state");
        probe_state_prefix(&state).unwrap();
        assert!(!root.join("missing").exists());

        let staged = stage_executable(&exe, &state).unwrap();
        assert_eq!(staged.file_name(), Some(OsStr::new(RUNNER_NAME)));
        assert_eq!(fs::read(&staged).unwrap(), bytes);
        let meta = fs::metadata(&staged).unwrap();
        assert_eq!(meta.mode() & MODE_MASK, RUNNER_MODE);

        // Second call reuses the exact inode.
        let second = stage_executable(&exe, &state).unwrap();
        assert_eq!(second, staged);
        assert_eq!(fs::metadata(&second).unwrap().ino(), meta.ino());

        // Corrupted file is atomically replaced.
        let mut corrupt = bytes.to_vec();
        corrupt[0] ^= 1;
        fs::set_permissions(&staged, Permissions::from_mode(0o600)).unwrap();
        fs::write(&staged, &corrupt).unwrap();
        fs::set_permissions(&staged, Permissions::from_mode(RUNNER_MODE)).unwrap();
        let repaired = stage_executable(&exe, &state).unwrap();
        assert_ne!(fs::metadata(&repaired).unwrap().ino(), meta.ino());
        assert_eq!(fs::read(&repaired).unwrap(), bytes);

        // Another build gets its own copy. The old one goes, unless another
        // process still uses it.
        let end_process = || {
            // Unlocking also covers copies of the descriptor that a test
            // running beside this one has passed to a new child.
            let version = STAGED_VERSION.lock().unwrap().take().unwrap();
            lock_dir(&version, FlockOperation::Unlock).unwrap();
        };
        let rebuild = |bytes: &[u8]| {
            fs::write(&exe, bytes).unwrap();
            stage_executable(&exe, &state).unwrap()
        };
        end_process();
        let second_build = rebuild(b"#!/bin/sh\nexit 10\n");
        assert!(second_build.exists() && !staged.exists());
        let user = File::open(second_build.parent().unwrap()).unwrap();
        lock_dir(&user, FlockOperation::LockShared).unwrap();
        end_process();
        rebuild(b"#!/bin/sh\nexit 100\n");
        assert!(second_build.exists());
        lock_dir(&user, FlockOperation::Unlock).unwrap();
        rebuild(b"#!/bin/sh\nexit 1000\n");
        assert!(!second_build.exists());

        // Symlinked runtime directory is refused without creating anything outside.
        let outside = root.join("outside");
        DirBuilder::new().mode(DIR_MODE).create(&outside).unwrap();
        let bad_state = root.join("bad-state");
        DirBuilder::new().mode(DIR_MODE).create(&bad_state).unwrap();
        symlink(&outside, bad_state.join("runtime")).unwrap();
        assert!(probe_state_prefix(&bad_state).is_err());
        assert!(stage_executable(&exe, &bad_state).is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }
}
