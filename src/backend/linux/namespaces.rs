//! The host fixes the executable, namespaces and filesystem before entering
//! the trusted PID 1 launcher. No command text is interpreted by Bubblewrap.

use super::seccomp::{FilterMode, probe_filter};
use super::spec::{MountOp, RUNNER_CONTROL_FD, RunnerNetwork, RunnerSpec};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Seek, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};

const LAUNCHER: &str = "/linux-sandbox-runner";
const BWRAP: &str = "/usr/bin/bwrap";

/// A successful probe includes execution of the system shell under the
/// architecture-specific BPF program. In particular it exercises AppArmor's
/// rules for the real bwrap executable, independent of the embedding process.
pub fn namespaces_available() -> Result<(), String> {
    probe_network(RunnerNetwork::Offline)
}

pub(crate) fn probe_network(network: RunnerNetwork) -> Result<(), String> {
    static OFFLINE: Mutex<bool> = Mutex::new(false);
    static PROXY: Mutex<bool> = Mutex::new(false);
    static DIRECT: Mutex<bool> = Mutex::new(false);
    let passed = match network {
        RunnerNetwork::Offline => &OFFLINE,
        RunnerNetwork::ProxyOnly => &PROXY,
        RunnerNetwork::Unrestricted => &DIRECT,
    };
    // Only success is remembered. The user can install Bubblewrap or change
    // the host's restrictions while the embedding process keeps running, so
    // a failed probe runs again. Concurrent callers wait for one probe.
    let mut passed = passed.lock().unwrap_or_else(PoisonError::into_inner);
    if !*passed {
        probe(network)?;
        *passed = true;
    }
    Ok(())
}

fn probe(network: RunnerNetwork) -> Result<(), String> {
    let mut sandbox = Bubblewrap::runtime(network)?;
    sandbox.command.args(["--tmpfs", "/tmp"]);
    let filter = match network {
        RunnerNetwork::Offline => FilterMode::Offline,
        RunnerNetwork::ProxyOnly => FilterMode::ProxyRouted,
        RunnerNetwork::Unrestricted => FilterMode::Unrestricted,
    };
    sandbox.data("--seccomp", &probe_filter(filter))?;
    let mut command = sandbox.finish();
    // A live control listener distinguishes blocked host access from an
    // ordinary connection refusal. Only the explicitly direct mode may reach it.
    let checks = r#"test "$$" = 1 && test -r /proc/self/status && test -c /dev/tty && test ! -w / && : >/tmp/ok"#;
    let mut listener = None;
    if network == RunnerNetwork::Offline {
        command.args(["/bin/sh", "-c", checks]);
    } else {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| format!("cannot bind network probe: {error}"))?;
        socket
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        let port = socket
            .local_addr()
            .map_err(|error| error.to_string())?
            .port();
        let mode = if network == RunnerNetwork::Unrestricted {
            "direct"
        } else {
            "proxy"
        };
        let script = format!(
            r#"{checks} || exit 1
            if ( : > /dev/tcp/127.0.0.1/"$1" ) 2>/dev/null; then
                test "$2" = direct
            else
                test "$2" = proxy
            fi"#
        );
        command.args(["/bin/bash", "-c", &script, "probe", &port.to_string(), mode]);
        listener = Some(socket);
    }
    let output = command
        .output()
        .map_err(|error| format!("cannot execute system Bubblewrap ({BWRAP}): {error}"))?;
    if output.status.success() {
        if let Some(listener) = listener {
            match listener.accept() {
                Ok(_) if network == RunnerNetwork::Unrestricted => {}
                Err(error)
                    if network == RunnerNetwork::ProxyOnly
                        && error.kind() == io::ErrorKind::WouldBlock => {}
                _ => {
                    return Err(format!(
                        "Bubblewrap {network:?} failed host socket isolation probe"
                    ));
                }
            }
        }
        return Ok(());
    }
    Err(format!(
        "Bubblewrap sandbox probe ({BWRAP}, {network:?}) failed ({}): {}. Check Bubblewrap support for --ro-bind-fd and --as-pid-1, unprivileged user namespaces, AppArmor and container seccomp policy",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

/// Retain directory handles across commands so replacing a grant, even
/// with another directory of the same name, cannot transfer its authority.
pub(crate) struct RootPins(BTreeMap<PathBuf, (File, bool)>);

impl RootPins {
    pub(crate) fn capture(plan: &[MountOp]) -> Result<Self, String> {
        let mut pins = BTreeMap::new();
        for op in plan {
            if let MountOp::Bind { path, writable } = op {
                let file = open_path(path).map_err(|error| {
                    format!("cannot pin sandbox root {}: {error}", path.display())
                })?;
                pins.insert(path.clone(), (file, *writable));
            }
        }
        Ok(Self(pins))
    }

    pub(crate) fn verify(&self, plan: &[MountOp]) -> Result<(), String> {
        // Omitting a read bind can expose the writable mount underneath it.
        // A changed mode on an existing path also needs a fresh approval.
        let mut count = 0;
        for op in plan {
            if let MountOp::Bind { path, writable } = op {
                self.get(path, *writable)?;
                count += 1;
            }
        }
        if count != self.0.len() {
            return Err("sandbox root set changed since approval".into());
        }
        for (path, (file, _)) in &self.0 {
            let original = file.metadata().map_err(|error| error.to_string())?;
            let current = open_path(path).and_then(|f| f.metadata());
            if !current.is_ok_and(|st| (st.dev(), st.ino()) == (original.dev(), original.ino())) {
                return Err(format!(
                    "sandbox root {} changed since approval",
                    path.display()
                ));
            }
        }
        Ok(())
    }

    fn get(&self, path: &Path, writable: bool) -> Result<&File, String> {
        self.0
            .get(path)
            .filter(|(_, approved)| *approved == writable)
            .map(|(file, _)| file)
            .ok_or_else(|| format!("sandbox root {} was not approved", path.display()))
    }
}

/// Constructs a command whose file descriptors stay owned until spawn. All
/// mount sources have already been opened by the time bwrap is executed.
pub(crate) fn launcher(
    runner: &Path,
    spec: &RunnerSpec,
    roots: &RootPins,
) -> Result<Command, String> {
    roots.verify(&spec.mounts)?;
    let mut sandbox = Bubblewrap::runtime(spec.network)?;
    for target in ["/tmp", "/var/tmp"] {
        sandbox.bind(&spec.session_tmp, Path::new(target), true)?;
    }
    let mut readonly = Vec::new();
    for mount in &spec.mounts {
        let target = match mount {
            MountOp::Hide { target } | MountOp::HideFile { target } => target,
            MountOp::Bind { path, .. } | MountOp::ReadOnly { path } => path,
        };
        check_temp_destination(&spec.session_tmp, target)?;
        match mount {
            MountOp::Hide { target } => {
                // Child mounts may need new parents in an otherwise empty
                // tree. Seal the tmpfs only once all of them are in place.
                sandbox.command.arg("--tmpfs").arg(target);
                readonly.push(target);
            }
            MountOp::HideFile { target } => {
                sandbox.command.args(["--perms", "0000"]);
                sandbox.data("--ro-bind-data", &[])?;
                sandbox.command.arg(target);
            }
            MountOp::Bind { path, writable } => {
                let handle = roots
                    .get(path, *writable)?
                    .try_clone()
                    .map_err(|error| error.to_string())?;
                sandbox.bind_file(handle, path, *writable)?;
            }
            MountOp::ReadOnly { path } => sandbox.bind(path, path, false)?,
        }
    }
    for target in readonly.into_iter().rev() {
        // An explicit grant can replace the hidden directory itself.
        if !spec
            .mounts
            .iter()
            .any(|op| matches!(op, MountOp::Bind { path, .. } if path == target))
        {
            sandbox.command.arg("--remount-ro").arg(target);
        }
    }
    sandbox.bind(runner, Path::new(LAUNCHER), false)?;
    let mut command = sandbox.finish();
    command.arg(LAUNCHER);
    Ok(command)
}

/// Private temporary storage persists between commands. A previous command
/// can plant a link in a future mount destination even though the bind source
/// is pinned. Reject such a link before Bubblewrap or the dynamic loader runs.
fn check_temp_destination(storage: &Path, target: &Path) -> Result<(), String> {
    for prefix in ["/tmp", "/var/tmp"] {
        if let Ok(relative) = target.strip_prefix(prefix) {
            let mut path = storage.to_path_buf();
            for component in relative {
                path.push(component);
                match std::fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_symlink() => {
                        return Err(format!(
                            "sandbox mount {} traverses a temporary symbolic link",
                            target.display()
                        ));
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => break,
                    Err(error) => {
                        return Err(format!("cannot verify mount {}: {error}", target.display()));
                    }
                }
            }
        }
    }
    Ok(())
}

struct Bubblewrap {
    command: Command,
    descriptors: Vec<File>,
}

impl Bubblewrap {
    fn runtime(network: RunnerNetwork) -> Result<Self, String> {
        let executable = std::fs::canonicalize(BWRAP).map_err(|error| {
            format!("system Bubblewrap is unavailable at {BWRAP}: {error}. Install the distribution's bubblewrap package")
        })?;
        for path in executable.ancestors() {
            let meta = std::fs::metadata(path)
                .map_err(|error| format!("cannot verify {}: {error}", path.display()))?;
            if meta.uid() != 0
                || meta.mode() & 0o022 != 0
                || (path == executable && (!meta.is_file() || meta.mode() & 0o6000 != 0))
            {
                return Err(format!(
                    "untrusted system Bubblewrap path {}",
                    path.display()
                ));
            }
        }
        let mut command = Command::new(executable);
        command.env_clear().current_dir("/").args([
            "--unshare-user",
            "--unshare-pid",
            "--as-pid-1",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup",
            "--cap-drop",
            "ALL",
            "--die-with-parent",
            "--chdir",
            "/",
        ]);
        if network != RunnerNetwork::Unrestricted {
            command.arg("--unshare-net");
        }
        let mut sandbox = Self {
            command,
            descriptors: Vec::new(),
        };
        // Start from an empty root. Preserve merged-/usr layouts without
        // exposing the rest of the host through a recursive bind of /.
        for dir in [
            "/usr", "/etc", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
        ] {
            let path = Path::new(dir);
            match std::fs::symlink_metadata(path) {
                Ok(meta) if meta.is_symlink() => {
                    let target = std::fs::read_link(path)
                        .map_err(|error| format!("cannot resolve {dir}: {error}"))?;
                    sandbox.command.arg("--symlink").arg(target).arg(path);
                }
                Ok(_) => sandbox.bind(path, path, false)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("cannot inspect {dir}: {error}")),
            }
        }
        sandbox.command.args(["--dev", "/dev", "--proc", "/proc"]);
        Ok(sandbox)
    }

    fn bind(&mut self, source: &Path, target: &Path, writable: bool) -> Result<(), String> {
        let file = open_path(source)
            .map_err(|error| format!("cannot pin bind source {}: {error}", source.display()))?;
        self.bind_file(file, target, writable)
    }

    fn bind_file(&mut self, file: File, target: &Path, writable: bool) -> Result<(), String> {
        self.descriptor(
            if writable {
                "--bind-fd"
            } else {
                "--ro-bind-fd"
            },
            file,
        )?;
        self.command.arg(target);
        Ok(())
    }

    fn data(&mut self, option: &str, data: &[u8]) -> Result<(), String> {
        // Anonymous data keeps the readiness probe independent of writable
        // host directories and avoids blocking on the capacity of a pipe.
        let fd = unsafe { libc::memfd_create(c"bwrap-data".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(format!(
                "cannot create {option} data: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: memfd_create returned a new descriptor that we own.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(data)
            .and_then(|_| file.rewind())
            .map_err(|error| format!("cannot prepare {option} data: {error}"))?;
        self.descriptor(option, file)
    }

    fn descriptor(&mut self, option: &str, mut file: File) -> Result<(), String> {
        // Another thread can free fd 3 while the launch plan is built.
        // Keep bind and data fds clear of the launcher's dup2 destination.
        if file.as_raw_fd() <= RUNNER_CONTROL_FD {
            let copy = unsafe {
                libc::fcntl(
                    file.as_raw_fd(),
                    libc::F_DUPFD_CLOEXEC,
                    RUNNER_CONTROL_FD + 1,
                )
            };
            if copy < 0 {
                return Err(format!(
                    "cannot reserve {option} descriptor: {}",
                    io::Error::last_os_error()
                ));
            }
            // SAFETY: fcntl returned a fresh close-on-exec descriptor.
            file = unsafe { File::from_raw_fd(copy) };
        }
        self.command.arg(option).arg(file.as_raw_fd().to_string());
        self.descriptors.push(file);
        Ok(())
    }

    fn finish(self) -> Command {
        let Self {
            mut command,
            descriptors,
        } = self;
        command.args(["--remount-ro", "/", "--"]);
        // SAFETY: Only async-signal-safe syscalls run after fork. Keep CLOEXEC
        // in the parent so concurrent workloads never share these descriptors.
        unsafe {
            command.pre_exec(move || {
                for file in &descriptors {
                    if libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        command
    }
}

/// The final component must also be a real file or directory. O_NOFOLLOW
/// with O_PATH would instead return a handle to the symbolic link itself.
pub(crate) fn open_path(path: &Path) -> io::Result<File> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            name.as_ptr(),
            &how,
            size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat2 returned a new descriptor that we own.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}
