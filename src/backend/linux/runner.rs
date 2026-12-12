//! The trusted, single-threaded PID 1 inside a Bubblewrap sandbox.
//!
//! The launcher accepts a command from the host on descriptor 3, hands
//! back a private listener for proxy mode, and forks a child to acquire
//! the terminal and install seccomp. It reaps the command's descendants
//! before reporting its status. It watches the host socket independently
//! of Bubblewrap's parent-death signal.

use super::proxy_transport::{receive_packet, send_packet};
use super::spec::{
    MAX_SPEC_BYTES, MountOp, ProxyAck, RUNNER_CONTROL_FD, RUNNER_PROTOCOL_VERSION, RunnerMessage,
    RunnerNetwork, RunnerSpec,
};
use std::ffi::{CString, OsStr};
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Private entry point of the embedded sandbox process.
pub fn main() -> i32 {
    // In particular, never use kill(-1) in the host's PID namespace.
    if std::process::id() != 1 {
        eprintln!("linux-sandbox-runner must be PID 1 inside Bubblewrap");
        return 64;
    }
    if let Err(error) = check_control(RUNNER_CONTROL_FD) {
        eprintln!("linux-sandbox-runner: {error}; the sandbox host must supply the control socket");
        return 64;
    }
    // SAFETY: descriptor 3 is open and nothing else in this process owns it.
    let control = unsafe { OwnedFd::from_raw_fd(RUNNER_CONTROL_FD) };
    let spec = match receive_spec(&control) {
        Ok(spec) => spec,
        Err(error) => {
            send(
                &control,
                &RunnerMessage::Error {
                    stage: "spec".into(),
                    message: error,
                },
            );
            return 1;
        }
    };
    match run_command(&control, &spec) {
        Ok(code) => {
            send(&control, &RunnerMessage::Exited { code });
            0
        }
        Err(error) => {
            send(
                &control,
                &RunnerMessage::Error {
                    stage: error.stage.into(),
                    message: error.message,
                },
            );
            1
        }
    }
}

fn check_control(control: RawFd) -> Result<(), String> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::fstat(control, &mut stat) })
        .map_err(|error| format!("descriptor 3 is not open: {error}"))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err("descriptor 3 is not a socket".into());
    }
    for (option, expected) in [
        (libc::SO_DOMAIN, libc::AF_UNIX),
        (libc::SO_TYPE, libc::SOCK_SEQPACKET),
    ] {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        cvt(unsafe {
            libc::getsockopt(
                control,
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut len,
            )
        })
        .map_err(|error| format!("cannot inspect descriptor 3: {error}"))?;
        if value != expected {
            return Err("descriptor 3 is not a Unix seqpacket socket".into());
        }
    }
    // The command must not inherit the control socket.
    cvt(unsafe { libc::fcntl(control, libc::F_SETFD, libc::FD_CLOEXEC) })
        .map_err(|error| format!("cannot protect descriptor 3: {error}"))?;
    Ok(())
}

fn receive_spec(control: &OwnedFd) -> Result<RunnerSpec, String> {
    let Some((bytes, None)) = receive_packet(control, MAX_SPEC_BYTES)
        .map_err(|error| format!("cannot read the spec: {error}"))?
    else {
        return Err("the spec is missing or carries an unexpected descriptor".into());
    };
    let spec: RunnerSpec =
        serde_json::from_slice(&bytes).map_err(|error| format!("the spec is invalid: {error}"))?;
    if spec.version != RUNNER_PROTOCOL_VERSION {
        return Err("sandbox control protocol version mismatch".into());
    }
    validate_spec(&spec)?;
    Ok(spec)
}

fn validate_spec(spec: &RunnerSpec) -> Result<(), String> {
    let absolute = |path: &Path| {
        path.is_absolute()
            && !path.as_os_str().as_bytes().contains(&0)
            && path
                .components()
                .all(|part| !matches!(part, std::path::Component::ParentDir))
    };
    let mut paths = vec![
        spec.session_tmp.as_path(),
        spec.executable.as_path(),
        spec.cwd.as_path(),
    ];
    for op in &spec.mounts {
        paths.push(match op {
            MountOp::Hide { target } | MountOp::HideFile { target } => target,
            MountOp::Bind { path, .. } | MountOp::ReadOnly { path } => path,
        });
    }
    if let Some(path) = paths
        .iter()
        .find(|path| !absolute(path) || **path == Path::new("/"))
    {
        return Err(format!(
            "spec path is not a canonical absolute path: {}",
            path.display()
        ));
    }
    // A previous command may have left links in the persistent private
    // /tmp. Refuse redirected mount destinations before spawning any tool.
    for path in &paths[3..] {
        super::namespaces::open_path(path)
            .map_err(|error| format!("cannot verify sandbox mount {}: {error}", path.display()))?;
    }
    if spec.argv.is_empty() || spec.max_processes == 0 {
        return Err("spec has no argv or no process allowance".into());
    }
    if spec.argv.iter().any(|value| value.contains('\0'))
        || spec.environment.iter().any(|(name, value)| {
            name.is_empty() || name.contains(['=', '\0']) || value.contains('\0')
        })
    {
        return Err("spec has invalid argv or environment entries".into());
    }
    Ok(())
}

fn send(control: &OwnedFd, message: &RunnerMessage) {
    let bytes = serde_json::to_vec(message).expect("runner message serializes");
    let _ = send_packet(control, &bytes, None);
}

fn proxy_port(control: &OwnedFd) -> Result<u16, String> {
    // Bubblewrap configures loopback before dropping CAP_NET_ADMIN.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("cannot bind the proxy listener: {error}"))?;
    let port = listener
        .local_addr()
        .map_err(|error| format!("cannot read the proxy listener address: {error}"))?
        .port();
    let offer = serde_json::to_vec(&RunnerMessage::ProxyListener {
        version: RUNNER_PROTOCOL_VERSION,
    })
    .expect("proxy listener message serializes");
    send_packet(control, &offer, Some(&listener))
        .map_err(|error| format!("cannot offer the proxy listener: {error}"))?;
    // Do not fork any descendants with a copy of the listener, including the workload.
    drop(listener);
    let Some((bytes, None)) = receive_packet(control, 128)
        .map_err(|error| format!("cannot read proxy acknowledgement: {error}"))?
    else {
        return Err("the host did not accept the proxy listener".into());
    };
    let ack: ProxyAck = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid proxy acknowledgement: {error}"))?;
    if ack.proxy_ready != RUNNER_PROTOCOL_VERSION {
        return Err("proxy acknowledgement version mismatch".into());
    }
    Ok(port)
}

fn proxy_environment(environment: &[(String, String)], port: Option<u16>) -> Vec<(String, String)> {
    let Some(port) = port else {
        return environment.to_vec();
    };
    let mut environment = environment.to_vec();
    environment.retain(|(name, _)| {
        let name = name.to_ascii_uppercase();
        !matches!(name.as_str(), "PROXY" | "NOPROXY")
            && !name.ends_with("_PROXY")
            && !name.ends_with("_NOPROXY")
    });
    let url = format!("http://127.0.0.1:{port}");
    for name in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"] {
        environment.push((name.into(), url.clone()));
    }
    environment
}

struct StartupFailure {
    stage: &'static str,
    message: String,
}

impl From<String> for StartupFailure {
    fn from(message: String) -> Self {
        Self {
            stage: "exec",
            message,
        }
    }
}

fn run_command(control: &OwnedFd, spec: &RunnerSpec) -> Result<u32, StartupFailure> {
    // Ignored signals survive exec. PID 1 needs SIGCHLD delivery to reap
    // children even if the embedding application chose SIG_IGN.
    if unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) } == libc::SIG_ERR {
        return Err(format!("cannot reset SIGCHLD: {}", io::Error::last_os_error()).into());
    }
    // An exec that changes security profiles can clear the signal Bubblewrap
    // armed before launching us. Restore it for loss of the monitor itself.
    cvt(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) })
        .map_err(|error| format!("cannot watch the Bubblewrap monitor: {error}"))?;
    cvt(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })
        .map_err(|error| format!("cannot protect the launcher: {error}"))?;
    let port = (spec.network == RunnerNetwork::ProxyOnly)
        .then(|| proxy_port(control))
        .transpose()
        .map_err(|message| StartupFailure {
            stage: "proxy",
            message,
        })?;
    // Only this init process counts against the workload's limit.
    let allowance = libc::rlim_t::from(spec.max_processes) + 1;
    let limit = libc::rlimit {
        rlim_cur: allowance,
        rlim_max: allowance,
    };
    // RLIMIT_NPROC is counted per user namespace, so this limits the
    // sandbox's own processes and threads, not the user's.
    cvt(unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &limit) })
        .map_err(|error| format!("cannot set the process limit: {error}"))?;
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) };
    // The host's session keyring can hold credentials (Kerberos, eCryptfs).
    // A new anonymous one leaves the command none. A kernel without keys
    // support has nothing to leak.
    const KEYCTL_JOIN_SESSION_KEYRING: libc::c_long = 1;
    let joined = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_JOIN_SESSION_KEYRING,
            std::ptr::null::<libc::c_char>(),
        )
    };
    if joined < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
        return Err(format!(
            "cannot replace the session keyring: {}",
            io::Error::last_os_error()
        )
        .into());
    }

    let executable = cstring(spec.executable.as_os_str())?;
    let cwd = cstring(spec.cwd.as_os_str())?;
    let argv = spec
        .argv
        .iter()
        .map(|value| cstring(OsStr::new(value)))
        .collect::<Result<Vec<_>, _>>()?;
    let env = proxy_environment(&spec.environment, port)
        .iter()
        .map(|(name, value)| cstring(OsStr::new(&format!("{name}={value}"))))
        .collect::<Result<Vec<_>, _>>()?;
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|value| value.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let mut env_ptrs: Vec<*const libc::c_char> = env.iter().map(|value| value.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    let child_events =
        child_signals().map_err(|error| format!("cannot watch sandbox children: {error}"))?;
    let (error_read, error_write) = pipe()?;
    let child = cvt(unsafe { libc::fork() })
        .map_err(|error| format!("cannot fork the command: {error}"))?;
    if child == 0 {
        drop(error_read);
        let failure =
            unsafe { exec_child(&cwd, &executable, &argv_ptrs, &env_ptrs, filter_mode(spec)) };
        failure.write_to(&error_write);
        unsafe { libc::_exit(127) };
    }
    drop(error_write);
    if let Some(failure) = exec_status(&error_read)
        .map_err(|error| format!("cannot read the command's exec status: {error}"))?
    {
        let error = io::Error::from_raw_os_error(failure.errno);
        return Err(match failure.stage {
            ExecStage::Exec => format!(
                "cannot start {} in {}: {error}",
                spec.executable.display(),
                spec.cwd.display()
            )
            .into(),
            ExecStage::Seccomp => StartupFailure {
                stage: "seccomp",
                message: format!("cannot install the syscall filter: {error}"),
            },
        });
    }
    send(control, &RunnerMessage::Started { pid: child as u32 });
    reap_all(child, control, &child_events).map_err(StartupFailure::from)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
enum ExecStage {
    Exec = 1,
    Seccomp = 2,
}

#[derive(Debug, PartialEq, Eq)]
struct ExecFailure {
    stage: ExecStage,
    errno: i32,
}

impl ExecFailure {
    fn last_exec_error() -> Self {
        Self {
            stage: ExecStage::Exec,
            errno: unsafe { *libc::__errno_location() },
        }
    }

    fn write_to(&self, pipe: &OwnedFd) {
        let data = [self.stage as i32, self.errno];
        unsafe {
            while libc::write(
                pipe.as_raw_fd(),
                data.as_ptr().cast(),
                std::mem::size_of_val(&data),
            ) < 0
                && *libc::__errno_location() == libc::EINTR
            {
                // The record is smaller than PIPE_BUF, so retry the whole write.
            }
        }
    }
}

/// The close-on-exec pipe is either empty (exec) or contains one atomic
/// stage-and-errno write. A malformed record or a read error is not a start.
fn exec_status(pipe: &OwnedFd) -> io::Result<Option<ExecFailure>> {
    let mut data = [0i32; 2];
    let size = std::mem::size_of_val(&data);
    loop {
        let read = unsafe { libc::read(pipe.as_raw_fd(), data.as_mut_ptr().cast(), size) };
        if read == 0 {
            return Ok(None);
        }
        if read == size as isize {
            let [stage, errno] = data;
            let stage = match stage {
                value if value == ExecStage::Exec as i32 => ExecStage::Exec,
                value if value == ExecStage::Seccomp as i32 => ExecStage::Seccomp,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid exec stage",
                    ));
                }
            };
            if errno <= 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid exec errno",
                ));
            }
            return Ok(Some(ExecFailure { stage, errno }));
        }
        if read > 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated exec status",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn filter_mode(spec: &RunnerSpec) -> super::seccomp::FilterMode {
    use super::seccomp::FilterMode;
    match spec.network {
        RunnerNetwork::Offline => FilterMode::Offline,
        RunnerNetwork::ProxyOnly => FilterMode::ProxyRouted,
        RunnerNetwork::Unrestricted => FilterMode::Unrestricted,
    }
}

/// Runs in the forked child. Returns the stage and errno to report on failure.
unsafe fn exec_child(
    cwd: &CString,
    executable: &CString,
    argv: &[*const libc::c_char],
    env: &[*const libc::c_char],
    filter: super::seccomp::FilterMode,
) -> ExecFailure {
    unsafe {
        // A command on a pseudo-terminal needs a session and a controlling
        // terminal for job control and /dev/tty. A command on pipes keeps its
        // old best-effort behaviour, including for a terminal it did not ask
        // for.
        let terminal = libc::isatty(0) == 1;
        // `setsid` returns the new session id, so only a negative result is
        // an error.
        if libc::setsid() < 0 && terminal {
            return ExecFailure::last_exec_error();
        }
        if terminal && libc::ioctl(0, libc::TIOCSCTTY, 0) != 0 {
            return ExecFailure::last_exec_error();
        }
        // Rust ignores SIGPIPE at startup and ignored signals survive exec:
        // restore the defaults so `yes | head` ends as it does in a shell.
        for signal in 1..32 {
            if signal != libc::SIGKILL && signal != libc::SIGSTOP {
                libc::signal(signal, libc::SIG_DFL);
            }
        }
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
        // Close the private control channel before installing the command's
        // filter. The error pipe stays open only until successful exec.
        if libc::close(RUNNER_CONTROL_FD) != 0
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
        {
            return ExecFailure::last_exec_error();
        }
        // Descriptors other than stdio must not reach the command.
        if libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        ) < 0
        {
            return ExecFailure::last_exec_error();
        }
        if libc::chdir(cwd.as_ptr()) != 0 {
            return ExecFailure::last_exec_error();
        }
        // Drop all Linux capabilities before installing seccomp and execing so
        // a container root mapped via `0 0 1` cannot keep CAP_SYS_ADMIN across
        // exec and unmount or remount read-only binds.
        if let Err(errno) = drop_capabilities() {
            return ExecFailure {
                stage: ExecStage::Exec,
                errno,
            };
        }
        // Last step before exec: from here the command can only reach what the
        // namespace and the filter allow. A failure means the sandbox cannot be
        // enforced, so it reports instead of running the command unguarded.
        if let Err(errno) = super::seccomp::install(filter) {
            return ExecFailure {
                stage: ExecStage::Seccomp,
                errno,
            };
        }
        libc::execve(executable.as_ptr(), argv.as_ptr(), env.as_ptr());
        ExecFailure::last_exec_error()
    }
}

/// Drops ambient, bounding, effective, permitted, and inheritable capabilities
/// and locks securebits so uid 0 cannot regain capabilities across `execve`.
/// Must be called after fork and before `seccomp::install` / `execve`.
unsafe fn drop_capabilities() -> Result<(), libc::c_int> {
    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: libc::c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    // SECBIT_NOROOT (0x01) | SECBIT_NOROOT_LOCKED (0x02) |
    // SECBIT_NO_SETUID_FIXUP (0x04) | SECBIT_NO_SETUID_FIXUP_LOCKED (0x08) |
    // SECBIT_KEEP_CAPS_LOCKED (0x20).
    const SECUREBITS_LOCKED_NO_ROOT: libc::c_ulong = 0x2f;
    const SECBIT_KEEP_CAPS: libc::c_ulong = 0x10;

    unsafe {
        // 1. Clear ambient capabilities (ignore EINVAL on kernels without them).
        if libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        ) != 0
        {
            let errno = *libc::__errno_location();
            if errno != libc::EINVAL {
                return Err(errno);
            }
        }

        // 2. Drop the capability bounding set while CAP_SETPCAP is still held.
        for cap in 0..=63u64 {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) != 0 {
                let errno = *libc::__errno_location();
                if errno == libc::EINVAL || errno == libc::EPERM {
                    break;
                }
                return Err(errno);
            }
        }

        // 3. Lock securebits (preserving any already-locked higher bits while
        //    clearing SECBIT_KEEP_CAPS; ignore EPERM when unprivileged).
        let current = libc::prctl(libc::PR_GET_SECUREBITS, 0, 0, 0, 0);
        let desired = if current >= 0 {
            ((current as libc::c_ulong) & !SECBIT_KEEP_CAPS) | SECUREBITS_LOCKED_NO_ROOT
        } else {
            SECUREBITS_LOCKED_NO_ROOT
        };
        if libc::prctl(libc::PR_SET_SECUREBITS, desired, 0, 0, 0) != 0 {
            let errno = *libc::__errno_location();
            if errno != libc::EPERM {
                return Err(errno);
            }
        }

        // 4. Zero effective, permitted, and inheritable capability sets.
        let hdr = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        if libc::syscall(
            libc::SYS_capset,
            &hdr as *const CapUserHeader,
            data.as_ptr(),
        ) != 0
        {
            return Err(*libc::__errno_location());
        }
    }
    Ok(())
}

/// Block SIGCHLD before fork so a short-lived child cannot exit between
/// waitpid and poll unnoticed. The command resets its signal mask in exec_child.
fn child_signals() -> io::Result<OwnedFd> {
    // SAFETY: the launcher is single-threaded and owns the new descriptor.
    unsafe {
        let mut mask = std::mem::zeroed();
        cvt(libc::sigemptyset(&mut mask))?;
        cvt(libc::sigaddset(&mut mask, libc::SIGCHLD))?;
        cvt(libc::sigprocmask(
            libc::SIG_BLOCK,
            &mask,
            std::ptr::null_mut(),
        ))?;
        let fd = cvt(libc::signalfd(-1, &mask, libc::SFD_CLOEXEC))?;
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// After the startup handshake the host sends no more messages. Readability
/// on the control channel means cancellation or loss of the host.
fn host_closed(control: &OwnedFd, children: &OwnedFd) -> io::Result<bool> {
    let mut fds = [control, children].map(|fd| libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    });
    loop {
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if ready < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        cvt(ready)?;
        if fds[0].revents != 0 {
            return Ok(true);
        }
        let mut info = std::mem::MaybeUninit::<libc::signalfd_siginfo>::uninit();
        // SAFETY: the kernel writes one signal record, whose contents we discard.
        cvt(unsafe {
            libc::read(
                children.as_raw_fd(),
                info.as_mut_ptr().cast(),
                size_of_val(&info),
            )
        })?;
        return Ok(false);
    }
}

/// Reap orphans while the command is running. Once the main command exits
/// or the host disconnects, kill and reap the entire namespace.
fn reap_all(main: libc::pid_t, control: &OwnedFd, children: &OwnedFd) -> Result<u32, String> {
    let mut code = None;
    let mut stopping = false;
    loop {
        let mut status = 0;
        let flags = if stopping { 0 } else { libc::WNOHANG };
        let pid = unsafe { libc::waitpid(-1, &mut status, flags) };
        if pid == 0 {
            if host_closed(control, children)
                .map_err(|error| format!("cannot watch sandbox lifetime: {error}"))?
            {
                stopping = true;
                unsafe { libc::kill(-1, libc::SIGKILL) };
            }
            continue;
        }
        if pid < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.raw_os_error() == Some(libc::ECHILD) {
                if let Some(code) = code {
                    return Ok(code);
                }
            }
            return Err(format!("cannot reap the sandbox command: {error}"));
        }
        if pid == main && (libc::WIFEXITED(status) || libc::WIFSIGNALED(status)) {
            code = Some(if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status) as u32
            } else {
                128 + libc::WTERMSIG(status) as u32
            });
            stopping = true;
            unsafe { libc::kill(-1, libc::SIGKILL) };
        }
    }
}

fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [0; 2];
    cvt(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) })
        .map_err(|error| format!("pipe: {error}"))?;
    // SAFETY: pipe2 returned two new descriptors.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn cstring(value: &OsStr) -> Result<CString, String> {
    CString::new(value.as_bytes()).map_err(|_| "value contains NUL".into())
}

fn cvt<T: Default + PartialOrd>(value: T) -> io::Result<T> {
    if value < T::default() {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_environment_overrides_and_removes_caller_proxy_variables() {
        let caller = [
            ("HtTp_ProxY".into(), "bad".into()),
            ("https_proxy".into(), "bad".into()),
            ("NO_PROXY".into(), "*".into()),
            ("no_proxy".into(), "*".into()),
            ("all_proxy".into(), "bad".into()),
            ("npm_config_noproxy".into(), "*".into()),
            ("PIP_PROXY".into(), "bad".into()),
            ("KEEP".into(), "ok".into()),
        ];
        assert_eq!(proxy_environment(&caller, None), caller);
        let environment = proxy_environment(&caller, Some(1234));
        assert_eq!(environment.len(), 5);
        assert_eq!(environment[0], ("KEEP".into(), "ok".into()));
        for name in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"] {
            assert!(environment.contains(&(name.into(), "http://127.0.0.1:1234".into())));
        }
    }

    #[test]
    fn truncated_startup_pipe_is_not_a_start() {
        let (reader, writer) = pipe().unwrap();
        let bytes = [42u8];
        assert_eq!(
            unsafe { libc::write(writer.as_raw_fd(), bytes.as_ptr().cast(), 1) },
            1
        );
        drop(writer);
        assert_eq!(
            exec_status(&reader).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn drop_capabilities_clears_capability_sets() {
        let (reader, writer) = pipe().unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", io::Error::last_os_error());
        if pid == 0 {
            drop(reader);
            if let Err(errno) = unsafe { drop_capabilities() } {
                unsafe { libc::_exit(errno.clamp(1, 125)) };
            }
            let payload = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let bytes = payload.as_bytes();
            let mut written = 0;
            while written < bytes.len() {
                let n = unsafe {
                    libc::write(
                        writer.as_raw_fd(),
                        bytes[written..].as_ptr().cast(),
                        bytes.len() - written,
                    )
                };
                if n <= 0 {
                    break;
                }
                written += n as usize;
            }
            unsafe { libc::_exit(0) };
        }
        drop(writer);
        let mut output = String::new();
        use std::io::Read;
        std::fs::File::from(reader)
            .read_to_string(&mut output)
            .unwrap();
        let mut status = 0;
        loop {
            if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
                break;
            }
            assert_eq!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::Interrupted
            );
        }
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        let field = |name: &str| {
            output
                .lines()
                .find_map(|line| line.strip_prefix(name).map(str::trim))
                .unwrap_or_else(|| panic!("missing {name} in /proc/self/status"))
        };
        assert_eq!(field("CapInh:"), "0000000000000000");
        assert_eq!(field("CapPrm:"), "0000000000000000");
        assert_eq!(field("CapEff:"), "0000000000000000");
        assert_eq!(field("CapAmb:"), "0000000000000000");
        // The bounding set is best-effort: a container's seccomp policy can deny
        // PR_CAPBSET_DROP even when the current capability sets are cleared.
    }
}
