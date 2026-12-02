//! The sandbox runner: builds one command's namespaces and file system view
//! and runs the command in it.
//!
//! The host starts the runner as an ordinary child with a control socket on
//! descriptor 3. Three processes take part:
//!
//! - the **monitor** (the runner as started) reads the spec, creates user,
//!   mount, PID, IPC, UTS and cgroup namespaces (plus a network namespace for
//!   offline and proxy-only modes) and forks. In proxy mode it hands the host a
//!   listener in the new network namespace and waits for acceptance;
//! - **init**, PID 1 of the new PID namespace, builds the mount tree, forks
//!   the command and reaps every process in the namespace. When the command's
//!   main process exits, init kills everything else and reports the exit
//!   status. When init dies for any reason the kernel kills the whole
//!   namespace, so no process outlives its command;
//! - the **command** itself, which keeps no capability: it runs as the user's
//!   own uid inside the user namespace, under `no_new_privs`.
//!
//! The monitor stays outside the PID namespace so the host can end
//! everything by killing it: init has `PR_SET_PDEATHSIG = SIGKILL`. The
//! monitor also kills init when the host closes the control socket, so a
//! crashed host ends its commands too.
//!
//! Everything here is single-threaded, so code after `fork` may allocate.

use crate::proxy_transport::{receive_packet, send_packet};
use crate::spec::{
    MAX_SPEC_BYTES, MountOp, ProxyAck, RUNNER_CONTROL_FD, RUNNER_PROTOCOL_VERSION, RunnerMessage,
    RunnerNetwork, RunnerSpec,
};
use std::ffi::{CString, OsStr};
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Where the staging tmpfs goes before the first `pivot_root`. Nothing is
/// written to the host's `/tmp`: the tmpfs is mounted over it in the
/// sandbox's private mount namespace and moved away by the pivot.
const STAGING: &str = "/tmp";
const NEW_ROOT: &str = "/newroot";
const OLD_ROOT: &str = "/oldroot";
const EMPTY_FILE: &str = "/empty";

/// Entry point of the runner binary. Returns the process exit code.
pub fn main() -> i32 {
    if let Err(error) = check_control(RUNNER_CONTROL_FD) {
        eprintln!("linux-sandbox-runner: {error}; this program is started by the sandbox bridge");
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
    match monitor(&control, &spec) {
        Ok(code) => code,
        Err(error) => {
            send(
                &control,
                &RunnerMessage::Error {
                    stage: "namespace".into(),
                    message: error,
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
        return Err(
            "runner protocol version mismatch; rebuild the bridge and runner together".into(),
        );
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
    // A host that went away cannot be told anything; the monitor notices the
    // closed socket on its own.
    let _ = send_packet(control, &bytes, None);
}

fn proxy_port(control: &OwnedFd) -> Result<u16, String> {
    loopback_up().map_err(|error| format!("cannot enable proxy loopback: {error}"))?;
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
    // Do not fork any descendants with a copy of the listener, including init.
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

fn monitor(control: &OwnedFd, spec: &RunnerSpec) -> Result<i32, String> {
    // SIG_IGN can survive exec. The monitor and init both need child status.
    if unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) } == libc::SIG_ERR {
        return Err(format!(
            "cannot reset SIGCHLD: {}",
            io::Error::last_os_error()
        ));
    }
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let mut flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWCGROUP;
    if spec.network != RunnerNetwork::Unrestricted {
        flags |= libc::CLONE_NEWNET;
    }
    cvt(unsafe { libc::unshare(flags) }).map_err(|error| {
        format!(
            "cannot create namespaces: {error}. Unprivileged user namespaces must be enabled \
             (kernel.unprivileged_userns_clone=1; on Ubuntu 24.04+ \
             kernel.apparmor_restrict_unprivileged_userns=0 or an AppArmor profile for the runner)"
        )
    })?;
    write_file("/proc/self/setgroups", b"deny")?;
    write_file("/proc/self/uid_map", format!("{uid} {uid} 1\n").as_bytes())?;
    write_file("/proc/self/gid_map", format!("{gid} {gid} 1\n").as_bytes())?;

    let port = if spec.network == RunnerNetwork::ProxyOnly {
        match proxy_port(control) {
            Ok(port) => Some(port),
            Err(message) => {
                send(
                    control,
                    &RunnerMessage::Error {
                        stage: "proxy".into(),
                        message,
                    },
                );
                return Ok(1);
            }
        }
    } else {
        None
    };
    let (alive_read, alive_write) = pipe()?;
    let init =
        cvt(unsafe { libc::fork() }).map_err(|error| format!("cannot fork init: {error}"))?;
    if init == 0 {
        drop(alive_write);
        let code = init_main(control, spec, port, alive_read);
        unsafe { libc::_exit(code) };
    }
    drop(alive_read);
    // Keep the write end open: init watches it to learn whether this process
    // died before init could arm PR_SET_PDEATHSIG.
    let _alive = alive_write;
    // Init's exit is what ends the command, so the monitor must notice it at
    // once: the host waits for the control socket to close, and this process
    // holds it open. A pidfd becomes readable the moment init exits; without
    // one (Linux before 5.3) a short poll interval bounds the delay.
    let init_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, init, 0) };
    // SAFETY: pidfd_open returned a new descriptor when non-negative.
    let init_fd = (init_fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(init_fd as RawFd) });
    let interval = if init_fd.is_some() { -1 } else { 10 };
    loop {
        let mut polls = [
            libc::pollfd {
                fd: control.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: init_fd.as_ref().map_or(-1, |fd| fd.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let ready = unsafe { libc::poll(polls.as_mut_ptr(), 2, interval) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(format!("cannot monitor sandbox init: {error}"));
            }
        }
        let mut status = 0;
        let waited = unsafe { libc::waitpid(init, &mut status, libc::WNOHANG) };
        if waited == init {
            return Ok(0);
        }
        if waited < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(format!("cannot reap sandbox init: {error}"));
            }
        }
        if ready > 0 && polls[0].revents != 0 {
            // No more inbound packets are valid. EOF or any further input
            // ends the sandbox rather than risking a broken control channel.
            unsafe { libc::kill(init, libc::SIGKILL) };
        }
    }
}

/// PID 1 of the sandbox. Returns the exit code of init itself; the command's
/// status travels on the control socket.
fn init_main(control: &OwnedFd, spec: &RunnerSpec, port: Option<u16>, alive: OwnedFd) -> i32 {
    if unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        )
    } != 0
    {
        send(
            control,
            &RunnerMessage::Error {
                stage: "namespace".into(),
                message: format!(
                    "cannot arm the monitor death signal: {}",
                    io::Error::last_os_error()
                ),
            },
        );
        return 1;
    }
    let mut poll = libc::pollfd {
        fd: alive.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut poll, 1, 0) } != 0 {
        // The monitor already died: its end of the pipe is closed.
        return 1;
    }
    drop(alive);
    if let Err(error) = build_root(spec) {
        send(
            control,
            &RunnerMessage::Error {
                stage: "mount".into(),
                message: error,
            },
        );
        return 1;
    }
    if spec.network == RunnerNetwork::Offline {
        let _ = loopback_up();
    }
    match run_command(control, spec, port) {
        Ok(code) => {
            send(control, &RunnerMessage::Exited { code });
            0
        }
        Err(error) => {
            send(
                control,
                &RunnerMessage::Error {
                    stage: error.stage.into(),
                    message: error.message,
                },
            );
            127
        }
    }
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

fn run_command(
    control: &OwnedFd,
    spec: &RunnerSpec,
    port: Option<u16>,
) -> Result<u32, StartupFailure> {
    // The monitor and init count against the same limit.
    let allowance = libc::rlim_t::from(spec.max_processes) + 2;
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
    cvt(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })
        .map_err(|error| format!("cannot set no_new_privs: {error}"))?;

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
    reap_all(child).map_err(StartupFailure::from)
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

fn filter_mode(spec: &RunnerSpec) -> crate::seccomp::FilterMode {
    use crate::seccomp::FilterMode;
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
    filter: crate::seccomp::FilterMode,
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
        if let Err(errno) = crate::seccomp::install(filter) {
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

/// Reaps every process in the namespace. When `main` exits, everything else
/// is killed; the result is `main`'s status as a shell reports it.
fn reap_all(main: libc::pid_t) -> Result<u32, String> {
    let mut code = None;
    loop {
        let mut status = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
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
            // Background jobs, `nohup`, daemons: nothing outlives the command.
            unsafe { libc::kill(-1, libc::SIGKILL) };
        }
    }
}

fn build_root(spec: &RunnerSpec) -> Result<(), String> {
    // Nothing done here may reach the host's mount namespace.
    mount(None, "/", None, libc::MS_REC | libc::MS_PRIVATE, None)?;
    mount(
        Some("tmpfs"),
        STAGING,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755"),
    )?;
    cvt(unsafe { libc::chdir(c(STAGING).as_ptr()) })
        .map_err(|error| format!("chdir {STAGING}: {error}"))?;
    for dir in ["newroot", "oldroot"] {
        std::fs::create_dir(Path::new(STAGING).join(dir))
            .map_err(|error| format!("mkdir {dir}: {error}"))?;
    }
    std::fs::write(Path::new(STAGING).join("empty"), b"")
        .map_err(|error| format!("create empty file: {error}"))?;
    pivot_root(STAGING, &format!("{STAGING}/oldroot"))?;
    cvt(unsafe { libc::chdir(c("/").as_ptr()) }).map_err(|error| format!("chdir /: {error}"))?;
    let proc = format!("{OLD_ROOT}/proc");

    // The whole host tree, read-only, without devices or set-uid programs.
    bind(OLD_ROOT.as_ref(), NEW_ROOT.as_ref(), true, &proc)?;
    set_attributes(
        NEW_ROOT.as_ref(),
        true,
        MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
        &proc,
    )?;

    // A private /tmp shared by the session's commands.
    let session_tmp = old(&spec.session_tmp);
    for tmp in ["/tmp", "/var/tmp"] {
        let target = new(Path::new(tmp));
        if std::fs::symlink_metadata(&target).is_ok_and(|metadata| metadata.is_dir()) {
            bind(&session_tmp, &target, false, &proc)?;
        }
    }

    let mut read_only_later = Vec::new();
    for op in &spec.mounts {
        match op {
            MountOp::Hide { target } => {
                let target = new(target);
                ensure_mount_point(&target, true)?;
                mount_at(
                    Some("tmpfs"),
                    &target,
                    Some("tmpfs"),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    Some("mode=0755,size=1m"),
                    &proc,
                )?;
                read_only_later.push(open_path(&target)?);
            }
            MountOp::HideFile { target } => {
                let target = new(target);
                bind(EMPTY_FILE.as_ref(), &target, false, &proc)?;
                set_attributes(&target, false, MOUNT_ATTR_RDONLY, &proc)?;
            }
            MountOp::Bind { path, writable } => {
                let source = old(path);
                let target = new(path);
                let is_dir = std::fs::symlink_metadata(&source)
                    .map_err(|error| format!("bind source {}: {error}", path.display()))?
                    .is_dir();
                ensure_mount_point(&target, is_dir)?;
                bind(&source, &target, true, &proc)?;
                let mut attributes = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;
                if !writable {
                    attributes |= MOUNT_ATTR_RDONLY;
                }
                set_attributes(&target, true, attributes, &proc)?;
            }
            MountOp::ReadOnly { path } => {
                let target = new(path);
                bind(&target, &target, true, &proc)?;
                set_attributes(&target, true, MOUNT_ATTR_RDONLY, &proc)?;
            }
        }
    }

    mount_proc(&proc)?;
    build_dev(&proc)?;
    for fd in read_only_later {
        set_attributes_fd(&fd, false, MOUNT_ATTR_RDONLY)?;
    }

    // Drop the host tree and the staging tmpfs, then enter the new root.
    umount_detach(OLD_ROOT)?;
    cvt(unsafe { libc::chdir(c(NEW_ROOT).as_ptr()) })
        .map_err(|error| format!("chdir {NEW_ROOT}: {error}"))?;
    pivot_root(".", ".")?;
    umount_detach(".")?;
    cvt(unsafe { libc::chdir(c("/").as_ptr()) }).map_err(|error| format!("chdir /: {error}"))?;
    Ok(())
}

fn mount_proc(proc: &str) -> Result<(), String> {
    let target = new(Path::new("/proc"));
    mount_at(
        Some("proc"),
        &target,
        Some("proc"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        None,
        proc,
    )
}

fn build_dev(proc: &str) -> Result<(), String> {
    let dev = new(Path::new("/dev"));
    mount_at(
        Some("tmpfs"),
        &dev,
        Some("tmpfs"),
        libc::MS_NOSUID,
        Some("mode=0755,size=1m"),
        proc,
    )?;
    for name in ["null", "zero", "full", "random", "urandom", "tty"] {
        let source = old(&Path::new("/dev").join(name));
        if std::fs::metadata(&source).is_err() {
            continue;
        }
        let target = dev.join(name);
        std::fs::write(&target, b"").map_err(|error| format!("create /dev/{name}: {error}"))?;
        bind(&source, &target, false, proc)?;
    }
    for (link, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
        ("ptmx", "pts/ptmx"),
    ] {
        std::os::unix::fs::symlink(target, dev.join(link))
            .map_err(|error| format!("create /dev/{link}: {error}"))?;
    }
    for dir in ["pts", "shm"] {
        std::fs::create_dir(dev.join(dir))
            .map_err(|error| format!("create /dev/{dir}: {error}"))?;
    }
    // A private pseudo-terminal instance; tools that open one still work.
    let _ = mount_at(
        Some("devpts"),
        &dev.join("pts"),
        Some("devpts"),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0620"),
        proc,
    );
    mount_at(
        Some("tmpfs"),
        &dev.join("shm"),
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=1777"),
        proc,
    )?;
    let dev_fd = open_path(&dev)?;
    set_attributes_fd(&dev_fd, false, MOUNT_ATTR_RDONLY)
}

fn loopback_up() -> io::Result<()> {
    let socket =
        cvt(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: socket() returned a new descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(socket) };
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(b"lo\0") {
        *slot = *byte as libc::c_char;
    }
    cvt(unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFFLAGS as libc::Ioctl,
            &mut request,
        )
    })?;
    unsafe { request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short };
    cvt(unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCSIFFLAGS as libc::Ioctl,
            &request,
        )
    })?;
    Ok(())
}

// --- Mount helpers -------------------------------------------------------

const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
const AT_RECURSIVE: libc::c_uint = 0x8000;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn new(path: &Path) -> PathBuf {
    Path::new(NEW_ROOT).join(path.strip_prefix("/").unwrap_or(path))
}

fn old(path: &Path) -> PathBuf {
    Path::new(OLD_ROOT).join(path.strip_prefix("/").unwrap_or(path))
}

/// Opens `path` as an `O_PATH` handle without following any symbolic link
/// on the way, so a link planted in a writable folder cannot redirect a
/// mount.
fn open_path(path: &Path) -> Result<OwnedFd, String> {
    let name = cstring(path.as_os_str())?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            name.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        return Err(match error.raw_os_error() {
            Some(libc::ELOOP) => format!("{} contains a symbolic link", display(path)),
            Some(libc::ENOSYS) => {
                "openat2 is not available; Linux 5.12 or newer is required".into()
            }
            _ => format!("cannot open {}: {error}", display(path)),
        });
    }
    // SAFETY: openat2 returned a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Shows a sandbox path as the host path it stands for.
fn display(path: &Path) -> String {
    for prefix in [NEW_ROOT, OLD_ROOT] {
        if let Ok(rest) = path.strip_prefix(prefix) {
            return format!("/{}", rest.display());
        }
    }
    path.display().to_string()
}

fn fd_path(proc: &str, fd: &OwnedFd) -> String {
    format!("{proc}/self/fd/{}", fd.as_raw_fd())
}

fn bind(source: &Path, target: &Path, recursive: bool, proc: &str) -> Result<(), String> {
    let source_fd = open_path(source)?;
    let target_fd = open_path(target)?;
    let mut flags = libc::MS_BIND;
    if recursive {
        flags |= libc::MS_REC;
    }
    mount(
        Some(&fd_path(proc, &source_fd)),
        &fd_path(proc, &target_fd),
        None,
        flags,
        None,
    )
    .map_err(|error| format!("bind {} on {}: {error}", display(source), display(target)))
}

fn mount_at(
    source: Option<&str>,
    target: &Path,
    kind: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
    proc: &str,
) -> Result<(), String> {
    let target_fd = open_path(target)?;
    mount(source, &fd_path(proc, &target_fd), kind, flags, data).map_err(|error| {
        format!(
            "mount {} on {}: {error}",
            kind.unwrap_or("?"),
            display(target)
        )
    })
}

fn mount(
    source: Option<&str>,
    target: &str,
    kind: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<(), String> {
    let source = source.map(c);
    let target_c = c(target);
    let kind = kind.map(c);
    let data = data.map(c);
    let pointer = |value: &Option<CString>| {
        value
            .as_ref()
            .map_or(std::ptr::null(), |value| value.as_ptr())
    };
    cvt(unsafe {
        libc::mount(
            pointer(&source),
            target_c.as_ptr(),
            pointer(&kind),
            flags,
            pointer(&data).cast(),
        )
    })
    .map(|_| ())
    .map_err(|error| format!("mount {target}: {error}"))
}

fn set_attributes(
    path: &Path,
    recursive: bool,
    attributes: u64,
    _proc: &str,
) -> Result<(), String> {
    let fd = open_path(path)?;
    set_attributes_fd(&fd, recursive, attributes)
        .map_err(|error| format!("{} ({})", error, display(path)))
}

fn set_attributes_fd(fd: &OwnedFd, recursive: bool, attributes: u64) -> Result<(), String> {
    let attr = MountAttr {
        attr_set: attributes,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let mut flags = libc::AT_EMPTY_PATH as libc::c_uint;
    if recursive {
        flags |= AT_RECURSIVE;
    }
    let empty = c("");
    let result = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd.as_raw_fd(),
            empty.as_ptr(),
            flags,
            &attr as *const MountAttr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    if result < 0 {
        let error = io::Error::last_os_error();
        return Err(if error.raw_os_error() == Some(libc::ENOSYS) {
            "mount_setattr is not available; Linux 5.12 or newer is required".into()
        } else {
            format!("cannot restrict a mount: {error}")
        });
    }
    Ok(())
}

/// Creates a missing mount point inside a hidden folder's tmpfs or private
/// `/tmp` without following symlinks under `/newroot`.
fn ensure_mount_point(target: &Path, is_dir: bool) -> Result<(), String> {
    let relative = target
        .strip_prefix(NEW_ROOT)
        .map_err(|_| format!("mount point {} escapes {NEW_ROOT}", display(target)))?;
    ensure_mount_point_at(Path::new(NEW_ROOT), relative, is_dir)
        .map_err(|error| format!("cannot create mount point {}: {error}", display(target)))
}

fn ensure_mount_point_at(root: &Path, relative: &Path, is_dir: bool) -> io::Result<()> {
    let mut components = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(name) => components.push(name),
            std::path::Component::CurDir => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mount point path must be relative with normal components",
                ));
            }
        }
    }
    let Some((last, parents)) = components.split_last() else {
        return Ok(());
    };
    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let fd = cvt(unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    })?;
    // SAFETY: `open` returned a fresh descriptor owned exclusively by this frame.
    let mut dir = unsafe { OwnedFd::from_raw_fd(fd) };

    for name in parents {
        let name_c = CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "component contains NUL"))?;
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        let next = match cvt(unsafe { libc::openat(dir.as_raw_fd(), name_c.as_ptr(), flags) }) {
            Ok(fd) => fd,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                if let Err(mkdir_error) =
                    cvt(unsafe { libc::mkdirat(dir.as_raw_fd(), name_c.as_ptr(), 0o755) })
                    && mkdir_error.raw_os_error() != Some(libc::EEXIST)
                {
                    return Err(mkdir_error);
                }
                cvt(unsafe { libc::openat(dir.as_raw_fd(), name_c.as_ptr(), flags) })?
            }
            Err(error) => return Err(error),
        };
        // SAFETY: `openat` returned a fresh directory descriptor.
        dir = unsafe { OwnedFd::from_raw_fd(next) };
    }

    let last_c = CString::new(last.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "component contains NUL"))?;
    let check_existing = |dir_fd: RawFd| -> io::Result<()> {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        cvt(unsafe {
            libc::fstatat(
                dir_fd,
                last_c.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })?;
        let file_type = stat.st_mode & libc::S_IFMT;
        if is_dir {
            if file_type == libc::S_IFDIR {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "existing mount point is not a directory",
                ))
            }
        } else if !matches!(file_type, libc::S_IFDIR | libc::S_IFLNK) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "existing mount point is not a non-directory target",
            ))
        }
    };
    match check_existing(dir.as_raw_fd()) {
        Ok(()) => return Ok(()),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {}
        Err(error) => return Err(error),
    }

    if is_dir {
        match cvt(unsafe { libc::mkdirat(dir.as_raw_fd(), last_c.as_ptr(), 0o755) }) {
            Ok(_) => Ok(()),
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                check_existing(dir.as_raw_fd())
            }
            Err(error) => Err(error),
        }
    } else {
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        match cvt(unsafe { libc::openat(dir.as_raw_fd(), last_c.as_ptr(), flags, 0o600) }) {
            Ok(fd) => {
                // SAFETY: `openat` created a fresh descriptor owned here.
                let _file = unsafe { OwnedFd::from_raw_fd(fd) };
                Ok(())
            }
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                check_existing(dir.as_raw_fd())
            }
            Err(error) => Err(error),
        }
    }
}

fn pivot_root(new_root: &str, put_old: &str) -> Result<(), String> {
    let (new_root_c, put_old_c) = (c(new_root), c(put_old));
    cvt(unsafe {
        libc::syscall(
            libc::SYS_pivot_root,
            new_root_c.as_ptr(),
            put_old_c.as_ptr(),
        )
    } as i32)
    .map(|_| ())
    .map_err(|error| format!("pivot_root {new_root}: {error}"))
}

fn umount_detach(target: &str) -> Result<(), String> {
    cvt(unsafe { libc::umount2(c(target).as_ptr(), libc::MNT_DETACH) })
        .map(|_| ())
        .map_err(|error| format!("umount {target}: {error}"))
}

// --- Small helpers -------------------------------------------------------

fn write_file(path: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|error| format!("cannot write {path}: {error}"))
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

fn c(value: &str) -> CString {
    CString::new(value).expect("constant contains no NUL")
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
    fn startup_pipe_preserves_the_stage_and_errno() {
        for (stage, errno) in [
            (ExecStage::Exec, libc::ENOENT),
            (ExecStage::Seccomp, libc::EINVAL),
        ] {
            let (reader, writer) = pipe().unwrap();
            let failure = ExecFailure { stage, errno };
            failure.write_to(&writer);
            drop(writer);
            assert_eq!(exec_status(&reader).unwrap(), Some(failure));
        }
        let (reader, writer) = pipe().unwrap();
        drop(writer);
        assert_eq!(exec_status(&reader).unwrap(), None);
    }

    #[test]
    fn startup_pipe_refuses_invalid_errno() {
        let (reader, writer) = pipe().unwrap();
        ExecFailure {
            stage: ExecStage::Exec,
            errno: 0,
        }
        .write_to(&writer);
        drop(writer);
        assert_eq!(
            exec_status(&reader).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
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
            // Try entering a user namespace so we also exercise CAP_SETPCAP
            // bounding-set and securebit lockdown when the kernel allows it.
            let in_userns = unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0;
            if let Err(errno) = unsafe { drop_capabilities() } {
                unsafe { libc::_exit(errno.clamp(1, 125)) };
            }
            let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let flag = if in_userns {
                "USERNS=1\n"
            } else {
                "USERNS=0\n"
            };
            let payload = format!("{flag}{status}");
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
        let in_userns = output.starts_with("USERNS=1\n");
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
        if in_userns {
            assert_eq!(field("CapBnd:"), "0000000000000000");
        }
    }

    #[test]
    fn ensure_mount_point_refuses_symlinks_without_touching_target() {
        let base = std::env::temp_dir().join(format!(
            "vanora-runner-mp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("newroot");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("tmp/shared")).unwrap();

        assert!(ensure_mount_point_at(&root, Path::new("tmp/shared/ro"), true).is_err());
        assert!(!outside.join("ro").exists());
        assert!(ensure_mount_point_at(&root, Path::new("tmp/shared/file"), false).is_err());
        assert!(!outside.join("file").exists());

        // Symlink as the final mountpoint component must also be rejected.
        std::os::unix::fs::symlink(&outside, root.join("tmp/leaf_link")).unwrap();
        assert!(ensure_mount_point_at(&root, Path::new("tmp/leaf_link"), true).is_err());
        assert!(ensure_mount_point_at(&root, Path::new("tmp/leaf_link"), false).is_err());

        // Real nested directories and files succeed and are idempotent.
        ensure_mount_point_at(&root, Path::new("tmp/real/sub"), true).unwrap();
        ensure_mount_point_at(&root, Path::new("tmp/real/sub"), true).unwrap();
        assert!(root.join("tmp/real/sub").is_dir());
        ensure_mount_point_at(&root, Path::new("tmp/real/file"), false).unwrap();
        ensure_mount_point_at(&root, Path::new("tmp/real/file"), false).unwrap();
        assert!(root.join("tmp/real/file").is_file());

        // Traverse-only (0711) ancestor directories succeed via O_PATH, and existing
        // non-regular mount targets (such as FIFOs) are accepted for non-dir binds.
        use std::os::unix::fs::PermissionsExt;
        let exec_only = root.join("tmp/exec_only");
        std::fs::create_dir_all(exec_only.join("inner")).unwrap();
        let fifo = exec_only.join("inner/pipe");
        let fifo_c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        std::fs::set_permissions(&exec_only, std::fs::Permissions::from_mode(0o111)).unwrap();
        let dir_res = ensure_mount_point_at(&root, Path::new("tmp/exec_only/inner/sub"), true);
        let fifo_res = ensure_mount_point_at(&root, Path::new("tmp/exec_only/inner/pipe"), false);
        std::fs::set_permissions(&exec_only, std::fs::Permissions::from_mode(0o755)).unwrap();
        dir_res.unwrap();
        fifo_res.unwrap();
        assert!(exec_only.join("inner/sub").is_dir());

        let _ = std::fs::remove_dir_all(&base);
    }
}
