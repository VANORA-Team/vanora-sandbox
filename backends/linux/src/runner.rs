//! The sandbox runner: builds one command's namespaces and file system view
//! and runs the command in it.
//!
//! The host starts the runner as an ordinary child with a control socket on
//! descriptor 3. Three processes take part:
//!
//! - the **monitor** (the runner as started) reads the spec, creates user,
//!   mount, PID, IPC, UTS and cgroup namespaces (and a network namespace when
//!   offline) and forks;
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

use crate::spec::{
    MAX_SPEC_BYTES, MountOp, RUNNER_CONTROL_FD, RUNNER_PROTOCOL_VERSION, RunnerMessage, RunnerSpec,
};
use std::ffi::{CString, OsStr};
use std::io;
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
    // SAFETY: the host hands descriptor 3 to the runner; nothing else in this
    // process owns it.
    let control = unsafe { OwnedFd::from_raw_fd(RUNNER_CONTROL_FD) };
    if let Err(error) = check_control(&control) {
        eprintln!("linux-sandbox-runner: {error}; this program is started by the sandbox bridge");
        return 64;
    }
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

fn check_control(control: &OwnedFd) -> Result<(), String> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::fstat(control.as_raw_fd(), &mut stat) })
        .map_err(|error| format!("descriptor 3 is not open: {error}"))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err("descriptor 3 is not a socket".into());
    }
    // The command must not inherit the control socket.
    cvt(unsafe { libc::fcntl(control.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })
        .map_err(|error| format!("cannot protect descriptor 3: {error}"))?;
    Ok(())
}

fn receive_spec(control: &OwnedFd) -> Result<RunnerSpec, String> {
    let mut buffer = vec![0u8; MAX_SPEC_BYTES + 1];
    let read = loop {
        let read = unsafe {
            libc::recv(
                control.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
            )
        };
        if read >= 0 {
            break read as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(format!("cannot read the spec: {error}"));
        }
    };
    if read == 0 || read > MAX_SPEC_BYTES {
        return Err("the spec is missing or too large".into());
    }
    let spec: RunnerSpec = serde_json::from_slice(&buffer[..read])
        .map_err(|error| format!("the spec is invalid: {error}"))?;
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
    Ok(())
}

fn send(control: &OwnedFd, message: &RunnerMessage) {
    let bytes = serde_json::to_vec(message).expect("runner message serializes");
    // A host that went away cannot be told anything; the monitor notices the
    // closed socket on its own.
    unsafe {
        libc::send(
            control.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_NOSIGNAL,
        );
    }
}

fn monitor(control: &OwnedFd, spec: &RunnerSpec) -> Result<i32, String> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let mut flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWCGROUP;
    if spec.isolate_network {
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

    let (alive_read, alive_write) = pipe()?;
    let init =
        cvt(unsafe { libc::fork() }).map_err(|error| format!("cannot fork init: {error}"))?;
    if init == 0 {
        drop(alive_write);
        let code = init_main(control, spec, alive_read);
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
        let poll = polls[0];
        if ready > 0 && poll.revents != 0 {
            let host_gone = if poll.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                true
            } else {
                let mut byte = [0u8; 256];
                let read = unsafe {
                    libc::recv(
                        control.as_raw_fd(),
                        byte.as_mut_ptr().cast(),
                        byte.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                read == 0
            };
            if host_gone {
                unsafe { libc::kill(init, libc::SIGKILL) };
            }
        }
        let mut status = 0;
        let waited = unsafe { libc::waitpid(init, &mut status, libc::WNOHANG) };
        if waited == init {
            return Ok(0);
        }
        if waited < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Ok(1);
        }
    }
}

/// PID 1 of the sandbox. Returns the exit code of init itself; the command's
/// status travels on the control socket.
fn init_main(control: &OwnedFd, spec: &RunnerSpec, alive: OwnedFd) -> i32 {
    unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        )
    };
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
    if spec.isolate_network {
        // Without loopback, test servers inside one command cannot talk to
        // themselves. Failure only costs that convenience.
        let _ = loopback_up();
    }
    match run_command(control, spec) {
        Ok(code) => {
            send(control, &RunnerMessage::Exited { code });
            0
        }
        Err(error) => {
            send(
                control,
                &RunnerMessage::Error {
                    stage: "exec".into(),
                    message: error,
                },
            );
            127
        }
    }
}

fn run_command(control: &OwnedFd, spec: &RunnerSpec) -> Result<u32, String> {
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
        ));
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
    let env = spec
        .environment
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
        let errno = unsafe { exec_child(&cwd, &executable, &argv_ptrs, &env_ptrs) };
        let bytes = errno.to_ne_bytes();
        unsafe {
            libc::write(error_write.as_raw_fd(), bytes.as_ptr().cast(), bytes.len());
            libc::_exit(127);
        }
    }
    drop(error_write);
    let mut bytes = [0u8; 4];
    let read = loop {
        let read = unsafe {
            libc::read(
                error_read.as_raw_fd(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        if read >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break read;
        }
    };
    if read == 4 {
        reap_all(None);
        let error = io::Error::from_raw_os_error(i32::from_ne_bytes(bytes));
        return Err(format!(
            "cannot start {} in {}: {error}",
            spec.executable.display(),
            spec.cwd.display()
        ));
    }
    send(control, &RunnerMessage::Started { pid: child as u32 });
    Ok(reap_all(Some(child)))
}

/// Runs in the forked child. Returns the errno to report on failure.
unsafe fn exec_child(
    cwd: &CString,
    executable: &CString,
    argv: &[*const libc::c_char],
    env: &[*const libc::c_char],
) -> i32 {
    unsafe {
        // A command on a pseudo-terminal needs a session and a controlling
        // terminal for job control and /dev/tty. A command on pipes keeps its
        // old best-effort behaviour, including for a terminal it did not ask
        // for.
        let terminal = libc::isatty(0) == 1;
        // `setsid` returns the new session id, so only a negative result is
        // an error.
        if libc::setsid() < 0 && terminal {
            return *libc::__errno_location();
        }
        if terminal && libc::ioctl(0, libc::TIOCSCTTY, 0) != 0 {
            return *libc::__errno_location();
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
        libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        );
        if libc::chdir(cwd.as_ptr()) != 0 {
            return *libc::__errno_location();
        }
        libc::execve(executable.as_ptr(), argv.as_ptr(), env.as_ptr());
        *libc::__errno_location()
    }
}

/// Reaps every process in the namespace. When `main` exits, everything else
/// is killed; the result is `main`'s status as a shell reports it.
fn reap_all(main: Option<libc::pid_t>) -> u32 {
    let mut code = 1;
    loop {
        let mut status = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if pid < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return code;
        }
        if Some(pid) == main {
            code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status) as u32
            } else if libc::WIFSIGNALED(status) {
                128 + libc::WTERMSIG(status) as u32
            } else {
                1
            };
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

/// Creates a missing mount point inside a hidden folder's tmpfs.
fn ensure_mount_point(target: &Path, is_dir: bool) -> Result<(), String> {
    if std::fs::symlink_metadata(target).is_ok() {
        return Ok(());
    }
    let parent = target.parent().ok_or("mount point has no parent")?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create mount point {}: {error}", display(target)))?;
    let result = if is_dir {
        std::fs::create_dir(target)
    } else {
        std::fs::write(target, b"")
    };
    result.map_err(|error| format!("cannot create mount point {}: {error}", display(target)))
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
