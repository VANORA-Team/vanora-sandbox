//! Pipe and PTY launches share the same admission gate and supervisor.

use crate::{
    Result, denied,
    policy::{Policy, Private},
    proxy::Proxy,
    transport_error,
    tree::{self, Marker},
    unavailable,
};
use agent_sandbox_core::{
    BackendKind, ErrorStage, HostError, HostErrorStage, NetworkMode, SandboxError, SandboxEvent,
    WorkloadId,
};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const TICK: Duration = Duration::from_millis(5);
const START_LIMIT: Duration = Duration::from_secs(8);

pub struct Launch<'a> {
    pub policy: &'a Policy,
    pub executable: &'a Path,
    pub argv: &'a [String],
    pub cwd: &'a Path,
    pub environment: &'a BTreeMap<String, String>,
    pub network: NetworkMode,
    pub tty: bool,
    pub timeout: Option<Duration>,
    pub probe: bool,
}

pub struct Process {
    pub id: WorkloadId,
    input: Option<SyncSender<Vec<u8>>>,
    output: Option<Receiver<SandboxEvent>>,
    terminal: Option<File>,
    cancel: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<()>>>,
}

impl Launch<'_> {
    pub fn start(self, cancelled: &mut dyn FnMut() -> bool) -> Result<Option<Process>> {
        if cancelled() {
            return Ok(None);
        }
        let private = Private::create()?;
        let proxy = (self.network == NetworkMode::ProxyOnly)
            .then(|| Proxy::start(&self.policy.resources.domains, self.probe))
            .transpose()?;
        let mut command = self.policy.command(
            self.cwd,
            self.environment,
            &private,
            self.network,
            proxy.as_ref().map(|p| p.port),
            self.tty,
        )?;
        if let Some(proxy) = &proxy {
            proxy.configure(&mut command);
        }
        let path = CString::new(private.gate.as_os_str().as_bytes()).map_err(unavailable)?;
        // SAFETY: path is a new NUL-terminated name in our private directory.
        if unsafe { libc::mkfifo(path.as_ptr(), 0o600) } != 0 {
            return Err(unavailable(io::Error::last_os_error()));
        }
        // Only this constant bootstrap executes before verification. argv is
        // passed positionally and never interpolated into shell source.
        let script = r#"
            IFS= read -r check < "$2" || exit 125
            if IFS= read -r check 2>/dev/null < "$3"; then exit 125; fi
            IFS= read -r check < "$1" && [ "$check" = go ] || exit 125
            shift 3
            exec "$@"
        "#;
        command
            .args([
                "/bin/bash",
                "--noprofile",
                "--norc",
                "-c",
                script,
                "seatbelt",
            ])
            .arg(&private.gate)
            .arg(&private.control)
            .arg(&private.blocked)
            .arg(self.executable)
            .args(self.argv.iter().skip(1));
        let terminal = configure_stdio(&mut command, self.tty).map_err(unavailable)?;
        let id = WorkloadId::new_v4();
        let child = command
            .spawn()
            .map_err(|error| unavailable(format!("start /usr/bin/sandbox-exec: {error}")))?;
        drop(command);
        let mut guard = Guard {
            child: Some(child),
            marker: None,
            private,
            proxy,
        };
        let Some(mut gate) = guard.gate(cancelled)? else {
            return Ok(None);
        };
        let child = guard.child.as_mut().expect("new child");
        guard.marker = Some(Marker::for_child(&guard.private, child).map_err(unavailable)?);
        let pipes = Pipes::capture(child, terminal.as_ref()).map_err(transport_error)?;
        let (sender, output) = mpsc::sync_channel(64);
        let (input, reader) = mpsc::sync_channel(16);
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancel);
        let process_id = child.id();
        self.policy.validate()?;
        if cancelled() {
            return Ok(None);
        }
        gate.write_all(b"go\n").map_err(unavailable)?;
        drop(gate);
        let timeout = self.timeout;
        let worker = thread::Builder::new()
            .name("seatbelt-command".into())
            .spawn(move || {
                let _ = sender.send(SandboxEvent::Started {
                    workload_id: id,
                    process_id,
                });
                let event = match guard.supervise(id, pipes, reader, &sender, &stop, timeout) {
                    Ok(event) => event,
                    Err(err) => {
                        guard.finish()?;
                        SandboxEvent::Failed {
                            workload_id: id,
                            error: SandboxError {
                                stage: ErrorStage::Transport,
                                message: err.to_string(),
                                backend: Some(BackendKind::Macos),
                                retryable: false,
                            },
                        }
                    }
                };
                drop(guard);
                let _ = sender.send(event);
                Ok(())
            })
            .map_err(transport_error)?;
        Ok(Some(Process {
            id,
            input: Some(input),
            output: Some(output),
            terminal,
            cancel,
            worker: Some(worker),
        }))
    }
}

fn configure_stdio(command: &mut Command, tty: bool) -> io::Result<Option<File>> {
    let terminal = if tty {
        let mut master = -1;
        let mut slave = -1;
        let mut size = winsize(24, 80);
        // SAFETY: openpty initializes both descriptors on success. We do
        // not request a tty name and pass the default terminal settings.
        if unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::addr_of_mut!(size),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful openpty transferred two unique descriptors.
        let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        for fd in [&master, &slave] {
            // SAFETY: the descriptor remains owned by its File.
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        command
            .stdin(slave.try_clone()?)
            .stdout(slave.try_clone()?)
            .stderr(slave);
        Some(master)
    } else {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        None
    };
    // SAFETY: sysconf runs on the parent. The pre-exec closure performs
    // only async-signal-safe system calls and leaves Rust's exec-error
    // descriptor open until exec by setting CLOEXEC rather than closing it.
    unsafe {
        let bound = libc::sysconf(libc::_SC_OPEN_MAX);
        if bound <= 0 || bound > libc::c_int::MAX as libc::c_long {
            return Err(io::Error::other("invalid open descriptor limit"));
        }
        command.pre_exec(move || {
            if libc::setsid() < 0 || (tty && libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0) {
                return Err(io::Error::last_os_error());
            }
            for fd in 3..bound as libc::c_int {
                if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::EBADF) {
                        return Err(error);
                    }
                }
            }
            Ok(())
        });
    }
    Ok(terminal)
}

fn winsize(rows: u16, cols: u16) -> libc::winsize {
    libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

struct Guard {
    child: Option<Child>,
    marker: Option<Marker>,
    private: Private,
    proxy: Option<Proxy>,
}

impl Guard {
    fn gate(&mut self, cancelled: &mut dyn FnMut() -> bool) -> Result<Option<File>> {
        let child = self.child.as_mut().expect("pending launch");
        let deadline = Instant::now() + START_LIMIT;
        loop {
            if cancelled() {
                return Ok(None);
            }
            match OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
                .open(&self.private.gate)
            {
                Ok(gate) => return Ok(Some(gate)),
                Err(err) if err.raw_os_error() == Some(libc::ENXIO) => {}
                Err(err) => return Err(unavailable(err)),
            }
            if tree::exited(child).map_err(unavailable)? {
                let mut text = String::new();
                if let Some(stderr) = child.stderr.take() {
                    let _ = stderr.take(4096).read_to_string(&mut text);
                }
                return Err(unavailable(format!(
                    "Seatbelt profile did not admit its bootstrap: {}",
                    text.trim()
                )));
            }
            if Instant::now() >= deadline {
                return Err(unavailable("Seatbelt bootstrap timed out"));
            }
            thread::sleep(TICK);
        }
    }

    fn finish(&mut self) -> Result<Option<ExitStatus>> {
        let status = self
            .child
            .take()
            .map(|mut child| tree::stop(&mut child))
            .transpose();
        let sweep = self.marker.take().map(|marker| marker.sweep()).transpose();
        let proxy = self.proxy.take().map(|mut p| p.stop()).transpose();
        let cleanup =
            |error: io::Error| HostError::new(HostErrorStage::CleanupFailed, error.to_string());
        sweep.map_err(cleanup)?;
        proxy.map_err(cleanup)?;
        status.map_err(cleanup)
    }

    fn supervise(
        &mut self,
        workload_id: WorkloadId,
        mut pipes: Pipes,
        input: Receiver<Vec<u8>>,
        output: &SyncSender<SandboxEvent>,
        cancelled: &AtomicBool,
        timeout: Option<Duration>,
    ) -> Result<SandboxEvent> {
        let start = Instant::now();
        let mut pending = None;
        let mut terminal = None;
        loop {
            let stopping = cancelled.load(Ordering::Acquire);
            if let Some(child) = &self.child {
                let expired = timeout.is_some_and(|limit| start.elapsed() >= limit);
                let proxy_failed = self.proxy.as_ref().is_some_and(Proxy::failed);
                if expired
                    || stopping
                    || proxy_failed
                    || tree::exited(child).map_err(transport_error)?
                {
                    let status = self.finish()?.expect("active child");
                    if proxy_failed {
                        return Err(transport_error("Seatbelt proxy stopped"));
                    }
                    pipes.stdin = None;
                    terminal = Some(if expired {
                        SandboxEvent::Failed {
                            workload_id,
                            error: SandboxError {
                                stage: ErrorStage::Timeout,
                                message: "command timed out".into(),
                                backend: Some(BackendKind::Macos),
                                retryable: false,
                            },
                        }
                    } else {
                        SandboxEvent::Exited {
                            workload_id,
                            code: status.code().map(|c| c as u32),
                        }
                    });
                }
            }
            if pending.is_none() {
                pending = pipes.read(workload_id).map_err(transport_error)?;
            }
            if let Some(event) = pending.take() {
                match output.try_send(event) {
                    Ok(()) => {}
                    Err(TrySendError::Full(event)) => pending = Some(event),
                    Err(TrySendError::Disconnected(_)) => {
                        return Err(transport_error("Seatbelt receiver closed"));
                    }
                }
            } else if let Some(event) = terminal.take() {
                return Ok(event);
            } else {
                thread::sleep(TICK);
            }
            if pending.is_some() {
                thread::sleep(TICK);
            }
            pipes.feed(&input).map_err(transport_error)?;
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

struct Pipes {
    stdin: Option<File>,
    stdout: File,
    stderr: Option<File>,
    error_first: bool,
    bytes: Vec<u8>,
    offset: usize,
}

impl Pipes {
    fn capture(child: &mut Child, terminal: Option<&File>) -> io::Result<Self> {
        let (stdin, stdout, stderr) = match terminal {
            Some(master) => (master.try_clone()?, master.try_clone()?, None),
            None => (
                File::from(OwnedFd::from(child.stdin.take().expect("stdin pipe"))),
                File::from(OwnedFd::from(child.stdout.take().expect("stdout pipe"))),
                Some(File::from(OwnedFd::from(
                    child.stderr.take().expect("stderr pipe"),
                ))),
            ),
        };
        for file in [&stdin, &stdout].into_iter().chain(&stderr) {
            // SAFETY: F_GETFL and F_SETFL operate on live pipe/PTY files.
            unsafe {
                let fd = file.as_raw_fd();
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(Self {
            stdin: Some(stdin),
            stdout,
            stderr,
            error_first: false,
            bytes: Vec::new(),
            offset: 0,
        })
    }

    fn read(&mut self, workload_id: WorkloadId) -> io::Result<Option<SandboxEvent>> {
        let mut buffer = [0; 16 * 1024];
        for error in [self.error_first, !self.error_first] {
            let file = if error {
                let Some(file) = self.stderr.as_mut() else {
                    continue;
                };
                file
            } else {
                &mut self.stdout
            };
            match file.read(&mut buffer) {
                Ok(0) => {}
                Ok(n) => {
                    self.error_first = !error;
                    let bytes = buffer[..n].to_vec();
                    return Ok(Some(if error {
                        SandboxEvent::Stderr { workload_id, bytes }
                    } else {
                        SandboxEvent::Stdout { workload_id, bytes }
                    }));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) || e.raw_os_error() == Some(libc::EIO) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    fn feed(&mut self, input: &Receiver<Vec<u8>>) -> io::Result<()> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Ok(());
        };
        if self.offset == self.bytes.len() {
            match input.try_recv() {
                Ok(bytes) => {
                    self.bytes = bytes;
                    self.offset = 0;
                }
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => {
                    if self.stderr.is_none() {
                        match stdin.write(&[4]) {
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                            _ => {}
                        }
                    }
                    self.stdin = None;
                    return Ok(());
                }
            }
        }
        match stdin.write(&self.bytes[self.offset..]) {
            Ok(n) => self.offset += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e)
                if e.kind() == io::ErrorKind::BrokenPipe || e.raw_os_error() == Some(libc::EIO) =>
            {
                self.stdin = None
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }
}

impl Process {
    pub fn next(&mut self) -> Result<SandboxEvent> {
        match self
            .output
            .as_ref()
            .ok_or_else(|| transport_error("no event channel"))?
            .recv_timeout(TICK)
        {
            Ok(event) => Ok(event),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(SandboxEvent::NoEvent),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.finish()?;
                Err(transport_error("Seatbelt worker stopped"))
            }
        }
    }
    pub fn write(&self, bytes: &[u8]) -> Result<()> {
        self.input
            .as_ref()
            .ok_or_else(|| transport_error("stdin is closed"))?
            .try_send(bytes.to_vec())
            .map_err(transport_error)
    }
    pub fn close_stdin(&mut self) -> Result<()> {
        self.input.take();
        Ok(())
    }
    pub fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        let tty = self
            .terminal
            .as_ref()
            .ok_or_else(|| denied("resize requires a PTY"))?;
        let size = winsize(rows, cols);
        // SAFETY: the PTY master and winsize are live throughout the ioctl.
        if unsafe { libc::ioctl(tty.as_raw_fd(), libc::TIOCSWINSZ as _, &size) } < 0 {
            return Err(transport_error(io::Error::last_os_error()));
        }
        Ok(())
    }
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }
    pub fn finish(&mut self) -> Result<()> {
        self.cancel();
        self.input.take();
        self.output.take();
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| transport_error("Seatbelt worker panicked"))??;
        }
        Ok(())
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
