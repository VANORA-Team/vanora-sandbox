//! Streaming MXC execution with direct SDK pipes or a private ConPTY.

use std::{
    ffi::{OsStr, OsString, c_void},
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr::{null, null_mut},
    sync::{
        Arc, Mutex, OnceLock,
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::contract::{HostError, HostErrorStage, SandboxEvent, WorkloadId};
use mxc_sdk::v1::{self, MxcProcess, SpawnExtendedOptions, SpawnStdio, WaitResult};
use windows_sys::Win32::{
    Foundation::{
        DUPLICATE_SAME_ACCESS, DuplicateHandle, GetHandleInformation, HANDLE_FLAG_INHERIT,
        INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
    System::{
        Console::{
            COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
            STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
        },
        IO::{CreateIoCompletionPort, GetQueuedCompletionStatus},
        JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectAssociateCompletionPortInformation,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        Pipes::CreatePipe,
        Threading::{
            CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
            EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess,
            InitializeProcThreadAttributeList, OpenProcess, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            PROCESS_INFORMATION, PROCESS_SYNCHRONIZE, STARTUPINFOEXW, UpdateProcThreadAttribute,
            WaitForSingleObject,
        },
    },
};

use super::{
    command::quote_windows_arg,
    denied,
    image::{self, Image},
    launcher::{Guards, HostPaths, LaunchConfig, Request, probe, wide},
    transient,
};

fn start(error: impl std::fmt::Display) -> HostError {
    HostError::new(
        HostErrorStage::WorkloadStartFailed,
        format!("MXC launch: {error}"),
    )
}

/// MXC creates the environment before the process. It refuses a denied name
/// whose folder is missing, as when another program has just deleted it.
fn refused(error: v1::Error) -> HostError {
    const PATH_NOT_FOUND: &str = "0x80070003";
    let folder_missing = error.operation.as_deref() == Some("CreateProcessSecurityEnvironment")
        && error.native_code.as_deref() == Some(PATH_NOT_FOUND);
    if folder_missing {
        transient(start(error))
    } else {
        start(error)
    }
}

fn checked(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn pipe() -> io::Result<(File, File)> {
    let (mut read, mut write) = (null_mut(), null_mut());
    // SAFETY: CreatePipe returns two independent owned handles on success.
    unsafe {
        checked(CreatePipe(&mut read, &mut write, null(), 0))?;
        Ok((File::from_raw_handle(read), File::from_raw_handle(write)))
    }
}

struct Job(OwnedHandle, OwnedHandle);
impl Job {
    fn new() -> io::Result<Self> {
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = unsafe { OwnedHandle::from_raw_handle(job) };
        let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) };
        if port.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(job, unsafe { OwnedHandle::from_raw_handle(port) });
        let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: null_mut(),
            CompletionPort: job.1.as_raw_handle(),
        };
        unsafe {
            checked(SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectAssociateCompletionPortInformation,
                (&association as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast(),
                size_of_val(&association) as u32,
            ))?;
        }
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        unsafe {
            checked(SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of_val(&limits) as u32,
            ))?;
        }
        Ok(job)
    }

    // A process handle only tells us the host exited. Job notifications wake
    // the monitor for child exits too. Accounting remains authoritative even
    // if Windows coalesces or drops one of the notifications.
    fn reap(&self) -> io::Result<()> {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let mut notification = 0;
        let mut key = 0;
        let mut overlapped = null_mut();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            checked(unsafe {
                QueryInformationJobObject(
                    self.0.as_raw_handle(),
                    JobObjectBasicAccountingInformation,
                    (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                    size_of_val(&accounting) as u32,
                    null_mut(),
                )
            })?;
            if accounting.ActiveProcesses == 0 {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MXC job is still active",
                ));
            }
            let ok = unsafe {
                GetQueuedCompletionStatus(
                    self.1.as_raw_handle(),
                    &mut notification,
                    &mut key,
                    &mut overlapped,
                    250,
                )
            };
            if ok == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(WAIT_TIMEOUT as i32) {
                    return Err(error);
                }
            }
        }
    }

    fn stop(&self) -> io::Result<()> {
        checked(unsafe { TerminateJobObject(self.0.as_raw_handle(), 130) })
    }
}

struct Console(HPCON);
impl Console {
    fn new(input: &File, output: &File) -> io::Result<Self> {
        let mut handle = 0;
        let hr = unsafe {
            CreatePseudoConsole(
                COORD { X: 80, Y: 24 },
                input.as_raw_handle(),
                output.as_raw_handle(),
                0,
                &mut handle,
            )
        };
        if hr < 0 {
            Err(io::Error::from_raw_os_error(hr))
        } else {
            Ok(Self(handle))
        }
    }

    fn resize(&self, rows: u16, cols: u16) -> Result<(), HostError> {
        if !(1..=32767).contains(&rows) || !(1..=32767).contains(&cols) {
            return Err(denied("invalid ConPTY size"));
        }
        let hr = unsafe {
            ResizePseudoConsole(
                self.0,
                COORD {
                    X: cols as i16,
                    Y: rows as i16,
                },
            )
        };
        if hr < 0 {
            Err(start(io::Error::from_raw_os_error(hr)))
        } else {
            Ok(())
        }
    }
}
impl Drop for Console {
    fn drop(&mut self) {
        unsafe { ClosePseudoConsole(self.0) }
    }
}

struct Attributes(Vec<usize>);
impl Attributes {
    fn new() -> io::Result<Self> {
        let mut size = 0;
        unsafe { InitializeProcThreadAttributeList(null_mut(), 3, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut words = vec![0usize; size.div_ceil(size_of::<usize>())];
        checked(unsafe {
            InitializeProcThreadAttributeList(words.as_mut_ptr().cast(), 3, 0, &mut size)
        })?;
        Ok(Self(words))
    }
    // The caller keeps the backing storage alive through CreateProcessW.
    unsafe fn set(&mut self, key: u32, value: *const c_void, length: usize) -> io::Result<()> {
        checked(unsafe {
            UpdateProcThreadAttribute(
                self.0.as_mut_ptr().cast(),
                0,
                key as usize,
                value,
                length,
                null_mut(),
                null(),
            )
        })
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) }
    }
}

// ProcessContainer in MXC 1.2 supports inherited consoles but rejects
// spawn_with_pty. Only the terminal path needs to re-enter this executable.
const PTY_ARG: &str = "--__agent-sandbox-mxc-pty";
static PTY_ENTRY: OnceLock<()> = OnceLock::new();

pub(super) fn pty_available() -> bool {
    PTY_ENTRY.get().is_some()
}

fn inherited_pipe(arg: OsString) -> io::Result<File> {
    let raw = arg
        .to_str()
        .and_then(|value| value.parse::<usize>().ok())
        .ok_or_else(|| io::Error::other("missing MXC control pipe"))? as *mut c_void;
    let mut flags = 0;
    let mut copy = null_mut();
    // The argument alone cannot establish ownership. Check for a pipe that
    // the parent explicitly passed and take ownership only of our own copy.
    unsafe {
        checked(GetHandleInformation(raw, &mut flags))?;
        if flags & HANDLE_FLAG_INHERIT == 0 || GetFileType(raw) != FILE_TYPE_PIPE {
            return Err(io::Error::other("invalid MXC control pipe"));
        }
        checked(SetHandleInformation(raw, HANDLE_FLAG_INHERIT, 0))?;
        let current = GetCurrentProcess();
        checked(DuplicateHandle(
            current,
            raw,
            current,
            &mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        ))?;
        Ok(File::from_raw_handle(copy))
    }
}

fn console_stdio() -> io::Result<[File; 2]> {
    // The private host inherits only the control pipes. Its standard handles
    // can still be redirected, which makes MXC select pipe mode even though
    // Windows attached this process to the parent's ConPTY.
    let input = File::options().read(true).write(true).open("CONIN$")?;
    let output = File::options().read(true).write(true).open("CONOUT$")?;
    // SAFETY: Only the dedicated terminal process changes its standard
    // handles. It keeps both devices open until the MXC workload exits.
    unsafe {
        checked(SetStdHandle(STD_INPUT_HANDLE, input.as_raw_handle()))?;
        checked(SetStdHandle(STD_OUTPUT_HANDLE, output.as_raw_handle()))?;
        checked(SetStdHandle(STD_ERROR_HANDLE, output.as_raw_handle()))?;
    }
    Ok([input, output])
}

fn spawn_in_console(input: File) -> Result<(MxcProcess, [File; 2]), HostError> {
    // Consume the request before rejecting a launch. Otherwise the parent can
    // still be writing a request larger than the pipe when we close our end.
    let config: LaunchConfig = serde_json::from_reader(BufReader::new(input))
        .map_err(|_| denied("invalid MXC terminal request"))?;
    let stdio = console_stdio().map_err(start)?;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() || !io::stderr().is_terminal() {
        return Err(denied("MXC requires a private console"));
    }
    let mut request = config.into_request()?;
    // The parent times the whole job. A second timer here could turn a
    // timeout into an ordinary exit code at the process boundary.
    request.timeout_ms = None;
    probe(&request)?;
    let mut options = SpawnExtendedOptions::default();
    options.stdio = SpawnStdio::Inherit;
    let child = v1::spawn_with_extended_options(request, options).map_err(refused)?;
    Ok((child, stdio))
}

/// The process ID of the workload, or why it did not start and whether
/// another attempt can help.
type Report = Result<u32, (String, bool)>;

fn run_in_console() -> Result<i32, HostError> {
    let mut args = std::env::args_os().skip(2);
    let input = inherited_pipe(args.next().unwrap_or_default()).map_err(start)?;
    let mut report = inherited_pipe(args.next().unwrap_or_default()).map_err(start)?;
    let child = spawn_in_console(input);
    // Only acknowledge a real PSEC launch. Neither the request nor the
    // response is mixed with terminal traffic or passed to the workload.
    let outcome: Report = child
        .as_ref()
        .map(|(p, _)| p.id())
        .map_err(|error| (error.to_string(), error.retryable));
    serde_json::to_writer(&mut report, &outcome).map_err(start)?;
    report.write_all(b"\n").map_err(start)?;
    let Ok((mut child, _stdio)) = child else {
        // The parent already has the error. It has no terminal reader yet.
        return Ok(1);
    };
    match child.wait_detailed().map_err(start)? {
        WaitResult::Exited(code) => Ok(code),
        WaitResult::TimedOut => Err(timed_out()),
    }
}

/// Call before parsing the application's own arguments. The terminal child
/// receives a policy through an inherited pipe and can only launch via MXC.
pub fn run_mxc_pty_if_requested() {
    if std::env::args_os().nth(1).as_deref() != Some(OsStr::new(PTY_ARG)) {
        image::register();
        let _ = PTY_ENTRY.set(());
        return;
    }
    let code = run_in_console().unwrap_or_else(|error| {
        eprintln!("{error}");
        1
    });
    std::process::exit(code)
}

fn timed_out() -> HostError {
    HostError::new(HostErrorStage::Timeout, "MXC command timed out")
}

enum Tree {
    Piped(Mutex<Option<MxcProcess>>),
    Terminal(Job),
}

impl Tree {
    fn stop(&self) -> io::Result<()> {
        match self {
            Self::Piped(child) => child
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
                .map_or(Ok(()), MxcProcess::kill),
            Self::Terminal(job) => job.stop(),
        }
    }

    fn wait(&self, handle: &OwnedHandle, timeout: Option<Duration>) -> Result<u32, HostError> {
        let wait = timeout.map_or(u32::MAX, |d| {
            d.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32
        });
        // Wait outside the SDK handle lock so cancellation can still kill
        // the tree while the foreground process is running.
        let status = unsafe { WaitForSingleObject(handle.as_raw_handle(), wait) };
        let result = match status {
            WAIT_OBJECT_0 => Ok(()),
            WAIT_TIMEOUT => Err(timed_out()),
            _ => Err(start(io::Error::last_os_error())),
        };
        match self {
            Self::Piped(child) => {
                // Release the SDK's job and pipes even if a wait fails and
                // the caller still owns the session.
                let mut child = child
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .expect("the process monitor owns the terminal wait");
                if result.is_err() {
                    child.kill().map_err(start)?;
                }
                // An SDK wait also kills and reaps descendants. Do this
                // before joining readers whose pipes they might still hold.
                let exit = child.wait_detailed().map_err(start)?;
                result?;
                match exit {
                    WaitResult::Exited(code) => Ok(code as u32),
                    WaitResult::TimedOut => Err(timed_out()),
                }
            }
            Self::Terminal(job) => {
                job.stop().and_then(|()| job.reap()).map_err(start)?;
                result?;
                let mut code = 0;
                checked(unsafe { GetExitCodeProcess(handle.as_raw_handle(), &mut code) })
                    .map_err(start)?;
                Ok(code)
            }
        }
    }
}

struct Child {
    tree: Tree,
    handle: OwnedHandle,
    id: u32,
    input: Box<dyn Write + Send>,
    output: Box<dyn Read + Send>,
    error: Option<Box<dyn Read + Send>>,
    console: Option<Console>,
}

fn launch_piped(config: LaunchConfig) -> Result<Child, HostError> {
    let request = config.into_request()?;
    probe(&request)?;
    let mut child = v1::spawn(request, Default::default()).map_err(refused)?;
    let id = child.id();
    // The SDK retains the original process handle, so its PID cannot be
    // reused between spawn and opening this wait-only handle.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, id) };
    if handle.is_null() {
        return Err(start(io::Error::last_os_error()));
    }
    Ok(Child {
        handle: unsafe { OwnedHandle::from_raw_handle(handle) },
        id,
        input: child
            .take_stdin()
            .ok_or_else(|| start("MXC stdin unavailable"))?,
        output: child
            .take_stdout()
            .ok_or_else(|| start("MXC stdout unavailable"))?,
        error: Some(
            child
                .take_stderr()
                .ok_or_else(|| start("MXC stderr unavailable"))?,
        ),
        console: None,
        tree: Tree::Piped(Mutex::new(Some(child))),
    })
}

fn launch_terminal(
    paths: &HostPaths,
    config: LaunchConfig,
    root: &Path,
) -> io::Result<Result<Child, HostError>> {
    // Re-entering an embedder without the hook could recursively start the
    // application instead of consuming the request pipe.
    if !pty_available() {
        return Err(io::Error::other(
            "call agent_sandbox::init() at application startup to enable MXC terminals",
        ));
    }
    let program = paths.terminal_program()?;
    let (input_read, input) = pipe()?;
    let (output, output_write) = pipe()?;
    let console = Console::new(&input_read, &output_write)?;
    let (request, sender) = pipe()?;
    let (report, response) = pipe()?;
    let job = Job::new()?;
    let job_list = [job.0.as_raw_handle()];
    let handles = [request.as_raw_handle(), response.as_raw_handle()];
    let mut attributes = Attributes::new()?;
    let mut info = STARTUPINFOEXW::default();
    info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    // The only inherited handles are the control pipes. Job assignment is
    // atomic, before the terminal child can spawn the PSEC workload.
    unsafe {
        attributes.set(
            PROC_THREAD_ATTRIBUTE_JOB_LIST,
            job_list.as_ptr().cast(),
            size_of_val(&job_list),
        )?;
        attributes.set(
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            console.0 as *const c_void,
            size_of::<HPCON>(),
        )?;
        for handle in handles {
            checked(SetHandleInformation(
                handle,
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            ))?;
        }
        attributes.set(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.as_ptr().cast(),
            size_of_val(&handles),
        )?;
    }
    info.lpAttributeList = attributes.0.as_mut_ptr().cast();
    let line = format!(
        "{} {PTY_ARG} {} {}",
        quote_windows_arg(&program.to_string_lossy()),
        handles[0] as usize,
        handles[1] as usize,
    );
    let mut line = wide(OsStr::new(&line));
    let mut env = Vec::new();
    for (key, path) in paths.launcher_env(root) {
        let mut entry = OsString::from(key);
        entry.push("=");
        entry.push(path);
        env.extend(wide(&entry));
    }
    env.push(0);
    let mut process = PROCESS_INFORMATION::default();
    let handle = unsafe {
        checked(CreateProcessW(
            wide(program.as_os_str()).as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            wide(root.as_os_str()).as_ptr(),
            &info.StartupInfo,
            &mut process,
        ))?;
        drop(OwnedHandle::from_raw_handle(process.hThread));
        OwnedHandle::from_raw_handle(process.hProcess)
    };
    drop((request, response));
    let exchange = || -> io::Result<Report> {
        let mut sender = BufWriter::new(sender);
        serde_json::to_writer(&mut sender, &config)?;
        sender.flush()?;
        drop(sender);
        let mut line = String::new();
        BufReader::new(report).read_line(&mut line)?;
        Ok(serde_json::from_str(&line)?)
    };
    // The pipes close without an answer if Windows cannot load the program.
    let outcome = exchange().map_err(|error| {
        io::Error::other(format!("no answer from {}: {error}", program.display()))
    })?;
    Ok(match outcome {
        Ok(id) => Ok(Child {
            tree: Tree::Terminal(job),
            handle,
            id,
            input: Box::new(input),
            output: Box::new(output),
            error: None,
            console: Some(console),
        }),
        Err((message, true)) => Err(transient(start(message))),
        Err((message, false)) => Err(start(message)),
    })
}

type Event = Result<SandboxEvent, HostError>;

fn drain(
    mut stream: Box<dyn Read + Send>,
    stderr: bool,
    id: WorkloadId,
    tx: SyncSender<Event>,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().spawn(move || {
        let mut buf = [0; 16384];
        loop {
            let count = match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => break,
                Err(error) => {
                    let _ = tx.send(Err(start(error)));
                    break;
                }
            };
            let bytes = buf[..count].to_vec();
            let event = if stderr {
                SandboxEvent::Stderr {
                    workload_id: id,
                    bytes,
                }
            } else {
                SandboxEvent::Stdout {
                    workload_id: id,
                    bytes,
                }
            };
            if tx.send(Ok(event)).is_err() {
                break;
            }
        }
    })
}

pub struct Process {
    pub id: WorkloadId,
    tree: Arc<Tree>,
    console: Arc<Mutex<Option<Console>>>,
    events: Option<Receiver<Event>>,
    input: Option<SyncSender<Vec<u8>>>,
    worker: Option<JoinHandle<()>>,
    _guards: Guards,
    /// Windows cannot remove the copy while the terminal runs from it.
    _image: Option<Arc<Image>>,
}

impl Process {
    pub fn start(
        paths: &HostPaths,
        request: Request,
        tty: bool,
        timeout: Option<Duration>,
    ) -> Result<Self, HostError> {
        let Request { config, guards } = request;
        let Child {
            tree,
            handle,
            id: pid,
            mut input,
            output,
            error,
            console,
        } = if tty {
            launch_terminal(paths, config, &guards.area.root).map_err(start)??
        } else {
            launch_piped(config)?
        };
        let id = WorkloadId::new_v4();
        let (tx, rx) = mpsc::sync_channel(64);
        let (stdin, writes) = mpsc::sync_channel::<Vec<u8>>(32);
        tx.send(Ok(SandboxEvent::Started {
            workload_id: id,
            process_id: pid,
        }))
        .map_err(start)?;
        let stdout = drain(output, false, id, tx.clone()).map_err(start)?;
        let stderr = error
            .map(|file| drain(file, true, id, tx.clone()))
            .transpose()
            .map_err(start)?;
        // A blocked writer must not hold the host lock and prevent cancellation.
        thread::Builder::new()
            .spawn(move || {
                for data in writes {
                    if input.write_all(&data).is_err() {
                        break;
                    }
                }
            })
            .map_err(start)?;
        let console = Arc::new(Mutex::new(console));
        let pty = console.clone();
        let tree = Arc::new(tree);
        let monitor = tree.clone();
        let worker = thread::Builder::new()
            .spawn(move || {
                let result = monitor.wait(&handle, timeout);
                // The reader must be alive while ConPTY flushes its final bytes.
                let terminal = pty.lock().unwrap_or_else(|e| e.into_inner()).take();
                drop(terminal);
                let _ = stdout.join();
                if let Some(handle) = stderr {
                    let _ = handle.join();
                }
                let _ = tx.send(result.map(|code| SandboxEvent::Exited {
                    workload_id: id,
                    code: Some(code),
                }));
            })
            .map_err(start)?;
        Ok(Self {
            id,
            tree,
            console,
            events: Some(rx),
            input: Some(stdin),
            worker: Some(worker),
            _guards: guards,
            _image: paths.image.get().cloned(),
        })
    }
    pub fn next(&self) -> Event {
        match self
            .events
            .as_ref()
            .expect("active event queue")
            .recv_timeout(Duration::from_millis(20))
        {
            Ok(event) => event,
            Err(RecvTimeoutError::Timeout) => Ok(SandboxEvent::NoEvent),
            Err(RecvTimeoutError::Disconnected) => Err(start("MXC process monitor stopped")),
        }
    }
    pub fn write(&self, data: &[u8]) -> Result<(), HostError> {
        self.input
            .as_ref()
            .ok_or_else(|| start("stdin closed"))?
            .try_send(data.to_vec())
            .map_err(start)
    }
    pub fn close_input(&mut self) {
        self.input.take();
    }
    pub fn resize(&self, rows: u16, cols: u16) -> Result<(), HostError> {
        self.console
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .ok_or_else(|| denied("no active ConPTY"))?
            .resize(rows, cols)
    }
    pub fn cancel(&self) -> Result<(), HostError> {
        self.tree.stop().map_err(start)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.events.take();
        self.input.take();
        let _ = self.tree.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
