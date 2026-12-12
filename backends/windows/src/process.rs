//! Host-side pipes, ConPTY and process-tree lifetime for the MXC CLI.

use std::{
    ffi::{OsStr, OsString, c_void},
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use agent_sandbox_core::{HostError, HostErrorStage, SandboxEvent, WorkloadId};
use windows_sys::Win32::{
    Foundation::{
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    System::{
        Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole},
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
            CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
            InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute,
            WaitForSingleObject,
        },
    },
};

use crate::{
    command::quote_windows_arg,
    denied,
    launcher::{Helper, Request, wide},
};

fn start(error: impl std::fmt::Display) -> HostError {
    HostError::new(
        HostErrorStage::WorkloadStartFailed,
        format!("MXC launch: {error}"),
    )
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

    // A process handle only tells us the helper exited. Job notifications wake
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
        unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut words = vec![0usize; size.div_ceil(size_of::<usize>())];
        checked(unsafe {
            InitializeProcThreadAttributeList(words.as_mut_ptr().cast(), 2, 0, &mut size)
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

struct Child {
    job: Job,
    handle: OwnedHandle,
    id: u32,
    input: File,
    output: File,
    error: Option<File>,
    console: Option<Console>,
}

fn launch(helper: &Helper, request: &Request, tty: bool) -> io::Result<Child> {
    let (input_read, input) = pipe()?;
    let (output, output_write) = pipe()?;
    let error = if tty { None } else { Some(pipe()?) };
    let console = if tty {
        Some(Console::new(&input_read, &output_write)?)
    } else {
        None
    };
    let job = Job::new()?;
    let job_list = [job.0.as_raw_handle()];
    let handles = [
        input_read.as_raw_handle(),
        output_write.as_raw_handle(),
        error
            .as_ref()
            .map_or(null_mut(), |(_, e)| e.as_raw_handle()),
    ];
    let mut attributes = Attributes::new()?;
    let mut info = STARTUPINFOEXW::default();
    info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    let mut flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;
    // Job membership is atomic with creation. The helper cannot spawn a
    // descendant in the interval before assignment or inherit our job handle.
    unsafe {
        attributes.set(
            PROC_THREAD_ATTRIBUTE_JOB_LIST,
            job_list.as_ptr().cast(),
            size_of_val(&job_list),
        )?;
        if let Some(pty) = &console {
            attributes.set(
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                pty.0 as *const c_void,
                size_of::<HPCON>(),
            )?;
        } else {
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
            info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            [
                info.StartupInfo.hStdInput,
                info.StartupInfo.hStdOutput,
                info.StartupInfo.hStdError,
            ] = handles;
            flags |= CREATE_NO_WINDOW;
        }
    }
    info.lpAttributeList = attributes.0.as_mut_ptr().cast();
    let line = format!(
        "{} --config {}",
        quote_windows_arg(&helper.executable.to_string_lossy()),
        quote_windows_arg(&request.path.to_string_lossy())
    );
    let mut line = wide(OsStr::new(&line));
    let mut env = Vec::new();
    for (key, path) in helper.launcher_env(&request.area.root) {
        let mut entry = OsString::from(key);
        entry.push("=");
        entry.push(path);
        env.extend(wide(&entry));
    }
    env.push(0);
    let mut process = PROCESS_INFORMATION::default();
    unsafe {
        checked(CreateProcessW(
            wide(helper.executable.as_os_str()).as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            i32::from(!tty),
            flags,
            env.as_ptr().cast(),
            wide(request.area.root.as_os_str()).as_ptr(),
            &info.StartupInfo,
            &mut process,
        ))?;
        drop(OwnedHandle::from_raw_handle(process.hThread));
        Ok(Child {
            job,
            handle: OwnedHandle::from_raw_handle(process.hProcess),
            id: process.dwProcessId,
            input,
            output,
            error: error.map(|(read, _)| read),
            console,
        })
    }
}

type Event = Result<SandboxEvent, HostError>;

fn drain(
    mut stream: File,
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
    job: Arc<Job>,
    console: Arc<Mutex<Option<Console>>>,
    events: Option<Receiver<Event>>,
    input: Option<SyncSender<Vec<u8>>>,
    worker: Option<JoinHandle<()>>,
    _request: Request,
}

impl Process {
    pub fn start(
        helper: &Helper,
        request: Request,
        tty: bool,
        timeout: Option<Duration>,
    ) -> Result<Self, HostError> {
        let Child {
            job,
            handle,
            id: pid,
            mut input,
            output,
            error,
            console,
        } = launch(helper, &request, tty).map_err(start)?;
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
        let job = Arc::new(job);
        let tree = job.clone();
        let worker =
            thread::Builder::new()
                .spawn(move || {
                    let wait = timeout.map_or(u32::MAX, |d| {
                        d.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32
                    });
                    let status = unsafe { WaitForSingleObject(handle.as_raw_handle(), wait) };
                    let mut code = 0;
                    let result = match status {
                        WAIT_OBJECT_0 => checked(unsafe {
                            GetExitCodeProcess(handle.as_raw_handle(), &mut code)
                        })
                        .map_err(start),
                        WAIT_TIMEOUT => Err(HostError::new(
                            HostErrorStage::Timeout,
                            "MXC command timed out",
                        )),
                        _ => Err(start(io::Error::last_os_error())),
                    };
                    let stopped = tree.stop().and_then(|()| tree.reap());
                    // The reader must be alive while ConPTY flushes its final bytes.
                    let terminal = pty.lock().unwrap_or_else(|e| e.into_inner()).take();
                    drop(terminal);
                    let _ = stdout.join();
                    if let Some(handle) = stderr {
                        let _ = handle.join();
                    }
                    let _ = tx.send(result.and(stopped.map_err(start)).map(|()| {
                        SandboxEvent::Exited {
                            workload_id: id,
                            code: Some(code),
                        }
                    }));
                })
                .map_err(start)?;
        Ok(Self {
            id,
            job,
            console,
            events: Some(rx),
            input: Some(stdin),
            worker: Some(worker),
            _request: request,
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
        self.job.stop().map_err(start)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.events.take();
        self.input.take();
        let _ = self.job.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
