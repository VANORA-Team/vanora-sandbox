//! Serialized runner control loop. Only this loop writes protocol events;
//! readers use bounded queues and terminal events follow process/output cleanup.

#[cfg(windows)]
pub(crate) use windows::LocalWorkload;
#[cfg(windows)]
pub use windows::{WorkloadLauncher, run};

#[cfg(windows)]
mod windows {
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};
    use uuid::Uuid;
    use windows_sys::Win32::System::IO::CancelSynchronousIo;

    use crate::api::SpawnRequest;
    use crate::error::{ErrorStage, SandboxError};
    use crate::ipc::{IpcFrame, IpcMessage};
    use crate::windows_backend::{
        JobLimits, NamedPipeClient, OwnedHandle, ProcessSpec, RestrictedToken, SpawnedProcess,
    };

    /// How the runner starts its workloads.
    pub enum WorkloadLauncher {
        /// Each workload gets a token of its own, a restricted copy of the
        /// runner's ([`RestrictedToken::for_workload`]), whose default DACL
        /// grants the workload's objects to the session. The runner's own
        /// token grants its objects to SYSTEM only, so the workload cannot
        /// open the runner. The broker starts every restricted runner so and
        /// passes the session's own restricting SID as `--session-sid`.
        Restricted { session_sid: String },
        /// The workload inherits the runner's token: for a runner in an
        /// AppContainer, whose token a restricted copy cannot replace, and a
        /// runner started without `--session-sid` outside the broker, as the
        /// runner tests do. Such a workload can open its runner.
        Inherited,
    }

    impl WorkloadLauncher {
        /// The launcher for this runner. With a session SID, a workload token
        /// is made once now, so a runner that could not start its workloads
        /// fails its handshake instead of its first command.
        pub fn for_runner(session_sid: Option<String>) -> Result<Self, SandboxError> {
            let Some(session_sid) = session_sid else {
                return Ok(Self::Inherited);
            };
            RestrictedToken::for_workload(&session_sid)?;
            Ok(Self::Restricted { session_sid })
        }

        fn spawn(&self, spec: &ProcessSpec) -> Result<SpawnedProcess, SandboxError> {
            match self {
                // A fresh token per workload: Windows may make the token
                // object the workload's own primary token, whose default DACL
                // the workload may change (Git Bash does), and the next
                // workload must not inherit that change.
                Self::Restricted { session_sid } => SpawnedProcess::spawn_workload(
                    &RestrictedToken::for_workload(session_sid)?,
                    spec,
                ),
                Self::Inherited => SpawnedProcess::spawn_current(spec),
            }
        }
    }

    /// How many stdin bytes the runner holds for a workload that has not read
    /// them yet before it waits for the workload to read some.
    const STDIN_BUFFER_LIMIT: usize = 16 * 1024 * 1024;
    /// How long the runner waits, once it holds [`STDIN_BUFFER_LIMIT`], for
    /// the workload to read stdin before it fails the workload. Shorter than
    /// the broker's 30 s limit for writing a frame to the runner, so this
    /// error is what the client sees.
    const STDIN_WAIT: Duration = Duration::from_secs(20);

    pub fn run(
        client: NamedPipeClient,
        session_id: Uuid,
        launcher: WorkloadLauncher,
        max_output_bytes: u64,
        timeout_ms: u64,
    ) -> Result<(), SandboxError> {
        let client = Arc::new(client);
        let (tx, rx) = mpsc::sync_channel(16);
        let reader_client = Arc::clone(&client);
        let reader_tx = tx.clone();
        thread::spawn(move || {
            loop {
                match reader_client.read_frame() {
                    Ok(frame) => {
                        if reader_tx.send(Event::Control(frame)).is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = reader_tx.send(Event::Disconnected(error));
                        break;
                    }
                }
            }
        });
        let result = run_loop(
            &client,
            session_id,
            &launcher,
            max_output_bytes,
            timeout_ms,
            &tx,
            &rx,
        );
        // Drain/cancel the outstanding OVERLAPPED before releasing its buffer.
        client.cancel_io();
        result
    }

    fn run_loop(
        client: &NamedPipeClient,
        session_id: Uuid,
        launcher: &WorkloadLauncher,
        max_output_bytes: u64,
        timeout_ms: u64,
        tx: &mpsc::SyncSender<Event>,
        rx: &mpsc::Receiver<Event>,
    ) -> Result<(), SandboxError> {
        let mut sequence = 1u64;
        let mut last_control = 0;
        let mut active: Option<Workload> = None;
        loop {
            match rx.recv_timeout(Duration::from_millis(10)) {
                Ok(Event::Disconnected(error)) => return Err(error),
                Ok(Event::Control(frame)) => {
                    if frame.session_id != session_id || frame.sequence <= last_control {
                        return Err(runtime_error(
                            ErrorStage::Ipc,
                            "invalid control session or sequence",
                        ));
                    }
                    last_control = frame.sequence;
                    match frame.message {
                        IpcMessage::SpawnRequest(request) => {
                            if active.is_some() {
                                return Err(runtime_error(
                                    ErrorStage::Ipc,
                                    "concurrent Spawn is forbidden",
                                ));
                            }
                            match Workload::start(
                                request,
                                session_id,
                                launcher,
                                timeout_ms,
                                tx.clone(),
                            ) {
                                Ok(workload) => {
                                    // Readers may enqueue data immediately, but this is always the first event.
                                    send(
                                        client,
                                        &mut sequence,
                                        session_id,
                                        IpcMessage::SpawnStarted {
                                            process_id: workload.process.process_id(),
                                        },
                                    )?;
                                    active = Some(workload);
                                }
                                Err(error) => send(
                                    client,
                                    &mut sequence,
                                    session_id,
                                    IpcMessage::Error(error),
                                )?,
                            }
                        }
                        // Input, resizing and termination for a workload that
                        // already ended: the client sends them without waiting
                        // for the end, so they can arrive just after it, as the
                        // empty input every command gets does after a command
                        // that exits at once. They address nothing now.
                        IpcMessage::Stdin(_)
                        | IpcMessage::CloseStdin
                        | IpcMessage::Resize { .. }
                        | IpcMessage::Terminate { .. }
                            if active.is_none() => {}
                        message => {
                            let workload = active.as_mut().ok_or_else(|| {
                                runtime_error(ErrorStage::Ipc, "control without active workload")
                            })?;
                            if let Err(error) = workload.control(message) {
                                workload.fail(error)?;
                            }
                        }
                    }
                }
                Ok(Event::Output { stdout, bytes }) => {
                    let workload = active
                        .as_mut()
                        .ok_or_else(|| runtime_error(ErrorStage::Ipc, "output without workload"))?;
                    if workload.error.is_none() {
                        if workload.output_bytes.saturating_add(bytes.len() as u64)
                            > max_output_bytes
                        {
                            workload.fail(runtime_error(
                                ErrorStage::StdioCreate,
                                "workload exceeded policy maxOutputBytes",
                            ))?;
                        } else {
                            workload.output_bytes += bytes.len() as u64;
                            send(
                                client,
                                &mut sequence,
                                session_id,
                                if stdout {
                                    IpcMessage::Stdout(bytes)
                                } else {
                                    IpcMessage::Stderr(bytes)
                                },
                            )?;
                        }
                    }
                }
                Ok(Event::StreamClosed) => {
                    if let Some(workload) = &mut active {
                        workload.streams -= 1;
                    }
                }
                Ok(Event::InputClosed) => {
                    if let Some(workload) = &mut active {
                        workload.input_closed = true;
                    }
                }
                Ok(Event::ConsoleClosed) => {
                    if let Some(workload) = &mut active {
                        workload.console_closed = true;
                        workload.stop_input();
                    }
                }
                Ok(Event::IoError(error)) => {
                    if let Some(workload) = &mut active {
                        workload.fail(error)?;
                    }
                }
                Ok(Event::ProcessExited) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            }
            if let Some(workload) = &mut active {
                if let Some(message) = workload.finish_if_ready(tx)? {
                    // No worker from this workload can enqueue a later event now.
                    active = None;
                    send(client, &mut sequence, session_id, message)?;
                }
            }
        }
    }

    enum Event {
        Control(IpcFrame),
        Disconnected(SandboxError),
        Output {
            stdout: bool,
            bytes: Vec<u8>,
        },
        StreamClosed,
        InputClosed,
        ConsoleClosed,
        IoError(SandboxError),
        /// A workload's root process exited. Wakes the loop at once instead
        /// of at its next 10 ms check, which every command used to wait for.
        /// One from an earlier workload only wakes the loop: the check reads
        /// the current workload's own process.
        ProcessExited,
    }

    struct Workload {
        process: SpawnedProcess,
        input: Option<mpsc::Sender<Vec<u8>>>,
        input_state: Arc<InputState>,
        input_thread: thread::JoinHandle<()>,
        started: Instant,
        /// The request's timeout, capped by the session policy's.
        timeout: Duration,
        streams: usize,
        output_bytes: u64,
        error: Option<SandboxError>,
        exit: Option<i32>,
        input_closed: bool,
        console_closed: bool,
    }

    /// What the main loop knows of the stdin the input thread writes.
    struct InputState {
        /// Bytes queued for the workload that it has not read yet.
        queued: AtomicUsize,
        /// Cleared when the input thread stops, because stdin was closed or
        /// the workload closed its end.
        open: AtomicBool,
    }

    impl Workload {
        fn start(
            request: SpawnRequest,
            session_id: Uuid,
            launcher: &WorkloadLauncher,
            session_timeout_ms: u64,
            tx: mpsc::SyncSender<Event>,
        ) -> Result<Self, SandboxError> {
            if request.session_id != session_id {
                return Err(runtime_error(
                    ErrorStage::Ipc,
                    "workload session id mismatch",
                ));
            }
            validate_request(&request)?;
            let timeout = Duration::from_millis(
                request
                    .timeout_ms
                    .map_or(session_timeout_ms, |value| value.min(session_timeout_ms)),
            );
            let process = launcher.spawn(&ProcessSpec {
                application_path: request.argv[0].clone(),
                argv: request.argv,
                current_directory: request.cwd,
                environment: request.env.values.into_iter().collect(),
                tty: request.tty,
                desktop: None,
                app_container: None,
                job_limits: JobLimits::default(),
            })?;
            Self::from_process(process, timeout, request.tty, tx)
        }

        fn from_process(
            mut process: SpawnedProcess,
            timeout: Duration,
            tty: bool,
            tx: mpsc::SyncSender<Event>,
        ) -> Result<Self, SandboxError> {
            let input = process
                .take_stdin()
                .ok_or_else(|| runtime_error(ErrorStage::StdioCreate, "stdin missing"))?;
            let stdout = process
                .take_stdout()
                .ok_or_else(|| runtime_error(ErrorStage::StdioCreate, "stdout missing"))?;
            let stderr = process.take_stderr();
            let exited = process.exit_signal()?;
            let exit_tx = tx.clone();
            thread::spawn(move || {
                exited.wait();
                let _ = exit_tx.send(Event::ProcessExited);
            });
            let streams = 1 + usize::from(stderr.is_some());
            spawn_output(stdout, true, tx.clone());
            if let Some(stderr) = stderr {
                spawn_output(stderr, false, tx.clone());
            }
            // The queue is not bounded by a count of writes: the broker has
            // accepted every write it passes on, so refusing one here would
            // kill a command whose client did nothing wrong. Its size is
            // bounded in bytes instead (`Workload::wait_for_input_room`).
            let (input_tx, input_rx) = mpsc::channel::<Vec<u8>>();
            let input_state = Arc::new(InputState {
                queued: AtomicUsize::new(0),
                open: AtomicBool::new(true),
            });
            let thread_state = Arc::clone(&input_state);
            let input_thread = thread::spawn(move || {
                let mut file = into_file(input);
                for bytes in input_rx {
                    let written = file.write_all(&bytes);
                    thread_state.queued.fetch_sub(bytes.len(), Ordering::AcqRel);
                    if let Err(error) = written {
                        // A workload may legitimately close stdin before its
                        // parent does; what is still queued is dropped.
                        if !matches!(error.raw_os_error(), Some(109 | 232 | 995)) {
                            let _ = tx.send(Event::IoError(io_error(error)));
                        }
                        break;
                    }
                }
                thread_state.open.store(false, Ordering::Release);
                drop(file); // CloseStdin really closes the host writer, including ConPTY.
                let _ = tx.send(Event::InputClosed);
            });
            Ok(Self {
                process,
                input: Some(input_tx),
                input_state,
                input_thread,
                started: Instant::now(),
                timeout,
                streams,
                output_bytes: 0,
                error: None,
                exit: None,
                input_closed: false,
                console_closed: !tty,
            })
        }

        fn finish_if_ready(
            &mut self,
            tx: &mpsc::SyncSender<Event>,
        ) -> Result<Option<IpcMessage>, SandboxError> {
            if self.exit.is_none() {
                if let Some(code) = self.process.try_wait()? {
                    self.exit = Some(code as i32);
                    // Wait for descendants before releasing the workspace grants or reusing the session.
                    self.process.terminate_tree_and_wait(10_000)?;
                    self.close_console(tx.clone());
                    if self.console_closed {
                        self.stop_input();
                    }
                } else if self.started.elapsed() >= self.timeout {
                    self.fail(SandboxError::new(
                        ErrorStage::Terminate,
                        crate::host_client::WORKLOAD_TIMEOUT_API,
                        "workload exceeded its timeout",
                    ))?;
                }
            }
            Ok((self.exit.is_some()
                && self.streams == 0
                && self.console_closed
                && self.input_closed)
                .then(|| match self.error.take() {
                    Some(error) => IpcMessage::Error(error),
                    None => IpcMessage::Exit { code: self.exit },
                }))
        }

        fn control(&mut self, message: IpcMessage) -> Result<(), SandboxError> {
            match message {
                IpcMessage::Stdin(bytes) => {
                    // Input after stdin is gone is dropped, not an error: the
                    // workload may close its stdin, exit or fail before the
                    // client, which does not wait for it, stops writing.
                    let Some(input) = &self.input else {
                        return Ok(());
                    };
                    self.wait_for_input_room()?;
                    let length = bytes.len();
                    self.input_state.queued.fetch_add(length, Ordering::AcqRel);
                    // A send fails only when the input thread stopped, after
                    // the workload closed its stdin.
                    if input.send(bytes).is_err() {
                        self.input_state.queued.fetch_sub(length, Ordering::AcqRel);
                    }
                    Ok(())
                }
                IpcMessage::CloseStdin => {
                    self.input = None;
                    Ok(())
                }
                IpcMessage::Terminate { .. } => self.process.terminate(1),
                IpcMessage::Resize { rows, cols } => self.process.resize(rows, cols),
                _ => Err(runtime_error(
                    ErrorStage::Ipc,
                    "unsupported runner control message",
                )),
            }
        }

        /// Waits, up to [`STDIN_WAIT`], until the workload has read enough of
        /// its stdin that the runner holds less than [`STDIN_BUFFER_LIMIT`].
        ///
        /// The wait holds up this loop, and with it the workload's output, so
        /// it comes only after the workload is far behind: a filter that reads
        /// only as fast as its output is read stays under the limit as long
        /// as the client reads output while it writes input.
        fn wait_for_input_room(&self) -> Result<(), SandboxError> {
            let deadline = Instant::now() + STDIN_WAIT;
            while self.input_state.queued.load(Ordering::Acquire) >= STDIN_BUFFER_LIMIT
                && self.input_state.open.load(Ordering::Acquire)
            {
                if Instant::now() >= deadline {
                    return Err(runtime_error(
                        ErrorStage::StdioCreate,
                        "workload did not read its stdin",
                    ));
                }
                thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        }

        fn fail(&mut self, error: SandboxError) -> Result<(), SandboxError> {
            self.error.get_or_insert(error);
            self.process.terminate(1)?;
            self.stop_input();
            Ok(())
        }

        fn stop_input(&mut self) {
            self.input = None;
            unsafe {
                CancelSynchronousIo(self.input_thread.as_raw_handle());
            }
        }

        fn close_console(&mut self, tx: mpsc::SyncSender<Event>) {
            if let Some(pty) = self.process.take_pseudoconsole() {
                thread::spawn(move || {
                    drop(pty);
                    let _ = tx.send(Event::ConsoleClosed);
                });
            }
        }
    }

    impl Drop for Workload {
        fn drop(&mut self) {
            let _ = self.process.terminate(1);
            self.stop_input();
            // Keep ClosePseudoConsole off the thread consuming the bounded output queue.
            if let Some(pty) = self.process.take_pseudoconsole() {
                thread::spawn(move || drop(pty));
            }
        }
    }

    /// The same workload I/O and job lifecycle without a broker or runner pipe.
    pub(crate) struct LocalWorkload {
        workload: Workload,
        tx: mpsc::SyncSender<Event>,
        rx: mpsc::Receiver<Event>,
        started: bool,
        id: Uuid,
    }

    impl LocalWorkload {
        pub(crate) fn new(
            process: SpawnedProcess,
            tty: bool,
            timeout: Duration,
        ) -> Result<Self, SandboxError> {
            let (tx, rx) = mpsc::sync_channel(16);
            Ok(Self {
                workload: Workload::from_process(process, timeout, tty, tx.clone())?,
                tx,
                rx,
                started: false,
                id: Uuid::new_v4(),
            })
        }

        pub(crate) fn id(&self) -> Uuid {
            self.id
        }

        pub(crate) fn control(&mut self, message: IpcMessage) -> Result<(), SandboxError> {
            self.workload.control(message)
        }

        pub(crate) fn stop(&mut self) -> Result<(), SandboxError> {
            self.workload.stop_input();
            self.workload.process.terminate_tree_and_wait(10_000)
        }

        pub(crate) fn next_event(
            &mut self,
        ) -> Result<agent_sandbox_core::SandboxEvent, SandboxError> {
            use agent_sandbox_core::{BackendKind, ErrorStage as HostStage, SandboxEvent};

            let workload_id = self.id;
            let workload = &mut self.workload;
            if !self.started {
                self.started = true;
                return Ok(SandboxEvent::Started {
                    workload_id,
                    process_id: workload.process.process_id(),
                });
            }
            match self.rx.recv_timeout(Duration::from_millis(10)) {
                Ok(Event::Output { stdout, bytes }) if workload.error.is_none() => {
                    const MAX_OUTPUT: u64 = 64 * 1024 * 1024;
                    workload.output_bytes =
                        workload.output_bytes.saturating_add(bytes.len() as u64);
                    if workload.output_bytes <= MAX_OUTPUT {
                        return Ok(if stdout {
                            SandboxEvent::Stdout { workload_id, bytes }
                        } else {
                            SandboxEvent::Stderr { workload_id, bytes }
                        });
                    }
                    workload.fail(runtime_error(
                        ErrorStage::StdioCreate,
                        "workload exceeded the output limit",
                    ))?;
                }
                Ok(Event::StreamClosed) => workload.streams -= 1,
                Ok(Event::InputClosed) => workload.input_closed = true,
                Ok(Event::ConsoleClosed) => {
                    workload.console_closed = true;
                    workload.stop_input();
                }
                Ok(Event::IoError(error)) => workload.fail(error)?,
                _ => {}
            }
            Ok(match workload.finish_if_ready(&self.tx)? {
                Some(IpcMessage::Exit { code }) => SandboxEvent::Exited {
                    workload_id,
                    code: code.map(|code| code as u32),
                },
                Some(IpcMessage::Error(error)) => SandboxEvent::Failed {
                    workload_id,
                    error: agent_sandbox_core::SandboxError {
                        stage: if error.api == crate::host_client::WORKLOAD_TIMEOUT_API {
                            HostStage::Timeout
                        } else {
                            HostStage::Workload
                        },
                        message: error.to_string(),
                        backend: Some(BackendKind::Windows),
                        retryable: false,
                    },
                },
                _ => SandboxEvent::NoEvent,
            })
        }
    }

    fn into_file(handle: OwnedHandle) -> File {
        unsafe { File::from_raw_handle(handle.into_raw()) }
    }

    fn spawn_output(handle: OwnedHandle, stdout: bool, tx: mpsc::SyncSender<Event>) {
        thread::spawn(move || {
            let mut stream = into_file(handle);
            let mut buffer = [0; 16 * 1024];
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        if tx
                            .send(Event::Output {
                                stdout,
                                bytes: buffer[..read].to_vec(),
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(error) => {
                        if !matches!(error.raw_os_error(), Some(109 | 232)) {
                            let _ = tx.send(Event::IoError(io_error(error)));
                        }
                        break;
                    }
                }
            }
            let _ = tx.send(Event::StreamClosed);
        });
    }

    fn validate_request(request: &SpawnRequest) -> Result<(), SandboxError> {
        let executable = request
            .argv
            .first()
            .ok_or_else(|| runtime_error(ErrorStage::ProcessCreate, "workload argv is empty"))?;
        crate::policy::normalize_windows_path(executable)?;
        crate::policy::normalize_windows_path(&request.cwd)?;
        if request.argv.iter().any(|v| v.contains('\0')) {
            return Err(runtime_error(
                ErrorStage::ProcessCreate,
                "workload contains NUL",
            ));
        }
        for (name, value) in &request.env.values {
            if name.is_empty()
                || !name.bytes().enumerate().all(|(i, b)| {
                    // `ProgramFiles(x86)` is a standard Windows name.
                    b.is_ascii_alphabetic()
                        || b == b'_'
                        || (i > 0 && (b.is_ascii_digit() || b == b'(' || b == b')'))
                })
                || value.contains(['\0', '\r', '\n'])
            {
                return Err(runtime_error(
                    ErrorStage::ProcessCreate,
                    "invalid workload environment",
                ));
            }
        }
        Ok(())
    }

    fn send(
        client: &NamedPipeClient,
        sequence: &mut u64,
        session: Uuid,
        message: IpcMessage,
    ) -> Result<(), SandboxError> {
        client.send_frame(&IpcFrame::new(*sequence, session, message))?;
        *sequence = sequence
            .checked_add(1)
            .ok_or_else(|| runtime_error(ErrorStage::Ipc, "sequence overflow"))?;
        Ok(())
    }

    fn runtime_error(stage: ErrorStage, message: impl Into<String>) -> SandboxError {
        SandboxError::new(stage, "sandbox-runner", message)
    }

    fn io_error(error: std::io::Error) -> SandboxError {
        runtime_error(ErrorStage::StdioCreate, "workload I/O failed")
            .with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
    }
}
