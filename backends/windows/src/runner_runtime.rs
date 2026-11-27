//! Serialized runner control loop. Only this loop writes protocol events;
//! readers use bounded queues and terminal events follow process/output cleanup.

#[cfg(windows)]
pub use windows::run;

#[cfg(windows)]
mod windows {
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};
    use uuid::Uuid;
    use windows_sys::Win32::System::IO::CancelSynchronousIo;

    use crate::api::SpawnRequest;
    use crate::error::{ErrorStage, SandboxError};
    use crate::ipc::{IpcFrame, IpcMessage};
    use crate::windows_backend::{
        JobLimits, NamedPipeClient, OwnedHandle, ProcessSpec, SpawnedProcess,
    };

    pub fn run(
        client: NamedPipeClient,
        session_id: Uuid,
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
        let result = run_loop(&client, session_id, max_output_bytes, timeout_ms, &tx, &rx);
        // Drain/cancel the outstanding OVERLAPPED before releasing its buffer.
        client.cancel_io();
        result
    }

    fn run_loop(
        client: &NamedPipeClient,
        session_id: Uuid,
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
                            match Workload::start(request, session_id, timeout_ms, tx.clone()) {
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
                if workload.exit.is_none() {
                    if let Some(code) = workload.process.try_wait()? {
                        workload.exit = Some(code as i32);
                        // A root exiting does not authorize detached descendants to outlive it.
                        // Wait for them: the end event lets the broker check for new denyWrite
                        // matches and start the next workload of the session, and neither may
                        // race a descendant that is still writing.
                        workload.process.terminate_tree_and_wait(10_000)?;
                        workload.close_console(tx.clone());
                        if workload.console_closed {
                            workload.stop_input();
                        }
                    } else if workload.started.elapsed() >= workload.timeout {
                        workload.fail(runtime_error(
                            ErrorStage::Terminate,
                            "workload exceeded its timeout",
                        ))?;
                    }
                }
                if workload.exit.is_some()
                    && workload.streams == 0
                    && workload.console_closed
                    && workload.input_closed
                {
                    let message = match workload.error.take() {
                        Some(error) => IpcMessage::Error(error),
                        None => IpcMessage::Exit {
                            code: workload.exit,
                        },
                    };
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
        input: Option<mpsc::SyncSender<Vec<u8>>>,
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

    impl Workload {
        fn start(
            request: SpawnRequest,
            session_id: Uuid,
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
            let mut process = SpawnedProcess::spawn_current(&ProcessSpec {
                application_path: request.argv[0].clone(),
                argv: request.argv,
                current_directory: request.cwd,
                environment: request.env.values.into_iter().collect(),
                tty: request.tty,
                desktop: None,
                app_container: None,
                job_limits: JobLimits::default(),
            })?;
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
            let (input_tx, input_rx) = mpsc::sync_channel::<Vec<u8>>(4);
            let input_thread = thread::spawn(move || {
                let mut file = into_file(input);
                for bytes in input_rx {
                    if let Err(error) = file.write_all(&bytes) {
                        // A workload may legitimately close stdin before its parent does.
                        if !matches!(error.raw_os_error(), Some(109 | 232 | 995)) {
                            let _ = tx.send(Event::IoError(io_error(error)));
                        }
                        break;
                    }
                }
                drop(file); // CloseStdin really closes the host writer, including ConPTY.
                let _ = tx.send(Event::InputClosed);
            });
            Ok(Self {
                process,
                input: Some(input_tx),
                input_thread,
                started: Instant::now(),
                timeout,
                streams,
                output_bytes: 0,
                error: None,
                exit: None,
                input_closed: false,
                console_closed: !request.tty,
            })
        }

        fn control(&mut self, message: IpcMessage) -> Result<(), SandboxError> {
            match message {
                IpcMessage::Stdin(bytes) => self
                    .input
                    .as_ref()
                    .ok_or_else(|| runtime_error(ErrorStage::StdioCreate, "stdin is closed"))?
                    .try_send(bytes)
                    .map_err(|_| {
                        runtime_error(ErrorStage::StdioCreate, "stdin queue is full or closed")
                    }),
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
