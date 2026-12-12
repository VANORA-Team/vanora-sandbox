use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::app_container::{AppContainerIdentity, AppContainerProcessSpec};
use super::handles::{OwnedHandle, empty_handle};
use super::job::JobMember;
use super::token::{SystemOnlySecurity, parse_broker_sid};
use super::{ConPty, ConPtyStreams, JobLimits, JobObject, RestrictedToken, wide, win32_error};
use crate::error::{ErrorStage, SandboxError};

#[derive(Debug, Clone)]
pub struct ProcessSpec {
    pub application_path: String,
    pub argv: Vec<String>,
    pub current_directory: String,
    pub environment: Vec<(String, String)>,
    pub tty: bool,
    /// Broker-selected window-station\desktop. A runner child inherits its desktop.
    pub desktop: Option<String>,
    pub job_limits: JobLimits,
    pub app_container: Option<AppContainerProcessSpec>,
}

#[derive(Debug)]
pub struct SpawnedProcess {
    // Dropping the job kills the whole tree before any remaining streams close.
    job: JobObject,
    process: OwnedHandle,
    stdin: Option<OwnedHandle>,
    stdout: Option<OwnedHandle>,
    stderr: Option<OwnedHandle>,
    pty: Option<ConPty>,
    pid: u32,
    primary_thread: Option<OwnedHandle>,
}

/// Keeps critical-error, GP-fault and open-file dialogs off for every child.
///
/// A child inherits its parent's error mode, and on the broker's noninteractive
/// station a dialog would hang the child. The flags stay set on this process
/// rather than being toggled around each spawn: toggling the process-wide mode
/// raced between concurrent spawns, so every spawn had to hold a lock. Setting
/// the same bits again is idempotent, so no lock is needed.
fn suppress_child_error_dialogs() {
    use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SetErrorMode};
    // SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
    const DIALOGS_OFF: u32 = 0x8003;
    let current = unsafe { GetErrorMode() };
    if current & DIALOGS_OFF != DIALOGS_OFF {
        unsafe { SetErrorMode(current | DIALOGS_OFF) };
    }
}

/// What a process is started as, beyond its spec.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Launch {
    Plain,
    /// The broker's runner: its process and primary thread get a descriptor
    /// that grants SYSTEM alone, and it has no console. The runner shares its
    /// account, logon and session SIDs with its workloads, so a descriptor
    /// from its token's default DACL would let a workload open the runner,
    /// write its memory or duplicate its handle to the broker. The runner's
    /// own pseudo-handles keep full access whatever the descriptor says.
    /// Without a console no console host runs beside the runner in the
    /// session's Job, and no console set-up depends on the runner's default
    /// DACL, which grants nearly nothing; a workload still gets a console of
    /// its own (`CREATE_NO_WINDOW`) or a ConPTY.
    Runner,
}

impl SpawnedProcess {
    pub fn spawn(token: &RestrictedToken, spec: &ProcessSpec) -> Result<Self, SandboxError> {
        Self::spawn_impl(Some(token.raw()), spec, false, None, Launch::Plain)
    }

    pub fn spawn_app_container(
        token: &super::AppContainerToken,
        spec: &ProcessSpec,
    ) -> Result<Self, SandboxError> {
        if spec.app_container.is_none() {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "AppContainer launch",
                "package identity is mandatory for this token source",
            ));
        }
        Self::spawn_impl(
            Some(token.raw()),
            spec,
            false,
            token.profile_context(),
            Launch::Plain,
        )
    }

    pub fn spawn_suspended(
        token: &RestrictedToken,
        spec: &ProcessSpec,
    ) -> Result<Self, SandboxError> {
        Self::spawn_impl(Some(token.raw()), spec, true, None, Launch::Plain)
    }
    /// Starts the broker's runner suspended; see [`Launch::Runner`].
    pub(crate) fn spawn_runner_suspended(
        token: &RestrictedToken,
        spec: &ProcessSpec,
    ) -> Result<Self, SandboxError> {
        Self::spawn_impl(Some(token.raw()), spec, true, None, Launch::Runner)
    }
    /// Starts an AppContainer runner suspended; see [`Launch::Runner`].
    pub(crate) fn spawn_app_container_runner_suspended(
        token: &super::AppContainerToken,
        spec: &ProcessSpec,
    ) -> Result<Self, SandboxError> {
        if spec.app_container.is_none() {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "AppContainer launch",
                "package identity is mandatory",
            ));
        }
        Self::spawn_impl(
            Some(token.raw()),
            spec,
            true,
            token.profile_context(),
            Launch::Runner,
        )
    }
    pub fn spawn_app_container_suspended(
        token: &super::AppContainerToken,
        spec: &ProcessSpec,
    ) -> Result<Self, SandboxError> {
        if spec.app_container.is_none() {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "AppContainer launch",
                "package identity is mandatory",
            ));
        }
        Self::spawn_impl(
            Some(token.raw()),
            spec,
            true,
            token.profile_context(),
            Launch::Plain,
        )
    }
    pub fn resume(&mut self) -> Result<(), SandboxError> {
        let thread = self.primary_thread.take().ok_or_else(|| {
            SandboxError::new(
                ErrorStage::ProcessCreate,
                "ResumeThread",
                "process is already resumed",
            )
        })?;
        if unsafe { ResumeThread(thread.raw()) } == u32::MAX {
            let error = win32_error(ErrorStage::ProcessCreate, "ResumeThread");
            let _ = self.job.terminate(1);
            return Err(error);
        }
        Ok(())
    }
    pub fn terminate_tree_and_wait(&self, timeout_ms: u64) -> Result<(), SandboxError> {
        self.job.terminate_and_wait(1, timeout_ms)?;
        if self
            .wait_for(timeout_ms.min(u64::from(u32::MAX - 1)) as u32)?
            .is_none()
        {
            return Err(SandboxError::new(
                ErrorStage::Terminate,
                "WaitForSingleObject(job root)",
                "job root did not exit",
            )
            .with_win32_error(258));
        }
        Ok(())
    }

    /// Starts a workload of the runner with `token`, made by
    /// [`RestrictedToken::for_workload`] from the runner's own token.
    ///
    /// Everything is created while impersonating `token`, so what the runner
    /// makes for the workload (its pipes, ConPTY and Job) gets the workload's
    /// default DACL rather than the runner's, which grants nearly nothing:
    /// creating a pipe opens its second end, which the runner could not do
    /// under its own default DACL, and neither could the ConPTY's own pipe.
    /// The workload already holds its ends of those objects. A process the
    /// runner starts (the ConPTY host) takes its descriptor from the runner's
    /// primary token, impersonation or not.
    pub fn spawn_workload(
        token: &RestrictedToken,
        spec: &ProcessSpec,
    ) -> Result<Self, SandboxError> {
        if spec.app_container.is_some() {
            return Err(SandboxError::new(
                ErrorStage::TokenCreate,
                "CreateProcessAsUserW(workload)",
                "a restricted workload token cannot start an AppContainer process",
            ));
        }
        super::impersonation::run_as(token.raw(), || {
            Self::spawn_impl(Some(token.raw()), spec, false, None, Launch::Plain)
        })
    }

    /// Only for a child of the already restricted runner. CreateProcessW inherits
    /// the current primary token without requiring the runner to retain privileges.
    /// This is never a retry/fallback for the broker's explicit-token launch.
    pub fn spawn_current(spec: &ProcessSpec) -> Result<Self, SandboxError> {
        Self::spawn_current_mode(spec, false)
    }
    pub fn spawn_current_suspended(spec: &ProcessSpec) -> Result<Self, SandboxError> {
        Self::spawn_current_mode(spec, true)
    }
    fn spawn_current_mode(spec: &ProcessSpec, suspended: bool) -> Result<Self, SandboxError> {
        let identity = unsafe {
            AppContainerIdentity::for_process(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
            )
        }?;
        let mut spec = spec.clone();
        if let Some(sid) = identity.sid {
            let inherited = AppContainerProcessSpec {
                sid,
                less_privileged: identity.less_privileged,
            };
            if spec
                .app_container
                .as_ref()
                .is_some_and(|requested| requested != &inherited)
            {
                return Err(SandboxError::new(
                    ErrorStage::TokenCreate,
                    "CreateProcessW",
                    "child cannot change AppContainer identity",
                ));
            }
            spec.app_container = Some(inherited);
        }
        Self::spawn_impl(None, &spec, suspended, None, Launch::Plain)
    }

    fn spawn_impl(
        token: Option<HANDLE>,
        spec: &ProcessSpec,
        suspended: bool,
        profile_context: Option<HANDLE>,
        launch: Launch,
    ) -> Result<Self, SandboxError> {
        validate_spec(spec)?;
        // A child given `station\desktop` is placed by name. Only a child that
        // takes this process's current station needs the station context
        // stable, since desktop creation switches it briefly.
        let inherits_station = !spec
            .desktop
            .as_deref()
            .is_some_and(|desktop| desktop.contains('\\'));
        let _station_context = if inherits_station {
            Some(crate::phase_timing::measure(
                "spawn.lock_wait",
                super::desktop::lock_station_context,
            )?)
        } else {
            None
        };
        let _spawn_timing = SpawnTiming(std::time::Instant::now());
        suppress_child_error_dialogs();
        let mut attributes = ProcThreadAttributeList::new(if let Some(ac) = &spec.app_container {
            2 + usize::from(ac.less_privileged)
        } else {
            1
        })?;
        let package_sid = spec
            .app_container
            .as_ref()
            .map(|ac| {
                if !ac.sid.starts_with("S-1-15-2-") {
                    return Err(SandboxError::new(
                        ErrorStage::TokenCreate,
                        "AppContainer",
                        "expected package SID",
                    ));
                }
                parse_broker_sid(&ac.sid)
            })
            .transpose()?;
        let security =
            package_sid
                .as_ref()
                .map(|sid| windows_sys::Win32::Security::SECURITY_CAPABILITIES {
                    AppContainerSid: sid.as_ptr(),
                    ..Default::default()
                });
        let all_packages_policy = 1u32; // PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT
        if let Some(security) = &security {
            attributes.set_security_capabilities(security)?;
            if spec
                .app_container
                .as_ref()
                .is_some_and(|ac| ac.less_privileged)
            {
                attributes.set_lpac_policy(&all_packages_policy)?;
            }
        }
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        let mut desktop = spec.desktop.as_ref().map(|value| wide(value));
        startup.StartupInfo.lpDesktop = desktop.as_mut().map_or(null_mut(), |v| v.as_mut_ptr());
        // Values referenced by the attribute list must remain alive until CreateProcess.
        let mut inherited = Vec::new();
        let (stdin, stdout, stderr, pty, child_ends) = if spec.tty {
            // Explicitly clear redirected parent std handles. Leaving the flag
            // unset copies the runner's pipe/null handles into the child and
            // bypasses ConPTY even though it successfully attaches a console.
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            let ConPtyStreams {
                pty,
                input,
                output,
                console_ends,
            } = ConPty::create(30, 120)?;
            attributes.set_pseudoconsole(pty.raw())?;
            (input, output, None, Some(pty), console_ends)
        } else {
            let input = create_pipe(true)?;
            let output = create_pipe(false)?;
            let error = create_pipe(false)?;
            inherited.extend([input.child.raw(), output.child.raw(), error.child.raw()]);
            attributes.set_handle_list(&inherited)?;
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = input.child.raw();
            startup.StartupInfo.hStdOutput = output.child.raw();
            startup.StartupInfo.hStdError = error.child.raw();
            (
                input.parent,
                output.parent,
                Some(error.parent),
                None,
                vec![input.child, output.child, error.child],
            )
        };
        startup.lpAttributeList = attributes.as_ptr();
        // Create the job before the process so no error can leave an unowned child.
        let job = JobObject::create(spec.job_limits)?;
        let mut info = PROCESS_INFORMATION::default();
        let mut command = build_command_line(&spec.application_path, &spec.argv);
        let application = wide(&spec.application_path);
        let cwd = wide(&spec.current_directory);
        let environment = if spec.app_container.is_some() {
            build_environment(&app_container_environment(token, &spec.environment)?)?
        } else {
            build_environment(&spec.environment)?
        };
        let mut flags =
            CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT;
        if launch == Launch::Runner {
            flags |= DETACHED_PROCESS;
        } else if !spec.tty {
            flags |= CREATE_NO_WINDOW;
        }
        // The descriptor must outlive the create call. Null keeps the default
        // descriptor, which comes from the new process's token.
        let object_security = match launch {
            Launch::Runner => Some(SystemOnlySecurity::new()?),
            Launch::Plain => None,
        };
        let object_attributes = object_security.as_ref().map(SystemOnlySecurity::attributes);
        let object_attributes = object_attributes.as_ref().map_or(null(), |attributes| {
            attributes as *const SECURITY_ATTRIBUTES
        });
        let inherit = i32::from(!spec.tty);
        let mut create = || {
            let ok = unsafe {
                match token {
                    Some(token) => CreateProcessAsUserW(
                        token,
                        application.as_ptr(),
                        command.as_mut_ptr(),
                        object_attributes,
                        object_attributes,
                        inherit,
                        flags,
                        environment.as_ptr().cast(),
                        cwd.as_ptr(),
                        &startup.StartupInfo,
                        &mut info,
                    ),
                    None => CreateProcessW(
                        application.as_ptr(),
                        command.as_mut_ptr(),
                        object_attributes,
                        object_attributes,
                        inherit,
                        flags,
                        environment.as_ptr().cast(),
                        cwd.as_ptr(),
                        &startup.StartupInfo,
                        &mut info,
                    ),
                }
            };
            if ok == 0 {
                return Err(win32_error(
                    ErrorStage::ProcessCreate,
                    if token.is_some() {
                        "CreateProcessAsUserW"
                    } else {
                        "CreateProcessW"
                    },
                ));
            }
            Ok(())
        };
        // userenv's lowbox initialization resolves the current user profile.
        // Only the native create call runs under the owned account context;
        // pipe/Job setup and child identity verification stay in the broker.
        if let Some(context) = profile_context {
            super::impersonation::run_as(context, create)?;
        } else {
            create()?;
        }
        let process = unsafe { OwnedHandle::from_raw(info.hProcess, "CreateProcess")? };
        let thread = unsafe { OwnedHandle::from_raw(info.hThread, "CreateProcess")? };
        drop(child_ends);
        if let Err(error) = job.assign(&process) {
            // The suspended process is not in the job if assignment failed.
            unsafe {
                TerminateProcess(process.raw(), 1);
            }
            return Err(error);
        }
        if let Some(source) = token {
            if let Err(error) = super::token::verify_child_token(
                source,
                process.raw(),
                spec.app_container.is_some(),
            ) {
                let _ = job.terminate(1);
                return Err(error);
            }
        }
        if let Some(expected) = &spec.app_container {
            let verified = unsafe { AppContainerIdentity::for_process(process.raw()) }
                .and_then(|identity| identity.verify(expected));
            if let Err(error) = verified {
                let _ = job.terminate(1);
                return Err(error);
            }
        }
        let mut result = Self {
            job,
            process,
            stdin: Some(stdin),
            stdout: Some(stdout),
            stderr,
            pty,
            pid: info.dwProcessId,
            primary_thread: Some(thread),
        };
        if !suspended {
            result.resume()?;
        }
        Ok(result)
    }

    pub fn app_container_identity(&self) -> Result<AppContainerIdentity, SandboxError> {
        unsafe { AppContainerIdentity::for_process(self.process.raw()) }
    }

    pub(super) fn access_check_token(&self) -> Result<OwnedHandle, SandboxError> {
        super::app_container::access_check_token(&self.process)
    }

    pub fn creation_time_100ns(&self) -> Result<u64, SandboxError> {
        process_creation_time(self.process.raw())
    }

    /// The processes still running in this process's Job, itself included.
    pub(crate) fn job_members(&self) -> Result<Vec<JobMember>, SandboxError> {
        self.job.live_members()
    }

    pub fn process_id(&self) -> u32 {
        self.pid
    }
    pub fn take_stdin(&mut self) -> Option<OwnedHandle> {
        self.stdin.take()
    }
    pub fn take_stdout(&mut self) -> Option<OwnedHandle> {
        self.stdout.take()
    }
    pub fn take_stderr(&mut self) -> Option<OwnedHandle> {
        self.stderr.take()
    }
    /// Close on a separate thread while the output reader continues draining.
    /// ClosePseudoConsole may wait for its final output to be consumed.
    pub fn take_pseudoconsole(&mut self) -> Option<ConPty> {
        self.pty.take()
    }

    pub fn resize(&self, rows: u16, cols: u16) -> Result<(), SandboxError> {
        self.pty
            .as_ref()
            .ok_or_else(|| {
                SandboxError::new(
                    ErrorStage::StdioCreate,
                    "ResizePseudoConsole",
                    "workload requires tty=true",
                )
            })?
            .resize(rows, cols)
    }

    pub fn try_wait(&self) -> Result<Option<u32>, SandboxError> {
        self.wait_for(0)
    }

    pub fn wait(&self) -> Result<u32, SandboxError> {
        self.wait_for(INFINITE)?
            .ok_or_else(|| win32_error(ErrorStage::ProcessCreate, "WaitForSingleObject"))
    }

    fn wait_for(&self, timeout: u32) -> Result<Option<u32>, SandboxError> {
        match unsafe { WaitForSingleObject(self.process.raw(), timeout) } {
            WAIT_TIMEOUT => Ok(None),
            0 => {
                let mut code = 0;
                if unsafe { GetExitCodeProcess(self.process.raw(), &mut code) } == 0 {
                    return Err(win32_error(ErrorStage::ProcessCreate, "GetExitCodeProcess"));
                }
                Ok(Some(code))
            }
            _ => Err(win32_error(
                ErrorStage::ProcessCreate,
                "WaitForSingleObject",
            )),
        }
    }

    pub fn terminate(&self, exit_code: u32) -> Result<(), SandboxError> {
        self.job.terminate(exit_code)
    }
    pub fn is_running(&self) -> Result<bool, SandboxError> {
        Ok(self.try_wait()?.is_none())
    }

    /// A handle that becomes signaled when the process exits, independent of
    /// this value's lifetime, for a thread that waits for the exit while the
    /// owner keeps working.
    pub fn exit_signal(&self) -> Result<ProcessExitSignal, SandboxError> {
        use windows_sys::Win32::Foundation::DuplicateHandle;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, PROCESS_SYNCHRONIZE};
        let mut duplicate: HANDLE = null_mut();
        let current = unsafe { GetCurrentProcess() };
        if unsafe {
            DuplicateHandle(
                current,
                self.process.raw(),
                current,
                &mut duplicate,
                PROCESS_SYNCHRONIZE,
                0,
                0,
            )
        } == 0
        {
            return Err(win32_error(ErrorStage::ProcessCreate, "DuplicateHandle"));
        }
        Ok(ProcessExitSignal(unsafe {
            OwnedHandle::from_raw(duplicate, "DuplicateHandle")?
        }))
    }
}

/// Signaled when a process exits (see [`SpawnedProcess::exit_signal`]).
#[derive(Debug)]
pub struct ProcessExitSignal(OwnedHandle);

impl ProcessExitSignal {
    /// Blocks until the process exits.
    pub fn wait(&self) {
        unsafe { WaitForSingleObject(self.0.raw(), INFINITE) };
    }
}

pub(crate) fn process_creation_time(process: HANDLE) -> Result<u64, SandboxError> {
    use windows_sys::Win32::Foundation::FILETIME;
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if unsafe {
        windows_sys::Win32::System::Threading::GetProcessTimes(
            process,
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::Terminate,
            "GetProcessTimes(recovery)",
        ));
    }
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// Reap only the process instance recorded by the broker's protected journal.
/// A reused PID is already a dead recorded process and is left untouched.
/// Live legacy entries without creation time fail closed, without cleanup.
pub fn reap_recorded_process(pid: u32, expected_creation: Option<u64>) -> Result<(), SandboxError> {
    if pid == 0 || expected_creation == Some(0) {
        return Err(SandboxError::new(
            ErrorStage::Setup,
            "RecoveryIdentity",
            "invalid recorded process identity",
        ));
    }
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        if unsafe { windows_sys::Win32::Foundation::GetLastError() }
            == windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER
        {
            return Ok(());
        }
        return Err(win32_error(ErrorStage::Terminate, "OpenProcess(recovery)"));
    }
    let process = unsafe { OwnedHandle::from_raw(raw, "OpenProcess(recovery)")? };
    match unsafe { WaitForSingleObject(process.raw(), 0) } {
        0 => return Ok(()),
        WAIT_TIMEOUT => {}
        _ => {
            return Err(win32_error(
                ErrorStage::Terminate,
                "WaitForSingleObject(recovery)",
            ));
        }
    }
    let expected = expected_creation.ok_or_else(|| {
        SandboxError::new(
            ErrorStage::Setup,
            "RecoveryIdentity",
            "live legacy runner has no creation-time binding; manual verification is required",
        )
    })?;
    if process_creation_time(process.raw())? != expected {
        return Ok(());
    }
    if unsafe { TerminateProcess(process.raw(), 1) } == 0 {
        return Err(win32_error(
            ErrorStage::Terminate,
            "TerminateProcess(recovery)",
        ));
    }
    // Keep this exact handle: reopening the PID after comparison would race reuse.
    let wait = unsafe { WaitForSingleObject(process.raw(), 10_000) };
    if wait == WAIT_TIMEOUT {
        return Err(SandboxError::new(
            ErrorStage::Terminate,
            "WaitForSingleObject(recovery)",
            "recorded process termination timed out",
        )
        .with_win32_error(wait));
    }
    if wait != 0 {
        return Err(win32_error(
            ErrorStage::Terminate,
            "WaitForSingleObject(recovery)",
        ));
    }
    Ok(())
}

fn validate_spec(spec: &ProcessSpec) -> Result<(), SandboxError> {
    crate::policy::normalize_windows_path(&spec.application_path)?;
    crate::policy::normalize_windows_path(&spec.current_directory)?;
    if spec.argv.is_empty() || spec.argv.iter().any(|v| v.contains('\0')) {
        return Err(SandboxError::new(
            ErrorStage::ProcessCreate,
            "CreateProcess",
            "argv is empty or contains NUL",
        ));
    }
    if let Some(desktop) = &spec.desktop {
        if desktop.is_empty()
            || desktop.contains('\0')
            || !desktop.contains('\\')
            || desktop.contains('/')
        {
            return Err(SandboxError::new(
                ErrorStage::Desktop,
                "CreateProcess",
                "invalid broker desktop",
            ));
        }
    }
    Ok(())
}

struct PipeEnds {
    child: OwnedHandle,
    parent: OwnedHandle,
}

fn create_pipe(child_reads: bool) -> Result<PipeEnds, SandboxError> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        bInheritHandle: 1,
        ..Default::default()
    };
    let mut read = empty_handle();
    let mut write = empty_handle();
    if unsafe { CreatePipe(&mut read, &mut write, &attributes, 0) } == 0 {
        return Err(win32_error(ErrorStage::StdioCreate, "CreatePipe"));
    }
    let read = unsafe { OwnedHandle::from_raw(read, "CreatePipe")? };
    let write = unsafe { OwnedHandle::from_raw(write, "CreatePipe")? };
    let (child, parent) = if child_reads {
        (read, write)
    } else {
        (write, read)
    };
    if unsafe { SetHandleInformation(parent.raw(), HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(win32_error(ErrorStage::StdioCreate, "SetHandleInformation"));
    }
    Ok(PipeEnds { child, parent })
}

// Use the selected account's OS environment for the small platform subset
// needed by low-box process creation. Never copy the service's ambient secrets.
fn app_container_environment(
    token: Option<HANDLE>,
    requested: &[(String, String)],
) -> Result<Vec<(String, String)>, SandboxError> {
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    let current;
    let token = match token {
        Some(token) => token,
        None => {
            let mut raw = null_mut();
            if unsafe {
                windows_sys::Win32::System::Threading::OpenProcessToken(
                    windows_sys::Win32::System::Threading::GetCurrentProcess(),
                    windows_sys::Win32::Security::TOKEN_QUERY
                        | windows_sys::Win32::Security::TOKEN_DUPLICATE,
                    &mut raw,
                )
            } == 0
            {
                return Err(win32_error(
                    ErrorStage::ProcessCreate,
                    "OpenProcessToken(environment)",
                ));
            }
            current = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(environment)")? };
            current.raw()
        }
    };
    struct Block(*mut c_void);
    impl Drop for Block {
        fn drop(&mut self) {
            unsafe {
                DestroyEnvironmentBlock(self.0);
            }
        }
    }
    let mut raw = null_mut();
    if unsafe { CreateEnvironmentBlock(&mut raw, token, 0) } == 0 {
        return Err(win32_error(
            ErrorStage::ProcessCreate,
            "CreateEnvironmentBlock",
        ));
    }
    let block = Block(raw);
    let mut values = std::collections::BTreeMap::new();
    let mut cursor = block.0.cast::<u16>();
    unsafe {
        while *cursor != 0 {
            let mut length = 0;
            while *cursor.add(length) != 0 {
                length += 1;
            }
            let entry = String::from_utf16_lossy(std::slice::from_raw_parts(cursor, length));
            if let Some((name, value)) = entry.split_once('=') {
                let name = name.to_ascii_uppercase();
                if [
                    "SYSTEMROOT",
                    "WINDIR",
                    "SYSTEMDRIVE",
                    "USERPROFILE",
                    "LOCALAPPDATA",
                    "APPDATA",
                    "PROGRAMDATA",
                ]
                .contains(&name.as_str())
                {
                    values.insert(name, value.to_owned());
                }
            }
            cursor = cursor.add(length + 1);
        }
    }
    for (name, value) in requested {
        values.insert(name.to_ascii_uppercase(), value.clone());
    }
    Ok(values.into_iter().collect())
}

fn build_environment(values: &[(String, String)]) -> Result<Vec<u16>, SandboxError> {
    let mut values = values.to_vec();
    values.sort_by(|left, right| {
        left.0
            .to_ascii_uppercase()
            .cmp(&right.0.to_ascii_uppercase())
    });
    let mut block = Vec::new();
    let mut previous = None;
    for (name, value) in values {
        if name.is_empty()
            || name.contains(['=', '\0'])
            || value.contains('\0')
            || value.contains('\r')
            || value.contains('\n')
        {
            return Err(SandboxError::new(
                ErrorStage::ProcessCreate,
                "CreateProcessAsUserW",
                "invalid environment entry",
            ));
        }
        let canonical_name = name.to_ascii_uppercase();
        if previous.as_deref() == Some(canonical_name.as_str()) {
            return Err(SandboxError::new(
                ErrorStage::ProcessCreate,
                "CreateProcessAsUserW",
                "duplicate environment entry",
            ));
        }
        previous = Some(canonical_name);
        block.extend(name.encode_utf16());
        block.push('=' as u16);
        block.extend(value.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

fn build_command_line(application: &str, argv: &[String]) -> Vec<u16> {
    wide(&command_line(application, argv))
}

fn command_line(application: &str, argv: &[String]) -> String {
    let mut values = Vec::with_capacity(argv.len() + 1);
    values.push(application.to_owned());
    values.extend(argv.iter().skip(1).cloned());
    // cmd.exe does not parse C runtime escapes. With `/s /c` it removes the
    // first and last quote of the rest of its command line and runs what is
    // between verbatim, so `\"` would reach the command as a backslash and a
    // quote: `node -e "process.exit(7)"` evaluated a string literal, and
    // `start "" /b ...` lost its title. The command goes between one pair of
    // quotes unescaped, as Node and Python pass it to cmd.
    let is_cmd = std::path::Path::new(application)
        .file_name()
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("cmd.exe") || name.eq_ignore_ascii_case("cmd")
        });
    let switches = values
        .iter()
        .position(|value| value.eq_ignore_ascii_case("/c") || value.eq_ignore_ascii_case("/k"));
    if let Some(index) = switches.filter(|index| {
        is_cmd
            && values[1..*index]
                .iter()
                .any(|value| value.eq_ignore_ascii_case("/s"))
    }) {
        let mut line = values[..=index]
            .iter()
            .map(|value| quote_windows_arg(value))
            .collect::<Vec<_>>()
            .join(" ");
        line.push_str(" \"");
        line.push_str(&values[index + 1..].join(" "));
        line.push('"');
        return line;
    }
    values
        .iter()
        .map(|value| quote_windows_arg(value))
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn quote_windows_arg(value: &str) -> String {
    if !value.is_empty() && !value.chars().any(|ch| ch.is_whitespace() || ch == '"') {
        return value.to_owned();
    }
    let mut result = String::from("\"");
    let mut slashes = 0;
    for ch in value.chars() {
        if ch == '\\' {
            slashes += 1;
        } else if ch == '"' {
            result.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
            result.push(ch);
            slashes = 0;
        } else {
            result.extend(std::iter::repeat_n('\\', slashes));
            result.push(ch);
            slashes = 0;
        }
    }
    result.extend(std::iter::repeat_n('\\', slashes * 2));
    result.push('"');
    result
}

pub(crate) struct ProcThreadAttributeList {
    storage: Vec<usize>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl ProcThreadAttributeList {
    pub(crate) fn new(count: usize) -> Result<Self, SandboxError> {
        let mut size = 0usize;
        unsafe {
            let _ = InitializeProcThreadAttributeList(null_mut(), count as u32, 0, &mut size);
        }
        if size == 0 {
            return Err(win32_error(
                ErrorStage::ProcessCreate,
                "InitializeProcThreadAttributeList",
            ));
        }
        let words = size.div_ceil(size_of::<usize>());
        let mut storage = vec![0usize; words];
        let list = storage.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        let ok = unsafe { InitializeProcThreadAttributeList(list, count as u32, 0, &mut size) };
        if ok == 0 {
            return Err(win32_error(
                ErrorStage::ProcessCreate,
                "InitializeProcThreadAttributeList",
            ));
        }
        Ok(Self { storage, list })
    }

    pub(crate) fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.list
    }

    pub(crate) fn set_handle_list(&mut self, handles: &[HANDLE]) -> Result<(), SandboxError> {
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr() as *const c_void,
                size_of_val(handles),
                null_mut(),
                null(),
            )
        };
        if ok == 0 {
            Err(win32_error(
                ErrorStage::ProcessCreate,
                "UpdateProcThreadAttribute",
            ))
        } else {
            Ok(())
        }
    }

    fn set_security_capabilities(
        &mut self,
        value: &windows_sys::Win32::Security::SECURITY_CAPABILITIES,
    ) -> Result<(), SandboxError> {
        self.set_value(
            windows_sys::Win32::System::Threading::PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
                as usize,
            value,
        )
    }
    fn set_lpac_policy(&mut self, value: &u32) -> Result<(), SandboxError> {
        self.set_value(windows_sys::Win32::System::Threading::PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY as usize, value)
    }
    fn set_value<T>(&mut self, attribute: usize, value: &T) -> Result<(), SandboxError> {
        if unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                attribute,
                (value as *const T).cast(),
                size_of::<T>(),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(win32_error(
                ErrorStage::ProcessCreate,
                "UpdateProcThreadAttribute(AppContainer)",
            ));
        }
        Ok(())
    }

    fn set_pseudoconsole(
        &mut self,
        pty: windows_sys::Win32::System::Console::HPCON,
    ) -> Result<(), SandboxError> {
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                windows_sys::Win32::System::Threading::PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                pty as *const c_void,
                size_of::<windows_sys::Win32::System::Console::HPCON>(),
                null_mut(),
                null(),
            )
        };
        if ok == 0 {
            Err(win32_error(
                ErrorStage::ProcessCreate,
                "UpdateProcThreadAttribute(PSEUDOCONSOLE)",
            ))
        } else {
            Ok(())
        }
    }
}

impl Drop for ProcThreadAttributeList {
    fn drop(&mut self) {
        if !self.list.is_null() {
            unsafe {
                DeleteProcThreadAttributeList(self.list);
            }
        }
        let _ = self.storage.as_ptr();
    }
}

/// Records how long process creation took, with or without the station lock.
struct SpawnTiming(std::time::Instant);

impl Drop for SpawnTiming {
    fn drop(&mut self) {
        crate::phase_timing::record("spawn.create", self.0.elapsed());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_receives_its_command_verbatim_after_s_and_c() {
        let argv = |command: &str| {
            ["cmd.exe", "/d", "/s", "/c", command]
                .map(str::to_owned)
                .to_vec()
        };
        assert_eq!(
            command_line(
                r"C:\Windows\System32\cmd.exe",
                &argv(r#"node -e "process.exit(7)""#)
            ),
            r#"C:\Windows\System32\cmd.exe /d /s /c "node -e "process.exit(7)"""#
        );
        assert_eq!(
            command_line("cmd.exe", &argv(r#"start "" /b ping & echo done"#)),
            r#"cmd.exe /d /s /c "start "" /b ping & echo done""#
        );
        // Without /s cmd guesses which quotes to strip, so C runtime quoting stays.
        assert_eq!(
            command_line(
                "cmd.exe",
                &["cmd.exe", "/c", "echo \"a\""].map(str::to_owned)
            ),
            r#"cmd.exe /c "echo \"a\"""#
        );
        // Other programs keep C runtime quoting.
        assert_eq!(
            command_line(
                "node.exe",
                &["node.exe", "-e", "x(\"y\")"].map(str::to_owned)
            ),
            r#"node.exe -e "x(\"y\")""#
        );
    }

    #[test]
    fn quotes_command_line_arguments_using_windows_rules() {
        assert_eq!(quote_windows_arg("cmd.exe"), "cmd.exe");
        assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
        assert_eq!(
            quote_windows_arg(r"C:\path with space\"),
            "\"C:\\path with space\\\\\""
        );
    }

    #[test]
    fn environment_block_is_sorted_and_rejects_duplicates() {
        let block = build_environment(&[("TEMP".into(), "x".into()), ("PATH".into(), "y".into())])
            .expect("valid environment");
        let text = String::from_utf16_lossy(&block);
        assert!(text.starts_with("PATH=y\0TEMP=x\0\0"));
        assert!(
            build_environment(&[("Path".into(), "x".into()), ("PATH".into(), "y".into())]).is_err()
        );
    }
}
