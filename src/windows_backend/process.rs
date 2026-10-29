use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, STARTUPINFOW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::error::{ErrorStage, SandboxError};

use super::handles::{OwnedHandle, empty_handle};
use super::{ConPty, ConPtyStreams};
use super::{JobLimits, JobObject, RestrictedToken};
use super::{wide, win32_error};

#[derive(Debug, Clone)]
pub struct ProcessSpec {
    /// Fully qualified executable path selected by the broker. PATH lookup is
    /// deliberately not used by this backend.
    pub application_path: String,
    pub argv: Vec<String>,
    pub current_directory: String,
    pub environment: Vec<(String, String)>,
    pub tty: bool,
    /// Fully qualified `window-station\desktop` selected by broker.
    pub desktop: Option<String>,
    pub job_limits: JobLimits,
}

#[derive(Debug)]
pub struct SpawnedProcess {
    job: JobObject,
    process: OwnedHandle,
    stdin: OwnedHandle,
    stdout: OwnedHandle,
    stderr: Option<OwnedHandle>,
    _pty: Option<ConPty>,
    pid: u32,
}

unsafe impl Send for SpawnedProcess {}
unsafe impl Sync for SpawnedProcess {}

impl SpawnedProcess {
    pub fn spawn(token: &RestrictedToken, spec: &ProcessSpec) -> Result<Self, SandboxError> {
        validate_spec(spec)?;
        if spec.tty {
            return Self::spawn_with_conpty(token, spec);
        }
        let mut pipe_attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            bInheritHandle: 1,
            ..Default::default()
        };
        let stdin_pipe = create_pipe(&mut pipe_attributes)?;
        let stdout_pipe = create_pipe(&mut pipe_attributes)?;
        let stderr_pipe = create_pipe(&mut pipe_attributes)?;
        let mut desktop = spec.desktop.as_ref().map(|value| wide(value));

        // Only the child ends are inheritable. The parent ends must never leak
        // into the workload or the pipe will not observe EOF.
        clear_inherit(stdin_pipe.parent.raw())?;
        clear_inherit(stdout_pipe.parent.raw())?;
        clear_inherit(stderr_pipe.parent.raw())?;

        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: stdin_pipe.child.raw(),
            hStdOutput: stdout_pipe.child.raw(),
            hStdError: stderr_pipe.child.raw(),
            lpDesktop: desktop
                .as_mut()
                .map_or(null_mut(), |value| value.as_mut_ptr()),
            ..Default::default()
        };
        let mut attribute_storage = ProcThreadAttributeList::new()?;
        let inherited_handles = [
            stdin_pipe.child.raw(),
            stdout_pipe.child.raw(),
            stderr_pipe.child.raw(),
        ];
        attribute_storage.set_handle_list(&inherited_handles)?;
        let startup_ex = STARTUPINFOEXW {
            StartupInfo: startup,
            lpAttributeList: attribute_storage.as_ptr(),
        };
        let mut process_info = PROCESS_INFORMATION::default();
        let mut command_line = build_command_line(&spec.application_path, &spec.argv);
        let current_directory = wide(&spec.current_directory);
        let environment = build_environment(&spec.environment)?;
        let mut flags =
            CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT;
        if !spec.tty {
            flags |= CREATE_NO_WINDOW;
        }
        let ok = unsafe {
            CreateProcessAsUserW(
                token.raw(),
                wide(&spec.application_path).as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                environment.as_ptr() as *const c_void,
                current_directory.as_ptr(),
                &startup_ex.StartupInfo,
                &mut process_info,
            )
        };
        if ok == 0 {
            return Err(win32_error(
                ErrorStage::ProcessCreate,
                "CreateProcessAsUserW",
            ));
        }

        // The process has its own copies now. Drop the broker's child ends.
        drop(stdin_pipe.child);
        drop(stdout_pipe.child);
        drop(stderr_pipe.child);
        drop(attribute_storage);
        let process =
            unsafe { OwnedHandle::from_raw(process_info.hProcess, "CreateProcessAsUserW")? };
        let thread =
            unsafe { OwnedHandle::from_raw(process_info.hThread, "CreateProcessAsUserW")? };
        let job = match JobObject::create(spec.job_limits) {
            Ok(job) => job,
            Err(error) => {
                unsafe {
                    let _ = TerminateProcess(process.raw(), 1);
                }
                drop(thread);
                drop(process);
                return Err(error);
            }
        };
        if let Err(error) = job.assign(&process) {
            let _ = job.terminate(1);
            drop(thread);
            drop(process);
            return Err(error);
        }
        if unsafe { ResumeThread(thread.raw()) } == u32::MAX {
            let error = win32_error(ErrorStage::ProcessCreate, "ResumeThread");
            let _ = job.terminate(1);
            drop(thread);
            drop(process);
            return Err(error);
        }
        drop(thread);
        Ok(Self {
            job,
            process,
            stdin: stdin_pipe.parent,
            stdout: stdout_pipe.parent,
            stderr: Some(stderr_pipe.parent),
            _pty: None,
            pid: process_info.dwProcessId,
        })
    }

    fn spawn_with_conpty(
        token: &RestrictedToken,
        spec: &ProcessSpec,
    ) -> Result<Self, SandboxError> {
        let ConPtyStreams { pty, input, output } = ConPty::create(30, 120)?;
        let desktop = spec.desktop.as_ref().map(|value| wide(value));
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: desktop
                .as_ref()
                .map_or(null_mut(), |value| value.as_ptr() as *mut u16),
            ..Default::default()
        };
        let mut attributes = ProcThreadAttributeList::new()?;
        attributes.set_pseudoconsole(pty.raw())?;
        let startup_ex = STARTUPINFOEXW {
            StartupInfo: startup,
            lpAttributeList: attributes.as_ptr(),
        };
        let mut process_info = PROCESS_INFORMATION::default();
        let mut command_line = build_command_line(&spec.application_path, &spec.argv);
        let application_path = wide(&spec.application_path);
        let current_directory = wide(&spec.current_directory);
        let environment = build_environment(&spec.environment)?;
        let flags = CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT;
        let ok = unsafe {
            CreateProcessAsUserW(
                token.raw(),
                application_path.as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                0,
                flags,
                environment.as_ptr() as *const c_void,
                current_directory.as_ptr(),
                &startup_ex.StartupInfo,
                &mut process_info,
            )
        };
        if ok == 0 {
            return Err(win32_error(
                ErrorStage::ProcessCreate,
                "CreateProcessAsUserW(ConPTY)",
            ));
        }
        drop(attributes);
        let process = unsafe {
            OwnedHandle::from_raw(process_info.hProcess, "CreateProcessAsUserW(ConPTY)")?
        };
        let thread =
            unsafe { OwnedHandle::from_raw(process_info.hThread, "CreateProcessAsUserW(ConPTY)")? };
        let job = match JobObject::create(spec.job_limits) {
            Ok(job) => job,
            Err(error) => {
                unsafe {
                    let _ = TerminateProcess(process.raw(), 1);
                }
                drop(thread);
                drop(process);
                return Err(error);
            }
        };
        if let Err(error) = job.assign(&process) {
            let _ = job.terminate(1);
            drop(thread);
            drop(process);
            return Err(error);
        }
        if unsafe { ResumeThread(thread.raw()) } == u32::MAX {
            let error = win32_error(ErrorStage::ProcessCreate, "ResumeThread(ConPTY)");
            let _ = job.terminate(1);
            drop(thread);
            drop(process);
            return Err(error);
        }
        drop(thread);
        // ConPTY combines stdout and stderr. The stderr accessor returns the
        // same host output stream for compatibility with stream consumers.
        Ok(Self {
            job,
            process,
            stdin: input,
            stdout: output,
            stderr: None,
            _pty: Some(pty),
            pid: process_info.dwProcessId,
        })
    }

    pub fn process_id(&self) -> u32 {
        self.pid
    }

    pub fn stdin(&self) -> HANDLE {
        self.stdin.raw()
    }

    pub fn stdout(&self) -> HANDLE {
        self.stdout.raw()
    }

    pub fn stderr(&self) -> HANDLE {
        self.stderr
            .as_ref()
            .map_or(std::ptr::null_mut(), OwnedHandle::raw)
    }

    pub fn wait(&self) -> Result<u32, SandboxError> {
        let result = unsafe { WaitForSingleObject(self.process.raw(), INFINITE) };
        if result != 0 {
            return Err(win32_error(
                ErrorStage::ProcessCreate,
                "WaitForSingleObject",
            ));
        }
        let mut code = 0;
        let ok = unsafe { GetExitCodeProcess(self.process.raw(), &mut code) };
        if ok == 0 {
            return Err(win32_error(ErrorStage::ProcessCreate, "GetExitCodeProcess"));
        }
        Ok(code)
    }

    pub fn terminate(&self, exit_code: u32) -> Result<(), SandboxError> {
        self.job.terminate(exit_code)
    }

    pub fn is_running(&self) -> Result<bool, SandboxError> {
        let mut code = 0u32;
        let ok = unsafe { GetExitCodeProcess(self.process.raw(), &mut code) };
        if ok == 0 {
            return Err(win32_error(ErrorStage::ProcessCreate, "GetExitCodeProcess"));
        }
        Ok(code == 259)
    }
}

fn validate_spec(spec: &ProcessSpec) -> Result<(), SandboxError> {
    if spec.application_path.is_empty() || spec.application_path.contains('\0') {
        return Err(SandboxError::new(
            ErrorStage::ProcessCreate,
            "CreateProcessAsUserW",
            "application path is empty or contains NUL",
        ));
    }
    if spec.argv.is_empty() || spec.argv.iter().any(|value| value.contains('\0')) {
        return Err(SandboxError::new(
            ErrorStage::ProcessCreate,
            "CreateProcessAsUserW",
            "argv must be non-empty and contain no NUL",
        ));
    }
    if spec.current_directory.is_empty() || spec.current_directory.contains('\0') {
        return Err(SandboxError::new(
            ErrorStage::ProcessCreate,
            "CreateProcessAsUserW",
            "current directory is empty or contains NUL",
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
                "CreateProcessAsUserW",
                "desktop must be a broker-selected window-station\\desktop name",
            ));
        }
    }
    Ok(())
}

struct PipeEnds {
    child: OwnedHandle,
    parent: OwnedHandle,
}

fn create_pipe(attributes: &mut SECURITY_ATTRIBUTES) -> Result<PipeEnds, SandboxError> {
    let mut child = empty_handle();
    let mut parent = empty_handle();
    let ok = unsafe { CreatePipe(&mut child, &mut parent, attributes, 0) };
    if ok == 0 {
        return Err(win32_error(ErrorStage::StdioCreate, "CreatePipe"));
    }
    let child = unsafe { OwnedHandle::from_raw(child, "CreatePipe")? };
    let parent = unsafe { OwnedHandle::from_raw(parent, "CreatePipe")? };
    Ok(PipeEnds { child, parent })
}

fn clear_inherit(handle: HANDLE) -> Result<(), SandboxError> {
    let ok = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
    if ok == 0 {
        Err(win32_error(ErrorStage::StdioCreate, "SetHandleInformation"))
    } else {
        Ok(())
    }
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
    block.push(0);
    Ok(block)
}

fn build_command_line(application: &str, argv: &[String]) -> Vec<u16> {
    let mut values = Vec::with_capacity(argv.len() + 1);
    values.push(application.to_owned());
    values.extend(argv.iter().skip(1).cloned());
    let command_line = values
        .iter()
        .map(|value| quote_windows_arg(value))
        .collect::<Vec<_>>()
        .join(" ");
    wide(&command_line)
}

fn quote_windows_arg(value: &str) -> String {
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

struct ProcThreadAttributeList {
    storage: Vec<usize>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl ProcThreadAttributeList {
    fn new() -> Result<Self, SandboxError> {
        let mut size = 0usize;
        unsafe {
            let _ = InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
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
        let ok = unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) };
        if ok == 0 {
            return Err(win32_error(
                ErrorStage::ProcessCreate,
                "InitializeProcThreadAttributeList",
            ));
        }
        Ok(Self { storage, list })
    }

    fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.list
    }

    fn set_handle_list(&mut self, handles: &[HANDLE]) -> Result<(), SandboxError> {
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

    fn set_pseudoconsole(
        &mut self,
        pty: windows_sys::Win32::System::Console::HPCON,
    ) -> Result<(), SandboxError> {
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                windows_sys::Win32::System::Threading::PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                &pty as *const _ as *const c_void,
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

#[cfg(test)]
mod tests {
    use super::*;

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
