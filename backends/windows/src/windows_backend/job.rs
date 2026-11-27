use std::mem::size_of;
use std::ptr::null;

use crate::error::{ErrorStage, SandboxError};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_PROCESS_TIME,
    JOBOBJECT_BASIC_LIMIT_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};

use super::handles::OwnedHandle;
use super::win32_error;

#[derive(Debug, Clone, Copy, Default)]
pub struct JobLimits {
    pub max_processes: Option<u32>,
    pub process_memory_bytes: Option<usize>,
    pub job_memory_bytes: Option<usize>,
    /// User-mode CPU time in 100-nanosecond units.
    pub process_user_time_100ns: Option<i64>,
}

#[derive(Debug)]
pub struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    pub fn create(limits: JobLimits) -> Result<Self, SandboxError> {
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        let handle = unsafe { OwnedHandle::from_raw(raw, "CreateJobObjectW")? };
        let mut basic = JOBOBJECT_BASIC_LIMIT_INFORMATION {
            LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            ..Default::default()
        };
        if let Some(max_processes) = limits.max_processes {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            basic.ActiveProcessLimit = max_processes;
        }
        if let Some(process_time) = limits.process_user_time_100ns {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_TIME;
            basic.PerProcessUserTimeLimit = process_time;
        }
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            BasicLimitInformation: basic,
            ..Default::default()
        };
        if let Some(limit) = limits.process_memory_bytes {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            info.ProcessMemoryLimit = limit;
        }
        if let Some(limit) = limits.job_memory_bytes {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.JobMemoryLimit = limit;
        }
        let ok = unsafe {
            SetInformationJobObject(
                handle.raw(),
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(win32_error(
                ErrorStage::JobCreate,
                "SetInformationJobObject",
            ));
        }
        Ok(Self { handle })
    }

    pub fn assign(&self, process: &OwnedHandle) -> Result<(), SandboxError> {
        let ok = unsafe { AssignProcessToJobObject(self.handle.raw(), process.raw()) };
        if ok == 0 {
            return Err(win32_error(
                ErrorStage::JobCreate,
                "AssignProcessToJobObject",
            ));
        }
        Ok(())
    }

    pub fn terminate(&self, exit_code: u32) -> Result<(), SandboxError> {
        let ok = unsafe { TerminateJobObject(self.handle.raw(), exit_code) };
        if ok == 0 {
            return Err(win32_error(ErrorStage::Terminate, "TerminateJobObject"));
        }
        Ok(())
    }

    pub fn terminate_and_wait(&self, exit_code: u32, timeout_ms: u64) -> Result<(), SandboxError> {
        use windows_sys::Win32::System::JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectBasicAccountingInformation,
            QueryInformationJobObject,
        };
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(timeout_ms.min(u64::from(u32::MAX - 1)));
        // Accounting can reach zero before process handles become signaled.
        // Retain real handles before termination so already-exited roots do
        // not hide a descendant still completing its teardown.
        let processes = self.process_handles();
        // Enumeration/access failure must not prevent the kill request. The
        // owner retains this Job and its deny state when the join fails.
        self.terminate(exit_code)?;
        let processes = processes?;
        loop {
            let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
            if unsafe {
                QueryInformationJobObject(
                    self.handle.raw(),
                    JobObjectBasicAccountingInformation,
                    (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                    size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return Err(win32_error(
                    ErrorStage::Terminate,
                    "QueryInformationJobObject(active processes)",
                ));
            }
            if info.ActiveProcesses == 0 {
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(SandboxError::new(
                    ErrorStage::Terminate,
                    "Job quiescence",
                    "job processes did not exit",
                )
                .with_win32_error(258));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        for process in processes {
            let remaining = deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_millis()
                .min(u128::from(u32::MAX - 1)) as u32;
            match unsafe { WaitForSingleObject(process.raw(), remaining) } {
                0 => {}
                windows_sys::Win32::Foundation::WAIT_TIMEOUT => {
                    return Err(SandboxError::new(
                        ErrorStage::Terminate,
                        "WaitForSingleObject(job process)",
                        "job process did not finish teardown",
                    )
                    .with_win32_error(258));
                }
                _ => {
                    return Err(win32_error(
                        ErrorStage::Terminate,
                        "WaitForSingleObject(job process)",
                    ));
                }
            }
        }
        Ok(())
    }

    /// The processes in this Job, nested Jobs included, that have not exited.
    /// A process that exited but is still listed, because a handle keeps it,
    /// is left out.
    pub(crate) fn live_members(&self) -> Result<Vec<JobMember>, SandboxError> {
        use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
        use windows_sys::Win32::System::Threading::{GetProcessId, WaitForSingleObject};
        let mut members = Vec::new();
        for handle in self.process_handles()? {
            match unsafe { WaitForSingleObject(handle.raw(), 0) } {
                WAIT_TIMEOUT => {}
                0 => continue,
                _ => {
                    return Err(win32_error(
                        ErrorStage::Terminate,
                        "WaitForSingleObject(job member)",
                    ));
                }
            }
            let process_id = unsafe { GetProcessId(handle.raw()) };
            if process_id == 0 {
                return Err(win32_error(
                    ErrorStage::Terminate,
                    "GetProcessId(job member)",
                ));
            }
            let created = super::process::process_creation_time(handle.raw())?;
            members.push(JobMember {
                identity: (process_id, created),
                handle,
            });
        }
        Ok(members)
    }

    fn process_handles(&self) -> Result<Vec<OwnedHandle>, SandboxError> {
        use windows_sys::Win32::Foundation::{
            ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, GetLastError,
        };
        use windows_sys::Win32::System::JobObjects::{
            IsProcessInJob, JOBOBJECT_BASIC_PROCESS_ID_LIST, JobObjectBasicProcessIdList,
            QueryInformationJobObject,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        };
        let mut storage = vec![0usize; 32];
        loop {
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle.raw(),
                    JobObjectBasicProcessIdList,
                    storage.as_mut_ptr().cast(),
                    (storage.len() * size_of::<usize>()) as u32,
                    std::ptr::null_mut(),
                )
            };
            let info = unsafe { &*storage.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_MORE_DATA && storage.len() < 65538 {
                    let required = (info.NumberOfAssignedProcesses as usize).saturating_add(2);
                    storage.resize(required.max(storage.len() * 2).min(65538), 0);
                    continue;
                }
                return Err(SandboxError::new(
                    ErrorStage::Terminate,
                    "QueryInformationJobObject(process list)",
                    "cannot enumerate job processes",
                )
                .with_win32_error(code));
            }
            let count = info.NumberOfProcessIdsInList as usize;
            let header_bytes = std::mem::offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
            if count > (storage.len() * size_of::<usize>() - header_bytes) / size_of::<usize>() {
                return Err(SandboxError::new(
                    ErrorStage::Terminate,
                    "Job process list",
                    "invalid process count",
                ));
            }
            let ids = unsafe { std::slice::from_raw_parts(info.ProcessIdList.as_ptr(), count) };
            let mut handles = Vec::new();
            for id in ids {
                let raw = unsafe {
                    OpenProcess(
                        PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                        0,
                        *id as u32,
                    )
                };
                if raw.is_null() {
                    let code = unsafe { GetLastError() };
                    if code == ERROR_INVALID_PARAMETER {
                        continue;
                    } // Instance already gone.
                    return Err(SandboxError::new(
                        ErrorStage::Terminate,
                        "OpenProcess(job member)",
                        "cannot retain job member",
                    )
                    .with_win32_error(code));
                }
                let process = unsafe { OwnedHandle::from_raw(raw, "OpenProcess(job member)")? };
                let mut belongs = 0;
                if unsafe { IsProcessInJob(process.raw(), self.handle.raw(), &mut belongs) } == 0 {
                    return Err(win32_error(ErrorStage::Terminate, "IsProcessInJob"));
                }
                if belongs != 0 {
                    handles.push(process);
                } // A reused PID is never acted on.
            }
            return Ok(handles);
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.handle.raw()
    }
}

/// A process that was running in a Job when the Job was listed.
#[derive(Debug)]
pub(crate) struct JobMember {
    identity: (u32, u64),
    handle: OwnedHandle,
}

impl JobMember {
    /// The process id and creation time, which together name one process
    /// instance even after its id is reused.
    pub(crate) fn identity(&self) -> (u32, u64) {
        self.identity
    }

    /// Waits up to `timeout` for the process to exit; true when it has.
    pub(crate) fn wait_exit(&self, timeout: std::time::Duration) -> bool {
        let millis = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(self.handle.raw(), millis)
                == 0
        }
    }
}
