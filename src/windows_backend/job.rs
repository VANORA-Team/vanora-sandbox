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

    pub fn raw(&self) -> HANDLE {
        self.handle.raw()
    }
}
