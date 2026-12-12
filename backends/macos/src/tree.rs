//! Keep the process group leader unreaped until the group has been stopped.
//! A detached child retains the same Seatbelt policy, even after reparenting.

use crate::policy::Private;
use std::{io, process::Child};

pub fn exited(child: &Child) -> io::Result<bool> {
    // SAFETY: waitid fills this zero-initialized record for our own child.
    // WNOWAIT keeps its process id reserved until the final group signal.
    unsafe {
        let mut info = std::mem::zeroed::<libc::siginfo_t>();
        if libc::waitid(
            libc::P_PID,
            child.id(),
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(info.si_pid() != 0)
    }
}

pub fn stop(child: &mut Child) -> io::Result<std::process::ExitStatus> {
    // SAFETY: setsid created this private process group. The leader is still
    // reserved since no other thread calls wait on this Child.
    let result = unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    }
    child.wait()
}

#[cfg(target_os = "macos")]
pub use native::Marker;

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::{
        ffi::CString,
        os::unix::ffi::OsStrExt,
        time::{Duration, Instant},
    };

    // Resolve this private Seatbelt API at runtime. A system without the
    // inspection primitive must decline execution before admitting a command.
    type Check =
        unsafe extern "C" fn(libc::pid_t, *const libc::c_char, libc::c_int, ...) -> libc::c_int;
    const SANDBOX_FILTER_PATH: libc::c_int = 1;
    const PROC_UID_ONLY: u32 = 4;
    type Started = (u64, u64);

    pub struct Marker {
        control: CString,
        blocked: CString,
        check: Check,
        start: Started,
        uid: libc::uid_t,
    }

    fn identity(pid: libc::pid_t, uid: libc::uid_t) -> Option<Started> {
        // SAFETY: proc_pidinfo writes at most the provided structure size.
        unsafe {
            let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
            let len = std::mem::size_of_val(&info) as libc::c_int;
            if libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                len,
            ) != len
            {
                return None;
            }
            let info = info.assume_init();
            (info.pbi_pid == pid as u32 && info.pbi_uid == uid && info.pbi_status != 5)
                .then_some((info.pbi_start_tvsec, info.pbi_start_tvusec))
        }
    }

    impl Marker {
        pub fn for_child(private: &Private, child: &Child) -> io::Result<Self> {
            // SAFETY: dlsym looks up the fixed C signature of sandbox_check
            // in the system libraries loaded for this process.
            let check = unsafe {
                let address = libc::dlsym(libc::RTLD_DEFAULT, c"sandbox_check".as_ptr());
                if address.is_null() {
                    return Err(io::Error::other("Seatbelt inspection API is unavailable"));
                }
                std::mem::transmute::<*mut libc::c_void, Check>(address)
            };
            // SAFETY: geteuid has no preconditions.
            let uid = unsafe { libc::geteuid() };
            let pid = child.id() as libc::pid_t;
            let start = identity(pid, uid)
                .ok_or_else(|| io::Error::other("cannot identify Seatbelt child"))?;
            let marker = Self {
                check,
                start,
                uid,
                control: CString::new(private.control.as_os_str().as_bytes())?,
                blocked: CString::new(private.blocked.as_os_str().as_bytes())?,
            };
            if !marker.matches(pid) || !marker.pids()?.contains(&pid) {
                return Err(io::Error::other(
                    "Seatbelt identity check failed before execution",
                ));
            }
            Ok(marker)
        }

        fn matches(&self, pid: libc::pid_t) -> bool {
            // SAFETY: each filter receives one NUL-terminated path. Require
            // both an allow and a deny. A query error never identifies a PID.
            unsafe {
                (self.check)(
                    pid,
                    c"file-read-data".as_ptr(),
                    SANDBOX_FILTER_PATH,
                    self.blocked.as_ptr(),
                ) == 1
                    && (self.check)(
                        pid,
                        c"file-read-data".as_ptr(),
                        SANDBOX_FILTER_PATH,
                        self.control.as_ptr(),
                    ) == 0
            }
        }

        fn pids(&self) -> io::Result<Vec<libc::pid_t>> {
            let mut pids = vec![0; 1024];
            loop {
                let bytes = std::mem::size_of_val(pids.as_slice()) as libc::c_int;
                // SAFETY: proc_listpids accepts a buffer sized in bytes and
                // returns the number of bytes actually written.
                let len = unsafe {
                    libc::proc_listpids(PROC_UID_ONLY, self.uid, pids.as_mut_ptr().cast(), bytes)
                };
                if len <= 0 {
                    return Err(io::Error::other("cannot enumerate Seatbelt descendants"));
                }
                if len < bytes {
                    pids.truncate(len as usize / std::mem::size_of::<libc::pid_t>());
                    return Ok(pids);
                }
                pids.resize(pids.len() * 2, 0);
            }
        }

        pub fn sweep(&self) -> io::Result<()> {
            let deadline = Instant::now() + Duration::from_secs(4);
            loop {
                let mut found = false;
                for pid in self.pids()? {
                    if pid <= 1 || pid == std::process::id() as libc::pid_t {
                        continue;
                    }
                    let Some(start) = identity(pid, self.uid) else {
                        continue;
                    };
                    if start < self.start
                        || !self.matches(pid)
                        || identity(pid, self.uid) != Some(start)
                    {
                        continue;
                    }
                    // SAFETY: this PID matched both private rules, the
                    // effective uid, and the same start time on both reads.
                    if unsafe { libc::kill(pid, libc::SIGKILL) } < 0 {
                        let error = io::Error::last_os_error();
                        if error.raw_os_error() != Some(libc::ESRCH) {
                            return Err(error);
                        }
                    }
                    found = true;
                }
                if !found {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::other(
                        "could not stop detached Seatbelt descendants",
                    ));
                }
                std::thread::yield_now();
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub struct Marker;
#[cfg(not(target_os = "macos"))]
impl Marker {
    pub fn for_child(_: &Private, _: &Child) -> io::Result<Self> {
        Err(io::Error::other("Seatbelt requires macOS"))
    }
    pub fn sweep(&self) -> io::Result<()> {
        Err(io::Error::other("Seatbelt requires macOS"))
    }
}
