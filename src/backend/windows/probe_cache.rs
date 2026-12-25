//! Per-user results of successful disposable MXC workloads.

use std::{
    ffi::OsStr,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null,
};

use windows_sys::Win32::{
    Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0},
    System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
};
use winreg::{
    RegKey,
    enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE},
};

use super::{HostError, launcher::wide};

// Local Settings stays on this machine, outside any filesystem grant.
const CACHE: &str = r"Software\Classes\Local Settings\Software\Vanora\AgentSandbox\MXC";
const WINDOWS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

fn stamp() -> io::Result<String> {
    let os = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(WINDOWS)?;
    let build: String = os.get_value("CurrentBuildNumber")?;
    let revision: u32 = os.get_value("UBR")?;
    let branch: String = os.get_value("BuildLabEx")?;
    // Bump the probe revision when the canaries or enforcement requirements change.
    Ok(format!(
        "{build}.{revision}/{branch}/{}/agent-sandbox-{}/probe-2/{}",
        std::env::consts::ARCH,
        env!("CARGO_PKG_VERSION"),
        super::MXC_BOUNDARY,
    ))
}

/// Only the disposable workload is reusable. Each host must still validate
/// the actual workspace, grants and SDK request before relying on its result.
pub(super) fn verify(
    name: &str,
    run: impl FnOnce() -> Result<(), HostError>,
) -> Result<(), HostError> {
    let Ok(version) = stamp() else {
        return run();
    };
    let Ok((key, _)) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey_with_flags(CACHE, KEY_QUERY_VALUE | KEY_SET_VALUE)
    else {
        return run();
    };
    let current = || key.get_value::<String, _>(name).is_ok_and(|v| v == version);
    if current() {
        return Ok(());
    }
    // Another process may finish this probe while we wait. If locking fails
    // or times out, running the check independently is always safe.
    let _guard = NamedLock::acquire(name);
    if !current() {
        run()?;
        let _ = key.set_value(name, &version);
    }
    Ok(())
}

/// Excludes the other hosts of this user. Drop it on the thread that took it.
pub(super) struct NamedLock(OwnedHandle);

impl NamedLock {
    pub(super) fn acquire(name: &str) -> Option<Self> {
        let name = wide(OsStr::new(&format!(
            r"Local\Vanora.AgentSandbox.MXC.{name}"
        )));
        // SAFETY: The name is terminated and the handle is owned until drop.
        // An abandoned mutex also grants ownership to the waiting thread.
        unsafe {
            let handle = CreateMutexW(null(), 0, name.as_ptr());
            if handle.is_null() {
                return None;
            }
            let owned = OwnedHandle::from_raw_handle(handle);
            match WaitForSingleObject(handle, 15_000) {
                WAIT_OBJECT_0 | WAIT_ABANDONED => Some(Self(owned)),
                _ => None,
            }
        }
    }
}

impl Drop for NamedLock {
    fn drop(&mut self) {
        // SAFETY: Its users release the mutex on the thread that acquired it.
        unsafe { ReleaseMutex(self.0.as_raw_handle()) };
    }
}
