//! AppContainer outbound loopback exemption, limited by persistent WFP filters.
//! The journal records ownership before the global setting is changed.
use crate::error::{ErrorStage, SandboxError};
use std::collections::BTreeMap;
use std::sync::Mutex;
use windows_sys::Win32::NetworkManagement::WindowsFirewall::{
    NetworkIsolationGetAppContainerConfig, NetworkIsolationSetAppContainerConfig,
};
use windows_sys::Win32::Security::SID_AND_ATTRIBUTES;
use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapFree};
static CONFIG_LOCK: Mutex<()> = Mutex::new(());
struct Config {
    count: u32,
    values: *mut SID_AND_ATTRIBUTES,
}
impl Config {
    fn read() -> Result<Self, SandboxError> {
        let mut count = 0;
        let mut values = std::ptr::null_mut();
        let code = unsafe { NetworkIsolationGetAppContainerConfig(&mut count, &mut values) };
        if code != 0 {
            return Err(error("NetworkIsolationGetAppContainerConfig", code));
        }
        Ok(Self { count, values })
    }
    fn snapshot(&self) -> Result<BTreeMap<String, u32>, SandboxError> {
        let mut result = BTreeMap::new();
        if self.count == 0 {
            return Ok(result);
        }
        if self.values.is_null() {
            return Err(error("NetworkIsolationGetAppContainerConfig(null)", 87));
        }
        for entry in unsafe { std::slice::from_raw_parts(self.values, self.count as usize) } {
            result.insert(super::control::sid_to_string(entry.Sid)?, entry.Attributes);
        }
        Ok(result)
    }
}
impl Drop for Config {
    fn drop(&mut self) {
        if !self.values.is_null() {
            unsafe {
                let heap = GetProcessHeap();
                for i in 0..self.count {
                    HeapFree(heap, 0, (*self.values.add(i as usize)).Sid);
                }
                HeapFree(heap, 0, self.values.cast());
            }
        }
    }
}
pub(crate) fn contains(sid: &str) -> Result<bool, SandboxError> {
    let _guard = CONFIG_LOCK
        .lock()
        .map_err(|_| error("loopback config lock", 0))?;
    Ok(Config::read()?.snapshot()?.contains_key(sid))
}
pub(crate) fn set_owned(sid: &str, enabled: bool) -> Result<(), SandboxError> {
    if !sid.starts_with("S-1-15-2-") {
        return Err(error("loopback package SID", 87));
    }
    let _guard = CONFIG_LOCK
        .lock()
        .map_err(|_| error("loopback config lock", 0))?;
    let mut values = Config::read()?.snapshot()?;
    if enabled {
        if values.contains_key(sid) {
            return Ok(());
        }
        values.insert(sid.into(), 0);
    } else if values.remove(sid).is_none() {
        return Ok(());
    }
    let owned = values
        .keys()
        .map(|sid| super::token::parse_broker_sid(sid))
        .collect::<Result<Vec<_>, _>>()?;
    let entries = owned
        .iter()
        .zip(values.values())
        .map(|(sid, attributes)| SID_AND_ATTRIBUTES {
            Sid: sid.as_ptr(),
            Attributes: *attributes,
        })
        .collect::<Vec<_>>();
    let code =
        unsafe { NetworkIsolationSetAppContainerConfig(entries.len() as u32, entries.as_ptr()) };
    if code != 0 {
        return Err(error("NetworkIsolationSetAppContainerConfig", code));
    }
    let after = Config::read()?.snapshot()?;
    if after != values {
        return Err(error("loopback exemption verification", 13));
    }
    Ok(())
}
fn error(api: &str, code: u32) -> SandboxError {
    SandboxError::new(
        ErrorStage::Firewall,
        api,
        "loopback exemption operation failed",
    )
    .with_win32_error(code)
}

#[cfg(test)]
mod tests {
    use super::*;
}
