//! Verify the network capabilities of a live MXC ProcessContainer without
//! connecting to an external service or enabling MXC's learning mode.

use std::{
    io,
    mem::offset_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
    slice,
};
use windows_sys::Win32::{
    Security::{
        GetTokenInformation, IsWellKnownSid, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY,
        TokenCapabilities, TokenIsAppContainer, WinCapabilityInternetClientServerSid,
        WinCapabilityInternetClientSid, WinCapabilityPrivateNetworkClientServerSid,
    },
    System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
};

use super::unavailable;
use crate::contract::{HostError, NetworkMode};

fn token(pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: Both calls return new handles on success. Only the host can
    // query these handles and neither is inherited by the workload.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = OwnedHandle::from_raw_handle(process);
        let mut token = null_mut();
        if OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

/// MXC selects internetClient only for public egress. Both supported modes
/// must exclude the two client/server capabilities. An ordinary Windows
/// token can have an empty capability list and still have full network access.
pub(super) fn verify(pid: u32, mode: NetworkMode) -> Result<(), HostError> {
    let token = token(pid).map_err(unavailable)?;
    let handle = token.as_raw_handle();
    let mut container = 0u32;
    let mut bytes = 0;
    // SAFETY: The token stays open for the query. TokenIsAppContainer
    // returns a DWORD and TokenCapabilities returns a variable-size TOKEN_GROUPS.
    unsafe {
        if GetTokenInformation(
            handle,
            TokenIsAppContainer,
            (&raw mut container).cast(),
            size_of_val(&container) as u32,
            &mut bytes,
        ) == 0
        {
            return Err(unavailable(io::Error::last_os_error()));
        }
        if container == 0 {
            return Err(unavailable("MXC probe has no AppContainer token"));
        }
        GetTokenInformation(handle, TokenCapabilities, null_mut(), 0, &mut bytes);
    }
    let header = offset_of!(TOKEN_GROUPS, Groups);
    if (bytes as usize) < header {
        return Err(unavailable(io::Error::last_os_error()));
    }
    let mut buffer = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    let groups = buffer.as_mut_ptr().cast::<TOKEN_GROUPS>();
    // SAFETY: The buffer is pointer-aligned, holds at least the requested
    // bytes and owns the returned SID data for the lifetime of the slice.
    let capabilities = unsafe {
        if GetTokenInformation(handle, TokenCapabilities, groups.cast(), bytes, &mut bytes) == 0 {
            return Err(unavailable(io::Error::last_os_error()));
        }
        let count = (*groups).GroupCount as usize;
        if count > (bytes as usize).saturating_sub(header) / size_of::<SID_AND_ATTRIBUTES>() {
            return Err(unavailable("MXC token capability list is truncated"));
        }
        slice::from_raw_parts(
            (&raw const (*groups).Groups).cast::<SID_AND_ATTRIBUTES>(),
            count,
        )
    };
    // SE_GROUP_ENABLED in winnt.h distinguishes effective and deny-only SIDs.
    const SE_GROUP_ENABLED: u32 = 0x4;
    let enabled = |kind| {
        capabilities.iter().any(|entry| {
            // SAFETY: GetTokenInformation supplied this SID in the live buffer.
            entry.Attributes & SE_GROUP_ENABLED != 0
                && unsafe { IsWellKnownSid(entry.Sid, kind) != 0 }
        })
    };
    if enabled(WinCapabilityInternetClientSid) != (mode == NetworkMode::Unrestricted)
        || enabled(WinCapabilityInternetClientServerSid)
        || enabled(WinCapabilityPrivateNetworkClientServerSid)
    {
        return Err(unavailable(format!(
            "MXC token does not enforce {mode:?} networking"
        )));
    }
    Ok(())
}
