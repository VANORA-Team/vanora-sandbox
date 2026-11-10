//! Private, noninteractive window-station/desktop ownership for a broker session.
use super::{OwnedHandle, wide, win32_error};
use crate::error::{ErrorStage, SandboxError};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, EXPLICIT_ACCESS_W, GetSecurityInfo,
    NO_MULTIPLE_TRUSTEE, SE_WINDOW_OBJECT, SET_ACCESS, SetEntriesInAclW, SetSecurityInfo,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    GetSecurityDescriptorLength, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW, DESKTOP_CREATEWINDOW,
    DESKTOP_READOBJECTS, DESKTOP_WRITE_DAC, DESKTOP_WRITEOBJECTS, GetProcessWindowStation,
    GetThreadDesktop, GetUserObjectInformationW, HDESK, HWINSTA, OpenDesktopW, OpenWindowStationW,
    SetProcessWindowStation, SetThreadDesktop, UOI_FLAGS, UOI_NAME,
};

// The broker owns its process UI context. Station selection (desktop creation
// and recovery) and the creation of any process that takes the current
// station share this lock; a process given a `station\desktop` name does not
// need it. Embedding callers must not switch the process station
// independently. The original thread desktop is restored too; the input
// desktop is never selected or displayed.
static STATION_CONTEXT: Mutex<()> = Mutex::new(());
static CONTEXT_VALID: AtomicBool = AtomicBool::new(true);
const WINSTA_ALL_ACCESS: u32 = 0x000f_037f;
// Winuser.h: read attributes, enumerate, private clipboard, global atoms and
// WINSTA_EXITWINDOWS (0x40). user32 initialization fails with
// STATUS_DLL_INIT_FAILED without exit-windows access to the process's window
// station (verified with a restricted token on a private station). It only
// concerns this session's private, noninteractive station, and the sandbox
// token holds no shutdown privilege.
const WINSTA_PARTICIPANT: u32 = READ_CONTROL | 0x0167;
// Read/write objects, windows/menus, enumeration and hooks on this desktop only.
// No journaling, desktop switching, deletion or ACL/owner management.
const DESKTOP_PARTICIPANT: u32 = READ_CONTROL | 0x00cf;
const DESKTOP_MANAGER: u32 = READ_CONTROL
    | DESKTOP_WRITE_DAC
    | DESKTOP_READOBJECTS
    | DESKTOP_WRITEOBJECTS
    | DESKTOP_CREATEWINDOW;

pub(crate) fn lock_station_context() -> Result<MutexGuard<'static, ()>, SandboxError> {
    let guard = STATION_CONTEXT
        .lock()
        .map_err(|_| desktop_error("window station lock", 0))?;
    if !CONTEXT_VALID.load(Ordering::Acquire) {
        return Err(SandboxError::new(
            ErrorStage::Desktop,
            "window station context",
            "station restoration failed; restart the broker",
        ));
    }
    Ok(guard)
}

#[derive(Debug)]
struct OwnedStation(HWINSTA);
unsafe impl Send for OwnedStation {}
unsafe impl Sync for OwnedStation {}
impl Drop for OwnedStation {
    fn drop(&mut self) {
        unsafe {
            CloseWindowStation(self.0);
        }
    }
}
struct OwnedDesktop(HDESK);
impl OwnedDesktop {
    fn into_raw(self) -> HDESK {
        let raw = self.0;
        std::mem::forget(self);
        raw
    }
}
impl Drop for OwnedDesktop {
    fn drop(&mut self) {
        unsafe {
            CloseDesktop(self.0);
        }
    }
}
struct Descriptor(*mut std::ffi::c_void);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
struct StationSelection {
    original: HWINSTA,
    original_desktop: HDESK,
    selected: bool,
}
impl StationSelection {
    fn select(station: HWINSTA) -> Result<Self, SandboxError> {
        let original_desktop = unsafe {
            GetThreadDesktop(windows_sys::Win32::System::Threading::GetCurrentThreadId())
        };
        if original_desktop.is_null() {
            return Err(win32_error(ErrorStage::Desktop, "GetThreadDesktop"));
        }
        let original = unsafe { GetProcessWindowStation() };
        if original.is_null() {
            return Err(win32_error(ErrorStage::Desktop, "GetProcessWindowStation"));
        }
        if unsafe { SetProcessWindowStation(station) } == 0 {
            return Err(win32_error(ErrorStage::Desktop, "SetProcessWindowStation"));
        }
        Ok(Self {
            original,
            original_desktop,
            selected: true,
        })
    }
    fn restore(&mut self) -> Result<(), SandboxError> {
        if self.selected {
            if unsafe { SetProcessWindowStation(self.original) } == 0 {
                CONTEXT_VALID.store(false, Ordering::Release);
                return Err(win32_error(
                    ErrorStage::Desktop,
                    "SetProcessWindowStation(restore)",
                ));
            }
            if unsafe { SetThreadDesktop(self.original_desktop) } == 0 {
                CONTEXT_VALID.store(false, Ordering::Release);
                return Err(win32_error(
                    ErrorStage::Desktop,
                    "SetThreadDesktop(restore)",
                ));
            }
            self.selected = false;
        }
        Ok(())
    }
}
impl Drop for StationSelection {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

#[derive(Debug, Default)]
struct Originals {
    desktop: Option<Vec<u8>>,
    station: Option<Vec<u8>>,
}
#[derive(Debug)]
pub struct PrivateDesktop {
    handle: HDESK,
    station: OwnedStation,
    station_name: String,
    qualified_name: String,
    originals: Mutex<Originals>,
}
unsafe impl Send for PrivateDesktop {}
unsafe impl Sync for PrivateDesktop {}
impl PrivateDesktop {
    /// Elevated service path: own a uniquely named, noninteractive station.
    pub fn create(name: &str) -> Result<Self, SandboxError> {
        Self::create_private(name, true)
    }

    /// Explicit non-elevated compatibility path: Windows derives one station
    /// name per logon. CREATE_ONLY refuses existing objects. The service does
    /// not fall back to this mode; callers must serialize this logon scope.
    pub fn create_for_current_logon(name: &str) -> Result<Self, SandboxError> {
        Self::create_private(name, false)
    }

    fn create_private(name: &str, named: bool) -> Result<Self, SandboxError> {
        validate_desktop_name(name)?;
        let _context = crate::phase_timing::measure("desktop.lock_wait", lock_station_context)?;
        let station_name = format!("AgentSandbox-Ws-{}", uuid::Uuid::new_v4());
        // Explicit protected owner/System DACL, not the shared station's ACL.
        let mut token = std::ptr::null_mut();
        if unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                TOKEN_QUERY,
                &mut token,
            )
        } == 0
        {
            return Err(win32_error(
                ErrorStage::Desktop,
                "OpenProcessToken(desktop owner)",
            ));
        }
        let token = unsafe { OwnedHandle::from_raw(token, "OpenProcessToken(desktop owner)")? };
        let owner = super::control::token_user_sid(token.raw())?;
        let mut descriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(&format!("O:{owner}D:P(A;;GA;;;SY)(A;;GA;;;{owner})")).as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(win32_error(
                ErrorStage::Desktop,
                "desktop security descriptor",
            ));
        }
        let descriptor = Descriptor(descriptor);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let wide_station = wide(&station_name);
        let created = std::time::Instant::now();
        let raw = unsafe {
            CreateWindowStationW(
                if named {
                    wide_station.as_ptr()
                } else {
                    std::ptr::null()
                },
                1, // CWF_CREATE_ONLY: never adopt another station's descriptor.
                WINSTA_ALL_ACCESS,
                &attributes,
            )
        };
        if raw.is_null() {
            return Err(win32_error(ErrorStage::Desktop, "CreateWindowStationW"));
        }
        let station = OwnedStation(raw);
        crate::phase_timing::record("desktop.create_station", created.elapsed());
        let created = std::time::Instant::now();
        let station_name = object_name(station.0)?;
        if object_flags(station.0)? & 1 != 0 {
            return Err(desktop_error("window station must be noninteractive", 5));
        }
        let mut selection = StationSelection::select(station.0)?;
        let raw = unsafe {
            CreateDesktopW(
                wide(name).as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DESKTOP_MANAGER,
                &attributes,
            )
        };
        let desktop = if raw.is_null() {
            Err(win32_error(ErrorStage::Desktop, "CreateDesktopW"))
        } else {
            Ok(OwnedDesktop(raw))
        };
        selection.restore()?;
        let desktop = desktop?;
        crate::phase_timing::record("desktop.create_desktop", created.elapsed());
        Ok(Self {
            handle: desktop.into_raw(),
            station,
            station_name: station_name.clone(),
            qualified_name: format!(r"{station_name}\{name}"),
            originals: Mutex::new(Originals::default()),
        })
    }
    pub fn qualified_name(&self) -> &str {
        &self.qualified_name
    }
    pub fn window_station_name(&self) -> &str {
        &self.station_name
    }
    pub fn raw(&self) -> HDESK {
        self.handle
    }
    pub fn current_descriptor(&self) -> Result<Vec<u8>, SandboxError> {
        capture_descriptor(self.handle)
    }
    /// Grants participant access on the station and desktop to `normal_sid`
    /// and `session_sid`. A write-restricted token needs a grant in both its
    /// normal and its restricting SIDs for write-type rights, so the broker
    /// passes the logon SID (normal only) and the session SID (restricting
    /// only): another session of the same account then gets no write-type
    /// right here, such as hooks or windows on this desktop.
    pub fn grant_participants(
        &self,
        normal_sid: &str,
        session_sid: &str,
    ) -> Result<(), SandboxError> {
        self.grant_sids(&[normal_sid, session_sid])
    }
    pub fn grant_app_container(&self, sid: &str) -> Result<(), SandboxError> {
        self.grant_sids(&[sid])
    }
    fn grant_sids(&self, values: &[&str]) -> Result<(), SandboxError> {
        let sids = values
            .iter()
            .map(|sid| super::token::parse_broker_sid(sid))
            .collect::<Result<Vec<_>, _>>()?;
        let mut saved = self
            .originals
            .lock()
            .map_err(|_| desktop_error("desktop originals lock", 0))?;
        if saved.station.is_none() {
            saved.station = Some(capture_descriptor(self.station.0)?);
        }
        if saved.desktop.is_none() {
            saved.desktop = Some(capture_descriptor(self.handle)?);
        }
        // All mutated objects are per-session; no shared host station ACL changes.
        apply_participants(self.station.0, &sids, WINSTA_PARTICIPANT)?;
        apply_participants(self.handle, &sids, DESKTOP_PARTICIPANT)
    }
    pub fn restore_participants(&self) -> Result<(), SandboxError> {
        let mut saved = self
            .originals
            .lock()
            .map_err(|_| desktop_error("desktop originals lock", 0))?;
        let mut error = None;
        if let Some(descriptor) = &saved.desktop {
            match unsafe { Self::restore_descriptor(self.handle, descriptor) } {
                Ok(()) => saved.desktop = None,
                Err(e) => {
                    error = Some(e);
                }
            }
        }
        if let Some(descriptor) = &saved.station {
            match unsafe { Self::restore_descriptor(self.station.0, descriptor) } {
                Ok(()) => saved.station = None,
                Err(e) => {
                    error.get_or_insert(e);
                }
            }
        }
        error.map_or(Ok(()), Err)
    }
    pub fn participant_descriptor(&self) -> Result<Option<Vec<u8>>, SandboxError> {
        Ok(self
            .originals
            .lock()
            .map_err(|_| desktop_error("desktop originals lock", 0))?
            .desktop
            .clone())
    }
    pub fn window_station_descriptor(&self) -> Result<Option<Vec<u8>>, SandboxError> {
        Ok(self
            .originals
            .lock()
            .map_err(|_| desktop_error("desktop originals lock", 0))?
            .station
            .clone())
    }
    /// # Safety
    /// The handle must be a live window-object handle with WRITE_DAC; descriptor
    /// must be a valid captured self-relative security descriptor.
    pub(crate) unsafe fn restore_descriptor(
        handle: HANDLE,
        descriptor: &[u8],
    ) -> Result<(), SandboxError> {
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_WINDOW_OBJECT,
                descriptor_security_info(descriptor)?,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl_from_descriptor(descriptor)?,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(desktop_error("SetSecurityInfo(restore)", status));
        }
        Ok(())
    }
    pub fn open_for_recovery(name: &str) -> Result<Option<HDESK>, SandboxError> {
        let (station_name, leaf) = name
            .split_once('\\')
            .ok_or_else(|| desktop_error("desktop recovery name", 123))?;
        validate_desktop_name(station_name)?;
        validate_desktop_name(leaf)?;
        let _context = lock_station_context()?;
        let Some(station) = open_station(station_name)? else {
            return Ok(None);
        };
        let mut selection = StationSelection::select(station.0)?;
        let raw = unsafe { OpenDesktopW(wide(leaf).as_ptr(), 0, 0, DESKTOP_MANAGER) };
        let opened = if raw.is_null() {
            let code = unsafe { GetLastError() };
            if code == 2 || code == 6 {
                Ok(None)
            } else {
                Err(desktop_error("OpenDesktopW(recovery)", code))
            }
        } else {
            Ok(Some(OwnedDesktop(raw)))
        };
        selection.restore()?;
        Ok(opened?.map(OwnedDesktop::into_raw))
    }
    pub(crate) fn restore_window_station(
        name: &str,
        descriptor: &[u8],
    ) -> Result<(), SandboxError> {
        validate_desktop_name(name)?;
        if !name
            .strip_prefix("AgentSandbox-Ws-")
            .is_some_and(|value| uuid::Uuid::parse_str(value).is_ok())
        {
            return Err(desktop_error("unowned recovery station", 123));
        }
        let Some(station) = open_station(name)? else {
            return Ok(());
        };
        unsafe { Self::restore_descriptor(station.0, descriptor) }
    }
}
impl Drop for PrivateDesktop {
    fn drop(&mut self) {
        let _ = self.restore_participants();
        unsafe {
            CloseDesktop(self.handle);
        }
    }
}
fn open_station(name: &str) -> Result<Option<OwnedStation>, SandboxError> {
    let raw = unsafe {
        OpenWindowStationW(
            wide(name).as_ptr(),
            0,
            WINSTA_PARTICIPANT | DESKTOP_WRITE_DAC,
        )
    };
    if raw.is_null() {
        let code = unsafe { GetLastError() };
        if code == 2 || code == 6 {
            return Ok(None);
        }
        return Err(desktop_error("OpenWindowStationW(recovery)", code));
    }
    Ok(Some(OwnedStation(raw)))
}
fn object_name(handle: HANDLE) -> Result<String, SandboxError> {
    let mut needed = 0;
    unsafe {
        GetUserObjectInformationW(handle, UOI_NAME, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed < 2 {
        return Err(win32_error(
            ErrorStage::Desktop,
            "GetUserObjectInformationW(name size)",
        ));
    }
    let mut value = vec![0u16; (needed as usize).div_ceil(2)];
    if unsafe {
        GetUserObjectInformationW(
            handle,
            UOI_NAME,
            value.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::Desktop,
            "GetUserObjectInformationW(name)",
        ));
    }
    let length = value
        .iter()
        .position(|c| *c == 0)
        .ok_or_else(|| desktop_error("unterminated object name", 123))?;
    String::from_utf16(&value[..length]).map_err(|_| desktop_error("invalid object name", 123))
}

fn object_flags(handle: HANDLE) -> Result<u32, SandboxError> {
    let mut flags = [0u32; 3];
    let mut needed = 0;
    if unsafe {
        GetUserObjectInformationW(
            handle,
            UOI_FLAGS,
            flags.as_mut_ptr().cast(),
            12,
            &mut needed,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::Desktop,
            "GetUserObjectInformationW(flags)",
        ));
    }
    Ok(flags[2])
}
fn apply_participants(
    handle: HANDLE,
    sids: &[super::OwnedSid],
    permissions: u32,
) -> Result<(), SandboxError> {
    let current = capture_descriptor(handle)?;
    let entries = sids
        .iter()
        .map(|sid| EXPLICIT_ACCESS_W {
            grfAccessPermissions: permissions,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: sid.as_ptr().cast(),
            },
        })
        .collect::<Vec<_>>();
    let mut updated = std::ptr::null_mut();
    let status = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            dacl_from_descriptor(&current)?,
            &mut updated,
        )
    };
    if status != 0 {
        return Err(desktop_error("SetEntriesInAclW", status));
    }
    let status = unsafe {
        SetSecurityInfo(
            handle,
            SE_WINDOW_OBJECT,
            descriptor_security_info(&current)?,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            updated,
            std::ptr::null_mut(),
        )
    };
    unsafe {
        LocalFree(updated.cast());
    }
    if status != 0 {
        return Err(desktop_error("SetSecurityInfo", status));
    }
    Ok(())
}
fn capture_descriptor(handle: HANDLE) -> Result<Vec<u8>, SandboxError> {
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(desktop_error("GetSecurityInfo", status));
    }
    if descriptor.is_null() {
        return Err(desktop_error("GetSecurityInfo(null)", 87));
    }
    let length = unsafe { GetSecurityDescriptorLength(descriptor) } as usize;
    let bytes = unsafe { std::slice::from_raw_parts(descriptor.cast::<u8>(), length) }.to_vec();
    unsafe {
        LocalFree(descriptor);
    }
    Ok(bytes)
}
fn descriptor_security_info(descriptor: &[u8]) -> Result<u32, SandboxError> {
    let mut control = 0u16;
    let mut revision = 0;
    if unsafe {
        GetSecurityDescriptorControl(descriptor.as_ptr() as *mut _, &mut control, &mut revision)
    } == 0
    {
        return Err(win32_error(
            ErrorStage::Desktop,
            "GetSecurityDescriptorControl",
        ));
    }
    Ok(DACL_SECURITY_INFORMATION
        | if control & 0x1000 != 0 {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        })
}

fn dacl_from_descriptor(descriptor: &[u8]) -> Result<*mut ACL, SandboxError> {
    let mut present = 0;
    let mut dacl = std::ptr::null_mut();
    let mut defaulted = 0;
    if unsafe {
        GetSecurityDescriptorDacl(
            descriptor.as_ptr() as *mut _,
            &mut present,
            &mut dacl,
            &mut defaulted,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::Desktop,
            "GetSecurityDescriptorDacl",
        ));
    }
    Ok(if present == 0 {
        std::ptr::null_mut()
    } else {
        dacl
    })
}
fn desktop_error(api: &'static str, code: u32) -> SandboxError {
    SandboxError::new(
        ErrorStage::Desktop,
        api,
        "window-object security operation failed",
    )
    .with_win32_error(code)
}
fn validate_desktop_name(name: &str) -> Result<(), SandboxError> {
    if name.is_empty()
        || name.len() > 128
        || name.chars().any(char::is_control)
        || name.contains(['\\', '/'])
        || name == "."
        || name == ".."
    {
        return Err(desktop_error("window-object name", 123));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_desktop_name_without_touching_user32() {
        assert!(validate_desktop_name("Sandbox-123").is_ok());
        assert!(validate_desktop_name(r"winsta0\Desktop").is_err());
        assert!(validate_desktop_name("").is_err());
    }
}
