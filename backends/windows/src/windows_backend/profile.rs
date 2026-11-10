//! A small protected process owns the LoadUserProfile/UnloadUserProfile pair.
//! It survives broker termination, holds no workload Job handle, and never
//! executes commands or accepts caller-provided policy/credentials.
use super::process::{ProcThreadAttributeList, process_creation_time, quote_windows_arg};
use super::{AccountToken, OwnedHandle, wide, win32_error};
use crate::error::{ErrorStage, SandboxError};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
#[cfg(test)]
use std::io::Read;
use std::io::Write;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use uuid::Uuid;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::Shell::{LoadUserProfileW, PROFILEINFOW, UnloadUserProfile};

const VERSION: u32 = 1;
const GUARD_WAIT_MS: u32 = 30_000;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Phase {
    Launching,
    Authorized,
    Loaded,
    Unloading,
    Unloaded,
    Failed,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseRecord {
    schema_version: u32,
    lease_id: Uuid,
    account_sid: String,
    owner_pid: u32,
    owner_creation_time_100ns: u64,
    guardian_pid: Option<u32>,
    guardian_creation_time_100ns: Option<u64>,
    phase: Phase,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_api: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_win32: Option<u32>,
}
fn error(message: &str) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "ProfileLease", message)
}
fn io_error(api: &str, e: std::io::Error) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, api, "profile lease persistence failed")
        .with_win32_error(e.raw_os_error().unwrap_or(0) as u32)
}
impl LeaseRecord {
    #[cfg(test)]
    fn read(path: &Path) -> Result<Self, SandboxError> {
        let mut bytes = Vec::new();
        fs::File::open(path)
            .and_then(|file| file.take(8193).read_to_end(&mut bytes))
            .map_err(|e| io_error("read profile lease", e))?;
        if bytes.len() > 8192 {
            return Err(error("profile lease is too large"));
        }
        Self::parse(&bytes)
    }

    #[cfg(not(test))]
    fn read_trusted(path: &Path) -> Result<Self, SandboxError> {
        let bytes = super::read_trusted_file(path, 8192)?;
        Self::parse(&bytes)
    }

    fn parse(bytes: &[u8]) -> Result<Self, SandboxError> {
        let record: Self =
            serde_json::from_slice(bytes).map_err(|_| error("invalid profile lease"))?;
        if record.schema_version != VERSION
            || record.lease_id.is_nil()
            || record.owner_pid == 0
            || record.owner_creation_time_100ns == 0
            || record.guardian_pid.is_some() != record.guardian_creation_time_100ns.is_some()
            || record.guardian_pid == Some(0)
            || record.guardian_creation_time_100ns == Some(0)
            || (record.phase != Phase::Launching && record.guardian_pid.is_none())
        {
            return Err(error("invalid profile lease process binding"));
        }
        crate::firewall::validate_sid(&record.account_sid)?;
        Ok(record)
    }
    fn write(&self, path: &Path) -> Result<(), SandboxError> {
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let parent = path
            .parent()
            .ok_or_else(|| error("profile lease has no parent"))?;
        let temporary = parent.join(format!(".profile-{}.tmp", Uuid::new_v4()));
        let bytes =
            serde_json::to_vec_pretty(self).map_err(|_| error("cannot encode profile lease"))?;
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .map_err(|e| io_error("create profile lease temp", e))?;
            file.write_all(&bytes)
                .and_then(|_| file.sync_all())
                .map_err(|e| io_error("flush profile lease", e))?;
            drop(file);
            if unsafe {
                MoveFileExW(
                    wide(&temporary.to_string_lossy()).as_ptr(),
                    wide(&path.to_string_lossy()).as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            } == 0
            {
                return Err(win32_error(ErrorStage::Setup, "MoveFileExW(profile lease)"));
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

fn read_authority(path: &Path) -> Result<LeaseRecord, SandboxError> {
    #[cfg(test)]
    {
        LeaseRecord::read(path)
    }
    #[cfg(not(test))]
    {
        LeaseRecord::read_trusted(path)
    }
}
fn current_token(access: u32) -> Result<OwnedHandle, SandboxError> {
    let mut raw = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut raw) } == 0 {
        return Err(win32_error(
            ErrorStage::Setup,
            "OpenProcessToken(profile guardian)",
        ));
    }
    unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(profile guardian)") }
}
fn privileged_actor() -> Result<(), SandboxError> {
    let token = current_token(TOKEN_QUERY)?;
    let mut elevated = 0u32;
    let mut returned = 0;
    if unsafe {
        GetTokenInformation(
            token.raw(),
            TokenElevation,
            (&mut elevated as *mut u32).cast(),
            4,
            &mut returned,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::Setup,
            "GetTokenInformation(profile actor)",
        ));
    }
    if elevated == 0 || unsafe { IsTokenRestricted(token.raw()) } != 0 {
        return Err(error(
            "profile guardian requires an elevated broker identity",
        ));
    }
    let mut lowbox = 0u32;
    if unsafe {
        GetTokenInformation(
            token.raw(),
            TokenIsAppContainer,
            (&mut lowbox as *mut u32).cast(),
            4,
            &mut returned,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::Setup,
            "GetTokenInformation(profile actor lowbox)",
        ));
    }
    if lowbox != 0 {
        return Err(error(
            "AppContainer workloads cannot enter the guardian role",
        ));
    }
    Ok(())
}
fn enable_profile_privileges() -> Result<(), SandboxError> {
    let token = current_token(TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES)?;
    for name in ["SeBackupPrivilege", "SeRestorePrivilege"] {
        let mut id = LUID::default();
        if unsafe { LookupPrivilegeValueW(null(), wide(name).as_ptr(), &mut id) } == 0 {
            return Err(win32_error(
                ErrorStage::Setup,
                "LookupPrivilegeValueW(profile)",
            ));
        }
        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: id,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        if unsafe { AdjustTokenPrivileges(token.raw(), 0, &privileges, 0, null_mut(), null_mut()) }
            == 0
        {
            return Err(win32_error(
                ErrorStage::Setup,
                "AdjustTokenPrivileges(profile)",
            ));
        }
        let code = unsafe { GetLastError() };
        if code != 0 {
            return Err(error("profile guardian lacks required privileges").with_win32_error(code));
        }
    }
    Ok(())
}
fn duplicate(source: HANDLE, access: u32) -> Result<OwnedHandle, SandboxError> {
    let mut raw = null_mut();
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            source,
            GetCurrentProcess(),
            &mut raw,
            access,
            1,
            0,
        )
    } == 0
    {
        return Err(win32_error(
            ErrorStage::Setup,
            "DuplicateHandle(profile guardian)",
        ));
    }
    unsafe { OwnedHandle::from_raw(raw, "DuplicateHandle(profile guardian)") }
}
fn event() -> Result<OwnedHandle, SandboxError> {
    unsafe {
        OwnedHandle::from_raw(
            CreateEventW(null(), 1, 0, null()),
            "CreateEventW(profile guardian)",
        )
    }
}
fn signaled(handle: HANDLE) -> Result<bool, SandboxError> {
    match unsafe { WaitForSingleObject(handle, 0) } {
        0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(win32_error(
            ErrorStage::Setup,
            "WaitForSingleObject(profile guardian)",
        )),
    }
}
fn recorded_process(pid: u32, created: u64) -> Result<Option<OwnedHandle>, SandboxError> {
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        let code = unsafe { GetLastError() };
        if code == ERROR_INVALID_PARAMETER {
            return Ok(None);
        }
        return Err(error("cannot query profile lease process").with_win32_error(code));
    }
    let process = unsafe { OwnedHandle::from_raw(raw, "OpenProcess(profile lease)")? };
    if process_creation_time(process.raw())? != created || signaled(process.raw())? {
        return Ok(None);
    }
    Ok(Some(process))
}
fn account_name(token: HANDLE) -> Result<String, SandboxError> {
    let bytes = super::control::token_information(token, TokenUser)?;
    let sid = unsafe { (*bytes.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut name_size = 0;
    let mut domain_size = 0;
    let mut kind = SID_NAME_USE::default();
    unsafe {
        LookupAccountSidW(
            null(),
            sid,
            null_mut(),
            &mut name_size,
            null_mut(),
            &mut domain_size,
            &mut kind,
        );
    }
    if name_size == 0 {
        return Err(win32_error(
            ErrorStage::Setup,
            "LookupAccountSidW(profile size)",
        ));
    }
    let mut name = vec![0u16; name_size as usize];
    let mut domain = vec![0u16; domain_size as usize];
    if unsafe {
        LookupAccountSidW(
            null(),
            sid,
            name.as_mut_ptr(),
            &mut name_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut kind,
        )
    } == 0
    {
        return Err(win32_error(ErrorStage::Setup, "LookupAccountSidW(profile)"));
    }
    if kind != SidTypeUser {
        return Err(error("profile token is not a user account"));
    }
    String::from_utf16(&name[..name_size as usize]).map_err(|_| error("invalid account name"))
}

fn lock_record(path: &Path) -> Result<OwnedHandle, SandboxError> {
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_ALWAYS,
    };
    let name = wide(&path.with_extension("profile-lock").to_string_lossy());
    let deadline = Instant::now() + Duration::from_millis(u64::from(GUARD_WAIT_MS));
    loop {
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if raw != INVALID_HANDLE_VALUE {
            return unsafe { OwnedHandle::from_raw(raw, "CreateFileW(profile lock)") };
        }
        let code = unsafe { GetLastError() };
        if code != ERROR_SHARING_VIOLATION {
            return Err(error("cannot acquire profile lease lock").with_win32_error(code));
        }
        if let Ok(record) = read_authority(path) {
            if recorded_process(record.owner_pid, record.owner_creation_time_100ns)?.is_some() {
                return Err(error("another broker owns the profile lease namespace"));
            }
        }
        if Instant::now() >= deadline {
            return Err(error("prior guardian still holds the profile lease lock")
                .with_win32_error(WAIT_TIMEOUT));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// No Job handle is held by this process: the guardian must survive the owner.
#[derive(Debug)]
pub(crate) struct ProfileLease {
    process: OwnedHandle,
    release: OwnedHandle,
    path: PathBuf,
    lease_id: Uuid,
    _directory: OwnedHandle,
    _lock: OwnedHandle,
    release_on_start_failure: bool,
}
impl ProfileLease {
    pub(crate) fn start(account: &AccountToken, path: &Path) -> Result<Self, SandboxError> {
        privileged_actor()?;
        let directory = protect_record_directory(path)?;
        let lock = lock_record(path)?;
        Self::reconcile(path)?;
        let owner = unsafe { GetCurrentProcess() };
        let mut record = LeaseRecord {
            schema_version: VERSION,
            lease_id: Uuid::new_v4(),
            account_sid: account.sid().into(),
            owner_pid: unsafe { GetCurrentProcessId() },
            owner_creation_time_100ns: process_creation_time(owner)?,
            guardian_pid: None,
            guardian_creation_time_100ns: None,
            phase: Phase::Launching,
            error_api: None,
            error_win32: None,
        };
        record.write(path)?;
        let authorize = event()?;
        let ready = event()?;
        let release = event()?;
        let inherited = [
            duplicate(
                account.raw(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE,
            )?,
            duplicate(
                owner,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            )?,
            duplicate(authorize.raw(), SYNCHRONIZATION_SYNCHRONIZE)?,
            duplicate(ready.raw(), EVENT_MODIFY_STATE)?,
            duplicate(release.raw(), SYNCHRONIZATION_SYNCHRONIZE)?,
            duplicate(
                lock.raw(),
                windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ
                    | windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE,
            )?,
        ];
        let handles = inherited.iter().map(OwnedHandle::raw).collect::<Vec<_>>();
        let mut attributes = ProcThreadAttributeList::new(1)?;
        attributes.set_handle_list(&handles)?;
        let image = std::env::current_exe().map_err(|e| io_error("current broker image", e))?;
        let image_text = image
            .to_str()
            .ok_or_else(|| error("broker image path is not Unicode"))?;
        let mut arguments = vec![
            image_text.to_owned(),
            "--profile-guardian".into(),
            "--record".into(),
            path.to_str()
                .ok_or_else(|| error("profile lease path is not Unicode"))?
                .to_owned(),
            "--lease".into(),
            record.lease_id.to_string(),
        ];
        for (name, handle) in [
            "--token",
            "--owner",
            "--authorize",
            "--ready",
            "--release",
            "--lock",
        ]
        .into_iter()
        .zip(&inherited)
        {
            arguments.push(name.into());
            arguments.push((handle.raw() as usize).to_string());
        }
        let mut command = wide(
            &arguments
                .iter()
                .map(|value| quote_windows_arg(value))
                .collect::<Vec<_>>()
                .join(" "),
        );
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = attributes.as_ptr();
        let mut info = PROCESS_INFORMATION::default();
        let _station = super::desktop::lock_station_context()?;
        // The trusted guardian runs immediately so a broker death before handle
        // adoption cannot strand a suspended process. No profile load is
        // authorized until its process-instance identity is durable.
        if unsafe {
            CreateProcessW(
                wide(image_text).as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | CREATE_BREAKAWAY_FROM_JOB,
                null(),
                null(),
                &startup.StartupInfo,
                &mut info,
            )
        } == 0
        {
            return Err(win32_error(
                ErrorStage::Setup,
                "CreateProcessW(profile guardian)",
            ));
        }
        drop(_station);
        let process =
            unsafe { OwnedHandle::from_raw(info.hProcess, "CreateProcessW(profile guardian)")? };
        drop(unsafe { OwnedHandle::from_raw(info.hThread, "profile guardian thread")? });
        let mut lease = Self {
            process,
            release,
            path: path.to_owned(),
            lease_id: record.lease_id,
            _directory: directory,
            _lock: lock,
            release_on_start_failure: true,
        };
        record.guardian_pid = Some(info.dwProcessId);
        record.guardian_creation_time_100ns = Some(process_creation_time(lease.process.raw())?);
        record.phase = Phase::Authorized;
        record.write(path)?;
        if unsafe { SetEvent(authorize.raw()) } == 0 {
            return Err(win32_error(
                ErrorStage::Setup,
                "SetEvent(profile authorize)",
            ));
        }
        let wait_handles = [lease.process.raw(), ready.raw()];
        let wait = unsafe { WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, GUARD_WAIT_MS) };
        if wait != WAIT_OBJECT_0 + 1 {
            return Err(
                error("profile guardian did not confirm a loaded lease").with_win32_error(
                    if wait == WAIT_TIMEOUT {
                        WAIT_TIMEOUT
                    } else {
                        unsafe { GetLastError() }
                    },
                ),
            );
        }
        let confirmed = read_authority(path)?;
        if confirmed.lease_id != lease.lease_id
            || confirmed.account_sid != record.account_sid
            || confirmed.owner_pid != record.owner_pid
            || confirmed.owner_creation_time_100ns != record.owner_creation_time_100ns
            || confirmed.guardian_pid != record.guardian_pid
            || confirmed.guardian_creation_time_100ns != record.guardian_creation_time_100ns
            || confirmed.phase != Phase::Loaded
            || !lease.alive()?
        {
            return Err(error("profile guardian failed before readiness")
                .with_win32_error(confirmed.error_win32.unwrap_or(1)));
        }
        lease.release_on_start_failure = false;
        Ok(lease)
    }
    pub(crate) fn alive(&self) -> Result<bool, SandboxError> {
        Ok(!signaled(self.process.raw())?)
    }
    pub(crate) fn release(&self) -> Result<(), SandboxError> {
        if unsafe { SetEvent(self.release.raw()) } == 0 {
            return Err(win32_error(ErrorStage::Setup, "SetEvent(profile release)"));
        }
        match unsafe { WaitForSingleObject(self.process.raw(), GUARD_WAIT_MS) } {
            0 => {}
            WAIT_TIMEOUT => {
                return Err(error("profile guardian is still completing unload")
                    .with_win32_error(WAIT_TIMEOUT));
            }
            _ => {
                return Err(win32_error(
                    ErrorStage::Setup,
                    "WaitForSingleObject(profile release)",
                ));
            }
        }
        let record = read_authority(&self.path)?;
        if record.lease_id != self.lease_id || record.phase != Phase::Unloaded {
            return Err(error("profile guardian exited without confirming unload"));
        }
        Ok(())
    }
    fn reconcile(path: &Path) -> Result<(), SandboxError> {
        if !path.exists() {
            return Ok(());
        }
        let record = read_authority(path)?;
        if let Some(owner) = recorded_process(record.owner_pid, record.owner_creation_time_100ns)? {
            if !matches!(record.phase, Phase::Unloaded | Phase::Failed)
                || unsafe { WaitForSingleObject(owner.raw(), GUARD_WAIT_MS) } != 0
            {
                return Err(error("profile lease owner is still alive"));
            }
        }
        // Owner and guardian are gone from here on, so nobody holds the lease
        // any more and it is accepted even if its unload was never confirmed
        // (broker crash, power loss, shutdown before the guardian finished).
        // The account's hive may still be loaded: after a broker was killed,
        // the hive stayed loaded for minutes with no sandbox process left.
        // The new lease then adopts that hive. Its stale reference keeps the
        // hive loaded until reboot, which grants no access; refusing instead
        // kept the broker from starting until a reboot.
        if let (Some(pid), Some(created)) =
            (record.guardian_pid, record.guardian_creation_time_100ns)
        {
            if let Some(process) = recorded_process(pid, created)? {
                if unsafe { WaitForSingleObject(process.raw(), GUARD_WAIT_MS) } != 0 {
                    return Err(error("prior profile guardian has not completed unload"));
                }
            }
        }
        let confirmed = matches!(read_authority(path)?.phase, Phase::Unloaded | Phase::Failed);
        if !confirmed
            && record.phase != Phase::Launching
            && profile_hive_loaded(&record.account_sid).unwrap_or(true)
        {
            eprintln!(
                "sandbox-broker: adopting the still-loaded profile hive of {}; the previous lease never confirmed its unload",
                record.account_sid
            );
        }
        Ok(())
    }
}

/// Whether `account_sid`'s registry hive is loaded under `HKEY_USERS`.
fn profile_hive_loaded(account_sid: &str) -> Result<bool, SandboxError> {
    use windows_sys::Win32::System::Registry::{
        HKEY_USERS, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW,
    };
    let mut key = null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_USERS,
            wide(account_sid).as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        )
    };
    match status {
        ERROR_SUCCESS => {
            unsafe { RegCloseKey(key) };
            Ok(true)
        }
        ERROR_FILE_NOT_FOUND => Ok(false),
        // The key exists but this identity may not open it: still loaded.
        ERROR_ACCESS_DENIED => Ok(true),
        code => Err(error("cannot tell whether the profile hive is loaded").with_win32_error(code)),
    }
}

impl Drop for ProfileLease {
    fn drop(&mut self) {
        if self.release_on_start_failure && self.alive().unwrap_or(true) {
            // Do not kill the guardian: it owns the only unload-capable hive
            // handle. Its durable record survives a failed bounded join.
            let _ = unsafe { SetEvent(self.release.raw()) };
        }
    }
}

/// Called only by the fixed --profile-guardian binary role. Kernel inheritance
/// carries authority; command-line values are merely local handle indices.
pub fn run_profile_guardian(args: &[String]) -> Result<(), SandboxError> {
    privileged_actor()?;
    let mut values = std::collections::BTreeMap::new();
    let keys = [
        "--token",
        "--owner",
        "--authorize",
        "--ready",
        "--release",
        "--lock",
        "--record",
        "--lease",
    ];
    if args.len() != keys.len() * 2 {
        return Err(error("invalid profile guardian argument count"));
    }
    for pair in args.chunks_exact(2) {
        if !keys.contains(&pair[0].as_str())
            || values.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err(error("invalid profile guardian arguments"));
        }
    }
    let lease_id = Uuid::parse_str(values["--lease"])
        .map_err(|_| error("invalid profile guardian lease ID"))?;
    let path = PathBuf::from(values["--record"]);
    let _directory = protect_record_directory(&path)?;
    let mut handles = Vec::new();
    let mut unique = std::collections::BTreeSet::new();
    for key in &keys[..6] {
        let value = values[key]
            .parse::<usize>()
            .map_err(|_| error("invalid inherited profile handle"))?;
        if value == 0 || value == usize::MAX || !unique.insert(value) {
            return Err(error("invalid inherited profile handle"));
        }
        handles
            .push(unsafe { OwnedHandle::from_raw(value as HANDLE, "inherited profile handle")? });
    }
    let token = handles[0].raw();
    let owner = handles[1].raw();
    let authorize = handles[2].raw();
    let ready = handles[3].raw();
    let release = handles[4].raw();
    let sid = super::control::token_user_sid(token)?;
    let mut record = read_authority(&path)?;
    if record.lease_id != lease_id
        || record.account_sid != sid
        || record.owner_pid != unsafe { GetProcessId(owner) }
        || record.owner_creation_time_100ns != process_creation_time(owner)?
    {
        return Err(error("profile guardian owner/token binding mismatch"));
    }
    let wait_handles = [owner, release, authorize];
    let wait = unsafe { WaitForMultipleObjects(3, wait_handles.as_ptr(), 0, INFINITE) };
    if wait != WAIT_OBJECT_0 + 2 {
        record = read_authority(&path)?;
        record.guardian_pid = Some(unsafe { GetCurrentProcessId() });
        record.guardian_creation_time_100ns =
            Some(process_creation_time(unsafe { GetCurrentProcess() })?);
        record.phase = Phase::Unloaded;
        record.write(&path)?;
        return Ok(());
    }
    record = read_authority(&path)?;
    if record.guardian_pid != Some(unsafe { GetCurrentProcessId() })
        || record.guardian_creation_time_100ns
            != Some(process_creation_time(unsafe { GetCurrentProcess() })?)
        || record.phase != Phase::Authorized
    {
        return Err(error(
            "profile guardian authorization was not durably bound",
        ));
    }
    let loaded = (|| {
        enable_profile_privileges()?;
        let mut name = wide(&account_name(token)?);
        let mut info = PROFILEINFOW {
            dwSize: size_of::<PROFILEINFOW>() as u32,
            dwFlags: 1,
            lpUserName: name.as_mut_ptr(),
            ..Default::default()
        };
        if unsafe { LoadUserProfileW(token, &mut info) } == 0 {
            return Err(win32_error(ErrorStage::Setup, "LoadUserProfileW(guardian)"));
        }
        Ok(info.hProfile)
    })();
    let mut profile = match loaded {
        Ok(profile) => LoadedProfile {
            token,
            handle: profile,
        },
        Err(failure) => {
            record.phase = Phase::Failed;
            record.error_api = Some(failure.api.clone());
            record.error_win32 = failure.win32_error;
            let _ = record.write(&path);
            unsafe {
                SetEvent(ready);
            };
            return Err(failure);
        }
    };
    record.phase = Phase::Loaded;
    // Once loaded, every branch must reach the unload loop. Disk/signaling
    // failure cannot drop the only hive handle or abandon its reference.
    let published = record.write(&path).and_then(|_| {
        if unsafe { SetEvent(ready) } != 0 {
            Ok(())
        } else {
            Err(win32_error(ErrorStage::Setup, "SetEvent(profile ready)"))
        }
    });
    if published.is_ok() {
        let wait_handles = [owner, release];
        unsafe {
            WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, INFINITE);
        }
    }
    record.phase = Phase::Unloading;
    let _ = record.write(&path);
    loop {
        let failure = match profile.unload() {
            Ok(()) => break,
            Err(failure) => failure,
        };
        record.error_api = Some(failure.api);
        record.error_win32 = failure.win32_error;
        let _ = record.write(&path);
        std::thread::sleep(Duration::from_secs(1));
    }
    record.phase = Phase::Unloaded;
    record.error_api = None;
    record.error_win32 = None;
    record.write(&path)?;
    published
}

struct LoadedProfile {
    token: HANDLE,
    handle: HANDLE,
}
impl LoadedProfile {
    fn unload(&mut self) -> Result<(), SandboxError> {
        if !self.handle.is_null() {
            if unsafe { UnloadUserProfile(self.token, self.handle) } == 0 {
                return Err(win32_error(
                    ErrorStage::Setup,
                    "UnloadUserProfile(guardian)",
                ));
            }
            self.handle = null_mut();
        }
        Ok(())
    }
}
impl Drop for LoadedProfile {
    fn drop(&mut self) {
        // Also retain the pairing during a Rust unwind. The inherited token
        // outlives this object; an unload failure never abandons its hive.
        while self.unload().is_err() {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

pub(crate) fn protect_record_directory(path: &Path) -> Result<OwnedHandle, SandboxError> {
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Storage::FileSystem::*;
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(error("profile lease path must be an absolute file"));
    }
    let directory = path
        .parent()
        .ok_or_else(|| error("profile lease path has no directory"))?;
    let trusted = [
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ];
    for (index, ancestor) in directory.ancestors().enumerate() {
        let name = wide(&ancestor.to_string_lossy());
        let attributes = unsafe { GetFileAttributesW(name.as_ptr()) };
        if attributes == INVALID_FILE_ATTRIBUTES || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(error(
                "profile lease directory chain is missing or contains a reparse point",
            ));
        }
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let mut descriptor = null_mut();
        let code = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if code != 0 {
            return Err(
                error("cannot inspect profile lease directory security").with_win32_error(code)
            );
        }
        let checked = (|| {
            if !trusted.contains(&super::control::sid_to_string(owner)?.as_str()) || dacl.is_null()
            {
                return Err(error(
                    "profile lease directory is not owned by a trusted administrator",
                ));
            }
            for ace_index in 0..unsafe { (*dacl).AceCount } {
                let mut raw = null_mut();
                if unsafe { GetAce(dacl, u32::from(ace_index), &mut raw) } == 0 {
                    return Err(win32_error(ErrorStage::Setup, "GetAce(profile directory)"));
                }
                let header = unsafe { &*raw.cast::<ACE_HEADER>() };
                if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
                    continue;
                }
                if header.AceType == 1 {
                    continue;
                } // ACCESS_DENIED_ACE_TYPE
                if header.AceType != 0 {
                    // ACCESS_ALLOWED_ACE_TYPE
                    return Err(error("unsupported DACL shape in profile lease namespace"));
                }
                let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
                let sid =
                    super::control::sid_to_string((&ace.SidStart as *const u32).cast_mut().cast())?;
                let forbidden = DELETE
                    | WRITE_DAC
                    | WRITE_OWNER
                    | FILE_DELETE_CHILD
                    | if index == 0 {
                        FILE_WRITE_DATA
                            | FILE_APPEND_DATA
                            | FILE_WRITE_EA
                            | FILE_WRITE_ATTRIBUTES
                            | GENERIC_WRITE
                            | GENERIC_ALL
                    } else {
                        GENERIC_ALL
                    };
                if ace.Mask & forbidden != 0 && !trusted.contains(&sid.as_str()) {
                    return Err(error(
                        "untrusted principal can mutate the profile lease namespace",
                    ));
                }
            }
            Ok(())
        })();
        if !descriptor.is_null() {
            unsafe {
                LocalFree(descriptor);
            }
        }
        checked?;
    }
    let raw = unsafe {
        CreateFileW(
            wide(&directory.to_string_lossy()).as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    unsafe { OwnedHandle::from_raw(raw, "CreateFileW(profile directory lock)") }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("profile-lease-test-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn record(&self) -> PathBuf {
            self.0.join("lease.json")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn record() -> LeaseRecord {
        LeaseRecord {
            schema_version: VERSION,
            lease_id: Uuid::new_v4(),
            account_sid: "S-1-5-21-111-222-333-1001".into(),
            owner_pid: unsafe { GetCurrentProcessId() },
            owner_creation_time_100ns: process_creation_time(unsafe { GetCurrentProcess() })
                .unwrap(),
            guardian_pid: None,
            guardian_creation_time_100ns: None,
            phase: Phase::Launching,
            error_api: None,
            error_win32: None,
        }
    }
    #[test]
    fn record_rejects_oversized_unknown_and_unbound_authorization() {
        let fixture = Fixture::new();
        let path = fixture.record();
        let mut record = record();
        record.write(&path).unwrap();
        assert_eq!(LeaseRecord::read(&path).unwrap().lease_id, record.lease_id);
        record.phase = Phase::Authorized;
        record.write(&path).unwrap();
        assert!(LeaseRecord::read(&path).is_err());
        let mut value = serde_json::to_value(self::record()).unwrap();
        value["unknown"] = serde_json::json!(true);
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(LeaseRecord::read(&path).is_err());
        fs::write(&path, vec![b' '; 8193]).unwrap();
        assert!(LeaseRecord::read(&path).is_err());
    }
    #[test]
    fn live_owner_is_preserved_and_reused_pid_binding_is_not_accepted() {
        let fixture = Fixture::new();
        let path = fixture.record();
        let record = record();
        record.write(&path).unwrap();
        assert!(ProfileLease::reconcile(&path).is_err());
        assert!(
            recorded_process(record.owner_pid, record.owner_creation_time_100ns)
                .unwrap()
                .is_some()
        );
        assert!(
            recorded_process(record.owner_pid, record.owner_creation_time_100ns + 1)
                .unwrap()
                .is_none()
        );
    }

    /// A lease left in the `Loaded` phase by a broker and guardian that are
    /// both gone, as after a crash, power loss or shutdown.
    fn unconfirmed_lease(account_sid: String) -> LeaseRecord {
        let mut record = record();
        record.account_sid = account_sid;
        record.owner_pid = unsafe { GetCurrentProcessId() };
        record.owner_creation_time_100ns =
            process_creation_time(unsafe { GetCurrentProcess() }).unwrap() + 1;
        record.guardian_pid = Some(unsafe { GetCurrentProcessId() });
        record.guardian_creation_time_100ns =
            Some(process_creation_time(unsafe { GetCurrentProcess() }).unwrap() + 1);
        record.phase = Phase::Loaded;
        record
    }

    #[test]
    fn unconfirmed_lease_adopts_a_hive_that_is_still_loaded() {
        let fixture = Fixture::new();
        let path = fixture.record();
        // The test user's own hive is loaded while it is logged on.
        let mut raw = null_mut();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) },
            0
        );
        let token = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(test)").unwrap() };
        let loaded_sid = super::super::control::token_user_sid(token.raw()).unwrap();
        assert!(profile_hive_loaded(&loaded_sid).unwrap());
        unconfirmed_lease(loaded_sid).write(&path).unwrap();
        // Unload was never confirmed and the hive is still there, but its
        // owner and guardian are gone: the next lease adopts the hive instead
        // of keeping the service down until a reboot.
        ProfileLease::reconcile(&path).unwrap();
    }

    #[test]
    fn unconfirmed_lease_is_reconciled_once_the_hive_is_unloaded() {
        let fixture = Fixture::new();
        let path = fixture.record();
        let unloaded_sid = "S-1-5-21-111-222-333-1001".to_owned();
        assert!(!profile_hive_loaded(&unloaded_sid).unwrap());
        unconfirmed_lease(unloaded_sid).write(&path).unwrap();
        // Nothing is left to unload (for example after a reboot), so a
        // stale lease must not keep the service from starting.
        ProfileLease::reconcile(&path).unwrap();
    }
    #[test]
    fn inherited_lock_reference_prevents_a_second_owner_after_parent_close() {
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_GENERIC_WRITE};
        let fixture = Fixture::new();
        let path = fixture.record();
        record().write(&path).unwrap();
        let parent = lock_record(&path).unwrap();
        let inherited = duplicate(parent.raw(), FILE_GENERIC_READ | FILE_GENERIC_WRITE).unwrap();
        drop(parent);
        assert!(lock_record(&path).is_err());
        drop(inherited);
        drop(lock_record(&path).unwrap());
    }
    #[test]
    fn mutable_profile_namespace_is_rejected_before_privileged_load() {
        let fixture = Fixture::new();
        super::super::apply_app_container_write_root(&fixture.0.to_string_lossy(), "S-1-1-0")
            .unwrap();
        assert!(protect_record_directory(&fixture.record()).is_err());
    }
    #[test]
    fn confirmed_lease_drop_does_not_release_before_owner_exit() {
        use windows_sys::Win32::Storage::FileSystem::*;
        for incomplete_start in [false, true] {
            let fixture = Fixture::new();
            let release = event().unwrap();
            let observer = duplicate(release.raw(), SYNCHRONIZATION_SYNCHRONIZE).unwrap();
            let raw = unsafe {
                CreateFileW(
                    wide(&fixture.0.to_string_lossy()).as_ptr(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    null_mut(),
                )
            };
            let directory =
                unsafe { OwnedHandle::from_raw(raw, "test profile directory").unwrap() };
            let lease = ProfileLease {
                process: duplicate(
                    unsafe { GetCurrentProcess() },
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                )
                .unwrap(),
                release,
                path: fixture.record(),
                lease_id: Uuid::new_v4(),
                _directory: directory,
                _lock: lock_record(&fixture.record()).unwrap(),
                release_on_start_failure: incomplete_start,
            };
            drop(lease);
            assert_eq!(signaled(observer.raw()).unwrap(), incomplete_start);
        }
    }
}
