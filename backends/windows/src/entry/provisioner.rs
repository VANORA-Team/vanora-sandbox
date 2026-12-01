//! Administrator bootstrap and in-place upgrade for the Vanora development sandbox.
//!
//! The provisioner is intentionally separate from the broker. It owns the
//! one-time Windows account, DPAPI, policy, trusted-file and service setup;
//! upgrades replace only managed binaries and the runner hash while preserving
//! the broker-owned provisioning state.

#[cfg(windows)]
use crate::capability::CapabilitySet;
#[cfg(windows)]
use crate::policy::{is_same_or_child, normalize_windows_path};
#[cfg(windows)]
use crate::service_config::ProvisioningConfig;
#[cfg(windows)]
use crate::setup::{SETUP_SCHEMA_VERSION, SetupMarker, SetupSnapshot};
#[cfg(windows)]
use crate::windows_backend::{
    READ_ROOT_PERMISSIONS, ensure_attribute_read_grant, has_inheritable_allow_ace,
    lookup_local_account_sid, protect_machine, remove_attribute_read_grant, unprotect_machine,
};
#[cfg(windows)]
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use serde_json::{Value, json};
#[cfg(windows)]
use sha2::{Digest, Sha256};
#[cfg(windows)]
use std::fs;
#[cfg(windows)]
use std::io::Write;
#[cfg(windows)]
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::sync::{Mutex, OnceLock};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GENERIC_ALL, GENERIC_WRITE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LUID, LocalFree,
};
#[cfg(windows)]
use windows_sys::Win32::Security::Authentication::Identity::{
    LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaAddAccountRights, LsaClose,
    LsaNtStatusToWinError, LsaOpenPolicy, LsaRemoveAccountRights, POLICY_CREATE_ACCOUNT,
    POLICY_LOOKUP_NAMES,
};
#[cfg(windows)]
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetSecurityInfo, PROG_INVOKE_SETTING, ProgressInvokeOnError,
    SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW, TreeResetNamedSecurityInfoW,
};
#[cfg(windows)]
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GetAce,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, INHERIT_ONLY_ACE, INHERITED_ACE,
    LUID_AND_ATTRIBUTES, LookupAccountSidW, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED,
    SECURITY_ATTRIBUTES, SID_NAME_USE, SidTypeAlias, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    TOKEN_QUERY,
};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA, GetDriveTypeW, OPEN_EXISTING, READ_CONTROL,
    WRITE_DAC, WRITE_OWNER,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[cfg(windows)]
const SERVICE_NAME: &str = "WindowsAgentSandboxBroker";
#[cfg(windows)]
const RUNTIME_ACCOUNT: &str = "VanoraSandboxRuntime";
#[cfg(windows)]
const OFFLINE_ACCOUNT: &str = "VanoraSandboxOffline";
#[cfg(windows)]
const MANAGED_INSTALL_ROOT: &str = r"C:\ProgramData\Vanora\Sandbox";

/// The file named by `--output-file`, which receives a copy of every line
/// the provisioner prints.
#[cfg(windows)]
static OUTPUT_FILE: OnceLock<Mutex<fs::File>> = OnceLock::new();

/// Prints `text` as one line on standard output.
#[cfg(windows)]
fn print_out(text: &str) {
    println!("{text}");
    append_to_output_file(text);
}

/// Prints `text` as one line on standard error.
#[cfg(windows)]
fn print_err(text: &str) {
    eprintln!("{text}");
    append_to_output_file(text);
}

#[cfg(windows)]
fn append_to_output_file(text: &str) {
    let Some(file) = OUTPUT_FILE.get() else {
        return;
    };
    // Only the main thread prints. The panic hook also writes here, and must
    // not wait for a lock that the panicking write may still hold.
    let mut file = match file.try_lock() {
        Ok(file) => file,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    // Flushed at once: the provisioner ends with `exit`, which runs no
    // destructors.
    let _ = writeln!(file, "{text}").and_then(|_| file.flush());
}

/// Creates the file of `--output-file`.
///
/// Vanora starts the provisioner itself with `Start-Process -Verb RunAs`, so
/// that the UAC prompt names this program; output of a process started that
/// way cannot be redirected, so it goes to this file as well. The file lies in
/// a folder of the unelevated user, and this process runs as an
/// administrator: the file must be new (`CREATE_NEW`) and a link at its name
/// is never followed (`FILE_FLAG_OPEN_REPARSE_POINT`), so an existing file or
/// link there is refused rather than written through.
#[cfg(windows)]
fn open_output_file(path: &Path) -> Result<fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    if !path.is_absolute() {
        return Err(format!(
            "--output-file must be an absolute path: {}",
            path.display()
        ));
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| format!("cannot create the output file {}: {error}", path.display()))
}

/// Environment variables the host client may pass to workloads. `upgrade`
/// adds names missing from an existing policy catalog, so a new host feature
/// does not need a reinstall.
#[cfg(windows)]
const WORKLOAD_ENVIRONMENT: &[&str] = &[
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "NPM_CONFIG_CACHE",
    "NPM_CONFIG_USERCONFIG",
    "NPM_CONFIG_GLOBALCONFIG",
    "NPM_CONFIG_PREFIX",
    "NPM_CONFIG_UPDATE_NOTIFIER",
    "NPM_CONFIG_FUND",
    "NPM_CONFIG_AUDIT",
    "NPM_CONFIG_OFFLINE",
    "NPM_CONFIG_LOGLEVEL",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "CARGO_TARGET_DIR",
    "CARGO_NET_OFFLINE",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_TERMINAL_PROMPT",
    "GIT_PAGER",
    "PAGER",
    "CI",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_KEY_0",
    "GIT_CONFIG_VALUE_0",
    "GIT_CONFIG_KEY_1",
    "GIT_CONFIG_VALUE_1",
    "PIP_CACHE_DIR",
    "PYTHONUSERBASE",
    "PYTHONNOUSERSITE",
    "PYTHONUNBUFFERED",
];

/// Adds missing `WORKLOAD_ENVIRONMENT` names to every policy in a catalog.
/// Returns whether anything changed. Names an administrator added stay.
#[cfg(windows)]
fn extend_policy_environment(catalog: &mut Value) -> Result<bool, String> {
    let policies = catalog
        .get_mut("policies")
        .and_then(Value::as_array_mut)
        .ok_or("policy catalog has no policies")?;
    let mut changed = false;
    for entry in policies {
        let allow = entry
            .pointer_mut("/policy/environment/allow")
            .and_then(Value::as_array_mut)
            .ok_or("policy has no environment allow list")?;
        for name in WORKLOAD_ENVIRONMENT {
            if !allow.iter().any(|value| {
                value
                    .as_str()
                    .is_some_and(|value| value.eq_ignore_ascii_case(name))
            }) {
                allow.push(Value::String((*name).into()));
                changed = true;
            }
        }
    }
    Ok(changed)
}

/// MSVC's telemetry helper, which sits next to each compiler and linker.
///
/// `link.exe` and `cl.exe` report usage to it over a pipe whose name is the
/// same for every user of the machine. In the sandbox that goes wrong every
/// time: the user's own helper owns the pipe and refuses the sandbox account,
/// so the tool starts a helper of its own, which cannot create the pipe and
/// exits, and the tool cannot note that in its registry either, because the
/// sandbox cannot write it. Each link then waits about 350 ms and each C
/// compile about 650 ms for nothing. An account that cannot read the helper
/// cannot start it, and the tools carry on at once, as fast as outside.
#[cfg(windows)]
const VC_TELEMETRY_HELPER: &str = "VCTIP.EXE";

/// Whether `path` names an MSVC telemetry helper.
#[cfg(windows)]
fn is_vc_telemetry_helper(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(VC_TELEMETRY_HELPER))
}

/// The folders Visual Studio and its Build Tools are installed in: those the
/// installer recorded, wherever they are, and those in its default places.
#[cfg(windows)]
fn visual_studio_installations() -> Vec<PathBuf> {
    let mut found = std::collections::BTreeSet::new();
    if let Some(program_data) = std::env::var_os("ProgramData") {
        let instances = PathBuf::from(program_data)
            .join("Microsoft")
            .join("VisualStudio")
            .join("Packages")
            .join("_Instances");
        for instance in fs::read_dir(instances).into_iter().flatten().flatten() {
            let recorded = fs::read(instance.path().join("state.json"))
                .ok()
                .and_then(|bytes| {
                    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
                    serde_json::from_slice::<Value>(bytes).ok()
                })
                .and_then(|state| {
                    state
                        .get("installationPath")
                        .and_then(Value::as_str)
                        .map(PathBuf::from)
                });
            found.extend(recorded.filter(|path| path.is_absolute()));
        }
    }
    for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
        let Some(root) = std::env::var_os(variable) else {
            continue;
        };
        let releases = PathBuf::from(root).join("Microsoft Visual Studio");
        for release in fs::read_dir(releases).into_iter().flatten().flatten() {
            for edition in fs::read_dir(release.path()).into_iter().flatten().flatten() {
                found.insert(edition.path());
            }
        }
    }
    found.into_iter().collect()
}

/// Every [`VC_TELEMETRY_HELPER`] of `installations`, spelled as on disk:
/// `VC\Tools\MSVC\<version>\bin\<host>\<target>\vctip.exe`.
///
/// Only folders and files that are no link are taken: the provisioner runs
/// elevated, and a junction or link planted in a Visual Studio folder must
/// not lead its deny to another file.
#[cfg(windows)]
fn vc_telemetry_helpers(installations: &[PathBuf]) -> Vec<String> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    let plain = |path: &Path| {
        fs::symlink_metadata(path)
            .is_ok_and(|metadata| metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
    };
    let folders = move |folder: PathBuf| {
        fs::read_dir(&folder)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(move |path| plain(path))
    };
    let mut found = std::collections::BTreeSet::new();
    for installation in installations.iter().filter(|path| plain(path)) {
        let versions = installation.join("VC").join("Tools").join("MSVC");
        for version in folders(versions) {
            for host in folders(version.join("bin")) {
                for target in folders(host) {
                    for file in folders(target) {
                        let Some(path) = file.to_str() else {
                            continue;
                        };
                        // A plain file with one name: not a link, not a hard
                        // link to a file elsewhere.
                        if is_vc_telemetry_helper(path)
                            && file.is_file()
                            && crate::read_isolation::validate_object(&file).is_ok()
                        {
                            found.insert(path.to_owned());
                        }
                    }
                }
            }
        }
    }
    found.into_iter().collect()
}

/// Denies the sandbox account `account_sid` read access to every MSVC
/// telemetry helper on this machine, so that `link.exe` and `cl.exe` cannot
/// start one in the sandbox (see [`VC_TELEMETRY_HELPER`]). Returns how many
/// helpers carry the deny.
///
/// The deny is an entry on the file itself rather than a `denyRead` of the
/// policy on purpose: a session refuses to start when a `denyRead` file turns
/// out to be hard-linked or a reparse point, and a workaround for slow builds
/// must never keep the sandbox from starting. So this is best effort: a
/// helper that cannot be changed, or that a Visual Studio update replaced,
/// only leaves sandboxed builds slower until the next upgrade.
#[cfg(windows)]
fn deny_vc_telemetry_helpers(account_sid: &str) -> usize {
    // `/L`: on the file named, never through a link.
    let deny = |helper: &Path| {
        icacls(
            helper,
            &["/deny".into(), format!("*{account_sid}:(R)"), "/L".into()],
        )
    };
    let remove = |helper: &Path| {
        icacls(
            helper,
            &["/remove:d".into(), format!("*{account_sid}"), "/L".into()],
        )
    };
    vc_telemetry_helpers(&visual_studio_installations())
        .iter()
        .filter(|helper| {
            let helper = Path::new(helper.as_str());
            // `icacls /deny` adds an entry even when the same one is there, so
            // every install and upgrade used to add one more. A helper whose
            // entries cannot be read is treated like one with duplicates.
            let state = read_security(helper)
                .map(|security| telemetry_deny_state(&security.aces, account_sid))
                .unwrap_or(TelemetryDeny::Redo);
            let result = match state {
                TelemetryDeny::Current => Ok(()),
                TelemetryDeny::Missing => deny(helper),
                TelemetryDeny::Redo => remove(helper).and_then(|_| deny(helper)),
            };
            result
                .map_err(|error| print_err(&format!("sandbox-provisioner: {error}")))
                .is_ok()
        })
        .count()
}

/// What a telemetry helper carries of the deny of
/// [`deny_vc_telemetry_helpers`].
#[cfg(windows)]
#[derive(Debug, PartialEq, Eq)]
enum TelemetryDeny {
    /// Exactly one explicit deny of reading for the account: nothing to do.
    Current,
    /// No explicit deny for the account: add one.
    Missing,
    /// Several explicit denies for the account, or another one: remove them
    /// all at once, then add one.
    Redo,
}

#[cfg(windows)]
fn telemetry_deny_state(aces: &[Ace], account_sid: &str) -> TelemetryDeny {
    let denies = aces
        .iter()
        .filter(|ace| {
            ace.kind == ACCESS_DENIED
                && ace.flags & INHERITED_ACE == 0
                && ace.sid.eq_ignore_ascii_case(account_sid)
        })
        .collect::<Vec<_>>();
    match denies.as_slice() {
        [] => TelemetryDeny::Missing,
        [ace] if ace.flags == 0 && ace.mask & FILE_GENERIC_READ == FILE_GENERIC_READ => {
            TelemetryDeny::Current
        }
        _ => TelemetryDeny::Redo,
    }
}

/// Removes the entries of [`deny_vc_telemetry_helpers`], before the account
/// they name is deleted.
#[cfg(windows)]
fn release_vc_telemetry_helpers(account_sid: &str) {
    for helper in vc_telemetry_helpers(&visual_studio_installations()) {
        let _ = icacls(
            Path::new(&helper),
            &["/remove:d".into(), format!("*{account_sid}"), "/L".into()],
        );
    }
}

#[cfg(windows)]
fn argument(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

#[cfg(windows)]
fn arguments(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
        .collect()
}

#[cfg(windows)]
fn required_argument(args: &[String], name: &str) -> Result<String, String> {
    argument(args, name)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| format!("sandbox-provisioner: {name} is required"))
}

#[cfg(windows)]
fn run_powershell(script: &str) -> Result<String, String> {
    let mut child = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot start PowerShell: {error}"))?;
    child
        .stdin
        .take()
        .ok_or_else(|| "PowerShell stdin is unavailable".to_owned())?
        .write_all(script.as_bytes())
        .map_err(|error| format!("cannot write PowerShell script: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("cannot wait for PowerShell: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "PowerShell failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

#[cfg(windows)]
fn ps_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(windows)]
fn sha256(path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Ok(Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(windows)]
fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    let temp = path.with_extension("tmp");
    fs::write(
        &temp,
        serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("cannot write {}: {error}", temp.display()))?;
    fs::rename(&temp, path).map_err(|error| format!("cannot replace {}: {error}", path.display()))
}

/// A Windows handle, closed when dropped.
#[cfg(windows)]
struct Handle(HANDLE);

#[cfg(windows)]
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

#[cfg(windows)]
fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// The text of a NUL-terminated UTF-16 string.
///
/// # Safety
///
/// `text` must point to a NUL-terminated UTF-16 string.
#[cfg(windows)]
unsafe fn from_wide(text: *const u16) -> String {
    let mut length = 0;
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
}

/// `ACCESS_ALLOWED_ACE_TYPE` and `ACCESS_DENIED_ACE_TYPE`.
#[cfg(windows)]
const ACCESS_ALLOWED: u8 = 0;
#[cfg(windows)]
const ACCESS_DENIED: u8 = 1;

/// One access-allowed or access-denied entry of a DACL.
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ace {
    kind: u8,
    flags: u32,
    mask: u32,
    sid: String,
}

/// The owner and the allow and deny entries of a file or folder.
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ObjectSecurity {
    owner: String,
    aces: Vec<Ace>,
}

/// Reads the owner and DACL of `path` itself: a link there is read, never
/// followed. A missing DACL, which allows everyone everything, reads as an
/// entry that gives Everyone all rights.
#[cfg(windows)]
fn read_security(path: &Path) -> Result<ObjectSecurity, String> {
    let wide = wide_path(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "cannot open {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let handle = Handle(handle);
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(format!(
            "cannot read the permissions of {}: Windows error {status}",
            path.display()
        ));
    }
    let result = (|| {
        let owner = sid_text(owner)?;
        if dacl.is_null() {
            return Ok(ObjectSecurity {
                owner,
                aces: vec![Ace {
                    kind: ACCESS_ALLOWED,
                    flags: 0,
                    mask: GENERIC_ALL,
                    sid: "S-1-1-0".into(),
                }],
            });
        }
        let mut aces = Vec::new();
        for index in 0..u32::from(unsafe { (*dacl).AceCount }) {
            let mut raw = std::ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
                return Err(format!("cannot read the DACL of {}", path.display()));
            }
            let header = unsafe { &*raw.cast::<ACE_HEADER>() };
            if header.AceType != ACCESS_ALLOWED && header.AceType != ACCESS_DENIED {
                continue;
            }
            // Allowed and denied entries share one layout.
            let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
            let sid: PSID = unsafe { std::ptr::addr_of_mut!((*ace).SidStart) }.cast();
            aces.push(Ace {
                kind: header.AceType,
                flags: u32::from(header.AceFlags),
                mask: unsafe { (*ace).Mask },
                sid: sid_text(sid)?,
            });
        }
        Ok(ObjectSecurity { owner, aces })
    })();
    unsafe { LocalFree(descriptor) };
    result
}

#[cfg(windows)]
fn sid_text(sid: PSID) -> Result<String, String> {
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(format!(
            "cannot convert a SID: {}",
            std::io::Error::last_os_error()
        ));
    }
    let value = unsafe { from_wide(text) };
    unsafe { LocalFree(text.cast()) };
    Ok(value)
}

/// The account name of `sid` (`DOMAIN\name`) and its kind, when Windows
/// knows it.
#[cfg(windows)]
fn principal_name(sid: &str) -> Option<(String, SID_NAME_USE)> {
    let encoded = sid.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut raw = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(encoded.as_ptr(), &mut raw) } == 0 {
        return None;
    }
    let mut name = [0u16; 256];
    let mut domain = [0u16; 256];
    let mut name_length = name.len() as u32;
    let mut domain_length = domain.len() as u32;
    let mut kind: SID_NAME_USE = 0;
    let found = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            raw,
            name.as_mut_ptr(),
            &mut name_length,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut kind,
        )
    } != 0;
    unsafe { LocalFree(raw) };
    found.then(|| {
        let name = String::from_utf16_lossy(&name[..name_length as usize]);
        let domain = String::from_utf16_lossy(&domain[..domain_length as usize]);
        let full = if domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        };
        (full, kind)
    })
}

/// `sid` with its account name when Windows knows it, for messages.
#[cfg(windows)]
fn describe_sid(sid: &str) -> String {
    principal_name(sid)
        .map(|(name, _)| format!("{name} ({sid})"))
        .unwrap_or_else(|| sid.to_owned())
}

/// Whether `sid` is a local group named `AgentSandbox-*`: the broker makes
/// the runtime account a member of each.
#[cfg(windows)]
fn is_sandbox_group(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-")
        && principal_name(sid).is_some_and(|(name, kind)| {
            kind == SidTypeAlias
                && name
                    .rsplit('\\')
                    .next()
                    .and_then(|name| name.get(.."AgentSandbox-".len()))
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("AgentSandbox-"))
        })
}

/// A security descriptor parsed from SDDL, freed when dropped.
#[cfg(windows)]
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

#[cfg(windows)]
impl SecurityDescriptor {
    fn parse(sddl: &str) -> Result<Self, String> {
        let encoded = sddl.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let mut descriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                encoded.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(format!(
                "invalid security descriptor {sddl}: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self(descriptor))
    }

    fn owner(&self) -> Result<PSID, String> {
        let mut owner = std::ptr::null_mut();
        let mut defaulted = 0;
        if unsafe { GetSecurityDescriptorOwner(self.0, &mut owner, &mut defaulted) } == 0
            || owner.is_null()
        {
            return Err("the security descriptor names no owner".into());
        }
        Ok(owner)
    }

    fn dacl(&self) -> Result<*mut ACL, String> {
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl = std::ptr::null_mut();
        if unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) }
            == 0
            || present == 0
            || dacl.is_null()
        {
            return Err("the security descriptor has no DACL".into());
        }
        Ok(dacl)
    }
}

#[cfg(windows)]
impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// Principals the sandbox's commands run as or with: Everyone, Users,
/// Authenticated Users, and RESTRICTED, a restricting SID of every sandbox
/// token. The runtime account and the `AgentSandbox-*` groups come on top.
#[cfg(windows)]
const SANDBOX_PRINCIPALS: &[&str] = &["S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-12"];

/// Rights that let a principal replace a file, or a file in a folder: write
/// or append (in a folder: add a file or subfolder), delete, delete a child,
/// change the permissions or the owner, and the generic rights holding them.
#[cfg(windows)]
const REPLACE_RIGHTS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

/// The first principal that `untrusted` names and that owns the object, or
/// holds one of [`REPLACE_RIGHTS`] on the object itself. Deny entries are not
/// weighed against allows: the check errs on the side of refusing.
#[cfg(windows)]
fn untrusted_writer<'a>(
    security: &'a ObjectSecurity,
    untrusted: &dyn Fn(&str) -> bool,
) -> Option<&'a str> {
    if untrusted(&security.owner) {
        return Some(&security.owner);
    }
    security
        .aces
        .iter()
        .find(|ace| {
            ace.kind == ACCESS_ALLOWED
                && ace.flags & INHERIT_ONLY_ACE == 0
                && ace.mask & REPLACE_RIGHTS != 0
                && untrusted(&ace.sid)
        })
        .map(|ace| ace.sid.as_str())
}

/// `path` normalized, and its resolved form too when it exists, so that a
/// junction on the way does not hide where it is.
#[cfg(windows)]
fn path_keys(path: &Path) -> Vec<String> {
    let mut keys = normalize_path(path).into_iter().collect::<Vec<_>>();
    if let Some(key) = fs::canonicalize(path)
        .ok()
        .and_then(|resolved| normalize_path(&strip_verbatim(&resolved)).ok())
    {
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

/// `path` without the `\\?\` prefix `fs::canonicalize` adds.
#[cfg(windows)]
fn strip_verbatim(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
}

/// The first of `roots` that holds a path with one of `keys`; all are
/// normalized.
#[cfg(windows)]
fn first_containing<'a>(keys: &[String], roots: &'a [String]) -> Option<&'a str> {
    roots
        .iter()
        .find(|root| keys.iter().any(|key| is_same_or_child(key, root)))
        .map(String::as_str)
}

/// The folders sandboxed commands may write: `installing`, the workspace an
/// install is about to publish, the published workspace, and every folder
/// the broker opened as a workspace.
#[cfg(windows)]
fn sandbox_workspaces(state: &Path, installing: Option<&Path>) -> Vec<PathBuf> {
    installing
        .map(Path::to_path_buf)
        .into_iter()
        .chain(provisioned_workspace(state))
        .chain(opened_workspaces(state))
        .collect()
}

/// Refuses an install root that overlaps a folder sandboxed commands may
/// write.
#[cfg(windows)]
fn check_install_root_outside(root: &Path, workspaces: &[PathBuf]) -> Result<(), String> {
    let root_keys = path_keys(root);
    for workspace in workspaces {
        let keys = path_keys(workspace);
        if first_containing(&root_keys, &keys).is_some()
            || first_containing(&keys, &root_keys).is_some()
        {
            return Err(format!(
                "the install folder {} and the sandbox workspace {} overlap, so sandboxed commands could change the service's files; use another workspace",
                root.display(),
                workspace.display()
            ));
        }
    }
    Ok(())
}

/// Refuses to install binaries a sandboxed command could have replaced.
///
/// The broker runs as LocalSystem and the provisioner as an administrator, so
/// whatever is copied here gains those rights. A build in a repository's
/// `target\release` that the agent built in the sandbox, or any folder that
/// lets the sandbox's principals write, could be swapped between the build
/// and the next install. Each of `sources` (a name and a path) must lie
/// outside `workspaces`, and neither it nor its folder may be owned or be
/// changeable by a principal of the sandbox.
#[cfg(windows)]
fn check_binary_sources(
    sources: &[(&str, &Path)],
    workspaces: &[PathBuf],
    runtime_sid: Option<&str>,
) -> Result<(), String> {
    let workspace_keys = workspaces
        .iter()
        .flat_map(|workspace| path_keys(workspace))
        .collect::<Vec<_>>();
    let untrusted = |sid: &str| {
        SANDBOX_PRINCIPALS.contains(&sid)
            || runtime_sid.is_some_and(|runtime| runtime.eq_ignore_ascii_case(sid))
            || is_sandbox_group(sid)
    };
    let advice = "install from a release folder outside every sandbox workspace that only you and administrators can change";
    for (name, path) in sources {
        let file = fs::canonicalize(path)
            .map(|resolved| strip_verbatim(&resolved))
            .map_err(|error| format!("cannot resolve the {name} {}: {error}", path.display()))?;
        let folder = file.parent().unwrap_or(&file).to_path_buf();
        if let Some(workspace) = first_containing(&path_keys(path), &workspace_keys) {
            return Err(format!(
                "the {name} in {} is inside the sandbox workspace {workspace}, where a sandboxed command could replace it before it is installed with administrator rights; {advice}",
                folder.display()
            ));
        }
        for object in [&file, &folder] {
            if let Some(writer) = untrusted_writer(&read_security(object)?, &untrusted) {
                return Err(format!(
                    "{} lets {} change it, so a sandboxed command could replace the {name} in {} before it is installed with administrator rights; {advice}",
                    object.display(),
                    describe_sid(writer),
                    folder.display()
                ));
            }
        }
    }
    Ok(())
}

/// Copies `source` to `destination` through a new file next to it, and
/// returns the SHA-256 of what was installed. The copy must hash like the
/// source did before copying, so a source replaced during the copy is
/// refused, and the destination is replaced in one step.
#[cfg(windows)]
fn stage_verified(source: &Path, destination: &Path) -> Result<String, String> {
    let expected = sha256(source)?;
    let folder = destination
        .parent()
        .ok_or_else(|| format!("{} has no parent", destination.display()))?;
    let name = destination
        .file_name()
        .ok_or_else(|| format!("{} has no file name", destination.display()))?;
    let temp = folder.join(format!(
        ".{}.{}.staging",
        name.to_string_lossy(),
        uuid::Uuid::new_v4().simple()
    ));
    let result = (|| {
        fs::copy(source, &temp)
            .map_err(|error| format!("cannot copy {}: {error}", source.display()))?;
        // A read-only copy could not be replaced by the next upgrade.
        let mut permissions = fs::metadata(&temp)
            .map_err(|error| format!("cannot inspect {}: {error}", temp.display()))?
            .permissions();
        if permissions.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            fs::set_permissions(&temp, permissions)
                .map_err(|error| format!("cannot change {}: {error}", temp.display()))?;
        }
        let staged = sha256(&temp)?;
        if staged != expected {
            return Err(format!(
                "{} changed while it was copied; nothing was installed from it",
                source.display()
            ));
        }
        crate::setup::atomic_replace(&temp, destination)
            .map_err(|error| format!("cannot stage {}: {error}", destination.display()))?;
        Ok(staged)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Why `root`, a normalized path, cannot hold the installation: it must be a
/// folder below the root of a drive, outside the user profiles (`profiles`).
#[cfg(windows)]
fn install_root_location_error(root: &str, profiles: &str) -> Option<String> {
    if root.len() <= 3 || root.as_bytes().get(1) != Some(&b':') {
        return Some(format!(
            "the install root must be a folder below the root of a local drive: {root}"
        ));
    }
    if is_same_or_child(root, profiles) || is_same_or_child(profiles, root) {
        return Some(format!(
            "the install root must not be in the user profiles folder: {root}"
        ));
    }
    None
}

/// Whether the drive of `root`, a normalized path, is a fixed local drive.
#[cfg(windows)]
fn is_fixed_drive(root: &str) -> bool {
    // DRIVE_FIXED, from a windows-sys feature this crate does not otherwise need.
    const DRIVE_FIXED: u32 = 3;
    let Some(drive) = root.get(..3) else {
        return false;
    };
    let drive = drive.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    unsafe { GetDriveTypeW(drive.as_ptr()) == DRIVE_FIXED }
}

/// The folder holding the user profiles, normally `C:\Users`.
#[cfg(windows)]
fn profiles_folder() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .and_then(|profile| PathBuf::from(profile).parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(r"C:\Users"))
}

/// Every match of `where.exe name`, in `PATH` order.
#[cfg(windows)]
fn find_tools(name: &str) -> Vec<PathBuf> {
    let Ok(output) = Command::new("where.exe").arg(name).output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect()
}

#[cfg(windows)]
fn find_tool(name: &str) -> Option<PathBuf> {
    find_tools(name).into_iter().next()
}

/// Git for Windows does not put bash.exe on PATH by default, so `where.exe`
/// alone misses the most common install. Check its machine-wide locations
/// first, in the same order Vanora uses for its own bash tool. Only a Git for
/// Windows bash is taken (see [`is_git_for_windows_bash`]).
#[cfg(windows)]
fn find_bash() -> Option<PathBuf> {
    ["ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|root| PathBuf::from(root).join(r"Git\bin\bash.exe"))
        .chain(std::iter::once_with(|| find_tools("bash")).flatten())
        .find(|path| {
            path.is_file() && is_git_for_windows_bash(path, &|candidate| candidate.is_file())
        })
}

/// Whether `path` is the `bash.exe` of Git for Windows: `<git>\bin\bash.exe`
/// or `<git>\usr\bin\bash.exe`, with Git's own `git.exe` in `<git>\cmd` or
/// `<git>\bin` (`exists` tells whether a file exists).
///
/// `where bash` also finds `System32\bash.exe`, the WSL launcher, which would
/// run sandboxed commands in a Linux distribution that the sandbox's token,
/// Job object and firewall filters do not confine, and App Execution aliases
/// in `WindowsApps`, which run only for the user who installed them. Neither
/// may become the registered `bash`.
#[cfg(windows)]
fn is_git_for_windows_bash(path: &Path, exists: &dyn Fn(&Path) -> bool) -> bool {
    let named = |path: &Path, name: &str| {
        path.file_name()
            .is_some_and(|file| file.eq_ignore_ascii_case(name))
    };
    if !path.is_absolute() || !named(path, "bash.exe") {
        return false;
    }
    if path.components().any(|part| {
        ["System32", "SysWOW64", "Sysnative", "WindowsApps"]
            .iter()
            .any(|system| part.as_os_str().eq_ignore_ascii_case(system))
    }) {
        return false;
    }
    let Some(bin) = path.parent().filter(|bin| named(bin, "bin")) else {
        return false;
    };
    let Some(mut git) = bin.parent() else {
        return false;
    };
    if named(git, "usr") {
        let Some(parent) = git.parent() else {
            return false;
        };
        git = parent;
    }
    exists(&git.join("cmd").join("git.exe")) || exists(&git.join("bin").join("git.exe"))
}

/// A random password that meets Windows' complexity rules.
#[cfg(windows)]
fn new_password() -> String {
    format!(
        "Vanora-{}-{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Creates the runtime and offline accounts where they are missing, and
/// returns the SIDs of the runtime account and of the caller. A new account
/// gets a random password that is stored nowhere: [`replace_runtime_password`]
/// sets the one the service logs on with, and nothing logs on as the offline
/// account.
#[cfg(windows)]
fn ensure_accounts() -> Result<(String, String), String> {
    let script = format!(
        concat!(
            "$ErrorActionPreference='Stop';$p=ConvertTo-SecureString {password} -AsPlainText -Force;",
            "foreach($n in @({runtime},{offline})){{",
            "$u=Get-LocalUser -Name $n -ErrorAction SilentlyContinue;",
            "if($null -eq $u){{New-LocalUser -Name $n -Password $p -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword | Out-Null}}}};",
            "$sid=(Get-LocalUser -Name {runtime}).SID.Value;Write-Output $sid"
        ),
        password = ps_literal(&new_password()),
        runtime = ps_literal(RUNTIME_ACCOUNT),
        offline = ps_literal(OFFLINE_ACCOUNT),
    );
    let sid = run_powershell(&script)?;
    if !is_sid_text(&sid) {
        return Err(format!("runtime account SID was not returned: {sid}"));
    }
    let caller =
        run_powershell("[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value")?;
    if !is_sid_text(&caller) {
        return Err(format!("caller SID was not returned: {caller}"));
    }
    Ok((sid, caller))
}

/// Whether `text` has the form of a SID string, so it can go into SDDL as is.
#[cfg(windows)]
fn is_sid_text(text: &str) -> bool {
    text.strip_prefix("S-1-").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .split('-')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// Sets the runtime account's password: one change of the account database,
/// which either happens or leaves the password as it was.
#[cfg(windows)]
fn set_runtime_password(password: &str) -> Result<(), String> {
    run_powershell(&format!(
        concat!(
            "$ErrorActionPreference='Stop';$p=ConvertTo-SecureString {password} -AsPlainText -Force;",
            "Set-LocalUser -Name {runtime} -Password $p"
        ),
        password = ps_literal(password),
        runtime = ps_literal(RUNTIME_ACCOUNT),
    ))
    .map(|_| ())
}

/// Gives the runtime account a new password and stores it in
/// `state\password.dpapi`, ordered so that the stored secret and the account
/// never disagree: the new secret goes to a pending file first, then the
/// password is set, and only then does the pending file replace the stored
/// one. When the password cannot be set, the stored secret still matches the
/// account. When the replacement fails, the previous password is set again.
#[cfg(windows)]
fn replace_runtime_password(state: &Path) -> Result<(), String> {
    let password = new_password();
    let protected = protect_machine(password.as_bytes(), &[]).map_err(|error| error.to_string())?;
    let stored = state.join("password.dpapi");
    let pending = state.join(format!(
        "password.dpapi.{}.pending",
        uuid::Uuid::new_v4().simple()
    ));
    if let Err(error) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pending)
        .and_then(|mut file| {
            file.write_all(protected.as_slice())
                .and_then(|_| file.sync_all())
        })
    {
        let _ = fs::remove_file(&pending);
        return Err(format!("cannot write {}: {error}", pending.display()));
    }
    if let Err(error) = set_runtime_password(&password) {
        let _ = fs::remove_file(&pending);
        return Err(format!(
            "cannot set the password of {RUNTIME_ACCOUNT}; the stored password still matches it: {error}"
        ));
    }
    let Err(error) = crate::setup::atomic_replace(&pending, &stored) else {
        return Ok(());
    };
    let previous = fs::read(&stored)
        .ok()
        .and_then(|bytes| unprotect_machine(&bytes, &[]).ok())
        .and_then(|secret| String::from_utf8(secret.as_slice().to_vec()).ok());
    match previous.map(|previous| set_runtime_password(&previous)) {
        Some(Ok(())) => {
            let _ = fs::remove_file(&pending);
            Err(format!(
                "cannot store the new password in {} ({error}); the previous password was set again",
                stored.display()
            ))
        }
        _ => Err(format!(
            "cannot store the new password in {} ({error}); the account has the password in {}: rename that file to password.dpapi",
            stored.display(),
            pending.display()
        )),
    }
}

/// Owners that may hold the install root and every folder above it: SYSTEM,
/// Administrators and TrustedInstaller.
#[cfg(windows)]
const TRUSTED_OWNERS: &[&str] = &[
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

/// Refuses an install root that has, or lies below, a folder owned by anyone
/// else than [`TRUSTED_OWNERS`]. An owner can always rewrite an object's
/// permissions, and `C:\ProgramData` lets any user create folders, so a user
/// who created `C:\ProgramData\Vanora` before the first install could later
/// replace the broker, which runs as LocalSystem. Folders that do not exist
/// yet are skipped; [`create_install_root`] creates them with a trusted owner.
#[cfg(windows)]
fn check_install_root_owners(root: &Path) -> Result<(), String> {
    for folder in root.ancestors() {
        match fs::symlink_metadata(folder) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("cannot inspect {}: {error}", folder.display())),
        }
        let owner = read_security(folder)?.owner;
        if !TRUSTED_OWNERS
            .iter()
            .any(|trusted| trusted.eq_ignore_ascii_case(&owner))
        {
            return Err(format!(
                "{} is owned by {}, not by SYSTEM, Administrators or TrustedInstaller, so its owner could replace the sandbox service, which runs as LocalSystem; check what it holds, then delete it or make Administrators its owner (icacls \"{}\" /setowner *S-1-5-32-544), and retry",
                folder.display(),
                describe_sid(&owner),
                folder.display()
            ));
        }
    }
    Ok(())
}

/// Creates the missing folders of `root`, outermost first, each owned by
/// Administrators, then checks the owners of all of them. The install root
/// starts out closed to everyone but SYSTEM and Administrators; a new folder
/// above it keeps the permissions it inherits. A folder that someone else
/// creates in between is not adopted: creating it fails, and the owner check
/// judges the folder that is there.
#[cfg(windows)]
fn create_install_root(root: &Path) -> Result<(), String> {
    let missing = root
        .ancestors()
        .take_while(|folder| fs::symlink_metadata(folder).is_err())
        .collect::<Vec<_>>();
    for folder in missing.into_iter().rev() {
        let sddl = if folder == root {
            format!("O:BA{CLOSED_DACL}")
        } else {
            "O:BA".to_owned()
        };
        let descriptor = SecurityDescriptor::parse(&sddl)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        if unsafe { CreateDirectoryW(wide_path(folder).as_ptr(), &attributes) } == 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(format!("cannot create {}: {error}", folder.display()));
            }
        }
    }
    check_install_root_owners(root)
}

/// The DACL of a folder only SYSTEM and Administrators may use, inherited by
/// everything below it.
#[cfg(windows)]
const CLOSED_DACL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// [`CLOSED_DACL`] plus read and execute for the runtime account.
#[cfg(windows)]
fn readable_dacl(runtime_sid: &str) -> String {
    format!("{CLOSED_DACL}(A;OICI;0x1200a9;;;{runtime_sid})")
}

/// Gives the installation exactly its permissions, whatever it held before.
///
/// Administrators become the owner of the root and of everything below it,
/// and the root gets a protected DACL with the intended entries only; every
/// object below loses its explicit entries and inherits. Then `state` and
/// `temp` become closed folders, and the root, `runner` and `broker` let the
/// runtime account read and run. Session temps live below `temp`, which must
/// not inherit the account's read grant on the root: every session's token
/// holds the account SID, so each could list and read the others' temp. A
/// session reaches its own temp through the grants the broker gives it.
///
/// The service is stopped while this runs, so no sandboxed command can add a
/// link below the root, and links already there are removed first (see
/// [`remove_links_below`]).
#[cfg(windows)]
fn secure_install_root(root: &Path, runtime_sid: &str) -> Result<(), String> {
    if !is_sid_text(runtime_sid) {
        return Err(format!("invalid runtime account SID: {runtime_sid}"));
    }
    for link in remove_links_below(root)? {
        print_err(&format!(
            "sandbox-provisioner: removed the link {} from the installation",
            link.display()
        ));
    }
    for name in ["state", "runner", "broker", "temp"] {
        let folder = root.join(name);
        if let Err(error) = fs::create_dir(&folder) {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(format!("cannot create {}: {error}", folder.display()));
            }
        }
    }
    // Objects whose permissions shut administrators out can only be re-owned
    // with these privileges; whoever could write them could have set that.
    enable_privileges(&["SeTakeOwnershipPrivilege", "SeRestorePrivilege"]);
    reset_tree(root, &format!("O:BA{CLOSED_DACL}"))?;
    let readable = readable_dacl(runtime_sid);
    for (name, dacl) in [
        ("state", CLOSED_DACL),
        ("temp", CLOSED_DACL),
        ("runner", readable.as_str()),
        ("broker", readable.as_str()),
    ] {
        set_protected_dacl(&root.join(name), dacl)?;
    }
    set_protected_dacl(root, &readable)
}

/// Removes every link (symbolic link or junction) below `root`, never
/// following one, and returns what it removed. Nothing the installation
/// keeps is a link, but a sandboxed command can make one in its temp folder,
/// and the broker may move one into the quarantine; the permission reset of
/// [`secure_install_root`] and the deletion at uninstall walk the tree as an
/// administrator and must not be led out of it. Removing a link leaves its
/// target alone.
#[cfg(windows)]
fn remove_links_below(root: &Path) -> Result<Vec<PathBuf>, String> {
    use std::os::windows::fs::FileTypeExt;
    let mut removed = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(folder) = pending.pop() {
        let entries = fs::read_dir(&folder)
            .map_err(|error| format!("cannot list {}: {error}", folder.display()))?;
        for entry in entries {
            let entry =
                entry.map_err(|error| format!("cannot list {}: {error}", folder.display()))?;
            let path = entry.path();
            // The type of the entry itself: a link is not followed.
            let kind = entry
                .file_type()
                .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
            if kind.is_symlink() {
                let removal = if kind.is_symlink_dir() {
                    fs::remove_dir(&path)
                } else {
                    fs::remove_file(&path)
                };
                removal.map_err(|error| {
                    format!("cannot remove the link {}: {error}", path.display())
                })?;
                removed.push(path);
            } else if kind.is_dir() {
                pending.push(path);
            }
        }
    }
    Ok(removed)
}

/// Enables `names` in the process token, as far as the token holds them.
#[cfg(windows)]
fn enable_privileges(names: &[&str]) {
    let mut token = std::ptr::null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return;
    }
    let token = Handle(token);
    for name in names {
        let name = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let mut luid = LUID::default();
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) } == 0 {
            continue;
        }
        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        unsafe {
            AdjustTokenPrivileges(
                token.0,
                0,
                &privileges,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
    }
}

/// Gives `root` the owner and the protected DACL of `sddl`, and every object
/// below it the same owner and only the entries it inherits.
#[cfg(windows)]
fn reset_tree(root: &Path, sddl: &str) -> Result<(), String> {
    /// Records the objects the reset could not change, and goes on.
    unsafe extern "system" fn record_failure(
        name: windows_sys::core::PCWSTR,
        status: u32,
        invoke: *mut PROG_INVOKE_SETTING,
        failures: *const std::ffi::c_void,
        _security_set: windows_sys::core::BOOL,
    ) {
        if status != 0 && !name.is_null() && !failures.is_null() {
            let failures = unsafe { &*failures.cast::<std::cell::RefCell<Vec<String>>>() };
            if let Ok(mut failures) = failures.try_borrow_mut() {
                failures.push(format!("{}: Windows error {status}", unsafe {
                    from_wide(name)
                }));
            }
        }
        if !invoke.is_null() {
            unsafe { *invoke = ProgressInvokeOnError };
        }
    }
    let descriptor = SecurityDescriptor::parse(sddl)?;
    let failures = std::cell::RefCell::new(Vec::<String>::new());
    let status = unsafe {
        TreeResetNamedSecurityInfoW(
            wide_path(root).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor.owner()?,
            std::ptr::null_mut(),
            descriptor.dacl()?,
            std::ptr::null(),
            0,
            Some(record_failure),
            ProgressInvokeOnError,
            (&failures as *const std::cell::RefCell<Vec<String>>).cast(),
        )
    };
    let failures = failures.into_inner();
    if status != 0 || !failures.is_empty() {
        return Err(format!(
            "cannot reset the permissions of {} (Windows error {status}): {}",
            root.display(),
            failures.join("; ")
        ));
    }
    Ok(())
}

/// Gives `path` the protected DACL of `sddl`; objects below it inherit it.
#[cfg(windows)]
fn set_protected_dacl(path: &Path, sddl: &str) -> Result<(), String> {
    let descriptor = SecurityDescriptor::parse(sddl)?;
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path(path).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            descriptor.dacl()?,
            std::ptr::null(),
        )
    };
    if status != 0 {
        return Err(format!(
            "cannot set the permissions of {}: Windows error {status}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn update_batch_logon_right(account_sid: &str, remove: bool) -> Result<(), String> {
    let encoded: Vec<u16> = account_sid.encode_utf16().chain(Some(0)).collect();
    let mut sid = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(encoded.as_ptr(), &mut sid) } == 0 {
        return Err(format!("invalid account SID: {}", unsafe {
            GetLastError()
        }));
    }
    let attributes = LSA_OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>() as u32,
        ..Default::default()
    };
    let mut policy = 0;
    let status = unsafe {
        LsaOpenPolicy(
            std::ptr::null(),
            &attributes,
            (POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT) as u32,
            &mut policy,
        )
    };
    if status != 0 {
        unsafe {
            LocalFree(sid);
        }
        return Err(format!("LsaOpenPolicy: {}", unsafe {
            LsaNtStatusToWinError(status)
        }));
    }
    let mut name: Vec<u16> = "SeBatchLogonRight".encode_utf16().chain(Some(0)).collect();
    let right = LSA_UNICODE_STRING {
        Length: ((name.len() - 1) * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_mut_ptr(),
    };
    let status = unsafe {
        if remove {
            LsaRemoveAccountRights(policy, sid, false, &right, 1)
        } else {
            LsaAddAccountRights(policy, sid, &right, 1)
        }
    };
    let code = unsafe { LsaNtStatusToWinError(status) };
    unsafe {
        LsaClose(policy);
        LocalFree(sid);
    }
    if status == 0 || (remove && code == 2) {
        Ok(())
    } else {
        Err(format!("LSA batch-logon right update: {code}"))
    }
}

#[cfg(windows)]
fn registered_tools(system_root: &Path, root: &Path) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "tool_id": "powershell",
            "command_name": "powershell",
            "absolute_executable": system_root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
            "runtime_roots": [system_root],
            "policy_compatible": true,
            "prefix_args": [],
            "launcher_kind": "direct"
        }),
        json!({
            "tool_id": "cmd",
            "command_name": "cmd",
            "absolute_executable": system_root.join(r"System32\cmd.exe"),
            "runtime_roots": [system_root],
            "policy_compatible": true,
            "prefix_args": [],
            "launcher_kind": "direct"
        }),
    ];
    for (name, path) in [
        ("bash", find_bash()),
        ("node", find_tool("node")),
        ("git", find_tool("git")),
    ] {
        if let Some(path) = path {
            tools.push(json!({
                "tool_id": name,
                "command_name": name,
                "absolute_executable": path,
                "runtime_roots": [path.parent().unwrap_or(root)],
                "policy_compatible": true,
                "prefix_args": [],
                "launcher_kind": "direct"
            }));
        }
    }
    tools
}

/// One read/execute grant for the runtime account on a user-selected tool
/// directory, such as `%USERPROFILE%\scoop\apps\git`.
///
/// The snapshot-acl backend restricts writes only, so a workload can read what
/// the runtime account can read. User profiles grant that account nothing,
/// which hides every tool installed below them. Each root therefore gets one
/// inheritable ACE for the account. The profile owner holds WRITE_DAC on these
/// directories, so `--sync-tool-roots` runs without elevation. Its record
/// lists every root that may hold a grant so later runs can remove it.
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolRootGrant {
    root: PathBuf,
    account_sid: String,
}

#[cfg(windows)]
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolRootRecord {
    schema_version: u32,
    grants: Vec<ToolRootGrant>,
    /// Directories between a profile and a tool root that hold an
    /// attribute-read grant (see `profile_ancestors`).
    #[serde(default)]
    ancestors: Vec<ToolRootGrant>,
}

#[cfg(windows)]
fn normalize_path(path: &Path) -> Result<String, String> {
    normalize_windows_path(&path.to_string_lossy()).map_err(|error| error.to_string())
}

/// What a tool root may not expose: every user profile and its AppData
/// folders as a whole, the managed install root, and the host's agent
/// directory, which holds the tool-root record and the host's credentials.
#[cfg(windows)]
struct ToolRootScope {
    profiles: String,
    protected: Vec<String>,
}

#[cfg(windows)]
impl ToolRootScope {
    fn new(record: &Path) -> Result<Self, String> {
        let agent_dir = record
            .parent()
            .filter(|_| record.is_absolute())
            .ok_or_else(|| {
                format!(
                    "tool-root record must be an absolute file path: {}",
                    record.display()
                )
            })?;
        Ok(Self {
            profiles: normalize_path(&profiles_folder())?,
            protected: vec![
                normalize_path(Path::new(MANAGED_INSTALL_ROOT))?,
                normalize_path(agent_dir)?,
            ],
        })
    }

    fn check(&self, root: &str) -> Result<(), String> {
        check_tool_root_scope(root, &self.profiles, &self.protected)
    }

    /// Checks a recorded grant before an elevated uninstall revokes it. The
    /// record lies in the user's profile, where the user can edit it, so
    /// its account must be `account_sid` (the runtime account), and its folder
    /// must be one a sync could have granted: a tool root, or a folder between
    /// a profile and one (`ancestor`). A junction on the way must not lead
    /// elsewhere either, so the resolved folder must pass too.
    fn admit(
        &self,
        grant: &ToolRootGrant,
        ancestor: bool,
        account_sid: Option<&str>,
    ) -> Result<(), String> {
        if !account_sid.is_some_and(|sid| sid.eq_ignore_ascii_case(&grant.account_sid)) {
            return Err(format!(
                "{} names {}, not the sandbox account",
                grant.root.display(),
                grant.account_sid
            ));
        }
        let resolved = fs::canonicalize(&grant.root)
            .ok()
            .map(|resolved| strip_verbatim(&resolved));
        for path in std::iter::once(grant.root.as_path()).chain(resolved.as_deref()) {
            let key = normalize_path(path)?;
            if ancestor {
                check_tool_root_ancestor_scope(&key, &self.profiles, &self.protected)?;
            } else {
                self.check(&key)?;
            }
        }
        Ok(())
    }
}

/// Rejects a recorded profile ancestor (see `profile_ancestors`) that is not
/// strictly inside a profile, or that lies in a protected directory. All
/// inputs are normalized policy paths.
#[cfg(windows)]
fn check_tool_root_ancestor_scope(
    path: &str,
    profiles: &str,
    protected: &[String],
) -> Result<(), String> {
    let inside_profile = path
        .strip_prefix(profiles)
        .and_then(|rest| rest.strip_prefix('\\'))
        .is_some_and(|rest| rest.split('\\').filter(|part| !part.is_empty()).count() >= 2);
    if !inside_profile {
        return Err(format!("not a folder inside a user profile: {path}"));
    }
    if let Some(folder) = protected
        .iter()
        .find(|folder| is_same_or_child(path, folder))
    {
        return Err(format!("{path} lies in {folder}"));
    }
    Ok(())
}

/// Rejects roots that would expose a whole profile, its AppData folders, or a
/// protected directory. All inputs are normalized policy paths.
#[cfg(windows)]
fn check_tool_root_scope(root: &str, profiles: &str, protected: &[String]) -> Result<(), String> {
    if root.len() <= 3 || root.as_bytes().get(1) != Some(&b':') {
        return Err(format!(
            "tool root must be a local directory below a drive root: {root}"
        ));
    }
    if let Some(path) = protected
        .iter()
        .find(|path| is_same_or_child(root, path) || is_same_or_child(path, root))
    {
        return Err(format!("tool root overlaps {path}: {root}"));
    }
    if is_same_or_child(profiles, root) {
        return Err(format!(
            "tool root contains the user profiles directory: {root}"
        ));
    }
    let profile_parts = root
        .strip_prefix(profiles)
        .and_then(|rest| rest.strip_prefix('\\'))
        .map(|rest| rest.split('\\').collect::<Vec<_>>());
    if profile_parts.is_some_and(|parts| {
        matches!(
            parts.as_slice(),
            [_] | [_, "APPDATA"] | [_, "APPDATA", "LOCAL" | "LOCALLOW" | "ROAMING"]
        )
    }) {
        return Err(format!(
            "tool root exposes a whole profile or AppData folder; pass a tool directory inside it: {root}"
        ));
    }
    Ok(())
}

/// Validates every requested tool root and returns the resolved directories.
/// The list is the complete desired set for this run.
#[cfg(windows)]
fn resolve_tool_roots(requested: &[String], scope: &ToolRootScope) -> Result<Vec<PathBuf>, String> {
    use std::os::windows::fs::MetadataExt;
    let mut roots = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for raw in requested {
        scope.check(&normalize_path(Path::new(raw))?)?;
        let metadata = fs::symlink_metadata(raw)
            .map_err(|error| format!("cannot inspect tool root {raw}: {error}"))?;
        if !metadata.is_dir() {
            return Err(format!("tool root is not a directory: {raw}"));
        }
        // Scoop's `apps\<app>\current` is a junction that moves on every
        // update; a grant on its target would silently stop applying.
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(format!(
                "tool root is a reparse point; pass the directory that contains it: {raw}"
            ));
        }
        // A junction in an ancestor can make a narrow-looking path resolve to
        // a whole profile, so the resolved path must pass the same check.
        let canonical = fs::canonicalize(raw)
            .map_err(|error| format!("cannot resolve tool root {raw}: {error}"))?;
        let canonical = canonical.to_string_lossy();
        let canonical = PathBuf::from(canonical.strip_prefix(r"\\?\").unwrap_or(&canonical));
        let key = normalize_path(&canonical)?;
        scope.check(&key)?;
        if seen.insert(key) {
            roots.push(canonical);
        }
    }
    Ok(roots)
}

#[cfg(windows)]
fn load_tool_root_record(path: &Path) -> Result<ToolRootRecord, String> {
    if !path.exists() {
        return Ok(ToolRootRecord {
            schema_version: 1,
            grants: Vec::new(),
            ancestors: Vec::new(),
        });
    }
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let record: ToolRootRecord = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid tool-root record {}: {error}", path.display()))?;
    if record.schema_version != 1 {
        return Err(format!(
            "unsupported tool-root record schema in {}",
            path.display()
        ));
    }
    Ok(record)
}

#[cfg(windows)]
fn write_tool_root_record(
    path: &Path,
    grants: &[ToolRootGrant],
    ancestors: &[ToolRootGrant],
) -> Result<(), String> {
    let record = ToolRootRecord {
        schema_version: 1,
        grants: grants.to_vec(),
        ancestors: ancestors.to_vec(),
    };
    write_json(
        path,
        &serde_json::to_value(record).map_err(|error| error.to_string())?,
    )
}

/// The directories strictly between a user's profile and `root`, outermost
/// first; empty for a root outside `profiles`. The sandbox account can read a
/// profile's attributes because it may list the profiles directory, but it
/// can neither list the profile nor read anything below it, so resolving a
/// path in `root` (Node's `realpath` before it loads `npm-cli.js`) fails at
/// the first of these directories.
#[cfg(windows)]
fn profile_ancestors(root: &Path, profiles: &str) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    for ancestor in root.ancestors().skip(1) {
        let Some(parent) = ancestor.parent() else {
            return Ok(Vec::new());
        };
        if normalize_path(parent)? == profiles {
            found.reverse();
            return Ok(found);
        }
        found.push(ancestor.to_path_buf());
    }
    Ok(Vec::new())
}

/// The attribute-read grants `roots` need: their profile ancestors that no
/// root already covers, each once.
#[cfg(windows)]
fn ancestor_grants(roots: &[ToolRootGrant], profiles: &str) -> Result<Vec<ToolRootGrant>, String> {
    let covered = roots
        .iter()
        .map(|grant| normalize_path(&grant.root))
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen = std::collections::BTreeSet::new();
    let mut grants = Vec::new();
    for grant in roots {
        for ancestor in profile_ancestors(&grant.root, profiles)? {
            let key = normalize_path(&ancestor)?;
            if covered.iter().any(|root| is_same_or_child(&key, root)) || !seen.insert(key) {
                continue;
            }
            grants.push(ToolRootGrant {
                root: ancestor,
                account_sid: grant.account_sid.clone(),
            });
        }
    }
    Ok(grants)
}

#[cfg(windows)]
fn icacls(root: &Path, args: &[String]) -> Result<(), String> {
    let output = Command::new("icacls.exe")
        .arg(root)
        .args(args)
        .output()
        .map_err(|error| format!("cannot start icacls: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "icacls {} failed with {}: {} {}",
        root.display(),
        output.status,
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

#[cfg(windows)]
#[derive(Debug, Default, Serialize)]
struct ToolRootSync {
    granted: Vec<PathBuf>,
    unchanged: Vec<PathBuf>,
    revoked: Vec<PathBuf>,
    failed: Vec<String>,
    /// Profile ancestors that gained or lost their attribute-read grant.
    ancestors_granted: Vec<PathBuf>,
    ancestors_revoked: Vec<PathBuf>,
    /// Recorded entries that were refused and dropped from the record
    /// without touching their folder (see `ToolRootScope::admit`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skipped: Vec<String>,
}

/// Makes `desired` the complete set of tool-root grants. The record is
/// written before any ACL change and lists every root that may hold a grant,
/// so the next sync or uninstall finishes an interrupted run. A root that
/// already holds its grant is left alone: re-granting would re-propagate
/// inheritance through every file below it. One root's failure does not stop
/// the others; failed revocations stay in the record. `ancestors` are the
/// attribute-read grants the desired roots need (see `ancestor_grants`).
#[cfg(windows)]
fn reconcile_tool_roots(
    record: &Path,
    desired: &[ToolRootGrant],
    ancestors: &[ToolRootGrant],
) -> Result<ToolRootSync, String> {
    reconcile_tool_roots_admitting(record, desired, ancestors, &|_, _| Ok(()))
}

/// [`reconcile_tool_roots`], acting only on recorded entries that `admit`
/// accepts (it is told whether an entry is a profile ancestor). The others
/// are listed in `skipped` and dropped from the record.
#[cfg(windows)]
fn reconcile_tool_roots_admitting(
    record: &Path,
    desired: &[ToolRootGrant],
    ancestors: &[ToolRootGrant],
    admit: &dyn Fn(&ToolRootGrant, bool) -> Result<(), String>,
) -> Result<ToolRootSync, String> {
    let ToolRootRecord {
        grants: previous,
        ancestors: previous_ancestors,
        ..
    } = load_tool_root_record(record)?;
    let mut sync = ToolRootSync::default();
    let mut admitted = |grants: Vec<ToolRootGrant>, ancestor: bool| {
        grants
            .into_iter()
            .filter(|grant| match admit(grant, ancestor) {
                Ok(()) => true,
                Err(error) => {
                    sync.skipped.push(error);
                    false
                }
            })
            .collect::<Vec<_>>()
    };
    let previous = admitted(previous, false);
    let previous_ancestors = admitted(previous_ancestors, true);
    if previous.is_empty()
        && desired.is_empty()
        && previous_ancestors.is_empty()
        && ancestors.is_empty()
        && sync.skipped.is_empty()
    {
        return Ok(sync);
    }
    let union = |old: &[ToolRootGrant], new: &[ToolRootGrant]| {
        let mut all = old.to_vec();
        all.extend(new.iter().filter(|grant| !old.contains(grant)).cloned());
        all
    };
    write_tool_root_record(
        record,
        &union(&previous, desired),
        &union(&previous_ancestors, ancestors),
    )?;
    let mut kept = Vec::new();
    for grant in previous.iter().filter(|grant| !desired.contains(grant)) {
        // A deleted directory holds no grant.
        if !grant.root.exists() {
            continue;
        }
        match icacls(
            &grant.root,
            &["/remove:g".into(), format!("*{}", grant.account_sid)],
        ) {
            Ok(()) => sync.revoked.push(grant.root.clone()),
            Err(error) => {
                sync.failed.push(error);
                kept.push(grant.clone());
            }
        }
    }
    // Revoking removes every allow ACE of the account on the directory, so
    // it runs before the root grants: a former ancestor may be a root now.
    let mut kept_ancestors = Vec::new();
    for grant in previous_ancestors
        .iter()
        .filter(|grant| !ancestors.contains(grant))
    {
        if !grant.root.exists() {
            continue;
        }
        // A former ancestor that became a root keeps its ACEs for the root grant.
        let result = if desired.iter().any(|root| root.root == grant.root) {
            Ok(())
        } else {
            remove_attribute_read_grant(&grant.root.to_string_lossy(), &grant.account_sid)
        };
        match result {
            Ok(()) => sync.ancestors_revoked.push(grant.root.clone()),
            Err(error) => {
                sync.failed.push(format!(
                    "cannot revoke the attribute grant on {}: {error}",
                    grant.root.display()
                ));
                kept_ancestors.push(grant.clone());
            }
        }
    }
    for grant in desired {
        let root = grant.root.to_string_lossy();
        match has_inheritable_allow_ace(&root, &grant.account_sid, READ_ROOT_PERMISSIONS) {
            Ok(true) => {
                sync.unchanged.push(grant.root.clone());
                continue;
            }
            Ok(false) => {}
            Err(error) => {
                sync.failed
                    .push(format!("cannot read the DACL of {root}: {error}"));
                continue;
            }
        }
        match icacls(
            &grant.root,
            &[
                "/grant:r".into(),
                format!("*{}:(OI)(CI)(RX)", grant.account_sid),
            ],
        ) {
            Ok(()) => sync.granted.push(grant.root.clone()),
            Err(error) => sync.failed.push(error),
        }
    }
    for grant in ancestors {
        match ensure_attribute_read_grant(&grant.root.to_string_lossy(), &grant.account_sid) {
            Ok(true) => sync.ancestors_granted.push(grant.root.clone()),
            Ok(false) => {}
            Err(error) => sync.failed.push(format!(
                "cannot grant attribute reads on {}: {error}",
                grant.root.display()
            )),
        }
    }
    kept.extend(desired.iter().cloned());
    kept_ancestors.extend(ancestors.iter().cloned());
    write_tool_root_record(record, &kept, &kept_ancestors)?;
    Ok(sync)
}

/// Resolves a local account or group, qualified with the computer name so a
/// same-named domain principal never matches.
#[cfg(windows)]
fn local_principal_sid(name: &str) -> Result<Option<String>, String> {
    let name = std::env::var("COMPUTERNAME")
        .map(|computer| format!("{computer}\\{name}"))
        .unwrap_or_else(|_| name.into());
    lookup_local_account_sid(&name).map_err(|error| error.to_string())
}

#[cfg(windows)]
fn runtime_account_sid() -> Result<Option<String>, String> {
    local_principal_sid(RUNTIME_ACCOUNT)
}

/// The workspace the policy catalog in `state` was provisioned for, if any.
#[cfg(windows)]
fn provisioned_workspace(state: &Path) -> Option<PathBuf> {
    let catalog: Value =
        serde_json::from_slice(&fs::read(state.join("policies.json")).ok()?).ok()?;
    catalog
        .get("policies")?
        .as_array()?
        .iter()
        .filter(|grant| grant.get("template_only").and_then(Value::as_bool) != Some(true))
        .find_map(|grant| grant.get("policy")?.get("workspace")?.as_str())
        .map(PathBuf::from)
}

/// The folders the broker opened as workspaces at run time, recorded in
/// `state\workspaces.json`. Empty when the record is missing or unreadable.
#[cfg(windows)]
fn opened_workspaces(state: &Path) -> Vec<PathBuf> {
    fs::read(state.join("workspaces.json"))
        .ok()
        .and_then(|bytes| crate::workspace::WorkspaceRegistry::parse(&bytes).ok())
        .map(|registry| {
            registry
                .workspaces
                .into_iter()
                .map(|opened| PathBuf::from(opened.path))
                .collect()
        })
        .unwrap_or_default()
}

/// Removes what the broker keeps on `workspace` across sessions: the workspace
/// capability group's grant on the workspace and the account's delete guard on
/// its parent. Sessions no longer remove them, so uninstall and a change of
/// workspace must. Both removals propagate once through the affected tree.
#[cfg(windows)]
fn revoke_workspace_grants(workspace: &Path, account_sid: Option<&str>) -> Result<(), String> {
    if !workspace.is_dir() {
        return Ok(());
    }
    let key = CapabilitySet::for_workspace(&workspace.to_string_lossy())
        .map_err(|error| error.to_string())?
        .workspace_key;
    if let Some(group_sid) = local_principal_sid(&format!("AgentSandbox-{key}"))? {
        icacls(workspace, &["/remove:g".into(), format!("*{group_sid}")])?;
    }
    if let (Some(account_sid), Some(parent)) = (account_sid, workspace.parent()) {
        icacls(parent, &["/remove:d".into(), format!("*{account_sid}")])?;
    }
    if let Some(account_sid) = account_sid {
        // The delete guard on the folder of the workspace's denyWrite paths,
        // the workspace itself for the installed `.env`. Not inherited, so
        // removing it rewrites one DACL.
        icacls(workspace, &["/remove:d".into(), format!("*{account_sid}")])?;
        // The broker's read-only guard on the workspace's git metadata.
        for target in crate::git_metadata::git_metadata(workspace).unwrap_or_default() {
            let path = match &target {
                crate::git_metadata::GitMetadata::Directory(path)
                | crate::git_metadata::GitMetadata::File(path) => path,
            };
            icacls(path, &["/remove:d".into(), format!("*{account_sid}")])?;
        }
    }
    Ok(())
}

/// Grants the runtime account read/execute on every `--tool-root` and
/// revokes roots that are no longer listed. Needs no elevation.
#[cfg(windows)]
fn sync_tool_roots(args: &[String]) -> Result<(), String> {
    let record = PathBuf::from(required_argument(args, "--tool-roots-record")?);
    let scope = ToolRootScope::new(&record)?;
    let roots = resolve_tool_roots(&arguments(args, "--tool-root"), &scope)?;
    let account_sid = runtime_account_sid()?.ok_or_else(|| {
        format!("sandbox account {RUNTIME_ACCOUNT} does not exist; install the sandbox first")
    })?;
    let desired = roots
        .into_iter()
        .map(|root| ToolRootGrant {
            root,
            account_sid: account_sid.clone(),
        })
        .collect::<Vec<_>>();
    let ancestors = ancestor_grants(&desired, &scope.profiles)?;
    let sync = reconcile_tool_roots(&record, &desired, &ancestors)?;
    print_out(&serde_json::to_string_pretty(&sync).map_err(|error| error.to_string())?);
    if sync.failed.is_empty() {
        Ok(())
    } else {
        Err(sync.failed.join("; "))
    }
}

#[cfg(windows)]
#[derive(Debug, Serialize)]
struct ToolRootSuggestion {
    root: PathBuf,
    reason: String,
}

/// Maps a directory to the root a grant should cover: the directory itself,
/// or the parent of the first junction below `profile`. Scoop's
/// `apps\<app>\current` is a junction that moves on every update, so
/// `apps\<app>` is the stable root. Returns `None` for directories outside
/// `profile` or with a missing component.
#[cfg(windows)]
fn tool_root_for(dir: &Path, profile: &Path) -> Option<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    let dir_text = dir.to_string_lossy();
    let profile_text = profile.to_string_lossy();
    let profile_text = profile_text.trim_end_matches('\\');
    let prefix = dir_text.get(..profile_text.len())?;
    let relative = dir_text.get(profile_text.len()..)?.strip_prefix('\\')?;
    if !prefix.eq_ignore_ascii_case(profile_text) || relative.is_empty() {
        return None;
    }
    let mut current = profile.to_path_buf();
    for component in relative.split('\\').filter(|part| !part.is_empty()) {
        let next = current.join(component);
        let metadata = fs::symlink_metadata(&next).ok()?;
        if metadata.file_attributes() & 0x400 != 0 {
            return Some(current);
        }
        current = next;
    }
    Some(current)
}

/// Reads the target executable from a Scoop `.shim` file (`path = "..."`).
#[cfg(windows)]
fn shim_target(text: &str) -> Option<PathBuf> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "path").then(|| PathBuf::from(value.trim().trim_matches('"')))
    })
}

/// Proposes tool roots for the `PATH` directories below `profile`, and for the
/// targets of Scoop `.shim` files in them. Machine-wide directories are
/// already readable and are skipped. Candidates that fail the scope check or
/// sit inside another candidate are dropped.
#[cfg(windows)]
fn suggest_tool_roots(
    path_var: &std::ffi::OsStr,
    profile: &Path,
    rustup_home: &Path,
    scope: &ToolRootScope,
) -> Vec<ToolRootSuggestion> {
    let mut candidates = Vec::new();
    for entry in std::env::split_paths(path_var) {
        // App execution aliases in WindowsApps run only for the user who
        // installed the app, so granting them to another account is useless.
        if !entry.is_absolute()
            || entry
                .components()
                .any(|part| part.as_os_str().eq_ignore_ascii_case("WindowsApps"))
        {
            continue;
        }
        if let Some(root) = tool_root_for(&entry, profile) {
            candidates.push((root, format!("PATH entry {}", entry.display())));
        }
        let Ok(files) = fs::read_dir(&entry) else {
            continue;
        };
        for file in files.flatten() {
            let path = file.path();
            if !path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("shim"))
            {
                continue;
            }
            let root = fs::read_to_string(&path)
                .ok()
                .and_then(|text| shim_target(&text))
                .and_then(|target| target.parent().and_then(|dir| tool_root_for(dir, profile)));
            if let Some(root) = root {
                candidates.push((root, format!("shim {}", path.display())));
            }
        }
    }
    // rustup's proxies in .cargo\bin read their toolchains from RUSTUP_HOME.
    if rustup_home.is_dir()
        && candidates
            .iter()
            .any(|(root, _)| root.join("rustup.exe").is_file())
    {
        candidates.push((
            rustup_home.to_path_buf(),
            "toolchains for rustup proxies".into(),
        ));
    }
    let mut keyed = candidates
        .into_iter()
        .filter_map(|(root, reason)| {
            let key = normalize_path(&root).ok()?;
            scope.check(&key).ok()?;
            Some((key, root, reason))
        })
        .collect::<Vec<_>>();
    // An ancestor's key is a prefix of its descendants' keys, so it sorts first.
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    let mut kept: Vec<(String, PathBuf, String)> = Vec::new();
    for candidate in keyed {
        if !kept
            .iter()
            .any(|(key, _, _)| is_same_or_child(&candidate.0, key))
        {
            kept.push(candidate);
        }
    }
    kept.into_iter()
        .map(|(_, root, reason)| ToolRootSuggestion { root, reason })
        .collect()
}

#[cfg(windows)]
fn suggest_tool_roots_command(args: &[String]) -> Result<(), String> {
    let record = PathBuf::from(required_argument(args, "--tool-roots-record")?);
    let scope = ToolRootScope::new(&record)?;
    let profile = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .ok_or("USERPROFILE is not set")?;
    let path = std::env::var_os("PATH").unwrap_or_default();
    let rustup_home = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| profile.join(".rustup"));
    let suggestions = suggest_tool_roots(&path, &profile, &rustup_home, &scope);
    print_out(
        &serde_json::to_string_pretty(&json!({ "suggestions": suggestions }))
            .map_err(|error| error.to_string())?,
    );
    Ok(())
}

#[cfg(windows)]
fn checked_install_root(args: &[String]) -> Result<PathBuf, String> {
    use std::os::windows::fs::MetadataExt;
    let root = PathBuf::from(required_argument(args, "--install-root")?);
    let expected = PathBuf::from(r"C:\ProgramData\Vanora\Sandbox");
    if !root
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected.to_string_lossy())
    {
        return Err(
            "only the managed C:\\ProgramData\\Vanora\\Sandbox install root is supported".into(),
        );
    }
    for ancestor in root.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) if metadata.file_attributes() & 0x400 != 0 => {
                return Err("managed install path contains a reparse point".into());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot inspect managed install path: {error}")),
        }
    }
    // Only the managed root is accepted today; these checks keep a custom
    // root, should one be allowed, off removable and network drives and out
    // of the profiles, where its files would not be the provisioner's alone.
    let key = normalize_path(&root)?;
    if let Some(error) = install_root_location_error(&key, &normalize_path(&profiles_folder())?) {
        return Err(error);
    }
    if !is_fixed_drive(&key) {
        return Err(format!(
            "the install root must be on a fixed local drive: {}",
            root.display()
        ));
    }
    Ok(root)
}

#[cfg(windows)]
fn require_empty_recovery(path: &Path, operation: &str) -> Result<(), String> {
    if !path.exists() {
        return Err(format!(
            "{operation} requires an existing recovery registry: {}",
            path.display()
        ));
    }
    let journal: Value = serde_json::from_slice(
        &fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?,
    )
    .map_err(|error| format!("invalid recovery registry {}: {error}", path.display()))?;
    if journal
        .get("leases")
        .and_then(Value::as_array)
        .is_none_or(|leases| !leases.is_empty())
    {
        return Err(format!(
            "pending recovery leases must be reconciled before {operation}"
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn stop_service(service_name: &str) -> Result<(), String> {
    run_powershell(&format!(
        concat!(
            "$ErrorActionPreference='Stop';",
            "$s=Get-Service -Name {name} -ErrorAction Stop;",
            "if($s.Status -ne 'Stopped'){{Stop-Service -Name {name} -Force;",
            "$s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))}}"
        ),
        name = ps_literal(service_name),
    ))
    .map(|_| ())
}

/// Stops the service when it is installed; a missing service is not an error.
#[cfg(windows)]
fn stop_service_if_installed(service_name: &str) -> Result<(), String> {
    run_powershell(&format!(
        concat!(
            "$ErrorActionPreference='Stop';",
            "$s=Get-Service -Name {name} -ErrorAction SilentlyContinue;",
            "if($null -ne $s -and $s.Status -ne 'Stopped'){{Stop-Service -Name {name} -Force;",
            "$s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))}}"
        ),
        name = ps_literal(service_name),
    ))
    .map(|_| ())
}

#[cfg(windows)]
fn runner_processes() -> Result<Vec<String>, String> {
    let output = Command::new("tasklist.exe")
        .args([
            "/FI",
            "IMAGENAME eq sandbox-runner.exe",
            "/FO",
            "CSV",
            "/NH",
        ])
        .output()
        .map_err(|error| format!("cannot enumerate sandbox-runner processes: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "tasklist failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| {
            line.trim()
                .to_ascii_lowercase()
                .starts_with("\"sandbox-runner.exe\"")
        })
        .map(str::to_owned)
        .collect())
}

#[cfg(windows)]
fn wait_for_runners_to_exit() -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let processes = runner_processes()?;
        if processes.is_empty() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "sandbox-runner processes remained after service stop: {}",
                processes.join("; ")
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[cfg(windows)]
fn start_service_and_wait_ready(service_name: &str, service_state: &Path) -> Result<(), String> {
    run_powershell(&format!(
        concat!(
            "$ErrorActionPreference='Stop';",
            "Start-Service -Name {name};",
            "$deadline=(Get-Date).AddSeconds(60);",
            "do{{if(Test-Path -LiteralPath {state}){{",
            "$s=Get-Content -LiteralPath {state} -Raw | ConvertFrom-Json;",
            "if($s.lifecycle -eq 'ready'){{exit 0}};",
            "if($s.lifecycle -eq 'degraded'){{throw $s.error_message}}}};",
            "Start-Sleep -Milliseconds 250}}while((Get-Date)-lt $deadline);",
            "throw 'sandbox service did not reach ready'"
        ),
        name = ps_literal(service_name),
        state = ps_literal(&service_state.to_string_lossy()),
    ))
    .map(|_| ())
}

#[cfg(windows)]
fn backup_file(path: &Path, backup_dir: &Path) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    let name = path
        .file_name()
        .ok_or_else(|| format!("invalid managed filename: {}", path.display()))?;
    fs::copy(path, backup_dir.join(name))
        .map_err(|error| format!("cannot backup {}: {error}", path.display()))?;
    Ok(true)
}

#[cfg(windows)]
fn restore_file(path: &Path, backup_dir: &Path, existed: bool) -> Result<(), String> {
    let name = path
        .file_name()
        .ok_or_else(|| format!("invalid managed filename: {}", path.display()))?;
    let backup = backup_dir.join(name);
    if existed {
        fs::copy(&backup, path)
            .map_err(|error| format!("cannot restore {}: {error}", path.display()))?;
    } else if path.exists() {
        fs::remove_file(path)
            .map_err(|error| format!("cannot remove staged {}: {error}", path.display()))?;
    }
    Ok(())
}

/// The provisioner's own executable, which runs as an administrator and so
/// must come from a folder the sandbox cannot change either.
#[cfg(windows)]
fn provisioner_executable() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|error| format!("cannot locate sandbox-provisioner: {error}"))
}

#[cfg(windows)]
fn upgrade(args: &[String]) -> Result<(), String> {
    let install_root = checked_install_root(args)?;
    let broker = PathBuf::from(required_argument(args, "--broker")?);
    let runner_source = PathBuf::from(required_argument(args, "--runner")?);
    let service_name = argument(args, "--service-name").unwrap_or_else(|| SERVICE_NAME.into());
    crate::service_host::validate_service_name(&service_name).map_err(|error| error.to_string())?;
    if !broker.is_absolute() || !runner_source.is_absolute() {
        return Err("broker and runner must be absolute".into());
    }
    if !broker.is_file() || !runner_source.is_file() {
        return Err("broker and runner must exist".into());
    }
    check_install_root_owners(&install_root)?;

    let config_path = install_root.join("provisioning.json");
    let config = ProvisioningConfig::load(&config_path).map_err(|error| error.to_string())?;
    let expected_runner = install_root.join("runner").join("sandbox-runner.exe");
    if !config
        .runner_path
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected_runner.to_string_lossy())
    {
        return Err("provisioning runner path does not match the managed install layout".into());
    }
    let broker_staged = install_root.join("broker").join("sandbox-broker.exe");
    if !broker_staged.is_file() || !expected_runner.is_file() {
        return Err(
            "managed broker or runner is missing; use /sandbox reinstall to repair the install"
                .into(),
        );
    }
    require_empty_recovery(&config.recovery_registry, "upgrade")?;

    let state = install_root.join("state");
    let workspaces = sandbox_workspaces(&state, None);
    check_install_root_outside(&install_root, &workspaces)?;
    let runtime_sid = runtime_account_sid()?.ok_or_else(|| {
        format!(
            "sandbox account {RUNTIME_ACCOUNT} does not exist; use /sandbox reinstall to repair the install"
        )
    })?;
    let provisioner = provisioner_executable()?;
    check_binary_sources(
        &[
            ("broker", broker.as_path()),
            ("runner", runner_source.as_path()),
            ("provisioner", provisioner.as_path()),
        ],
        &workspaces,
        Some(runtime_sid.as_str()),
    )?;

    let marker_path = config.marker_path.clone();
    let backup_dir = state.join(format!(".upgrade-backup-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&backup_dir)
        .map_err(|error| format!("cannot create upgrade backup: {error}"))?;
    let broker_existed = backup_file(&broker_staged, &backup_dir)?;
    let runner_existed = backup_file(&expected_runner, &backup_dir)?;
    let marker_existed = backup_file(&marker_path, &backup_dir)?;
    let policy_path = config.policy_catalog_path.clone();
    let policy_existed = backup_file(&policy_path, &backup_dir)?;
    let mut service_stopped = false;

    let result = (|| {
        stop_service(&service_name)?;
        service_stopped = true;
        wait_for_runners_to_exit()?;
        require_empty_recovery(&config.recovery_registry, "upgrade")?;
        // Before anything is staged, the folders get exactly their owner and
        // permissions, whatever an earlier version or anyone else left.
        secure_install_root(&install_root, &runtime_sid)?;
        let runner_hash = stage_verified(&runner_source, &expected_runner)?;
        let broker_hash = stage_verified(&broker, &broker_staged)?;
        let mut catalog: Value = serde_json::from_slice(
            &fs::read(&policy_path)
                .map_err(|error| format!("cannot read {}: {error}", policy_path.display()))?,
        )
        .map_err(|error| format!("invalid policy catalog {}: {error}", policy_path.display()))?;
        if extend_policy_environment(&mut catalog)? {
            write_json(&policy_path, &catalog)?;
        }
        // Visual Studio may have been installed or updated since the last
        // time: its new telemetry helpers have no deny yet.
        deny_vc_telemetry_helpers(&runtime_sid);

        let mut marker = SetupSnapshot::load_trusted(&marker_path)
            .map_err(|error| error.to_string())?
            .marker;
        let previous_runner_hash = marker.installed_runner_hash.clone();
        let previous_broker_hash = marker.installed_broker_hash.clone();
        marker.installed_runner_hash = runner_hash.clone();
        marker.installed_broker_hash = Some(broker_hash.clone());
        marker
            .resolve()
            .map_err(|error| error.to_string())?
            .write_atomic(&marker_path)
            .map_err(|error| error.to_string())?;

        crate::service_host::configure_automatic_start(&service_name)
            .map_err(|error| error.to_string())?;
        start_service_and_wait_ready(&service_name, &config.service_state)?;
        service_stopped = false;
        print_out(
            &serde_json::to_string_pretty(&json!({
                "status": "upgraded",
                "service_name": service_name,
                "previous_runner_hash": previous_runner_hash,
                "runner_hash": runner_hash,
                "previous_broker_hash": previous_broker_hash,
                "broker_hash": broker_hash,
                "provisioning_config": config_path
            }))
            .map_err(|error| error.to_string())?,
        );
        Ok::<(), String>(())
    })();

    let Err(error) = result else {
        let _ = fs::remove_dir_all(&backup_dir);
        return Ok(());
    };
    if !service_stopped {
        // Nothing was replaced: the service was never stopped, or it came
        // back with the new files before a later step failed.
        let _ = fs::remove_dir_all(&backup_dir);
        return Err(format!("upgrade failed: {error}"));
    }
    // A service that started but did not become ready holds the broker image
    // open, so it is stopped again before the files are restored.
    let mut restore_errors = stop_service_if_installed(&service_name)
        .and_then(|_| wait_for_runners_to_exit())
        .err()
        .into_iter()
        .collect::<Vec<_>>();
    for (path, existed) in [
        (&broker_staged, broker_existed),
        (&expected_runner, runner_existed),
        (&marker_path, marker_existed),
        (&policy_path, policy_existed),
    ] {
        if let Err(restore_error) = restore_file(path, &backup_dir, existed) {
            restore_errors.push(restore_error);
        }
    }
    if !restore_errors.is_empty() {
        // The backup is the only copy of the previous version now.
        return Err(format!(
            "upgrade failed: {error}; restoring the previous version failed too: {}; the previous files are kept in {}, and the service stays stopped",
            restore_errors.join("; "),
            backup_dir.display()
        ));
    }
    let _ = fs::remove_dir_all(&backup_dir);
    match start_service_and_wait_ready(&service_name, &config.service_state) {
        Ok(()) => Err(format!(
            "upgrade failed and the previous version was restored: {error}"
        )),
        Err(start_error) => Err(format!(
            "upgrade failed and the previous version was restored, but the service did not start again: {error}; {start_error}"
        )),
    }
}

#[cfg(windows)]
fn provision(args: &[String]) -> Result<(), String> {
    let install_root = checked_install_root(args)?;
    let broker = PathBuf::from(required_argument(args, "--broker")?);
    let runner_source = PathBuf::from(required_argument(args, "--runner")?);
    let workspace = args
        .iter()
        .any(|arg| arg == "--workspace")
        .then(|| required_argument(args, "--workspace").map(PathBuf::from))
        .transpose()?;
    let pipe = argument(args, "--pipe").unwrap_or_else(|| r"\\.\pipe\agent-sandbox-control".into());
    let service_name = argument(args, "--service-name").unwrap_or_else(|| SERVICE_NAME.into());
    if !install_root.is_absolute()
        || !broker.is_absolute()
        || !runner_source.is_absolute()
        || workspace.as_ref().is_some_and(|path| !path.is_absolute())
    {
        return Err("install-root, broker, runner and workspace must be absolute".into());
    }
    if !broker.is_file()
        || !runner_source.is_file()
        || workspace.as_ref().is_some_and(|path| !path.is_dir())
    {
        return Err("broker, runner and workspace must exist".into());
    }
    // Everything that can refuse the install without changing anything runs
    // before the service is stopped.
    check_install_root_owners(&install_root)?;
    let state = install_root.join("state");
    let workspaces = sandbox_workspaces(&state, workspace.as_deref());
    check_install_root_outside(&install_root, &workspaces)?;
    let provisioner = provisioner_executable()?;
    check_binary_sources(
        &[
            ("broker", broker.as_path()),
            ("runner", runner_source.as_path()),
            ("provisioner", provisioner.as_path()),
        ],
        &workspaces,
        runtime_account_sid()?.as_deref(),
    )?;
    let reinstall = args.iter().any(|arg| arg == "--reinstall");
    // A running service holds the broker and runner images open, so they
    // cannot be replaced below. Stopping it also releases its sessions, which
    // empties the recovery journal checked next.
    if reinstall {
        stop_service_if_installed(&service_name)?;
        wait_for_runners_to_exit()?;
    }
    // Never erase evidence or recovery authority during a reinstall.
    let recovery = install_root.join("state/recovery.json");
    if recovery.exists() {
        let journal: Value =
            serde_json::from_slice(&fs::read(&recovery).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        if journal
            .get("leases")
            .and_then(Value::as_array)
            .is_none_or(|leases| !leases.is_empty())
        {
            return Err("pending recovery leases must be reconciled before reinstall".into());
        }
    }
    // The folders exist, owned by Administrators and with exactly their
    // permissions, before anything is staged in them.
    create_install_root(&install_root)?;
    let (runtime_sid, caller_sid) = ensure_accounts()?;
    update_batch_logon_right(&runtime_sid, false)?;
    secure_install_root(&install_root, &runtime_sid)?;
    let runner = install_root.join("runner").join("sandbox-runner.exe");
    let runner_hash = stage_verified(&runner_source, &runner)?;
    let broker_staged = install_root.join("broker").join("sandbox-broker.exe");
    let broker_hash = stage_verified(&broker, &broker_staged)?;
    replace_runtime_password(&state)?;
    let marker = SetupMarker {
        schema_version: SETUP_SCHEMA_VERSION,
        runtime_version: "vanora-managed".into(),
        offline_account: OFFLINE_ACCOUNT.into(),
        online_account: RUNTIME_ACCOUNT.into(),
        firewall_rule_version: "vanora-managed-1".into(),
        proxy_ports: Vec::new(),
        allow_local_binding: false,
        installed_runner_hash: runner_hash.clone(),
        installed_broker_hash: Some(broker_hash.clone()),
    };
    marker
        .resolve()
        .map_err(|error| error.to_string())?
        .write_atomic(state.join("setup.json"))
        .map_err(|error| error.to_string())?;
    write_json(
        &state.join("capabilities.json"),
        &json!({"schema_version": 1, "leases": []}),
    )?;
    write_json(
        &state.join("recovery.json"),
        &json!({"schema_version": 1, "leases": []}),
    )?;

    let system_root =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()));
    let temp_root = install_root.join("temp");
    let template_root = install_root.join("workspace-template");
    let (policy, policy_note) = installed_policy_catalog(
        &state,
        workspace.as_deref(),
        &template_root,
        &system_root,
        &caller_sid,
    )?;
    // Moving to another workspace: the old one must not keep the broker's
    // persistent grant and guard.
    if let Some((workspace, previous)) = workspace.as_ref().zip(provisioned_workspace(&state)) {
        if normalize_path(&previous)? != normalize_path(workspace)? {
            revoke_workspace_grants(&previous, Some(&runtime_sid))?;
        }
    }
    write_json(&state.join("policies.json"), &policy)?;
    let tools = registered_tools(&system_root, &install_root);
    let config = json!({
        "schema_version": 2,
        "runtime_version": "vanora-managed",
        "marker_path": state.join("setup.json"),
        "runner_path": runner,
        "protected_password_path": state.join("password.dpapi"),
        "account_name": RUNTIME_ACCOUNT,
        "account_domain": Value::Null,
        "temp_root": temp_root,
        "recovery_registry": state.join("recovery.json"),
        "capability_registry": state.join("capabilities.json"),
        "service_state": state.join("service-state.json"),
        "firewall_group": "VanoraAgentSandbox",
        "policy_catalog_path": state.join("policies.json"),
        "registered_tools": tools,
        "runtime_profiles": [],
        "runtime_bundles": [],
        "control_pipe_name": pipe,
        "control_user_sid": caller_sid,
        "control_min_integrity_level": 8192,
        "read_isolation_backend": "snapshot-acl",
        "read_isolation_interval_ms": 1000,
        "lpac_runtime_roots": [],
        "app_container_less_privileged": false
    });
    let config_path = install_root.join("provisioning.json");
    write_json(&config_path, &config)?;
    if reinstall {
        let _ = crate::service_host::uninstall_service(&service_name);
    }
    crate::service_host::install_service(
        &service_name,
        "Vanora Agent Sandbox Broker",
        &broker_staged,
        &config_path,
    )
    .map_err(|error| error.to_string())?;
    deny_vc_telemetry_helpers(&runtime_sid);
    let service_state = state.join("service-state.json");
    run_powershell(&format!(
        concat!(
            "$ErrorActionPreference='Stop';Start-Service -Name {name};$deadline=(Get-Date).AddSeconds(60);",
            "do{{if(Test-Path -LiteralPath {state}){{$s=Get-Content -LiteralPath {state} -Raw | ConvertFrom-Json;",
            "if($s.lifecycle -eq 'ready'){{exit 0}};if($s.lifecycle -eq 'degraded'){{throw $s.error_message}}}};",
            "Start-Sleep -Milliseconds 250}}while((Get-Date)-lt $deadline);throw 'sandbox service did not reach ready'"
        ),
        name = ps_literal(&service_name),
        state = ps_literal(&service_state.to_string_lossy()),
    ))?;
    print_out(
        &serde_json::to_string_pretty(&json!({
            "status": "ready",
            "service_name": service_name,
            "pipe_name": pipe,
            "provisioning_config": config_path,
            "profile": "workspace",
            "runner_hash": runner_hash,
            "broker_hash": broker_hash,
            "policy": policy_note
        }))
        .map_err(|error| error.to_string())?,
    );
    Ok(())
}

/// The policy catalog a first install publishes for `workspace`.
#[cfg(windows)]
fn default_policy_catalog(
    workspace: &Path,
    system_root: &Path,
    caller_sid: &str,
    template_only: bool,
) -> Value {
    let mut catalog = json!({
        "schema_version": 1,
        "policies": [{
            "id": "workspace",
            "allowed_user_sids": [caller_sid],
            "policy": {
                "workspace": workspace,
                "readRoots": [workspace, system_root],
                "writeRoots": [workspace],
                "denyRead": [],
                "denyWrite": [workspace.join(".env"), workspace.join(".vanora")],
                "network": {"mode": "offline", "proxyPorts": [], "allowLocalBinding": false},
                "process": {"tty": true, "preserveDescendants": false, "maxProcesses": 128, "maxOutputBytes": 67108864, "timeoutMs": 1800000},
                "environment": {"allow": WORKLOAD_ENVIRONMENT}
            }
        }]
    });
    if template_only {
        catalog["policies"][0]["template_only"] = json!(true);
    }
    catalog
}

/// The policy catalog an install writes, and a note for its output on what
/// became of the previous one.
///
/// A reinstall is the documented repair, and the README tells administrators
/// to edit `policies.json` (deny lists, network, limits), so a valid previous
/// catalog is carried over (see [`carry_over_policy`]) rather than replaced.
/// Either way the previous file is first copied to a timestamped backup next
/// to it.
#[cfg(windows)]
fn installed_policy_catalog(
    state: &Path,
    workspace: Option<&Path>,
    template_root: &Path,
    system_root: &Path,
    caller_sid: &str,
) -> Result<(Value, Value), String> {
    let path = state.join("policies.json");
    let fresh = default_policy_catalog(
        workspace.unwrap_or(template_root),
        system_root,
        caller_sid,
        workspace.is_none(),
    );
    if !path.exists() {
        return Ok((fresh, json!({"carried_over": false})));
    }
    let backup = state.join(format!(
        "policies.json.{}.bak",
        utc_timestamp(std::time::SystemTime::now())
    ));
    fs::copy(&path, &backup)
        .map_err(|error| format!("cannot back up {}: {error}", path.display()))?;
    let carried = fs::read(&path)
        .map_err(|error| error.to_string())
        .and_then(|bytes| {
            // Notepad may have saved it with a byte-order mark.
            let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
            serde_json::from_slice::<Value>(bytes).map_err(|error| error.to_string())
        })
        .and_then(|previous| {
            let workspace = workspace.map(Path::to_string_lossy);
            carry_over_policy(&previous, workspace.as_deref(), caller_sid)
        });
    Ok(match carried {
        Ok(catalog) => (
            catalog,
            json!({"carried_over": true, "previous_saved_as": backup}),
        ),
        Err(reason) => (
            fresh,
            json!({
                "carried_over": false,
                "reason": format!("the previous policy catalog was replaced with the default: {reason}"),
                "previous_saved_as": backup
            }),
        ),
    })
}

/// `previous` with its `workspace` policy optionally moved and granted to
/// `caller_sid`. Everything else an administrator set stays: deny lists,
/// network, process limits, environment names, further roots, other
/// policies. Paths below the previous workspace move with it. Fails when
/// `previous` is not a catalog the service accepts, or the result would not
/// be one.
#[cfg(windows)]
fn carry_over_policy(
    previous: &Value,
    workspace: Option<&str>,
    caller_sid: &str,
) -> Result<Value, String> {
    validate_policy_catalog(previous)?;
    let mut catalog = previous.clone();
    let entry = catalog
        .get_mut("policies")
        .and_then(Value::as_array_mut)
        .and_then(|policies| {
            policies
                .iter_mut()
                .find(|entry| entry.get("id").and_then(Value::as_str) == Some("workspace"))
        })
        .ok_or("it has no `workspace` policy")?;
    if let Some(workspace) = workspace {
        entry
            .as_object_mut()
            .expect("validated policy grant")
            .remove("template_only");
        let policy = entry
            .get_mut("policy")
            .and_then(Value::as_object_mut)
            .ok_or("its `workspace` policy is not an object")?;
        let old = policy
            .get("workspace")
            .and_then(Value::as_str)
            .ok_or("its `workspace` policy names no workspace")?
            .to_owned();
        for field in ["readRoots", "writeRoots", "denyRead", "denyWrite"] {
            for path in policy
                .get_mut(field)
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                if let Some(text) = path.as_str() {
                    *path = Value::String(rebase_policy_path(text, &old, workspace));
                }
            }
        }
        policy.insert("workspace".into(), Value::String(workspace.into()));
    }
    entry["allowed_user_sids"] = json!([caller_sid]);
    extend_policy_environment(&mut catalog)?;
    validate_policy_catalog(&catalog)?;
    Ok(catalog)
}

/// Checks `catalog` as the service will read it: its shape, and that every
/// policy resolves.
#[cfg(windows)]
fn validate_policy_catalog(catalog: &Value) -> Result<(), String> {
    let parsed: crate::policy_catalog::PolicyCatalog = serde_json::from_value(catalog.clone())
        .map_err(|error| format!("it is not a valid policy catalog: {error}"))?;
    if parsed.schema_version != 1 || parsed.policies.is_empty() {
        return Err("it has an unsupported schema or no policy".into());
    }
    for grant in &parsed.policies {
        grant
            .policy
            .resolve()
            .map_err(|error| format!("its policy {} is invalid: {error}", grant.id))?;
    }
    Ok(())
}

/// `path` moved from below `from` to below `to`, keeping the spelling of the
/// part below; unchanged when it is not below `from`.
#[cfg(windows)]
fn rebase_policy_path(path: &str, from: &str, to: &str) -> String {
    let (Ok(normal), Ok(from_normal)) =
        (normalize_windows_path(path), normalize_windows_path(from))
    else {
        return path.to_owned();
    };
    if !is_same_or_child(&normal, &from_normal) {
        return path.to_owned();
    }
    let depth = from_normal
        .split('\\')
        .filter(|part| !part.is_empty())
        .count();
    let parts = path
        .split(['\\', '/'])
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>();
    // With `..` the original's parts no longer line up with the normalized
    // ones, so the normalized spelling is taken.
    let rest = if parts.contains(&"..") {
        normal
            .split('\\')
            .filter(|part| !part.is_empty())
            .skip(depth)
            .collect::<Vec<_>>()
            .join("\\")
    } else {
        parts.get(depth..).unwrap_or_default().join("\\")
    };
    let to = to.trim_end_matches(['\\', '/']);
    if rest.is_empty() {
        to.to_owned()
    } else {
        format!("{to}\\{rest}")
    }
}

/// `time` in UTC as `YYYYMMDDTHHMMSSZ`, for file names.
#[cfg(windows)]
fn utc_timestamp(time: std::time::SystemTime) -> String {
    let seconds = time
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let (days, rest) = ((seconds / 86_400) as i64, seconds % 86_400);
    // Howard Hinnant's `civil_from_days`.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[cfg(windows)]
fn uninstall(args: &[String]) -> Result<(), String> {
    let install_root = checked_install_root(args)?;
    let service_name = argument(args, "--service-name").unwrap_or_else(|| SERVICE_NAME.into());
    let force = args.iter().any(|arg| arg == "--force");
    let sid = runtime_account_sid()?;
    stop_service_if_installed(&service_name)?;
    let recovery = install_root.join("state/recovery.json");
    if recovery.exists() {
        let journal: Value =
            serde_json::from_slice(&fs::read(&recovery).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        if !force
            && journal
                .get("leases")
                .and_then(Value::as_array)
                .is_none_or(|leases| !leases.is_empty())
        {
            return Err(
                "pending recovery leases prevent uninstall; journals were preserved".into(),
            );
        }
        if force && !runner_processes()?.is_empty() {
            return Err("cannot force uninstall while sandbox-runner processes are alive".into());
        }
    }
    // The account is about to be deleted; revoke its tool-root grants first so
    // no orphaned SID stays in the user's ACLs. The record is the user's own
    // file and this process an administrator's, so only entries a sync could
    // have written are acted on: the sandbox account's grants on tool roots
    // and their profile ancestors.
    let mut skipped_tool_roots = Vec::new();
    if let Some(record) = argument(args, "--tool-roots-record") {
        let record = Path::new(&record);
        let scope = ToolRootScope::new(record)?;
        let sync = reconcile_tool_roots_admitting(record, &[], &[], &|grant, ancestor| {
            scope.admit(grant, ancestor, sid.as_deref())
        })?;
        for skipped in &sync.skipped {
            print_err(&format!(
                "sandbox-provisioner: ignored a tool-root record entry: {skipped}"
            ));
        }
        if !sync.failed.is_empty() {
            return Err(format!(
                "cannot revoke tool-root grants: {}",
                sync.failed.join("; ")
            ));
        }
        skipped_tool_roots = sync.skipped;
    }
    let state = install_root.join("state");
    for workspace in provisioned_workspace(&state)
        .into_iter()
        .chain(opened_workspaces(&state))
    {
        revoke_workspace_grants(&workspace, sid.as_deref())?;
    }
    // After the grants: their removal looks the groups up by name.
    crate::windows_backend::LocalGroupCapabilityProvisioner::delete_all_broker_groups()
        .map_err(|error| format!("cannot delete the sandbox's local groups: {error}"))?;
    if let Some(sid) = &sid {
        release_vc_telemetry_helpers(sid);
    }
    if let Err(error) = crate::service_host::uninstall_service(&service_name) {
        if error.win32_error != Some(1060) {
            return Err(error.to_string());
        }
    }
    crate::windows_backend::WfpBackend::new("VanoraAgentSandbox")
        .and_then(|firewall| firewall.cleanup_empty_namespace())
        .map_err(|error| error.to_string())?;
    if let Some(sid) = &sid {
        update_batch_logon_right(sid, true)?;
        run_powershell(&format!(
            "$ErrorActionPreference='Stop';$p=Get-CimInstance Win32_UserProfile | Where-Object SID -eq {sid};if($null -ne $p){{if($p.Loaded){{throw 'runtime profile is still loaded'}};$p | Remove-CimInstance}}",
            sid = ps_literal(sid)
        ))?;
    }
    // Windows PowerShell's `Remove-Item -Recurse` deletes what a junction
    // points to, and a session may have left one in its temp folder.
    if install_root.is_dir() {
        remove_links_below(&install_root)?;
    }
    let remove_script = format!(
        "$ErrorActionPreference='Stop';foreach($n in @({runtime},{offline})){{$u=Get-LocalUser -Name $n -ErrorAction SilentlyContinue;if($null -ne $u){{Remove-LocalUser -Name $n}}}};if(Test-Path -LiteralPath {root}){{Remove-Item -LiteralPath {root} -Recurse -Force}}",
        runtime = ps_literal(RUNTIME_ACCOUNT),
        offline = ps_literal(OFFLINE_ACCOUNT),
        root = ps_literal(&install_root.to_string_lossy()),
    );
    run_powershell(&remove_script)?;
    print_out(
        &serde_json::to_string_pretty(&json!({
            "status": "uninstalled",
            "service_name": service_name,
            "install_root": install_root,
            "skipped_tool_roots": skipped_tool_roots
        }))
        .map_err(|error| error.to_string())?,
    );
    Ok(())
}

#[cfg(windows)]
pub fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.iter().any(|arg| arg == "--output-file") {
        let opened = argument(&args, "--output-file")
            .filter(|path| !path.trim().is_empty())
            .ok_or_else(|| "--output-file needs a path".to_owned())
            .and_then(|path| open_output_file(Path::new(&path)));
        match opened {
            Ok(file) => {
                let _ = OUTPUT_FILE.set(Mutex::new(file));
                // A panic message goes to standard error only; copy it too.
                let report = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |info| {
                    append_to_output_file(&format!("sandbox-provisioner: {info}"));
                    report(info);
                }));
            }
            Err(error) => {
                eprintln!("sandbox-provisioner: {error}");
                std::process::exit(1);
            }
        }
    }
    let result = if args.iter().any(|arg| arg == "--cleanup-empty-firewall") {
        crate::windows_backend::WfpBackend::new("VanoraAgentSandbox")
            .and_then(|firewall| firewall.cleanup_empty_namespace())
            .map_err(|error| error.to_string())
    } else if let Some(sid) = argument(&args, "--revoke-batch-right") {
        update_batch_logon_right(&sid, true)
    } else if args.iter().any(|arg| arg == "--sync-tool-roots") {
        sync_tool_roots(&args)
    } else if args.iter().any(|arg| arg == "--suggest-tool-roots") {
        suggest_tool_roots_command(&args)
    } else if args.iter().any(|arg| arg == "--upgrade") {
        upgrade(&args)
    } else if args.iter().any(|arg| arg == "--uninstall") {
        uninstall(&args)
    } else {
        provision(&args)
    };
    if let Err(error) = result {
        print_err(&format!("sandbox-provisioner: {error}"));
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
pub fn main() {
    eprintln!("sandbox-provisioner is only available on Windows");
    std::process::exit(78);
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    const PROFILES: &str = r"C:\USERS";
    const INSTALL: &str = r"C:\PROGRAMDATA\VANORA\SANDBOX";
    const AGENT: &str = r"C:\USERS\ALICE\.VANORA\AGENT";

    fn scope(root: &str) -> Result<(), String> {
        check_tool_root_scope(root, PROFILES, &[INSTALL.into(), AGENT.into()])
    }

    #[test]
    fn upgrade_adds_missing_workload_environment_and_keeps_custom_names() {
        let mut catalog = json!({"schema_version": 1, "policies": [{
            "id": "workspace",
            "policy": {"environment": {"allow": ["path", "MY_TOOL_HOME"]}}
        }]});
        assert!(extend_policy_environment(&mut catalog).unwrap());
        let allow = catalog
            .pointer("/policies/0/policy/environment/allow")
            .and_then(Value::as_array)
            .unwrap();
        let names = allow.iter().filter_map(Value::as_str).collect::<Vec<_>>();
        assert!(names.contains(&"MY_TOOL_HOME"));
        assert!(names.contains(&"GIT_CONFIG_VALUE_1"));
        // "path" already covers PATH; no case-variant duplicate is added.
        assert_eq!(
            names
                .iter()
                .filter(|name| name.eq_ignore_ascii_case("PATH"))
                .count(),
            1
        );
        assert_eq!(names.len(), WORKLOAD_ENVIRONMENT.len() + 1);
        assert!(!extend_policy_environment(&mut catalog).unwrap());
    }

    #[test]
    fn telemetry_helpers_are_found_next_to_each_compiler_of_an_installation() {
        let root = TempDir::new();
        let installation = root.0.join("2022").join("BuildTools");
        let tools = installation.join("VC").join("Tools").join("MSVC");
        let host64 = tools
            .join("14.44.1")
            .join("bin")
            .join("Hostx64")
            .join("x64");
        let host86 = tools
            .join("14.30.0")
            .join("bin")
            .join("Hostx86")
            .join("arm64");
        for folder in [&host64, &host86] {
            fs::create_dir_all(folder).unwrap();
            fs::write(folder.join("link.exe"), b"").unwrap();
        }
        fs::write(host64.join("vctip.exe"), b"").unwrap();
        fs::write(host86.join("VCTIP.EXE"), b"").unwrap();
        // Not a helper: a folder of that name, and the name elsewhere.
        fs::create_dir(tools.join("14.44.1").join("bin").join("vctip.exe")).unwrap();
        fs::write(installation.join("vctip.exe"), b"").unwrap();

        let found = vc_telemetry_helpers(&[installation.clone(), root.0.join("absent")]);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().all(|path| is_vc_telemetry_helper(path)));
        assert!(found.iter().any(|path| path.contains("Hostx64")));
        assert!(found.iter().any(|path| path.contains("Hostx86")));
        assert!(!is_vc_telemetry_helper(r"C:\VS\bin\link.exe"));
        assert!(!is_vc_telemetry_helper(r"C:\VS\vctip.exe.bak"));
    }

    /// A fresh directory under %TEMP%, removed when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "sandbox-provisioner-test-{}",
                uuid::Uuid::new_v4().simple()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn junction(link: &Path, target: &Path) {
        let status = Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J {}", link.display());
    }

    fn test_scope(profiles: &Path) -> ToolRootScope {
        ToolRootScope {
            profiles: normalize_path(profiles).unwrap(),
            protected: vec![INSTALL.into(), AGENT.into()],
        }
    }

    #[test]
    fn tool_roots_accept_tool_directories_inside_a_profile() {
        for root in [
            r"C:\USERS\ALICE\SCOOP\APPS",
            r"C:\USERS\ALICE\SCOOP\SHIMS",
            r"C:\USERS\ALICE\.CARGO\BIN",
            r"C:\USERS\ALICE\.RUSTUP",
            r"C:\USERS\ALICE\APPDATA\LOCAL\PNPM",
            r"D:\TOOLS",
        ] {
            assert_eq!(scope(root), Ok(()), "{root}");
        }
    }

    #[test]
    fn tool_roots_reject_profiles_appdata_drives_and_install_state() {
        for root in [
            r"C:\",
            r"C:\USERS",
            r"C:\USERS\ALICE",
            r"C:\USERS\ALICE\APPDATA",
            r"C:\USERS\ALICE\APPDATA\LOCAL",
            r"C:\USERS\ALICE\APPDATA\LOCALLOW",
            r"C:\USERS\ALICE\APPDATA\ROAMING",
            r"C:\PROGRAMDATA\VANORA",
            r"C:\PROGRAMDATA\VANORA\SANDBOX\STATE",
            r"C:\USERS\ALICE\.VANORA",
            r"C:\USERS\ALICE\.VANORA\AGENT\SESSIONS",
            r"\\SERVER\SHARE\TOOLS",
        ] {
            assert!(scope(root).is_err(), "{root}");
        }
    }

    #[test]
    fn shim_target_reads_the_scoop_path_line() {
        let text = "path = \"C:\\Users\\a\\scoop\\apps\\git\\current\\cmd\\git.exe\"\nargs = --x\n";
        assert_eq!(
            shim_target(text),
            Some(PathBuf::from(
                r"C:\Users\a\scoop\apps\git\current\cmd\git.exe"
            ))
        );
        assert_eq!(shim_target("args = --x"), None);
    }

    #[test]
    fn tool_root_for_stops_below_the_first_junction() {
        let temp = TempDir::new();
        let profile = temp.0.join("alice");
        let version = profile.join(r"scoop\apps\git\2.0\cmd");
        fs::create_dir_all(&version).unwrap();
        junction(
            &profile.join(r"scoop\apps\git\current"),
            &profile.join(r"scoop\apps\git\2.0"),
        );
        assert_eq!(
            tool_root_for(&profile.join(r"scoop\apps\git\current\cmd"), &profile),
            Some(profile.join(r"scoop\apps\git"))
        );
        assert_eq!(tool_root_for(&version, &profile), Some(version.clone()));
        assert_eq!(tool_root_for(&profile.join("missing"), &profile), None);
        assert_eq!(tool_root_for(Path::new(r"C:\Windows"), &profile), None);
    }

    #[test]
    fn suggestions_follow_path_and_shims_and_drop_nested_roots() {
        let temp = TempDir::new();
        let profile = temp.0.join("alice");
        let shims = profile.join(r"scoop\shims");
        fs::create_dir_all(&shims).unwrap();
        for app in ["git", "ripgrep"] {
            fs::create_dir_all(profile.join(format!(r"scoop\apps\{app}\1.0\bin"))).unwrap();
            junction(
                &profile.join(format!(r"scoop\apps\{app}\current")),
                &profile.join(format!(r"scoop\apps\{app}\1.0")),
            );
            let target = profile.join(format!(r"scoop\apps\{app}\current\bin\{app}.exe"));
            fs::write(
                shims.join(format!("{app}.shim")),
                format!("path = \"{}\"\n", target.display()),
            )
            .unwrap();
        }
        let cargo_bin = profile.join(r".cargo\bin");
        fs::create_dir_all(&cargo_bin).unwrap();
        fs::write(cargo_bin.join("rustup.exe"), b"").unwrap();
        let rustup_home = profile.join(".rustup");
        fs::create_dir_all(&rustup_home).unwrap();
        fs::create_dir_all(profile.join(r"AppData\Local\Microsoft\WindowsApps")).unwrap();
        let path = std::env::join_paths([
            shims.clone(),
            profile.join(r"scoop\apps\git\current\bin"),
            cargo_bin.clone(),
            profile.join(r"AppData\Local\Microsoft\WindowsApps"),
            profile.clone(),
            PathBuf::from(r"C:\Windows\System32"),
        ])
        .unwrap();
        let suggestions = suggest_tool_roots(&path, &profile, &rustup_home, &test_scope(&temp.0));
        let roots = suggestions
            .iter()
            .map(|suggestion| suggestion.root.clone())
            .collect::<Vec<_>>();
        assert_eq!(
            roots,
            [
                cargo_bin,
                rustup_home,
                profile.join(r"scoop\apps\git"),
                profile.join(r"scoop\apps\ripgrep"),
                shims,
            ]
        );
    }

    #[test]
    fn reconcile_grants_once_and_revokes_removed_roots() {
        // Authenticated Users stands in for the sandbox account; the test
        // directories belong to the current user, so no elevation is needed.
        const SID: &str = "S-1-5-11";
        let temp = TempDir::new();
        let (first, second) = (temp.0.join("first"), temp.0.join("second"));
        fs::create_dir_all(first.join("nested")).unwrap();
        fs::create_dir_all(&second).unwrap();
        let record = temp.0.join(r"agent\tool-roots.json");
        let grant = |root: &Path| ToolRootGrant {
            root: root.to_path_buf(),
            account_sid: SID.into(),
        };
        let has_grant = |root: &Path| {
            has_inheritable_allow_ace(&root.to_string_lossy(), SID, READ_ROOT_PERMISSIONS).unwrap()
        };
        assert!(!has_grant(&first));

        let sync = reconcile_tool_roots(&record, &[grant(&first), grant(&second)], &[]).unwrap();
        assert_eq!(sync.granted, [first.clone(), second.clone()]);
        assert!(sync.failed.is_empty(), "{:?}", sync.failed);
        assert!(has_grant(&first) && has_grant(&second));
        // Children inherit the grant instead of holding their own.
        assert!(!has_grant(&first.join("nested")));

        let sync = reconcile_tool_roots(&record, &[grant(&first), grant(&second)], &[]).unwrap();
        assert!(sync.granted.is_empty());
        assert_eq!(sync.unchanged, [first.clone(), second.clone()]);

        let sync = reconcile_tool_roots(&record, &[grant(&second)], &[]).unwrap();
        assert_eq!(sync.revoked, std::slice::from_ref(&first));
        assert!(!has_grant(&first) && has_grant(&second));
        assert_eq!(
            load_tool_root_record(&record).unwrap().grants,
            [grant(&second)]
        );

        reconcile_tool_roots(&record, &[], &[]).unwrap();
        assert!(!has_grant(&second));
        assert!(load_tool_root_record(&record).unwrap().grants.is_empty());
    }

    #[test]
    fn profile_ancestors_lie_between_the_profile_and_the_root() {
        let profiles = r"C:\USERS";
        assert_eq!(
            profile_ancestors(Path::new(r"C:\Users\me\scoop\apps\nodejs"), profiles).unwrap(),
            [
                PathBuf::from(r"C:\Users\me\scoop"),
                PathBuf::from(r"C:\Users\me\scoop\apps")
            ]
        );
        assert!(
            profile_ancestors(Path::new(r"C:\Users\me\tools"), profiles)
                .unwrap()
                .is_empty()
        );
        assert!(
            profile_ancestors(Path::new(r"C:\tools\bin"), profiles)
                .unwrap()
                .is_empty()
        );
        let grant = |root: &str| ToolRootGrant {
            root: PathBuf::from(root),
            account_sid: "S-1-5-11".into(),
        };
        // Shared ancestors appear once; one inside another root is covered by it.
        let ancestors = ancestor_grants(
            &[
                grant(r"C:\Users\me\scoop\apps\git"),
                grant(r"C:\Users\me\scoop\apps\nodejs"),
                grant(r"C:\Users\me\opt"),
                grant(r"C:\Users\me\opt\node\bin"),
            ],
            profiles,
        )
        .unwrap();
        assert_eq!(
            ancestors
                .iter()
                .map(|grant| grant.root.clone())
                .collect::<Vec<_>>(),
            [
                PathBuf::from(r"C:\Users\me\scoop"),
                PathBuf::from(r"C:\Users\me\scoop\apps")
            ]
        );
    }

    #[test]
    fn reconcile_grants_and_revokes_ancestor_attribute_reads() {
        // Authenticated Users stands in for the sandbox account.
        const SID: &str = "S-1-5-11";
        let temp = TempDir::new();
        let (ancestor, root) = (temp.0.join("scoop"), temp.0.join(r"scoop\apps\tool"));
        fs::create_dir_all(&root).unwrap();
        let record = temp.0.join(r"agent\tool-roots.json");
        let grant = |path: &Path| ToolRootGrant {
            root: path.to_path_buf(),
            account_sid: SID.into(),
        };
        let sync = reconcile_tool_roots(&record, &[grant(&root)], &[grant(&ancestor)]).unwrap();
        assert!(sync.failed.is_empty(), "{:?}", sync.failed);
        assert_eq!(sync.ancestors_granted, std::slice::from_ref(&ancestor));
        // The ancestor grant is not inheritable.
        assert!(!has_inheritable_allow_ace(&ancestor.to_string_lossy(), SID, 0x80).unwrap());
        let again = reconcile_tool_roots(&record, &[grant(&root)], &[grant(&ancestor)]).unwrap();
        assert!(again.ancestors_granted.is_empty());
        let removed = reconcile_tool_roots(&record, &[], &[]).unwrap();
        assert_eq!(removed.ancestors_revoked, std::slice::from_ref(&ancestor));
        assert!(load_tool_root_record(&record).unwrap().ancestors.is_empty());
    }

    #[test]
    fn tool_root_arguments_are_repeatable() {
        let args = [
            "--tool-root",
            r"C:\a",
            "--workspace",
            r"C:\w",
            "--tool-root",
            r"C:\b",
        ]
        .map(String::from);
        assert_eq!(arguments(&args, "--tool-root"), [r"C:\a", r"C:\b"]);
    }

    #[test]
    fn output_file_must_be_new_absolute_and_no_link() {
        let temp = TempDir::new();
        let path = temp.0.join("provisioner.log");
        let mut file = open_output_file(&path).unwrap();
        writeln!(file, "é").unwrap();
        drop(file);
        assert_eq!(fs::read_to_string(&path).unwrap(), "é\n");
        // An existing file, a relative path and a link at the name are refused.
        assert!(open_output_file(&path).is_err());
        assert!(open_output_file(Path::new("provisioner.log")).is_err());
        fs::create_dir(temp.0.join("target")).unwrap();
        junction(&temp.0.join("link"), &temp.0.join("target"));
        assert!(open_output_file(&temp.0.join("link")).is_err());
    }

    fn ace(kind: u8, flags: u32, mask: u32, sid: &str) -> Ace {
        Ace {
            kind,
            flags,
            mask,
            sid: sid.into(),
        }
    }

    #[test]
    fn telemetry_deny_is_added_once_and_duplicates_are_collapsed() {
        const SID: &str = "S-1-5-21-1-2-3-1001";
        let read = FILE_GENERIC_READ;
        let other = ace(ACCESS_DENIED, 0, read, "S-1-5-21-1-2-3-1002");
        let inherited = ace(ACCESS_DENIED, INHERITED_ACE, read, SID);
        assert_eq!(
            telemetry_deny_state(&[other.clone(), inherited.clone()], SID),
            TelemetryDeny::Missing
        );
        let deny = ace(ACCESS_DENIED, 0, read, SID);
        assert_eq!(
            telemetry_deny_state(&[deny.clone(), inherited, other], SID),
            TelemetryDeny::Current
        );
        assert_eq!(
            telemetry_deny_state(&[deny.clone(), deny.clone()], SID),
            TelemetryDeny::Redo
        );
        // A deny that does not cover reading, or that is inheritable, is redone.
        assert_eq!(
            telemetry_deny_state(&[ace(ACCESS_DENIED, 0, 0x1, SID)], SID),
            TelemetryDeny::Redo
        );
        assert_eq!(
            telemetry_deny_state(&[ace(ACCESS_DENIED, 0x3, read, SID)], SID),
            TelemetryDeny::Redo
        );
    }

    #[test]
    fn untrusted_writers_are_found_by_owner_or_replacing_right() {
        let untrusted = |sid: &str| SANDBOX_PRINCIPALS.contains(&sid);
        let security = |owner: &str, aces: Vec<Ace>| ObjectSecurity {
            owner: owner.into(),
            aces,
        };
        let admins = "S-1-5-32-544";
        // Reading and running, a deny, and an entry only for children are fine.
        let fine = security(
            admins,
            vec![
                ace(ACCESS_ALLOWED, 0, 0x1200a9, "S-1-5-32-545"),
                ace(ACCESS_DENIED, 0, 0x1f01ff, "S-1-1-0"),
                ace(ACCESS_ALLOWED, INHERIT_ONLY_ACE, 0x1301bf, "S-1-5-11"),
                ace(ACCESS_ALLOWED, 0, 0x1f01ff, admins),
            ],
        );
        assert_eq!(untrusted_writer(&fine, &untrusted), None);
        let modify = security(
            admins,
            vec![ace(ACCESS_ALLOWED, 0x10, 0x1301bf, "S-1-5-11")],
        );
        assert_eq!(untrusted_writer(&modify, &untrusted), Some("S-1-5-11"));
        let add_file = security(admins, vec![ace(ACCESS_ALLOWED, 0, 0x2, "S-1-5-32-545")]);
        assert_eq!(
            untrusted_writer(&add_file, &untrusted),
            Some("S-1-5-32-545")
        );
        let generic = security(
            admins,
            vec![ace(ACCESS_ALLOWED, 0, GENERIC_WRITE, "S-1-5-12")],
        );
        assert_eq!(untrusted_writer(&generic, &untrusted), Some("S-1-5-12"));
        assert_eq!(
            untrusted_writer(&security("S-1-1-0", Vec::new()), &untrusted),
            Some("S-1-1-0")
        );
    }

    #[test]
    fn only_a_git_for_windows_bash_is_registered() {
        let git = |files: &'static [&'static str]| {
            move |path: &Path| {
                files
                    .iter()
                    .any(|file| path.to_string_lossy().eq_ignore_ascii_case(file))
            }
        };
        let program_files = git(&[r"C:\Program Files\Git\cmd\git.exe"]);
        assert!(is_git_for_windows_bash(
            Path::new(r"C:\Program Files\Git\bin\bash.exe"),
            &program_files
        ));
        assert!(is_git_for_windows_bash(
            Path::new(r"C:\Program Files\Git\usr\bin\bash.exe"),
            &program_files
        ));
        let scoop = git(&[r"C:\Users\me\scoop\apps\git\current\bin\git.exe"]);
        assert!(is_git_for_windows_bash(
            Path::new(r"C:\Users\me\scoop\apps\git\current\usr\bin\bash.exe"),
            &scoop
        ));
        let anything = |_: &Path| true;
        for path in [
            r"C:\Windows\System32\bash.exe",
            r"C:\Windows\SysWOW64\bash.exe",
            r"C:\Users\me\AppData\Local\Microsoft\WindowsApps\bash.exe",
            r"C:\Program Files\Git\bin\sh.exe",
            r"C:\tools\bash.exe",
            r"bin\bash.exe",
        ] {
            assert!(
                !is_git_for_windows_bash(Path::new(path), &anything),
                "{path}"
            );
        }
        // MSYS2 without Git's layout is not Git for Windows.
        assert!(!is_git_for_windows_bash(
            Path::new(r"C:\msys64\usr\bin\bash.exe"),
            &program_files
        ));
    }

    #[test]
    fn install_root_must_be_a_local_folder_outside_the_profiles() {
        assert_eq!(install_root_location_error(INSTALL, PROFILES), None);
        assert_eq!(install_root_location_error(r"D:\VANORA", PROFILES), None);
        for root in [
            r"C:\",
            r"\\SERVER\SHARE\VANORA",
            r"C:\USERS",
            r"C:\USERS\ALICE\VANORA",
        ] {
            assert!(
                install_root_location_error(root, PROFILES).is_some(),
                "{root}"
            );
        }
    }

    #[test]
    fn recorded_ancestors_must_lie_inside_a_profile() {
        let protected = [INSTALL.to_owned(), AGENT.to_owned()];
        for path in [
            r"C:\USERS\ALICE\SCOOP",
            r"C:\USERS\ALICE\APPDATA",
            r"C:\USERS\ALICE\.VANORA",
        ] {
            assert_eq!(
                check_tool_root_ancestor_scope(path, PROFILES, &protected),
                Ok(()),
                "{path}"
            );
        }
        for path in [
            r"C:\USERS",
            r"C:\USERS\ALICE",
            r"C:\WINDOWS\SYSTEM32",
            r"C:\USERS\ALICE\.VANORA\AGENT",
            r"C:\USERS\ALICE\.VANORA\AGENT\SESSIONS",
        ] {
            assert!(
                check_tool_root_ancestor_scope(path, PROFILES, &protected).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn uninstall_skips_record_entries_it_does_not_admit() {
        const SID: &str = "S-1-5-11";
        let temp = TempDir::new();
        let root = temp.0.join("tool");
        fs::create_dir_all(&root).unwrap();
        let record = temp.0.join(r"agent\tool-roots.json");
        let grant = ToolRootGrant {
            root: root.clone(),
            account_sid: SID.into(),
        };
        reconcile_tool_roots(&record, std::slice::from_ref(&grant), &[]).unwrap();
        let sync = reconcile_tool_roots_admitting(&record, &[], &[], &|_, _| {
            Err("not the sandbox account".into())
        })
        .unwrap();
        assert_eq!(sync.skipped, ["not the sandbox account"]);
        assert!(sync.revoked.is_empty());
        // The folder keeps its entry; the record no longer lists it.
        assert!(
            has_inheritable_allow_ace(&root.to_string_lossy(), SID, READ_ROOT_PERMISSIONS).unwrap()
        );
        assert!(load_tool_root_record(&record).unwrap().grants.is_empty());
    }

    #[test]
    fn workspace_containment_sees_binaries_below_a_workspace() {
        let workspaces = [r"C:\WORK\REPO".to_owned(), r"D:\OTHER".to_owned()];
        let inside = [r"C:\WORK\REPO\TARGET\RELEASE\SANDBOX-BROKER.EXE".to_owned()];
        assert_eq!(
            first_containing(&inside, &workspaces),
            Some(r"C:\WORK\REPO")
        );
        let outside = [r"C:\WORK\REPO2\SANDBOX-BROKER.EXE".to_owned()];
        assert_eq!(first_containing(&outside, &workspaces), None);
    }

    #[test]
    fn policy_paths_move_with_the_workspace() {
        let (from, to) = (r"C:\Work\Old", r"D:\New\Repo");
        assert_eq!(rebase_policy_path(r"c:\work\old", from, to), to);
        assert_eq!(
            rebase_policy_path(r"C:\work\OLD\Certs\*.pem", from, to),
            r"D:\New\Repo\Certs\*.pem"
        );
        assert_eq!(
            rebase_policy_path(r"C:\Work\Old\a\..\b", from, to),
            r"D:\New\Repo\B"
        );
        for unchanged in [r"C:\Windows", r"C:\Work\Older\x", "not a path"] {
            assert_eq!(rebase_policy_path(unchanged, from, to), unchanged);
        }
    }

    fn edited_catalog() -> Value {
        json!({"schema_version": 1, "policies": [{
            "id": "workspace",
            "allowed_user_sids": ["S-1-5-21-1-2-3-1001"],
            "policy": {
                "workspace": r"C:\Work\Old",
                "readRoots": [r"C:\Work\Old", r"C:\Windows", r"D:\Tools"],
                "writeRoots": [r"C:\Work\Old"],
                "denyRead": [r"C:\Work\Old\secrets\**"],
                "denyWrite": [r"C:\Work\Old\.env", r"C:\Work\Old\certs\*.pem"],
                "network": {"mode": "offline", "proxyPorts": [], "allowLocalBinding": false},
                "process": {"tty": true, "preserveDescendants": false, "maxProcesses": 64,
                            "maxOutputBytes": 1048576, "timeoutMs": 600000},
                "environment": {"allow": ["PATH", "MY_TOOL_HOME"]}
            }
        }]})
    }

    #[test]
    fn default_policy_catalog_protects_env_and_vanora() {
        let workspace = Path::new(r"C:\Work\Project");
        let system_root = Path::new(r"C:\Windows");
        let catalog = default_policy_catalog(workspace, system_root, "S-1-5-21-1-2-3-1001", false);
        validate_policy_catalog(&catalog).expect("default policy catalog is valid");
        let deny_write = catalog
            .pointer("/policies/0/policy/denyWrite")
            .and_then(Value::as_array)
            .expect("denyWrite array");
        assert!(deny_write.contains(&json!(workspace.join(".env"))));
        assert!(deny_write.contains(&json!(workspace.join(".vanora"))));
    }

    #[test]
    fn reinstall_carries_administrator_edits_over() {
        let caller = "S-1-5-21-1-2-3-1002";
        let catalog = carry_over_policy(&edited_catalog(), Some(r"C:\Work\New"), caller).unwrap();
        let policy = catalog.pointer("/policies/0/policy").unwrap();
        assert_eq!(policy["workspace"], r"C:\Work\New");
        assert_eq!(
            policy["readRoots"],
            json!([r"C:\Work\New", r"C:\Windows", r"D:\Tools"])
        );
        assert_eq!(policy["denyRead"], json!([r"C:\Work\New\secrets\**"]));
        assert_eq!(
            policy["denyWrite"],
            json!([r"C:\Work\New\.env", r"C:\Work\New\certs\*.pem"])
        );
        assert_eq!(policy["process"]["maxProcesses"], 64);
        let names = policy["environment"]["allow"].as_array().unwrap();
        assert!(names.contains(&json!("MY_TOOL_HOME")));
        assert!(names.contains(&json!("GIT_CONFIG_VALUE_1")));
        assert_eq!(
            catalog.pointer("/policies/0/allowed_user_sids").unwrap(),
            &json!([caller])
        );
        // The same workspace again changes nothing an administrator set.
        let again = carry_over_policy(&edited_catalog(), None, caller).unwrap();
        assert_eq!(
            again.pointer("/policies/0/policy/workspace").unwrap(),
            r"C:\Work\Old"
        );
        assert_eq!(
            again.pointer("/policies/0/policy/denyWrite").unwrap(),
            edited_catalog()
                .pointer("/policies/0/policy/denyWrite")
                .unwrap()
        );
    }

    #[test]
    fn a_service_only_install_keeps_a_template_until_a_workspace_is_published() {
        let caller = "S-1-5-21-1-2-3-1001";
        let template = Path::new(r"C:\ProgramData\Vanora\Sandbox\workspace-template");
        let catalog = default_policy_catalog(template, Path::new(r"C:\Windows"), caller, true);
        let again = carry_over_policy(&catalog, None, caller).unwrap();
        assert_eq!(again["policies"][0]["template_only"], true);
        let published = carry_over_policy(&catalog, Some(r"D:\Project"), caller).unwrap();
        assert!(published["policies"][0].get("template_only").is_none());
        assert_eq!(
            published["policies"][0]["policy"]["workspace"],
            r"D:\Project"
        );
    }

    #[test]
    fn invalid_catalogs_are_not_carried_over() {
        let mut unknown = edited_catalog();
        unknown["policies"][0]["policy"]["surprise"] = json!(true);
        let mut renamed = edited_catalog();
        renamed["policies"][0]["id"] = json!("other");
        let mut contradictory = edited_catalog();
        contradictory["policies"][0]["policy"]["denyWrite"] = json!([r"C:\Work\Old"]);
        for catalog in [json!({}), unknown, renamed, contradictory] {
            assert!(
                carry_over_policy(&catalog, Some(r"C:\Work\New"), "S-1-5-21-1-2-3-1002").is_err(),
                "{catalog}"
            );
        }
    }

    #[test]
    fn timestamps_are_utc_calendar_times() {
        let at = |seconds| {
            utc_timestamp(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
        };
        assert_eq!(at(0), "19700101T000000Z");
        assert_eq!(at(951_782_400), "20000229T000000Z");
        assert_eq!(at(1_732_790_000), "20241128T103320Z");
    }

    #[test]
    fn sid_text_is_recognized() {
        assert!(is_sid_text("S-1-5-21-1004336348-1177238915-682003330-1001"));
        assert!(is_sid_text("S-1-5-18"));
        for text in [
            "",
            "S-1-",
            "S-1-5-",
            "S-1-5-21-x",
            "S-1-5)(A;;FA;;;WD",
            "s-1-5-18",
        ] {
            assert!(!is_sid_text(text), "{text}");
        }
    }

    #[test]
    fn staging_installs_a_verified_copy() {
        let temp = TempDir::new();
        let source = temp.0.join("source.exe");
        fs::write(&source, b"new").unwrap();
        let mut permissions = fs::metadata(&source).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&source, permissions).unwrap();
        let destination = temp.0.join("installed.exe");
        fs::write(&destination, b"old").unwrap();
        let hash = stage_verified(&source, &destination).unwrap();
        assert_eq!(hash, sha256(&source).unwrap());
        assert_eq!(fs::read(&destination).unwrap(), b"new");
        // The copy is not read-only, so the next upgrade can replace it, and
        // no staging file is left behind.
        assert!(!fs::metadata(&destination).unwrap().permissions().readonly());
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 2);
        let mut permissions = fs::metadata(&source).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        fs::set_permissions(&source, permissions).unwrap();
    }

    #[test]
    fn links_below_the_install_root_are_removed_not_followed() {
        let temp = TempDir::new();
        let outside = temp.0.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"keep").unwrap();
        let root = temp.0.join("root");
        fs::create_dir_all(root.join(r"temp\session")).unwrap();
        junction(&root.join(r"temp\session\escape"), &outside);
        let removed = remove_links_below(&root).unwrap();
        assert_eq!(removed, [root.join(r"temp\session\escape")]);
        assert!(root.join(r"temp\session").is_dir());
        assert!(!root.join(r"temp\session\escape").exists());
        assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"keep");
    }

    #[test]
    fn security_of_a_new_folder_names_its_owner() {
        let temp = TempDir::new();
        let security = read_security(&temp.0).unwrap();
        assert!(is_sid_text(&security.owner), "{}", security.owner);
        assert!(!security.aces.is_empty());
    }
}
