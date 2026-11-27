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
    lookup_local_account_sid, protect_machine, remove_attribute_read_grant,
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
use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
#[cfg(windows)]
use windows_sys::Win32::Security::Authentication::Identity::{
    LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaAddAccountRights, LsaClose,
    LsaNtStatusToWinError, LsaOpenPolicy, LsaRemoveAccountRights, POLICY_CREATE_ACCOUNT,
    POLICY_LOOKUP_NAMES,
};
#[cfg(windows)]
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;

#[cfg(windows)]
const SERVICE_NAME: &str = "WindowsAgentSandboxBroker";
#[cfg(windows)]
const RUNTIME_ACCOUNT: &str = "VanoraSandboxRuntime";
#[cfg(windows)]
const OFFLINE_ACCOUNT: &str = "VanoraSandboxOffline";
#[cfg(windows)]
const MANAGED_INSTALL_ROOT: &str = r"C:\ProgramData\Vanora\Sandbox";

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
#[cfg(windows)]
fn vc_telemetry_helpers(installations: &[PathBuf]) -> Vec<String> {
    let folders = |folder: PathBuf| {
        fs::read_dir(folder)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
    };
    let mut found = std::collections::BTreeSet::new();
    for installation in installations {
        let versions = installation.join("VC").join("Tools").join("MSVC");
        for version in folders(versions) {
            for host in folders(version.join("bin")) {
                for target in folders(host) {
                    for file in folders(target) {
                        let Some(path) = file.to_str() else {
                            continue;
                        };
                        if is_vc_telemetry_helper(path) && file.is_file() {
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
    vc_telemetry_helpers(&visual_studio_installations())
        .iter()
        .filter(|helper| {
            icacls(
                Path::new(helper),
                &["/deny".into(), format!("*{account_sid}:(R)")],
            )
            .map_err(|error| eprintln!("sandbox-provisioner: {error}"))
            .is_ok()
        })
        .count()
}

/// Removes the entries of [`deny_vc_telemetry_helpers`], before the account
/// they name is deleted.
#[cfg(windows)]
fn release_vc_telemetry_helpers(account_sid: &str) {
    for helper in vc_telemetry_helpers(&visual_studio_installations()) {
        let _ = icacls(
            Path::new(&helper),
            &["/remove:d".into(), format!("*{account_sid}")],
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

#[cfg(windows)]
fn find_tool(name: &str) -> Option<PathBuf> {
    let output = Command::new("where.exe").arg(name).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(PathBuf::from)
}

/// Git for Windows does not put bash.exe on PATH by default, so `where.exe`
/// alone misses the most common install. Check its machine-wide locations
/// first, in the same order Vanora uses for its own bash tool.
#[cfg(windows)]
fn find_bash() -> Option<PathBuf> {
    ["ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|root| PathBuf::from(root).join(r"Git\bin\bash.exe"))
        .find(|path| path.is_file())
        .or_else(|| find_tool("bash"))
}

#[cfg(windows)]
fn create_accounts(password: &str) -> Result<(String, String), String> {
    let script = format!(
        concat!(
            "$ErrorActionPreference='Stop';$p=ConvertTo-SecureString {password} -AsPlainText -Force;",
            "foreach($n in @({runtime},{offline})){{",
            "$u=Get-LocalUser -Name $n -ErrorAction SilentlyContinue;",
            "if($null -eq $u){{New-LocalUser -Name $n -Password $p -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword | Out-Null}}",
            "else{{Set-LocalUser -Name $n -Password $p}}}};",
            "$sid=(Get-LocalUser -Name {runtime}).SID.Value;Write-Output $sid"
        ),
        password = ps_literal(password),
        runtime = ps_literal(RUNTIME_ACCOUNT),
        offline = ps_literal(OFFLINE_ACCOUNT),
    );
    let sid = run_powershell(&script)?;
    if !sid.starts_with("S-") {
        return Err(format!("runtime account SID was not returned: {sid}"));
    }
    let caller =
        run_powershell("[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value")?;
    if !caller.starts_with("S-") {
        return Err(format!("caller SID was not returned: {caller}"));
    }
    Ok((sid, caller))
}

#[cfg(windows)]
fn secure_install_root(root: &Path) -> Result<(), String> {
    let state = root.join("state");
    let runner = root.join("runner");
    let broker = root.join("broker");
    // Session temps live below `temp`. It must not inherit the account's
    // read grant on the root: every session's token holds the account SID,
    // so each could list and read the others' temp. A session reaches its
    // own temp through the grants the broker gives that session.
    let temp = root.join("temp");
    let script = format!(
        concat!(
            "$ErrorActionPreference='Stop';$root={root};$state={state};$runner={runner};$broker={broker};$temp={temp};",
            "foreach($p in @($root,$state,$runner,$broker,$temp)){{New-Item -ItemType Directory -Force -Path $p | Out-Null;",
            "& icacls $p /inheritance:r | Out-Null;",
            "& icacls $p /remove:g '*S-1-5-32-545' '*S-1-3-0' | Out-Null;",
            "& icacls $p /grant:r 'SYSTEM:(OI)(CI)(F)' 'Administrators:(OI)(CI)(F)' | Out-Null}};",
            "& icacls $root /grant:r 'VanoraSandboxRuntime:(OI)(CI)(RX)' | Out-Null;",
            "& icacls $state /remove:g 'VanoraSandboxRuntime' | Out-Null;",
            "& icacls $runner /grant:r 'VanoraSandboxRuntime:(OI)(CI)(RX)' | Out-Null;",
            "& icacls $broker /grant:r 'VanoraSandboxRuntime:(OI)(CI)(RX)' | Out-Null"
        ),
        root = ps_literal(&root.to_string_lossy()),
        state = ps_literal(&state.to_string_lossy()),
        runner = ps_literal(&runner.to_string_lossy()),
        broker = ps_literal(&broker.to_string_lossy()),
        temp = ps_literal(&temp.to_string_lossy()),
    );
    run_powershell(&script).map(|_| ())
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
        let profiles = std::env::var_os("USERPROFILE")
            .and_then(|profile| PathBuf::from(profile).parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from(r"C:\Users"));
        Ok(Self {
            profiles: normalize_path(&profiles)?,
            protected: vec![
                normalize_path(Path::new(MANAGED_INSTALL_ROOT))?,
                normalize_path(agent_dir)?,
            ],
        })
    }

    fn check(&self, root: &str) -> Result<(), String> {
        check_tool_root_scope(root, &self.profiles, &self.protected)
    }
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
    let ToolRootRecord {
        grants: previous,
        ancestors: previous_ancestors,
        ..
    } = load_tool_root_record(record)?;
    let mut sync = ToolRootSync::default();
    if previous.is_empty()
        && desired.is_empty()
        && previous_ancestors.is_empty()
        && ancestors.is_empty()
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
    println!(
        "{}",
        serde_json::to_string_pretty(&sync).map_err(|error| error.to_string())?
    );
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
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({ "suggestions": suggestions }))
            .map_err(|error| error.to_string())?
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

#[cfg(windows)]
fn stage_file(source: &Path, destination: &Path) -> Result<(), String> {
    fs::copy(source, destination)
        .map_err(|error| format!("cannot stage {}: {error}", destination.display()))?;
    Ok(())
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
        stage_file(&runner_source, &expected_runner)?;
        stage_file(&broker, &broker_staged)?;
        let mut catalog: Value = serde_json::from_slice(
            &fs::read(&policy_path)
                .map_err(|error| format!("cannot read {}: {error}", policy_path.display()))?,
        )
        .map_err(|error| format!("invalid policy catalog {}: {error}", policy_path.display()))?;
        if extend_policy_environment(&mut catalog)? {
            write_json(&policy_path, &catalog)?;
        }
        secure_install_root(&install_root)?;
        // Visual Studio may have been installed or updated since the last
        // time: its new telemetry helpers have no deny yet.
        if let Some(sid) = runtime_account_sid()? {
            deny_vc_telemetry_helpers(&sid);
        }

        let mut marker = SetupSnapshot::load_trusted(&marker_path)
            .map_err(|error| error.to_string())?
            .marker;
        let previous_hash = marker.installed_runner_hash.clone();
        marker.installed_runner_hash = sha256(&expected_runner)?;
        marker
            .resolve()
            .map_err(|error| error.to_string())?
            .write_atomic(&marker_path)
            .map_err(|error| error.to_string())?;

        crate::service_host::configure_automatic_start(&service_name)
            .map_err(|error| error.to_string())?;
        start_service_and_wait_ready(&service_name, &config.service_state)?;
        service_stopped = false;
        let new_hash = sha256(&expected_runner)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "upgraded",
                "service_name": service_name,
                "previous_runner_hash": previous_hash,
                "runner_hash": new_hash,
                "provisioning_config": config_path
            }))
            .map_err(|error| error.to_string())?
        );
        Ok::<(), String>(())
    })();

    if let Err(error) = result {
        let _ = if service_stopped {
            restore_file(&broker_staged, &backup_dir, broker_existed)
                .and_then(|_| restore_file(&expected_runner, &backup_dir, runner_existed))
                .and_then(|_| restore_file(&marker_path, &backup_dir, marker_existed))
                .and_then(|_| restore_file(&policy_path, &backup_dir, policy_existed))
        } else {
            Ok(())
        };
        if service_stopped {
            let _ = start_service_and_wait_ready(&service_name, &config.service_state);
        }
        let _ = fs::remove_dir_all(&backup_dir);
        return Err(format!(
            "upgrade failed and rollback was attempted: {error}"
        ));
    }
    let _ = fs::remove_dir_all(&backup_dir);
    Ok(())
}

#[cfg(windows)]
fn provision(args: &[String]) -> Result<(), String> {
    let install_root = checked_install_root(args)?;
    let broker = PathBuf::from(required_argument(args, "--broker")?);
    let runner_source = PathBuf::from(required_argument(args, "--runner")?);
    let workspace = PathBuf::from(required_argument(args, "--workspace")?);
    let pipe = argument(args, "--pipe").unwrap_or_else(|| r"\\.\pipe\agent-sandbox-control".into());
    let service_name = argument(args, "--service-name").unwrap_or_else(|| SERVICE_NAME.into());
    if !install_root.is_absolute()
        || !broker.is_absolute()
        || !runner_source.is_absolute()
        || !workspace.is_absolute()
    {
        return Err("install-root, broker, runner and workspace must be absolute".into());
    }
    if !broker.is_file() || !runner_source.is_file() || !workspace.is_dir() {
        return Err("broker, runner and workspace must exist".into());
    }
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
    fs::create_dir_all(&install_root)
        .map_err(|error| format!("cannot create install root: {error}"))?;
    let runner = install_root.join("runner").join("sandbox-runner.exe");
    fs::create_dir_all(runner.parent().unwrap()).map_err(|error| error.to_string())?;
    fs::copy(&runner_source, &runner).map_err(|error| format!("cannot stage runner: {error}"))?;
    let broker_staged = install_root.join("broker").join("sandbox-broker.exe");
    fs::create_dir_all(broker_staged.parent().unwrap()).map_err(|error| error.to_string())?;
    fs::copy(&broker, &broker_staged).map_err(|error| format!("cannot stage broker: {error}"))?;
    let password = format!(
        "Vanora-{}-{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let (runtime_sid, caller_sid) = create_accounts(&password)?;
    update_batch_logon_right(&runtime_sid, false)?;
    secure_install_root(&install_root)?;
    let protected = protect_machine(password.as_bytes(), &[]).map_err(|error| error.to_string())?;

    let state = install_root.join("state");
    fs::create_dir_all(&state).map_err(|error| error.to_string())?;
    fs::write(state.join("password.dpapi"), protected.as_slice())
        .map_err(|error| error.to_string())?;
    let marker = SetupMarker {
        schema_version: SETUP_SCHEMA_VERSION,
        runtime_version: "vanora-managed".into(),
        offline_account: OFFLINE_ACCOUNT.into(),
        online_account: RUNTIME_ACCOUNT.into(),
        firewall_rule_version: "vanora-managed-1".into(),
        proxy_ports: Vec::new(),
        allow_local_binding: false,
        installed_runner_hash: sha256(&runner)?,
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
    fs::create_dir_all(&temp_root).map_err(|error| error.to_string())?;
    let policy = json!({
        "schema_version": 1,
        "policies": [{
            "id": "workspace",
            "allowed_user_sids": [caller_sid],
            "policy": {
                "workspace": workspace,
                "readRoots": [workspace.clone(), system_root.clone()],
                "writeRoots": [workspace.clone()],
                "denyRead": [],
                "denyWrite": [workspace.join(".env")],
                "network": {"mode": "offline", "proxyPorts": [], "allowLocalBinding": false},
                "process": {"tty": true, "preserveDescendants": false, "maxProcesses": 128, "maxOutputBytes": 67108864, "timeoutMs": 1800000},
                "environment": {"allow": WORKLOAD_ENVIRONMENT}
            }
        }]
    });
    // Moving to another workspace: the old one must not keep the broker's
    // persistent grant and guard.
    if let Some(previous) = provisioned_workspace(&state) {
        if normalize_path(&previous)? != normalize_path(&workspace)? {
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
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "ready",
            "service_name": service_name,
            "pipe_name": pipe,
            "provisioning_config": config_path,
            "profile": "workspace"
        }))
        .map_err(|error| error.to_string())?
    );
    let _ = runtime_sid;
    Ok(())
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
        if force {
            if !runner_processes()?.is_empty() {
                return Err(
                    "cannot force uninstall while sandbox-runner processes are alive".into(),
                );
            }
        }
    }
    // The account is about to be deleted; revoke its tool-root grants first so
    // no orphaned SID stays in the user's ACLs.
    if let Some(record) = argument(args, "--tool-roots-record") {
        let sync = reconcile_tool_roots(Path::new(&record), &[], &[])?;
        if !sync.failed.is_empty() {
            return Err(format!(
                "cannot revoke tool-root grants: {}",
                sync.failed.join("; ")
            ));
        }
    }
    let state = install_root.join("state");
    for workspace in provisioned_workspace(&state)
        .into_iter()
        .chain(opened_workspaces(&state))
    {
        revoke_workspace_grants(&workspace, sid.as_deref())?;
    }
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
    let remove_script = format!(
        "$ErrorActionPreference='Stop';foreach($n in @({runtime},{offline})){{$u=Get-LocalUser -Name $n -ErrorAction SilentlyContinue;if($null -ne $u){{Remove-LocalUser -Name $n}}}};if(Test-Path -LiteralPath {root}){{Remove-Item -LiteralPath {root} -Recurse -Force}}",
        runtime = ps_literal(RUNTIME_ACCOUNT),
        offline = ps_literal(OFFLINE_ACCOUNT),
        root = ps_literal(&install_root.to_string_lossy()),
    );
    run_powershell(&remove_script)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "uninstalled",
            "service_name": service_name,
            "install_root": install_root
        }))
        .map_err(|error| error.to_string())?
    );
    Ok(())
}

#[cfg(windows)]
pub fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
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
        eprintln!("sandbox-provisioner: {error}");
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
}
