//! Administrator bootstrap and in-place upgrade for the Vanora development sandbox.
//!
//! The provisioner is intentionally separate from the broker. It owns the
//! one-time Windows account, DPAPI, policy, trusted-file and service setup;
//! upgrades replace only managed binaries and the runner hash while preserving
//! the broker-owned provisioning state.

#[cfg(windows)]
use agent_sandbox::service_config::ProvisioningConfig;
#[cfg(windows)]
use agent_sandbox::setup::{SETUP_SCHEMA_VERSION, SetupMarker, SetupSnapshot};
#[cfg(windows)]
use agent_sandbox::windows_backend::protect_machine;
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
fn argument(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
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
    let script = format!(
        concat!(
            "$ErrorActionPreference='Stop';$root={root};$state={state};$runner={runner};$broker={broker};",
            "foreach($p in @($root,$state,$runner,$broker)){{New-Item -ItemType Directory -Force -Path $p | Out-Null;",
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
    for name in ["bash", "node", "git"] {
        if let Some(path) = find_tool(name) {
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

#[cfg(windows)]
fn wait_for_runners_to_exit() -> Result<(), String> {
    run_powershell(
        concat!(
            "$ErrorActionPreference='Stop';",
            "$deadline=(Get-Date).AddSeconds(30);",
            "do{{if(@(Get-Process sandbox-runner -ErrorAction SilentlyContinue).Count -eq 0){{exit 0}};",
            "Start-Sleep -Milliseconds 250}}while((Get-Date)-lt $deadline);",
            "throw 'sandbox-runner processes remained after service stop'"
        ),
    )
    .map(|_| ())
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
    agent_sandbox::service_host::validate_service_name(&service_name)
        .map_err(|error| error.to_string())?;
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
    let mut service_stopped = false;

    let result = (|| {
        stop_service(&service_name)?;
        service_stopped = true;
        wait_for_runners_to_exit()?;
        require_empty_recovery(&config.recovery_registry, "upgrade")?;
        stage_file(&runner_source, &expected_runner)?;
        stage_file(&broker, &broker_staged)?;
        secure_install_root(&install_root)?;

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
                "environment": {"allow": [
                    "PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP",
                    "NPM_CONFIG_CACHE", "NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG", "NPM_CONFIG_PREFIX",
                    "NPM_CONFIG_UPDATE_NOTIFIER", "NPM_CONFIG_FUND", "NPM_CONFIG_AUDIT", "NPM_CONFIG_OFFLINE", "NPM_CONFIG_LOGLEVEL",
                    "CARGO_HOME", "RUSTUP_HOME", "CARGO_TARGET_DIR", "CARGO_NET_OFFLINE",
                    "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_TERMINAL_PROMPT", "GIT_PAGER", "PAGER", "CI",
                    "PIP_CACHE_DIR", "PYTHONUSERBASE", "PYTHONNOUSERSITE", "PYTHONUNBUFFERED"
                ]}
            }
        }]
    });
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
    if args.iter().any(|arg| arg == "--reinstall") {
        let _ = agent_sandbox::service_host::uninstall_service(&service_name);
    }
    agent_sandbox::service_host::install_service(
        &service_name,
        "Vanora Agent Sandbox Broker",
        &broker_staged,
        &config_path,
    )
    .map_err(|error| error.to_string())?;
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
    let sid = run_powershell(&format!(
        "$u=Get-LocalUser -Name {} -ErrorAction SilentlyContinue;if($null -ne $u){{$u.SID.Value}}",
        ps_literal(RUNTIME_ACCOUNT)
    ))?;
    let stop_script = format!(
        "$ErrorActionPreference='Stop';$s=Get-Service -Name {name} -ErrorAction SilentlyContinue;if($null -ne $s -and $s.Status -ne 'Stopped'){{Stop-Service -Name {name} -Force;$s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))}}",
        name = ps_literal(&service_name)
    );
    run_powershell(&stop_script)?;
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
            let runners = run_powershell(
                "Get-Process sandbox-runner -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id",
            )?;
            if !runners.trim().is_empty() {
                return Err(
                    "cannot force uninstall while sandbox-runner processes are alive".into(),
                );
            }
        }
    }
    if let Err(error) = agent_sandbox::service_host::uninstall_service(&service_name) {
        if error.win32_error != Some(1060) {
            return Err(error.to_string());
        }
    }
    agent_sandbox::windows_backend::WfpBackend::new("VanoraAgentSandbox")
        .and_then(|firewall| firewall.cleanup_empty_namespace())
        .map_err(|error| error.to_string())?;
    if sid.starts_with("S-") {
        update_batch_logon_right(&sid, true)?;
        run_powershell(&format!(
            "$ErrorActionPreference='Stop';$p=Get-CimInstance Win32_UserProfile | Where-Object SID -eq {sid};if($null -ne $p){{if($p.Loaded){{throw 'runtime profile is still loaded'}};$p | Remove-CimInstance}}",
            sid = ps_literal(&sid)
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
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let result = if args.iter().any(|arg| arg == "--cleanup-empty-firewall") {
        agent_sandbox::windows_backend::WfpBackend::new("VanoraAgentSandbox")
            .and_then(|firewall| firewall.cleanup_empty_namespace())
            .map_err(|error| error.to_string())
    } else if let Some(sid) = argument(&args, "--revoke-batch-right") {
        update_batch_logon_right(&sid, true)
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
fn main() {
    eprintln!("sandbox-provisioner is only available on Windows");
    std::process::exit(78);
}
