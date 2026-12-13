//! Windows host discovery, PSEC verification and per-command resources.

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    ptr::null_mut,
};

use crate::contract::{HostError, NetworkMode, SessionId};
use mxc_sdk::v1::{
    self, ContainerRequest, Containment, FilesystemPolicy, NetworkAction, NetworkEgressPolicy,
    NetworkIngressPolicy, NetworkPolicy, UiPolicy,
};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::System::{
    Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW},
    SystemInformation::GetSystemWindowsDirectoryW,
};

use super::policy::{canonical, lock_directory, within};
use super::{denied, unavailable};

pub fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn version_field(name: &str, number: bool) -> Result<String, HostError> {
    let mut data = [0_u16; 64];
    let mut bytes = size_of_val(&data) as u32;
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            windows_sys::core::w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"),
            wide(OsStr::new(name)).as_ptr(),
            if number {
                RRF_RT_REG_DWORD
            } else {
                RRF_RT_REG_SZ
            },
            null_mut(),
            data.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if result != 0 {
        return Err(unavailable(format!(
            "cannot read Windows {name}: {}",
            io::Error::from_raw_os_error(result as i32)
        )));
    }
    if number {
        Ok((u32::from(data[0]) | u32::from(data[1]) << 16).to_string())
    } else {
        Ok(String::from_utf16_lossy(
            &data[..(bytes as usize / 2).saturating_sub(1)],
        ))
    }
}

/// Check the Windows release and servicing level before invoking the SDK.
/// A supported release still needs a successful per-policy PSEC probe.
pub fn check_windows_support() -> Result<(), HostError> {
    let build = version_field("CurrentBuildNumber", false)?;
    let revision = version_field("UBR", true)?
        .parse::<u32>()
        .map_err(unavailable)?;
    let supported = match build.as_str() {
        "26100" | "26200" => revision >= 9278,
        "26300" => revision >= 9550,
        "28000" => revision >= 2804,
        _ => false,
    };
    if !supported
        || !matches!(std::env::consts::ARCH, "x86_64" | "aarch64")
        || version_field("InstallationType", false)? != "Client"
    {
        return Err(unavailable(format!(
            "MXC v1.2.0 requires a supported Windows 11 client (x64 or ARM64) and security updates (found {build}.{revision}). See https://github.com/microsoft/mxc/blob/v1.2.0/docs/backends/process-container/os-version-support.md"
        )));
    }
    Ok(())
}

/// ConPTY launches re-enter this host executable with an isolated environment.
pub struct HostPaths {
    pub executable: PathBuf,
    pub system: PathBuf,
}

impl HostPaths {
    pub fn open() -> Result<Self, HostError> {
        check_windows_support()?;
        let mut buffer = [0u16; 32768];
        let size = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) }
            as usize;
        if size == 0 || size >= buffer.len() {
            return Err(unavailable("Windows system directory unavailable"));
        }
        let system = canonical(Path::new(&OsString::from_wide(&buffer[..size])))?;
        let executable = canonical(&std::env::current_exe().map_err(unavailable)?)?;
        Ok(Self { executable, system })
    }

    pub fn launcher_env(&self, root: &Path) -> Vec<(&'static str, PathBuf)> {
        vec![
            ("LOCALAPPDATA", root.to_owned()),
            ("PATH", self.system.join("System32")),
            ("SYSTEMROOT", self.system.clone()),
            ("TEMP", root.to_owned()),
            ("TMP", root.to_owned()),
            ("USERPROFILE", root.to_owned()),
            ("WINDIR", self.system.clone()),
        ]
    }
}

/// The SDK's generic host check cannot verify these particular restrictions.
/// Native ProcessContainer never needs to widen ACLs. Require that guarantee
/// explicitly on the same request we pass to the SDK for execution.
pub fn probe(request: &ContainerRequest) -> Result<(), HostError> {
    let report = v1::probe(Some(request)).map_err(unavailable)?;
    if let Some(reason) = report.error {
        return Err(unavailable(format!(
            "MXC rejected the ProcessContainer request: {reason}"
        )));
    }
    if report.tier != Some("base-container")
        || report.needs_dacl_augmentation != Some(false)
        || !report.probes.base_container_api_present
        || !report.probes.base_container_supports_deny_paths
    {
        return Err(unavailable(
            "MXC requires native ProcessContainer with denied paths and no ACL augmentation",
        ));
    }
    Ok(())
}

/// Only the work directory is granted to the workload.
pub struct Area {
    pub root: PathBuf,
    pub work: PathBuf,
}

impl Area {
    pub fn new<'a>(roots: impl IntoIterator<Item = &'a PathBuf>) -> Result<Self, HostError> {
        // Windows may abbreviate a user name in TEMP to its 8.3 alias.
        let parent = canonical(&std::env::temp_dir().canonicalize().map_err(unavailable)?)?;
        if roots.into_iter().any(|p| within(&parent, p)) {
            return Err(denied(
                "the MXC control directory would be inside a granted root",
            ));
        }
        let root = parent.join(format!("agent-sandbox-mxc-{}", SessionId::new_v4()));
        fs::create_dir(&root).map_err(unavailable)?;
        let area = Self {
            work: root.join("work"),
            root,
        };
        for subdir in [r"home\AppData\Local", r"home\AppData\Roaming", "tmp"] {
            fs::create_dir_all(area.work.join(subdir)).map_err(unavailable)?;
        }
        Ok(area)
    }

    pub fn bind(self, config: LaunchConfig, mut guards: Vec<File>) -> Result<Request, HostError> {
        guards.push(lock_directory(&self.root)?);
        Ok(Request {
            config,
            guards: Guards {
                _locks: guards,
                area: self,
            },
        })
    }
}
impl Drop for Area {
    fn drop(&mut self) {
        // remove_dir_all on Windows removes junctions without following them.
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub struct Request {
    pub config: LaunchConfig,
    pub guards: Guards,
}

/// Keep the path bindings live through process-tree teardown and release
/// them before removing the private directories.
pub struct Guards {
    _locks: Vec<File>,
    pub area: Area,
}

/// The SDK request is not serializable. The ConPTY child receives only these
/// approved inputs and builds the same typed request as a piped launch.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchConfig {
    pub command: String,
    pub cwd: String,
    pub environment: Vec<(String, String)>,
    pub timeout_ms: Option<u32>,
    pub readwrite_paths: Vec<String>,
    pub readonly_paths: Vec<String>,
    pub denied_paths: Vec<String>,
    pub network: NetworkMode,
}

impl LaunchConfig {
    pub fn into_request(self) -> Result<ContainerRequest, HostError> {
        let egress = match self.network {
            NetworkMode::Offline => NetworkAction::Deny,
            NetworkMode::Unrestricted => NetworkAction::Allow,
            NetworkMode::ProxyOnly => {
                return Err(denied(
                    "MXC cannot restrict ingress while allowing a host proxy",
                ));
            }
        };
        Ok(ContainerRequest {
            containment: Containment::ProcessContainer(Default::default()),
            working_directory: Some(self.cwd),
            environment: Some(self.environment),
            inherit_default_environment: Some(false),
            timeout_ms: self.timeout_ms,
            filesystem: Some(FilesystemPolicy {
                readwrite_paths: self.readwrite_paths,
                readonly_paths: self.readonly_paths,
                denied_paths: self.denied_paths,
                clear_policy_on_exit: Some(true),
            }),
            network: Some(NetworkPolicy {
                egress: Some(NetworkEgressPolicy {
                    default: Some(egress),
                    ..Default::default()
                }),
                ingress: Some(NetworkIngressPolicy {
                    default: Some(NetworkAction::Deny),
                    host_loopback: Some(NetworkAction::Deny),
                }),
                runtime_config: None,
            }),
            // Windows PowerShell needs Win32k during DLL initialization. The
            // ProcessContainer defaults still isolate desktop objects and deny
            // system control, clipboard access and input injection.
            ui: Some(UiPolicy {
                disable: false,
                ..Default::default()
            }),
            ..ContainerRequest::new(self.command)
        })
    }
}
