//! Windows host discovery, PSEC verification and per-command resources.

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
    },
    path::{Path, PathBuf, absolute},
    sync::{Arc, OnceLock},
};

use crate::contract::{HostError, NetworkMode, SessionId};
use mxc_sdk::v1::{
    self, ContainerRequest, Containment, FilesystemPolicy, NetworkAction, NetworkEgressPolicy,
    NetworkIngressPolicy, NetworkPolicy, UiPolicy,
};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use super::image::Image;
use super::policy::{canonical, lock_directory, within};
use super::{denied, placeholder, unavailable};

pub fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// ConPTY launches re-enter this host executable with an isolated environment.
pub struct HostPaths {
    pub executable: PathBuf,
    pub system: PathBuf,
    /// Kept for the next terminal of this sandbox.
    pub image: OnceLock<Arc<Image>>,
}

impl HostPaths {
    pub fn open() -> Result<Self, HostError> {
        let mut buffer = [0u16; 32768];
        let size = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) }
            as usize;
        if size == 0 || size >= buffer.len() {
            return Err(unavailable("Windows system directory unavailable"));
        }
        let system = canonical(Path::new(&OsString::from_wide(&buffer[..size])))?;
        // Windows can retain `..` from the application path passed at launch.
        // Resolve that spelling before checking the executable for filesystem aliases.
        let executable = std::env::current_exe()
            .and_then(absolute)
            .map_err(unavailable)?;
        let executable = canonical(&executable)?;
        Ok(Self {
            executable,
            system,
            image: OnceLock::new(),
        })
    }

    /// The program for a terminal: the host executable or its private copy.
    pub fn terminal_program(&self) -> io::Result<&Path> {
        if self.image.get().is_none() {
            let Some(image) = Image::for_terminal(&self.executable)? else {
                return Ok(&self.executable);
            };
            let _ = self.image.set(image);
        }
        Ok(&self.image.get().expect("private copy").path)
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

const AREA_PREFIX: &str = "agent-sandbox-mxc-";

fn area_parent() -> Result<PathBuf, HostError> {
    // Windows may abbreviate a user name in TEMP to its 8.3 alias.
    canonical(&std::env::temp_dir().canonicalize().map_err(unavailable)?)
}

/// Marks an area as in use. Only one process can have the file open, and
/// Windows closes it when that process ends for any reason.
fn lock_area(root: &Path, create: bool) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(create)
        .share_mode(0)
        .open(root.join("lock"))
}

/// Keep the marker until everything else is gone. If a program still uses one
/// of the files, a later start can then find the area and try again.
fn remove_area(root: &Path, lock: Option<File>) {
    let released = placeholder::release(root);
    // remove_dir_all on Windows removes junctions without following them.
    match fs::remove_dir_all(root.join("work")) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {}
        _ if !released => {}
        _ => {
            drop(lock);
            let _ = fs::remove_dir_all(root);
        }
    }
}

/// The areas of all hosts of this user, including those that were killed.
pub fn areas() -> impl Iterator<Item = PathBuf> {
    area_parent()
        .ok()
        .and_then(|parent| fs::read_dir(parent).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            entry.file_name().to_string_lossy().starts_with(AREA_PREFIX)
                && entry.file_type().is_ok_and(|kind| kind.is_dir())
        })
        .map(|entry| entry.path())
}

/// Remove the areas of hosts that were killed. An area without the marker can
/// belong to a running host of an older version, so it stays.
pub fn remove_abandoned_areas() {
    for root in areas() {
        if let Ok(lock) = lock_area(&root, false) {
            remove_area(&root, Some(lock));
        }
    }
}

/// Only the work directory is granted to the workload.
pub struct Area {
    pub root: PathBuf,
    pub work: PathBuf,
    lock: Option<File>,
}

impl Area {
    pub fn new<'a>(roots: impl IntoIterator<Item = &'a PathBuf>) -> Result<Self, HostError> {
        let parent = area_parent()?;
        if roots.into_iter().any(|p| within(&parent, p)) {
            return Err(denied(
                "the MXC control directory would be inside a granted root",
            ));
        }
        let root = parent.join(format!("{AREA_PREFIX}{}", SessionId::new_v4()));
        fs::create_dir(&root).map_err(unavailable)?;
        let mut area = Self {
            work: root.join("work"),
            root,
            lock: None,
        };
        area.lock = Some(lock_area(&area.root, true).map_err(unavailable)?);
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
        remove_area(&self.root, self.lock.take());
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
#[derive(Clone, Serialize, Deserialize)]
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
