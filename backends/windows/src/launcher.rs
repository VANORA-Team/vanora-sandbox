//! The release helper and the immutable request shared by probe and launch.

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    ptr::null_mut,
};

use agent_sandbox_core::{HostError, SessionId};
use serde_json::Value;
use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Storage::FileSystem::FILE_SHARE_READ,
    System::{
        Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW},
        SystemInformation::GetSystemWindowsDirectoryW,
        Threading::CREATE_NO_WINDOW,
    },
};

use super::{denied, unavailable};
use crate::policy::{canonical, lock_directory, within};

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

/// Check the Windows release and servicing level without launching a helper.
/// A supported release still needs a successful per-policy PSEC probe.
pub fn check_windows_support() -> Result<(), HostError> {
    let build = version_field("CurrentBuildNumber", false)?;
    let revision = version_field("UBR", true)?
        .parse::<u32>()
        .map_err(unavailable)?;
    let minimum = match build.as_str() {
        "26100" | "26200" => 9278,
        "26300" => 9550,
        "28000" => 2804,
        _ => u32::MAX,
    };
    if version_field("InstallationType", false)? != "Client" || revision < minimum {
        return Err(unavailable(format!(
            "MXC v1.2.0 requires a supported Windows 11 client and security updates (found {build}.{revision}). See https://github.com/microsoft/mxc/blob/v1.2.0/docs/backends/process-container/os-version-support.md"
        )));
    }
    Ok(())
}

pub struct Helper {
    pub executable: PathBuf,
    pub system: PathBuf,
    _dir: File,
    _image: File,
}

impl Helper {
    pub fn open() -> Result<Self, HostError> {
        check_windows_support()?;
        let mut buffer = [0u16; 32768];
        let size = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) }
            as usize;
        if size == 0 || size >= buffer.len() {
            return Err(unavailable("Windows system directory unavailable"));
        }
        let system = canonical(Path::new(&OsString::from_wide(&buffer[..size])))?;
        let binary = canonical(&std::env::current_exe().map_err(unavailable)?)?;
        let directory = binary
            .parent()
            .ok_or_else(|| unavailable("unknown installation directory"))?
            .join("mxc");
        let dir = lock_directory(&directory).map_err(|error| unavailable(format!("Missing trusted mxc/ directory beside the application. Reinstall the Windows distribution: {error}")))?;
        let executable = directory.join("wxc-exec.exe");
        let mut image = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&executable)
            .map_err(|error| {
                unavailable(format!(
                    "Missing mxc/wxc-exec.exe. Reinstall the Windows distribution: {error}"
                ))
            })?;
        if canonical(&executable)? != executable {
            return Err(unavailable(
                "MXC helper must be a regular file in the installation directory",
            ));
        }
        let key = match std::env::consts::ARCH {
            "aarch64" => "arm64/wxc-exec.exe",
            "x86_64" => "x64/wxc-exec.exe",
            _ => return Err(unavailable("MXC requires x64 or ARM64")),
        };
        let expected = include_str!("../mxc.sha256")
            .lines()
            .filter_map(|line| line.split_once("  "))
            .find_map(|(hash, path)| (path == key).then_some(hash))
            .ok_or_else(|| unavailable("MXC release pin missing"))?;
        let mut sha = Sha256::new();
        io::copy(&mut image, &mut sha).map_err(unavailable)?;
        if format!("{:x}", sha.finalize()) != expected {
            return Err(unavailable(
                "unexpected MXC binary. Reinstall the signed v1.2.0 helper for this architecture",
            ));
        }
        Ok(Self {
            executable,
            system,
            _dir: dir,
            _image: image,
        })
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

    pub fn probe(&self, request: &Request) -> Result<(), HostError> {
        // A probe without a config can exit successfully even when the
        // requested filesystem and networking features cannot be enforced.
        let output = Command::new(&self.executable)
            .creation_flags(CREATE_NO_WINDOW)
            .current_dir(&request.area.root)
            .env_clear()
            .envs(self.launcher_env(&request.area.root))
            .args(["--probe", "--config"])
            .arg(&request.path)
            .output()
            .map_err(unavailable)?;
        let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
        if !output.status.success()
            || report.get("error").is_some()
            || report["tier"] != "base-container"
            || report["needsDaclAugmentation"] != false
            || report["probes"]["baseContainerApiPresent"] != true
            || report["probes"]["baseContainerSupportsDenyPaths"] != true
        {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let reason = report["error"].as_str().unwrap_or(stderr.trim());
            return Err(unavailable(format!(
                "MXC cannot enforce this ProcessContainer request. Check Windows updates and PSEC support. {reason}"
            )));
        }
        Ok(())
    }
}

/// Only the work directory is writable. The helper reads its configuration
/// from a sibling, held without write or delete sharing until all processes exit.
pub struct Area {
    pub root: PathBuf,
    pub work: PathBuf,
}

impl Area {
    pub fn new(roots: &[PathBuf]) -> Result<Self, HostError> {
        // Windows may abbreviate a user name in TEMP to its 8.3 alias.
        let parent = canonical(&std::env::temp_dir().canonicalize().map_err(unavailable)?)?;
        if roots.iter().any(|p| within(&parent, p)) {
            return Err(denied(
                "the MXC control directory would be inside a granted root",
            ));
        }
        let root = parent.join(format!("vanora-mxc-{}", SessionId::new_v4()));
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

    pub fn seal(self, config: Value, mut guards: Vec<File>) -> Result<Request, HostError> {
        guards.push(lock_directory(&self.root)?);
        let path = self.root.join("request.json");
        let bytes = serde_json::to_vec(&config).map_err(unavailable)?;
        File::create_new(&path)
            .and_then(|mut file| file.write_all(&bytes))
            .map_err(unavailable)?;
        let mut lock = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .map_err(unavailable)?;
        let mut readback = Vec::new();
        lock.read_to_end(&mut readback).map_err(unavailable)?;
        if readback != bytes {
            return Err(denied("MXC request changed before launch"));
        }
        Ok(Request {
            path,
            _lock: lock,
            _guards: guards,
            area: self,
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
    pub path: PathBuf,
    _lock: File,
    _guards: Vec<File>,
    pub area: Area,
}
