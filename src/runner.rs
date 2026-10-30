//! Runner image verification performed by the broker before any workload is
//! started. The configured path is never resolved through `PATH`.

use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::error::{ErrorStage, SandboxError};
use crate::setup::SetupSnapshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerImage {
    pub path: PathBuf,
    pub sha256: String,
    pub byte_len: u64,
}

impl RunnerImage {
    pub fn verify(path: impl AsRef<Path>, expected_hash: &str) -> Result<Self, SandboxError> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(runner_error("runner path must be absolute"));
        }
        if expected_hash.len() != 64 || !expected_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(runner_error(
                "expected runner hash must be a SHA-256 hex digest",
            ));
        }
        let metadata =
            fs::symlink_metadata(path).map_err(|error| io_error("read runner metadata", error))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(runner_error(
                "runner path is not a regular non-symlink file",
            ));
        }
        reject_windows_reparse_point(path)?;
        let mut file = File::open(path).map_err(|error| io_error("open runner image", error))?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut byte_len = 0u64;
        loop {
            let read = file
                .read(&mut buffer)
                .map_err(|error| io_error("read runner image", error))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            byte_len = byte_len
                .checked_add(read as u64)
                .ok_or_else(|| runner_error("runner image size overflow"))?;
        }
        let sha256 = hex_digest(&hasher.finalize());
        if !sha256.eq_ignore_ascii_case(expected_hash) {
            return Err(runner_error(format!(
                "runner image hash mismatch: expected {}, got {}",
                expected_hash.to_ascii_lowercase(),
                sha256
            )));
        }
        let path = canonical_runner_path(&file, path)?;
        Ok(Self {
            path,
            sha256,
            byte_len,
        })
    }

    pub fn verify_against_setup(
        path: impl AsRef<Path>,
        setup: &SetupSnapshot,
    ) -> Result<Self, SandboxError> {
        Self::verify(path, &setup.marker.installed_runner_hash)
    }
}

pub(crate) fn canonical_runner_path(file: &File, path: &Path) -> Result<PathBuf, SandboxError> {
    #[cfg(windows)]
    {
        use std::os::windows::{ffi::OsStringExt, io::AsRawHandle};
        use std::path::{Component, Prefix};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
        };
        let _ = path;
        let mut buffer = vec![0u16; 32768];
        let count = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        };
        if count == 0 || count as usize >= buffer.len() {
            return Err(
                runner_error("cannot resolve verified runner handle to a DOS path")
                    .with_win32_error(unsafe { windows_sys::Win32::Foundation::GetLastError() }),
            );
        }
        let canonical = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..count as usize]));
        let mut components = canonical.components();
        let prefix = match components.next() {
            Some(Component::Prefix(prefix)) => prefix.kind(),
            _ => return Err(runner_error("verified runner path has no DOS prefix")),
        };
        // This conversion is exclusively for kernel-returned paths from the
        // file we hashed. Agent policy inputs still reject device namespaces.
        let mut normalized = match prefix {
            Prefix::VerbatimDisk(drive) | Prefix::Disk(drive) => {
                PathBuf::from(format!("{}:\\", char::from(drive)))
            }
            Prefix::VerbatimUNC(server, share) | Prefix::UNC(server, share) => {
                let mut value = PathBuf::from(r"\\");
                value.push(server);
                value.push(share);
                value
            }
            _ => {
                return Err(runner_error(
                    "verified runner has an unsupported device namespace",
                ));
            }
        };
        for component in components {
            match component {
                Component::RootDir => {}
                Component::Normal(part) => normalized.push(part),
                _ => return Err(runner_error("unexpected component in verified runner path")),
            }
        }
        Ok(normalized)
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        fs::canonicalize(path).map_err(|error| io_error("canonicalize runner image", error))
    }
}

fn reject_windows_reparse_point(path: &Path) -> Result<(), SandboxError> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
        };
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let attributes = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attributes == INVALID_FILE_ATTRIBUTES {
            return Err(runner_error("failed to inspect runner file attributes"));
        }
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(runner_error("runner image is a reparse point"));
        }
    }
    let _ = path;
    Ok(())
}

fn runner_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::RunnerVerify, "RunnerImage::verify", message)
}

fn io_error(api: &'static str, error: io::Error) -> SandboxError {
    runner_error(format!("{api}: {error}"))
        .with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use uuid::Uuid;

    #[test]
    fn verifies_hash_and_rejects_mismatch() {
        let directory = std::env::temp_dir().join(format!("runner-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("runner.bin");
        let mut file = File::create(&path).expect("file");
        file.write_all(b"runner-image").expect("write");
        let hash = hex_digest(&Sha256::digest(b"runner-image"));
        let image = RunnerImage::verify(&path, &hash).expect("valid image");
        assert_eq!(image.sha256, hash);
        #[cfg(windows)]
        assert!(
            crate::policy::normalize_windows_path(image.path.to_str().unwrap()).is_ok(),
            "verified runtime path must be usable by the ACL backend"
        );
        assert!(RunnerImage::verify(&path, &"0".repeat(64)).is_err());
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn rejects_relative_runner_path() {
        assert!(RunnerImage::verify("runner.bin", &"0".repeat(64)).is_err());
    }
}
