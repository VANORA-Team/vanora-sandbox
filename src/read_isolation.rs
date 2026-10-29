//! Bounded startup materialization for deny-read paths.
//!
//! This is a snapshot, not a live read sandbox. The Windows ACL backend can
//! apply deny-read ACEs to the materialized objects; hard links and newly
//! created objects remain explicit limitations until an object-level backend is
//! enabled.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{ErrorStage, SandboxError};
use crate::policy::{PolicySnapshot, normalize_windows_path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadMaterializerConfig {
    pub max_depth: usize,
    pub max_entries: usize,
}

impl Default for ReadMaterializerConfig {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_entries: 100_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadMaterialization {
    pub policy_hash: String,
    pub scan_roots: Vec<String>,
    pub max_depth: usize,
    pub max_entries: usize,
    pub scan_unix_ms: u128,
    pub deny_paths: Vec<String>,
}

pub fn materialize_deny_read(
    snapshot: &PolicySnapshot,
    config: &ReadMaterializerConfig,
) -> Result<ReadMaterialization, SandboxError> {
    if config.max_depth == 0 || config.max_entries == 0 {
        return Err(read_error("read materializer bounds must be non-zero"));
    }
    let scan_roots = snapshot.policy.read_roots.clone();
    let mut materialized = BTreeSet::new();
    for raw_pattern in &snapshot.policy.deny_read {
        let pattern = normalize_windows_path(raw_pattern)?;
        if pattern.contains('*') || pattern.contains('?') {
            for root in &scan_roots {
                scan_root(root, &pattern, config, &mut materialized)?;
            }
        } else if Path::new(&pattern).exists() {
            validate_object(&PathBuf::from(&pattern))?;
            materialized.insert(pattern);
        }
        if materialized.len() > config.max_entries {
            return Err(read_error("deny-read materialization exceeded max_entries"));
        }
    }
    let scan_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| read_error("system clock is before UNIX epoch"))?
        .as_millis();
    Ok(ReadMaterialization {
        policy_hash: snapshot.policy_hash.clone(),
        scan_roots,
        max_depth: config.max_depth,
        max_entries: config.max_entries,
        scan_unix_ms,
        deny_paths: materialized.into_iter().collect(),
    })
}

fn scan_root(
    root: &str,
    pattern: &str,
    config: &ReadMaterializerConfig,
    materialized: &mut BTreeSet<String>,
) -> Result<(), SandboxError> {
    let root_path = PathBuf::from(root);
    if !root_path.is_dir() {
        return Err(read_error(format!("read root is not a directory: {root}")));
    }
    let mut stack = vec![(root_path, 0usize)];
    while let Some((path, depth)) = stack.pop() {
        validate_object(&path)?;
        let normalized = normalize_windows_path(&path.to_string_lossy())?;
        if glob_match(pattern, &normalized) {
            materialized.insert(normalized);
            if materialized.len() > config.max_entries {
                return Err(read_error("deny-read materialization exceeded max_entries"));
            }
        }
        if depth >= config.max_depth || !path.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&path).map_err(|error| read_io_error("read deny root", error))? {
            let entry = entry.map_err(|error| read_io_error("read deny entry", error))?;
            stack.push((entry.path(), depth + 1));
        }
    }
    Ok(())
}

fn validate_object(path: &Path) -> Result<(), SandboxError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| read_io_error("inspect deny-read object", error))?;
    if metadata.file_type().is_symlink() {
        return Err(read_error(
            "deny-read materialization encountered a symlink",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_NORMAL,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            GetFileAttributesW, GetFileInformationByHandle, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
        };
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let attributes = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attributes == INVALID_FILE_ATTRIBUTES {
            return Err(read_error("failed to inspect deny-read object attributes"));
        }
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(read_error(
                "deny-read materialization encountered a reparse point",
            ));
        }
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES | GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(read_error("failed to open deny-read object for identity"));
        }
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        let ok = unsafe { GetFileInformationByHandle(handle, &mut information) };
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok == 0 {
            return Err(read_error("failed to read deny-read object identity"));
        }
        if information.nNumberOfLinks > 1 {
            return Err(read_error(
                "deny-read materialization encountered a hard-linked object",
            ));
        }
    }
    Ok(())
}

pub fn glob_match(pattern: &str, value: &str) -> bool {
    let pattern = pattern.as_bytes();
    let value = value.as_bytes();
    let mut states = vec![(0usize, 0usize)];
    let mut visited = BTreeSet::new();
    while let Some((pi, vi)) = states.pop() {
        if !visited.insert((pi, vi)) {
            continue;
        }
        if pi == pattern.len() {
            if vi == value.len() {
                return true;
            }
            continue;
        }
        match pattern[pi] {
            b'*' => {
                states.push((pi + 1, vi));
                if vi < value.len() {
                    states.push((pi, vi + 1));
                }
            }
            b'?' if vi < value.len() => states.push((pi + 1, vi + 1)),
            byte if vi < value.len() && byte.eq_ignore_ascii_case(&value[vi]) => {
                states.push((pi + 1, vi + 1));
            }
            _ => {}
        }
    }
    false
}

fn read_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::PolicyResolve, "ReadMaterializer", message)
}

fn read_io_error(api: &'static str, error: std::io::Error) -> SandboxError {
    read_error(format!("{api}: {error}")).with_win32_error(error.raw_os_error().unwrap_or(0) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_match_is_case_insensitive_and_bounded() {
        assert!(glob_match(r"C:\ROOT\*.SECRET", r"c:\root\token.secret"));
        assert!(glob_match(r"C:\ROOT\file?.txt", r"C:\ROOT\file1.txt"));
        assert!(!glob_match(r"C:\ROOT\file?.txt", r"C:\ROOT\file12.txt"));
    }
}
