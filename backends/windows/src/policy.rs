use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::error::{ErrorStage, SandboxError};

/// The network boundary requested by a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    Offline,
    ProxyOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkPolicy {
    pub mode: NetworkMode,
    #[serde(default)]
    pub proxy_ports: Vec<u16>,
    #[serde(default)]
    pub allow_local_binding: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessPolicy {
    #[serde(default = "default_true")]
    pub tty: bool,
    #[serde(default)]
    pub preserve_descendants: bool,
    #[serde(default = "default_max_processes")]
    pub max_processes: u32,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentPolicy {
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub workspace: String,
    #[serde(rename = "readRoots")]
    pub read_roots: Vec<String>,
    #[serde(rename = "writeRoots")]
    pub write_roots: Vec<String>,
    #[serde(rename = "denyRead", default)]
    pub deny_read: Vec<String>,
    #[serde(rename = "denyWrite", default)]
    pub deny_write: Vec<String>,
    /// A session of this policy can read the write roots but not change them:
    /// its token lacks the workspace capability. Only the session's temp
    /// folder is writable. The roots still say where the capability's
    /// persistent grant goes, which the session needs to read the workspace.
    ///
    /// Left out of the canonical JSON when false, so the hash of a policy
    /// written before this field existed does not change.
    #[serde(
        rename = "readOnly",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub read_only: bool,
    pub network: NetworkPolicy,
    pub process: ProcessPolicy,
    pub environment: EnvironmentPolicy,
}

/// A resolved, immutable policy.  The hash is calculated from canonical JSON
/// after path and list normalization, so semantically equivalent input has the
/// same identity and can be safely referenced by a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySnapshot {
    pub policy: Policy,
    pub policy_hash: String,
    pub limitations: Vec<String>,
}

impl Policy {
    pub fn resolve(&self) -> Result<PolicySnapshot, SandboxError> {
        let mut policy = self.clone();
        policy.workspace = normalize_windows_path(&policy.workspace)?;
        policy.read_roots = normalize_and_sort(&policy.read_roots)?;
        policy.write_roots = normalize_and_sort(&policy.write_roots)?;
        policy.deny_read = normalize_and_sort(&policy.deny_read)?;
        policy.deny_write = normalize_and_sort(&policy.deny_write)?;
        policy.network.proxy_ports.sort_unstable();
        policy.environment.allow = normalize_environment(&policy.environment.allow)?;

        if policy.read_roots.is_empty() {
            return Err(policy_error(
                "readRoots must contain at least one absolute path",
            ));
        }
        if policy.write_roots.is_empty() {
            return Err(policy_error(
                "writeRoots must contain at least one absolute path",
            ));
        }
        if !policy
            .read_roots
            .iter()
            .any(|root| is_same_or_child(&policy.workspace, root))
        {
            return Err(policy_error("workspace is not covered by readRoots"));
        }
        if !policy
            .write_roots
            .iter()
            .any(|root| is_same_or_child(&policy.workspace, root))
        {
            return Err(policy_error("workspace is not covered by writeRoots"));
        }

        // A deny path may be nested below an allow root, but denying an entire
        // root makes the corresponding access declaration contradictory.
        for deny in &policy.deny_write {
            if policy
                .write_roots
                .iter()
                .any(|root| root == deny || is_same_or_child(root, deny))
                || is_same_or_child(&policy.workspace, deny)
            {
                return Err(policy_error(format!(
                    "denyWrite removes the workspace or a write root: {deny}"
                )));
            }
        }
        for deny in &policy.deny_read {
            if policy
                .read_roots
                .iter()
                .any(|root| root == deny || is_same_or_child(root, deny))
                || is_same_or_child(&policy.workspace, deny)
            {
                return Err(policy_error(format!(
                    "denyRead removes the workspace or a read root: {deny}"
                )));
            }
        }

        validate_ports(&policy.network)?;
        validate_environment(&policy.environment.allow)?;
        if policy.process.max_processes == 0 {
            return Err(policy_error(
                "process.maxProcesses must be greater than zero",
            ));
        }
        if policy.process.timeout_ms == 0 || policy.process.max_output_bytes == 0 {
            return Err(policy_error(
                "timeoutMs and maxOutputBytes must be non-zero",
            ));
        }
        if policy.process.preserve_descendants {
            // Preserve descendants is a supported request, but it must remain
            // visible to callers because the default Job policy is kill-on-close.
        }

        let canonical = serde_json::to_vec(&policy).map_err(|error| {
            policy_error(format!("failed to serialize policy snapshot: {error}"))
        })?;
        let policy_hash = hex_digest(&canonical);

        Ok(PolicySnapshot {
            policy,
            policy_hash,
            limitations: vec![
                "deny-glob-is-snapshot".to_owned(),
                "hard-link-is-path-based".to_owned(),
                "reparse-point-check-requires-windows-backend".to_owned(),
            ],
        })
    }
}

fn default_true() -> bool {
    true
}

fn default_max_processes() -> u32 {
    128
}

fn default_max_output_bytes() -> u64 {
    64 * 1024 * 1024
}

fn default_timeout_ms() -> u64 {
    30 * 60 * 1000
}

fn policy_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::PolicyResolve, "Policy::resolve", message)
}

fn normalize_and_sort(paths: &[String]) -> Result<Vec<String>, SandboxError> {
    let mut normalized = paths
        .iter()
        .map(|path| normalize_windows_path(path))
        .collect::<Result<Vec<_>, _>>()?;
    normalized.sort_unstable();
    normalized.dedup();
    Ok(normalized)
}

/// Normalize the subset of Windows paths accepted by the policy API.
///
/// This is intentionally lexical.  The Windows backend must still inspect
/// the filesystem and reject unsafe reparse points before applying ACLs.
pub fn normalize_windows_path(input: &str) -> Result<String, SandboxError> {
    if input.is_empty() || input.contains('\0') {
        return Err(policy_error("path is empty or contains NUL"));
    }
    let path = input.replace('/', "\\");
    if path.starts_with("\\\\.\\") || path.starts_with("\\\\?\\") {
        return Err(policy_error("device and GLOBALROOT paths are not allowed"));
    }

    let (prefix, remainder, minimum_components) = if path.len() >= 3
        && path.as_bytes()[0].is_ascii_alphabetic()
        && path.as_bytes()[1] == b':'
        && path.as_bytes()[2] == b'\\'
    {
        (path[..2].to_ascii_uppercase(), &path[3..], 0)
    } else if path.starts_with("\\\\") {
        (String::new(), path.trim_start_matches('\\'), 2)
    } else {
        return Err(policy_error(format!("path is not absolute: {input}")));
    };

    let mut components = Vec::new();
    for component in remainder.split('\\') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            if components.len() <= minimum_components {
                return Err(policy_error(format!("path escapes its root: {input}")));
            }
            components.pop();
            continue;
        }
        let stem = component
            .split('.')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'));
        if component.ends_with(['.', ' ']) || component.contains(':') || device {
            return Err(policy_error(
                "ambiguous DOS path components and streams are not allowed",
            ));
        }
        components.push(component.to_owned());
    }

    if prefix.is_empty() && components.len() < 2 {
        return Err(policy_error("UNC path must include server and share"));
    }
    let mut output = if prefix.is_empty() {
        String::from("\\\\")
    } else {
        format!("{prefix}\\")
    };
    output.push_str(&components.join("\\"));
    if output.ends_with('\\') && output.len() > 3 {
        output.pop();
    }
    Ok(output
        .chars()
        .map(|character| character.to_ascii_uppercase())
        .collect())
}

pub fn is_same_or_child(path: &str, root: &str) -> bool {
    if path == root {
        return true;
    }
    if root.ends_with('\\') {
        return path
            .strip_prefix(root)
            .is_some_and(|suffix| !suffix.is_empty());
    }
    path.strip_prefix(root)
        .is_some_and(|suffix| suffix.starts_with('\\'))
}

fn validate_ports(network: &NetworkPolicy) -> Result<(), SandboxError> {
    let mut seen = HashSet::new();
    for port in &network.proxy_ports {
        if *port == 0 || !seen.insert(port) {
            return Err(policy_error(
                "proxyPorts must contain unique non-zero ports",
            ));
        }
    }
    if matches!(network.mode, NetworkMode::ProxyOnly) && network.proxy_ports.is_empty() {
        return Err(policy_error(
            "proxy-only mode requires at least one proxy port",
        ));
    }
    // Every listed port becomes an outbound loopback permit, so an offline
    // policy that lists ports without local binding would quietly behave as
    // proxy-only.
    if matches!(network.mode, NetworkMode::Offline)
        && !network.allow_local_binding
        && !network.proxy_ports.is_empty()
    {
        return Err(policy_error(
            "offline mode lists proxyPorts only together with allowLocalBinding",
        ));
    }
    Ok(())
}

fn validate_environment(allow: &[String]) -> Result<(), SandboxError> {
    let mut seen = HashSet::new();
    for name in allow {
        let valid = !name.is_empty()
            && name.bytes().enumerate().all(|(index, byte)| {
                if index == 0 {
                    byte.is_ascii_alphabetic() || byte == b'_'
                } else {
                    byte.is_ascii_alphanumeric() || byte == b'_'
                }
            });
        if !valid || !seen.insert(name.to_ascii_uppercase()) {
            return Err(policy_error(format!(
                "invalid or duplicate environment name: {name}"
            )));
        }
    }
    Ok(())
}

fn normalize_environment(allow: &[String]) -> Result<Vec<String>, SandboxError> {
    validate_environment(allow)?;
    let mut names = allow
        .iter()
        .map(|name| name.to_ascii_uppercase())
        .collect::<Vec<_>>();
    names.sort_unstable();
    names.dedup();
    Ok(names)
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            workspace: r"C:\Repo".into(),
            read_roots: vec![r"C:\Repo".into(), r"C:\Windows".into()],
            write_roots: vec![r"C:\Repo".into(), r"C:\SandboxTemp\session".into()],
            deny_read: vec![r"C:\Users\Alice\.ssh".into()],
            deny_write: vec![r"C:\Repo\.git".into()],
            read_only: false,
            network: NetworkPolicy {
                mode: NetworkMode::Offline,
                proxy_ports: vec![],
                allow_local_binding: false,
            },
            process: ProcessPolicy {
                tty: true,
                preserve_descendants: false,
                max_processes: 128,
                max_output_bytes: 64 * 1024 * 1024,
                timeout_ms: 30 * 60 * 1000,
            },
            environment: EnvironmentPolicy {
                allow: vec!["PATH".into(), "TEMP".into()],
            },
        }
    }

    #[test]
    fn resolves_and_hashes_deterministically() {
        let first = policy().resolve().expect("valid policy");
        let mut reordered = policy();
        reordered.read_roots.reverse();
        reordered.deny_write.reverse();
        let second = reordered.resolve().expect("valid policy");
        assert_eq!(first.policy_hash, second.policy_hash);
        assert_eq!(first.policy.workspace, r"C:\REPO");
    }

    #[test]
    fn read_only_changes_the_hash_and_is_absent_when_off() {
        let writable = policy().resolve().expect("valid policy");
        let json = serde_json::to_value(&writable.policy).unwrap();
        assert!(json.get("readOnly").is_none());
        // A catalog written before the field existed still parses.
        let parsed: Policy = serde_json::from_value(json).unwrap();
        assert!(!parsed.read_only);

        let mut read_only = policy();
        read_only.read_only = true;
        let read_only = read_only.resolve().expect("valid policy");
        assert_ne!(read_only.policy_hash, writable.policy_hash);
        // The roots stay: they place the persistent grant the session reads through.
        assert_eq!(read_only.policy.write_roots, writable.policy.write_roots);
        let json = serde_json::to_value(&read_only.policy).unwrap();
        assert_eq!(json["readOnly"], true);
    }

    #[test]
    fn rejects_relative_and_device_paths() {
        assert!(normalize_windows_path("repo").is_err());
        assert!(normalize_windows_path(r"\\.\PIPE\agent").is_err());
        assert!(normalize_windows_path(r"\\?\C:\repo").is_err());
        assert!(normalize_windows_path(r"C:\..\secret").is_err());
        assert!(normalize_windows_path(r"\\server\share\..\secret").is_err());
    }

    #[test]
    fn allows_nested_deny_path() {
        let snapshot = policy().resolve().expect("valid policy");
        assert!(
            snapshot
                .policy
                .deny_write
                .contains(&r"C:\REPO\.GIT".to_owned())
        );
    }

    #[test]
    fn normalizes_case_insensitive_environment_and_ports() {
        let mut first = policy();
        first.network.mode = NetworkMode::ProxyOnly;
        first.network.proxy_ports = vec![18081, 18080];
        first.environment.allow = vec!["temp".into(), "Path".into()];
        let mut second = policy();
        second.network.mode = NetworkMode::ProxyOnly;
        second.network.proxy_ports = vec![18080, 18081];
        second.environment.allow = vec!["PATH".into(), "TEMP".into()];
        let first = first.resolve().expect("valid policy");
        let second = second.resolve().expect("valid policy");
        assert_eq!(first.policy_hash, second.policy_hash);
        assert_eq!(first.policy.environment.allow, vec!["PATH", "TEMP"]);
    }

    #[test]
    fn offline_lists_ports_only_with_local_binding() {
        let mut ports_only = policy();
        ports_only.network.proxy_ports = vec![18080];
        assert!(ports_only.resolve().is_err());

        let mut binding = policy();
        binding.network.proxy_ports = vec![18080];
        binding.network.allow_local_binding = true;
        assert!(binding.resolve().is_ok());
    }

    #[test]
    fn rejects_deny_ancestor_of_an_allowed_root() {
        let mut policy = policy();
        policy.write_roots = vec![r"C:\Repo\out".into()];
        policy.deny_write = vec![r"C:\Repo".into()];
        assert!(policy.resolve().is_err());
    }

    #[test]
    fn treats_drive_root_as_a_parent() {
        assert!(is_same_or_child(r"C:\REPO", r"C:\"));
        assert!(!is_same_or_child(r"D:\REPO", r"C:\"));
    }
}
