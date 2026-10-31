//! Administrator-owned runtime profiles and launcher manifests.
//!
//! Agent requests contain only a command name and argument vector.  This
//! module resolves that name against an authenticated, hash-bound profile;
//! absolute executable paths are consequently never an Agent authority.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

pub const RUNTIME_MANIFEST_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherRule {
    pub command_name: String,
    pub executable: PathBuf,
    #[serde(default)]
    pub prefix_args: Vec<String>,
    pub runtime_profile_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProfile {
    pub bundle_id: String,
    pub version: String,
    pub shell: String,
    pub runtime_roots: Vec<PathBuf>,
    #[serde(default)]
    pub dependency_roots: Vec<PathBuf>,
    #[serde(default)]
    pub path_entries: Vec<PathBuf>,
    #[serde(default)]
    pub environment_defaults: BTreeMap<String, String>,
    #[serde(default)]
    pub environment_allow: BTreeSet<String>,
    #[serde(default)]
    pub launcher_rules: Vec<LauncherRule>,
    pub policy_compatible: bool,
    pub manifest_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedLaunch {
    pub runtime_profile_id: String,
    pub command_name: String,
    pub executable: PathBuf,
    pub prefix_args: Vec<String>,
}

impl RuntimeProfile {
    pub fn validate(&self) -> Result<(), String> {
        if self.bundle_id.trim().is_empty()
            || self.version.trim().is_empty()
            || self.shell.trim().is_empty()
            || contains_control(&self.bundle_id)
            || contains_control(&self.version)
            || contains_control(&self.shell)
        {
            return Err("runtime profile identity is invalid".into());
        }
        if !is_sha256(&self.manifest_hash) {
            return Err("runtime manifest hash must be a 64 character SHA-256 value".into());
        }
        if self.runtime_roots.is_empty() {
            return Err("runtime profile requires at least one runtime root".into());
        }
        for path in self
            .runtime_roots
            .iter()
            .chain(self.dependency_roots.iter())
            .chain(self.path_entries.iter())
        {
            validate_absolute_canonical(path)?;
        }
        for (key, value) in &self.environment_defaults {
            validate_env_name(key)?;
            if contains_control(value) {
                return Err("runtime environment contains control characters".into());
            }
        }
        for key in &self.environment_allow {
            validate_env_name(key)?;
        }
        let mut names = BTreeSet::new();
        for rule in &self.launcher_rules {
            rule.validate(self)?;
            if !names.insert(rule.command_name.to_ascii_lowercase()) {
                return Err("runtime profile contains duplicate launcher command".into());
            }
        }
        if self.compute_manifest_hash() != self.manifest_hash.to_ascii_lowercase() {
            return Err("runtime manifest hash mismatch".into());
        }
        Ok(())
    }

    pub fn compute_manifest_hash(&self) -> String {
        #[derive(Serialize)]
        struct HashProjection<'a> {
            schema: u32,
            bundle_id: &'a str,
            version: &'a str,
            shell: &'a str,
            runtime_roots: &'a [PathBuf],
            dependency_roots: &'a [PathBuf],
            path_entries: &'a [PathBuf],
            environment_defaults: &'a BTreeMap<String, String>,
            environment_allow: &'a BTreeSet<String>,
            launcher_rules: &'a [LauncherRule],
            policy_compatible: bool,
        }
        let projection = HashProjection {
            schema: RUNTIME_MANIFEST_SCHEMA,
            bundle_id: &self.bundle_id,
            version: &self.version,
            shell: &self.shell,
            runtime_roots: &self.runtime_roots,
            dependency_roots: &self.dependency_roots,
            path_entries: &self.path_entries,
            environment_defaults: &self.environment_defaults,
            environment_allow: &self.environment_allow,
            launcher_rules: &self.launcher_rules,
            policy_compatible: self.policy_compatible,
        };
        let bytes =
            serde_json::to_vec(&projection).expect("runtime hash projection is serializable");
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn resolve(&self, command_name: &str) -> Result<ResolvedLaunch, String> {
        self.validate()?;
        if !self.policy_compatible {
            return Err("runtime profile is not policy compatible".into());
        }
        if !valid_command_name(command_name) {
            return Err("runtime command name is invalid".into());
        }
        self.launcher_rules
            .iter()
            .find(|rule| rule.command_name.eq_ignore_ascii_case(command_name))
            .map(|rule| ResolvedLaunch {
                runtime_profile_id: self.bundle_id.clone(),
                command_name: rule.command_name.clone(),
                executable: rule.executable.clone(),
                prefix_args: rule.prefix_args.clone(),
            })
            .ok_or_else(|| "runtime command is not registered".into())
    }
}

impl LauncherRule {
    pub fn validate(&self, profile: &RuntimeProfile) -> Result<(), String> {
        if !valid_command_name(&self.command_name)
            || self.runtime_profile_id != profile.bundle_id
            || self.prefix_args.iter().any(|arg| contains_control(arg))
        {
            return Err("runtime launcher rule is invalid".into());
        }
        validate_absolute_canonical(&self.executable)?;
        if !profile
            .runtime_roots
            .iter()
            .chain(profile.dependency_roots.iter())
            .any(|root| is_same_or_child(&self.executable, root))
        {
            return Err("launcher executable is outside runtime/dependency roots".into());
        }
        Ok(())
    }
}

fn valid_command_name(value: &str) -> bool {
    !value.trim().is_empty()
        && !contains_control(value)
        && !value.contains(['\\', '/', ':'])
        && value != "."
        && value != ".."
}

fn validate_env_name(value: &str) -> Result<(), String> {
    if value.trim().is_empty()
        || contains_control(value)
        || value.contains('=')
        || value.chars().any(|ch| ch.is_ascii_lowercase())
    {
        return Err("environment variable name is invalid".into());
    }
    Ok(())
}

fn contains_control(value: &str) -> bool {
    value.contains(['\0', '\r', '\n'])
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn canonical_path(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("runtime path must be absolute".into());
    }
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => result.push(prefix.as_os_str()),
            Component::RootDir => result.push(std::path::MAIN_SEPARATOR.to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !result.pop() {
                    return Err("runtime path escapes its root".into());
                }
            }
            Component::Normal(value) => result.push(value),
        }
    }
    if result.as_os_str().is_empty() {
        return Err("runtime path is empty".into());
    }
    Ok(result)
}

fn validate_absolute_canonical(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() || contains_control(&path.to_string_lossy()) {
        return Err("runtime path is invalid".into());
    }
    let canonical = canonical_path(path)?;
    if canonical != path {
        return Err("runtime path must be canonical".into());
    }
    Ok(())
}

fn is_same_or_child(path: &Path, root: &Path) -> bool {
    let path = path.to_string_lossy().to_ascii_lowercase();
    let root = root.to_string_lossy().to_ascii_lowercase();
    path == root
        || path
            .strip_prefix(&root)
            .is_some_and(|suffix| suffix.starts_with('\\') || suffix.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> RuntimeProfile {
        let mut value = RuntimeProfile {
            bundle_id: "node".into(),
            version: "20.1.0".into(),
            shell: "cmd.exe".into(),
            runtime_roots: vec![PathBuf::from(r"C:\runtimes\node")],
            dependency_roots: vec![PathBuf::from(r"C:\runtimes\node\deps")],
            path_entries: vec![PathBuf::from(r"C:\runtimes\node\bin")],
            environment_defaults: BTreeMap::from([("NPM_CONFIG_FUND".into(), "false".into())]),
            environment_allow: BTreeSet::from(["PATH".into(), "TEMP".into()]),
            launcher_rules: vec![LauncherRule {
                command_name: "npm".into(),
                executable: PathBuf::from(r"C:\runtimes\node\node.exe"),
                prefix_args: vec![r"C:\runtimes\node\node_modules\npm\bin\npm-cli.js".into()],
                runtime_profile_id: "node".into(),
            }],
            policy_compatible: true,
            manifest_hash: String::new(),
        };
        value.manifest_hash = value.compute_manifest_hash();
        value
    }

    #[test]
    fn validates_manifest_and_resolves_launcher() {
        let value = profile();
        value.validate().expect("valid manifest");
        let launch = value.resolve("NPM").expect("launcher");
        assert_eq!(
            launch.executable,
            PathBuf::from(r"C:\runtimes\node\node.exe")
        );
        assert_eq!(launch.prefix_args.len(), 1);
    }

    #[test]
    fn rejects_hash_unknown_fields_and_non_canonical_paths() {
        let mut value = profile();
        value.manifest_hash.replace_range(..1, "0");
        assert!(value.validate().is_err());
        assert!(serde_json::from_str::<RuntimeProfile>(
            r#"{"bundle_id":"x","version":"1","shell":"cmd","runtime_roots":["C:\\x"],"policy_compatible":true,"manifest_hash":"00","unknown":true} 
            "#
        )
        .is_err());
        assert_ne!(
            canonical_path(Path::new(r"C:\x\..\y")).expect("absolute path"),
            PathBuf::from(r"C:\x\..\y")
        );
    }

    #[test]
    fn launcher_must_stay_inside_runtime_roots() {
        let mut value = profile();
        value.launcher_rules[0].executable = PathBuf::from(r"C:\Windows\System32\cmd.exe");
        value.manifest_hash = value.compute_manifest_hash();
        assert!(value.validate().is_err());
    }
}
