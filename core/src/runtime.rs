//! Administrator-owned runtime profiles and launcher manifests.
//!
//! Agent requests contain only a command name and argument vector.  This
//! module resolves that name against an authenticated, hash-bound profile;
//! absolute executable paths are consequently never an Agent authority.

use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

pub const RUNTIME_MANIFEST_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LauncherKind {
    #[default]
    Direct,
    WindowsShell,
}

impl LauncherKind {
    /// Compile a literal argv vector for the common Windows shell. Neither
    /// command names nor arguments are interpreted as PowerShell source.
    pub fn prepare_argv(
        self,
        executable: &Path,
        prefix_args: &[String],
        command: &[String],
    ) -> Result<Vec<String>, String> {
        let Some(name) = command.first() else {
            return Err("command argv is empty".into());
        };
        if command.iter().any(|value| value.contains('\0')) {
            return Err("command argv contains NUL".into());
        }
        let mut argv = vec![executable.to_string_lossy().into_owned()];
        match self {
            Self::Direct => {
                argv.extend_from_slice(prefix_args);
                argv.extend(command.iter().skip(1).cloned());
            }
            Self::WindowsShell => {
                if !is_trusted_windows_shell(executable) || !prefix_args.is_empty() {
                    return Err(
                        "shell launcher must use the common system shell without prefixes".into(),
                    );
                }
                if !valid_command_name(name) {
                    return Err("shell command must be a command name".into());
                }
                let literal = |value: &str| format!("'{}'", value.replace('\'', "''"));
                let arguments = command
                    .iter()
                    .skip(1)
                    .map(|value| literal(value))
                    .collect::<Vec<_>>()
                    .join(",");
                // UTF-8 output first, as for every PowerShell script the
                // sandbox runs (see `POWERSHELL_UTF8_PREFIX`): the resolved
                // command's output passes through this PowerShell, which
                // would otherwise re-encode it in the console's code page.
                let script = format!(
                    "{prefix}$ErrorActionPreference='Stop';$sandboxArgv=@({0});$resolved=Get-Command -Name ('{1}.cmd') -All -ErrorAction SilentlyContinue | Select-Object -First 1;if($null -eq $resolved){{$resolved=Get-Command -Name '{1}' -All -ErrorAction Stop | Where-Object {{[IO.Path]::GetExtension($_.Source) -in @('.exe','.com','.bat')}} | Select-Object -First 1}};if($null -eq $resolved){{throw 'no native command found'}};$extension=[IO.Path]::GetExtension($resolved.Source);if($extension -in @('.cmd','.bat')){{& $env:ComSpec /d /s /c $resolved.Source @sandboxArgv}}else{{& $resolved.Source @sandboxArgv}};if($null -eq $LASTEXITCODE){{exit 0}};exit $LASTEXITCODE",
                    arguments,
                    name,
                    prefix = crate::command::POWERSHELL_UTF8_PREFIX,
                );
                let bytes = script
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>();
                argv.extend([
                    "-NoLogo".into(),
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-ExecutionPolicy".into(),
                    "Bypass".into(),
                    "-EncodedCommand".into(),
                    base64::engine::general_purpose::STANDARD.encode(bytes),
                ]);
            }
        }
        Ok(argv)
    }
}

pub fn windows_command_shell() -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeBundleManifest {
    pub schema_version: u32,
    pub profile: RuntimeProfile,
    #[serde(default)]
    pub dependency_files: Vec<PathBuf>,
    #[serde(default)]
    pub dll_search_roots: Vec<PathBuf>,
    #[serde(default)]
    pub launcher_files: Vec<PathBuf>,
    #[serde(default)]
    pub cache_roots: Vec<PathBuf>,
    #[serde(default)]
    pub config_roots: Vec<PathBuf>,
    #[serde(default)]
    pub prefix_roots: Vec<PathBuf>,
}

impl RuntimeBundleManifest {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != RUNTIME_MANIFEST_SCHEMA {
            return Err("unsupported runtime bundle manifest schema".into());
        }
        self.profile.validate()?;
        let roots = self
            .profile
            .runtime_roots
            .iter()
            .chain(self.profile.dependency_roots.iter())
            .chain(self.cache_roots.iter())
            .chain(self.config_roots.iter())
            .chain(self.prefix_roots.iter())
            .collect::<Vec<_>>();
        for path in self
            .dependency_files
            .iter()
            .chain(self.dll_search_roots.iter())
            .chain(self.launcher_files.iter())
            .chain(self.cache_roots.iter())
            .chain(self.config_roots.iter())
            .chain(self.prefix_roots.iter())
        {
            validate_absolute_canonical(path)?;
        }
        for path in self
            .dependency_files
            .iter()
            .chain(self.dll_search_roots.iter())
            .chain(self.launcher_files.iter())
        {
            if !roots.iter().any(|root| is_same_or_child(path, root)) {
                return Err("runtime bundle dependency escapes its declared roots".into());
            }
        }
        Ok(())
    }

    /// Verify that a staged bundle still refers to the same canonical files.
    /// This is called by provisioning before exposing a profile to a session.
    pub fn verify_files(&self) -> Result<(), String> {
        self.validate()?;
        for path in self
            .dependency_files
            .iter()
            .chain(self.launcher_files.iter())
        {
            let metadata = std::fs::symlink_metadata(path)
                .map_err(|error| format!("runtime dependency is unreadable: {error}"))?;
            if metadata.file_type().is_symlink() {
                return Err("runtime dependency reparse/symlink is not allowed".into());
            }
            let canonical = std::fs::canonicalize(path)
                .map_err(|error| format!("runtime dependency cannot be canonicalized: {error}"))?;
            if canonical != *path {
                return Err("runtime dependency canonical identity changed".into());
            }
        }
        Ok(())
    }
}

/// Build administrator-authored profile skeletons for the supported runtime
/// families. Provisioning fills the roots with verified staged files.
pub fn standard_runtime_profiles(root: &Path) -> Result<Vec<RuntimeProfile>, String> {
    if !root.is_absolute() {
        return Err("runtime bundle root must be absolute".into());
    }
    let specs = [
        ("node", vec!["node", "npm", "npx"]),
        ("git", vec!["git"]),
        ("rust", vec!["cargo", "rustc"]),
        ("python", vec!["python"]),
    ];
    specs
        .into_iter()
        .map(|(bundle, launchers)| {
            let runtime_root = root.join(bundle);
            let mut rules = Vec::new();
            let launcher_executable = windows_command_shell();
            for command in launchers {
                rules.push(LauncherRule {
                    command_name: command.into(),
                    executable: launcher_executable.clone(),
                    prefix_args: Vec::new(),
                    kind: LauncherKind::WindowsShell,
                    runtime_profile_id: bundle.into(),
                });
            }
            let mut profile = RuntimeProfile {
                bundle_id: bundle.into(),
                version: "managed".into(),
                shell: "powershell".into(),
                runtime_roots: vec![runtime_root.clone()],
                dependency_roots: vec![
                    runtime_root.join("deps"),
                    launcher_executable
                        .parent()
                        .expect("shell directory")
                        .to_path_buf(),
                ],
                path_entries: vec![runtime_root.clone(), runtime_root.join("bin")],
                environment_defaults: BTreeMap::new(),
                environment_allow: [
                    "PATH",
                    "SYSTEMROOT",
                    "COMSPEC",
                    "PATHEXT",
                    "TEMP",
                    "TMP",
                    "NPM_CONFIG_CACHE",
                    "NPM_CONFIG_USERCONFIG",
                    "NPM_CONFIG_PREFIX",
                    "CARGO_HOME",
                    "RUSTUP_HOME",
                    "CARGO_TARGET_DIR",
                    "GIT_TERMINAL_PROMPT",
                    "GIT_PAGER",
                    "PAGER",
                    "CI",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
                launcher_rules: rules,
                policy_compatible: true,
                manifest_hash: String::new(),
            };
            profile.manifest_hash = profile.compute_manifest_hash();
            Ok(profile)
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherRule {
    pub command_name: String,
    pub executable: PathBuf,
    #[serde(default)]
    pub prefix_args: Vec<String>,
    #[serde(default)]
    pub kind: LauncherKind,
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
    pub kind: LauncherKind,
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
                kind: rule.kind,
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
        if self.kind == LauncherKind::WindowsShell
            && (!is_trusted_windows_shell(&self.executable) || !self.prefix_args.is_empty())
        {
            return Err("Windows shell launcher must use a trusted system shell".into());
        }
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

fn is_trusted_windows_shell(path: &Path) -> bool {
    path.to_string_lossy()
        .eq_ignore_ascii_case(&windows_command_shell().to_string_lossy())
}

fn valid_command_name(value: &str) -> bool {
    !value.is_empty()
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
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

    fn abs(suffix: &str) -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(format!(r"C:\{suffix}"))
        } else {
            PathBuf::from(format!("/{}", suffix.replace('\\', "/")))
        }
    }

    fn profile() -> RuntimeProfile {
        let mut value = RuntimeProfile {
            bundle_id: "node".into(),
            version: "20.1.0".into(),
            shell: if cfg!(windows) { "cmd.exe" } else { "sh" }.into(),
            runtime_roots: vec![abs(r"runtimes\node")],
            dependency_roots: vec![abs(r"runtimes\node\deps")],
            path_entries: vec![abs(r"runtimes\node\bin")],
            environment_defaults: BTreeMap::from([("NPM_CONFIG_FUND".into(), "false".into())]),
            environment_allow: BTreeSet::from(["PATH".into(), "TEMP".into()]),
            launcher_rules: vec![LauncherRule {
                command_name: "node".into(),
                executable: abs(r"runtimes\node\node.exe"),
                prefix_args: vec!["--version".into()],
                runtime_profile_id: "node".into(),
                kind: LauncherKind::Direct,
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
        let launch = value.resolve("NODE").expect("launcher");
        assert_eq!(launch.executable, abs(r"runtimes\node\node.exe"));
        assert_eq!(launch.prefix_args.len(), 1);
    }

    #[test]
    fn rejects_hash_unknown_fields_and_non_canonical_paths() {
        let mut value = profile();
        value.manifest_hash.replace_range(..1, "0");
        assert!(value.validate().is_err());
        assert!(
            serde_json::from_str::<RuntimeProfile>(
                r#"{"bundle_id":"x","version":"1","shell":"cmd","runtime_roots":["C:\\x"],"policy_compatible":true,"manifest_hash":"00","unknown":true}"#
            )
            .is_err()
        );
        let non_canonical = abs(r"x\..\y");
        assert_ne!(
            canonical_path(&non_canonical).expect("absolute path"),
            non_canonical
        );
    }

    #[test]
    fn launcher_must_stay_inside_runtime_roots() {
        let mut value = profile();
        value.launcher_rules[0].executable = abs(r"Windows\System32\not-shell.exe");
        value.manifest_hash = value.compute_manifest_hash();
        assert!(value.validate().is_err());
    }

    #[test]
    #[cfg(windows)]
    fn standard_profiles_cover_required_runtime_families_and_npm_launcher() {
        let profiles =
            standard_runtime_profiles(Path::new(r"C:\managed-runtimes")).expect("profiles");
        assert_eq!(profiles.len(), 4);
        let node = profiles
            .iter()
            .find(|profile| profile.bundle_id == "node")
            .unwrap();
        let launch = node.resolve("npm").expect("npm launcher");
        assert_eq!(launch.executable, windows_command_shell());
        assert_eq!(launch.kind, LauncherKind::WindowsShell);
        assert!(launch.prefix_args.is_empty());
        for runtime in &profiles {
            runtime.validate().unwrap();
            for rule in &runtime.launcher_rules {
                assert_eq!(rule.kind, LauncherKind::WindowsShell);
                assert_eq!(rule.executable, launch.executable);
                assert!(rule.prefix_args.is_empty());
            }
        }
    }

    #[test]
    fn bundle_manifest_rejects_unknown_fields_and_dependency_escape() {
        let value = profile();
        let manifest = RuntimeBundleManifest {
            schema_version: RUNTIME_MANIFEST_SCHEMA,
            profile: value,
            dependency_files: vec![abs(r"runtimes\node\node.exe")],
            dll_search_roots: vec![],
            launcher_files: vec![abs(r"runtimes\node\node.exe")],
            cache_roots: vec![],
            config_roots: vec![],
            prefix_roots: vec![],
        };
        manifest.validate().expect("manifest");
        let mut invalid = manifest.clone();
        invalid.dependency_files = vec![abs(r"Windows\System32\evil.dll")];
        assert!(invalid.validate().is_err());
        assert!(
            serde_json::from_str::<RuntimeBundleManifest>(
                r#"{"schema_version":1,"profile":{},"unknown":true}"#
            )
            .is_err()
        );
    }
}
