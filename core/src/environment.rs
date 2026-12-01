//! Filtered shell environment snapshots shared by host adapters and runners.
//!
//! Snapshotting is deliberately data-only: this module parses explicit
//! `NAME=value` assignments and never evaluates startup scripts or shell code.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Separator between `PATH` entries on the platform the workload runs on.
pub const PATH_SEPARATOR: char = if cfg!(windows) { ';' } else { ':' };

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentPolicy {
    pub allow: BTreeSet<String>,
    pub secret_names: BTreeSet<String>,
}

impl EnvironmentPolicy {
    pub fn new<I, J>(allow: I, secret_names: J) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
        J: IntoIterator,
        J::Item: AsRef<str>,
    {
        Self {
            allow: allow
                .into_iter()
                .map(|name| name.as_ref().to_ascii_uppercase())
                .collect(),
            secret_names: secret_names
                .into_iter()
                .map(|name| name.as_ref().to_ascii_uppercase())
                .collect(),
        }
    }

    pub fn allows(&self, name: &str) -> bool {
        self.allow.contains(&name.to_ascii_uppercase())
    }

    fn is_secret(&self, name: &str) -> bool {
        let name = name.to_ascii_uppercase();
        self.secret_names.contains(&name)
            || [
                "TOKEN",
                "PASSWORD",
                "SECRET",
                "PRIVATE_KEY",
                "CREDENTIAL",
                "API_KEY",
            ]
            .iter()
            .any(|marker| name.contains(marker))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnvironmentSnapshot {
    values: BTreeMap<String, String>,
}

impl EnvironmentSnapshot {
    pub fn from_values(values: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut snapshot = Self::default();
        for (name, value) in values {
            snapshot.values.insert(name.to_ascii_uppercase(), value);
        }
        snapshot
    }

    pub fn capture(policy: &EnvironmentPolicy) -> Self {
        Self::from_values(std::env::vars_os().filter_map(|(name, value)| {
            let name = name.to_str()?;
            if policy.allows(name) && !policy.is_secret(name) {
                Some((name.to_owned(), value.into_string().ok()?))
            } else {
                None
            }
        }))
    }

    /// Parse explicit assignments such as `PATH=%SystemRoot%\\System32`.
    /// Unknown syntax is ignored; no command, startup script or expansion
    /// outside the supplied snapshot is executed.
    pub fn parse_assignments(
        lines: impl IntoIterator<Item = impl AsRef<str>>,
        policy: &EnvironmentPolicy,
    ) -> Self {
        let mut values = BTreeMap::new();
        for raw in lines {
            let line = raw.as_ref().trim();
            let line = line.strip_prefix("set ").unwrap_or(line).trim();
            let Some((name, value)) = line.split_once('=') else {
                continue;
            };
            let name = name.trim().to_ascii_uppercase();
            if !policy.allows(&name) || policy.is_secret(&name) || !valid_name(&name) {
                continue;
            }
            let value = expand_known(value.trim(), &values);
            values.insert(name, value);
        }
        Self { values }
    }

    /// Merges, later winning: runtime defaults, the captured shell, the
    /// caller's `overrides`, then `private_values`, which the host sets
    /// whatever the caller asked for. A private default the caller may
    /// override belongs out of `private_values` when the caller set it.
    pub fn compose(
        policy: &EnvironmentPolicy,
        runtime_defaults: &BTreeMap<String, String>,
        shell: &EnvironmentSnapshot,
        overrides: &BTreeMap<String, String>,
        private_values: &BTreeMap<String, String>,
        path_entries: &[String],
    ) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        insert_filtered(&mut values, runtime_defaults, policy, false)?;
        insert_filtered(&mut values, &shell.values, policy, false)?;
        insert_filtered(&mut values, overrides, policy, false)?;
        for (name, value) in private_values {
            let key = normalize_name(name)?;
            if !policy.allows(&key) {
                continue;
            }
            if policy.is_secret(&key) {
                return Err(format!(
                    "private environment variable is not allowed: {name}"
                ));
            }
            validate_value(value)?;
            values.insert(key, value.clone());
        }
        let mut path_parts = path_entries.to_vec();
        if let Some(path) = values.get("PATH") {
            path_parts.extend(path.split(PATH_SEPARATOR).map(str::to_owned));
        }
        let mut seen = BTreeSet::new();
        path_parts.retain(|entry| {
            // Windows paths compare case-insensitively; POSIX paths do not.
            let key = if cfg!(windows) {
                entry.to_ascii_lowercase()
            } else {
                entry.clone()
            };
            !entry.is_empty() && seen.insert(key)
        });
        if !path_parts.is_empty() {
            values.insert("PATH".into(), path_parts.join(&PATH_SEPARATOR.to_string()));
        }
        if policy.allows("PATHEXT") {
            let pathext = values
                .get("PATHEXT")
                .cloned()
                .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".into());
            values.insert("PATHEXT".into(), reorder_pathext(&pathext));
        }
        Ok(Self { values })
    }

    pub fn values(&self) -> &BTreeMap<String, String> {
        &self.values
    }

    pub fn into_values(self) -> BTreeMap<String, String> {
        self.values
    }
}

fn insert_filtered(
    destination: &mut BTreeMap<String, String>,
    source: &BTreeMap<String, String>,
    policy: &EnvironmentPolicy,
    _private: bool,
) -> Result<(), String> {
    for (name, value) in source {
        let key = normalize_name(name)?;
        if policy.allows(&key) && !policy.is_secret(&key) {
            validate_value(value)?;
            destination.insert(key, value.clone());
        }
    }
    Ok(())
}

fn normalize_name(name: &str) -> Result<String, String> {
    let value = name.to_ascii_uppercase();
    if !valid_name(&value) {
        return Err("environment variable name is invalid".into());
    }
    Ok(value)
}

fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && !value.contains('=')
        && value
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
}

fn validate_value(value: &str) -> Result<(), String> {
    if value.contains(['\0', '\r', '\n']) {
        Err("environment value contains control characters".into())
    } else {
        Ok(())
    }
}

fn expand_known(value: &str, known: &BTreeMap<String, String>) -> String {
    let mut result = value.to_owned();
    for (name, replacement) in known {
        result = result.replace(&format!("%{name}%"), replacement);
    }
    result
}

fn reorder_pathext(value: &str) -> String {
    let mut preferred = Vec::new();
    let mut rest = Vec::new();
    for extension in value.split(';').filter(|value| !value.is_empty()) {
        if extension.eq_ignore_ascii_case(".BAT") || extension.eq_ignore_ascii_case(".CMD") {
            if !preferred
                .iter()
                .any(|item: &String| item.eq_ignore_ascii_case(extension))
            {
                preferred.push(extension.to_owned());
            }
        } else {
            rest.push(extension.to_owned());
        }
    }
    if preferred.is_empty() {
        preferred.extend([".BAT".into(), ".CMD".into()]);
    }
    preferred.extend(rest);
    preferred.join(";")
}

/// The tool state a sandboxed command keeps to itself, under `root`: temp
/// files, npm, pip and Python user state, cargo and rustup homes and the cargo
/// target folder. The host client passes the workspace root, so every command
/// of a workspace shares one target folder and one set of caches, whichever
/// subfolder it runs in.
///
/// `GIT_CONFIG_GLOBAL` is pointed at the platform null device rather than
/// `root` so an untrusted repository cannot supply trusted global git
/// configuration via `<workspace>/.gitconfig`.
pub fn private_session_paths(root: &Path) -> BTreeMap<String, String> {
    let at = |name: &str| root.join(name).to_string_lossy().into_owned();
    let temp = at(".sandbox-session-temp");
    let git_config_global = if cfg!(windows) { "NUL" } else { "/dev/null" };
    BTreeMap::from([
        ("TEMP".into(), temp.clone()),
        ("TMP".into(), temp),
        ("NPM_CONFIG_CACHE".into(), at(".npm-cache")),
        ("NPM_CONFIG_USERCONFIG".into(), at(".npmrc")),
        ("NPM_CONFIG_GLOBALCONFIG".into(), at(".npm-global.npmrc")),
        ("NPM_CONFIG_PREFIX".into(), at(".npm-prefix")),
        ("GIT_CONFIG_GLOBAL".into(), git_config_global.into()),
        ("PIP_CACHE_DIR".into(), at(".pip-cache")),
        ("PYTHONUSERBASE".into(), at(".python-userbase")),
        ("CARGO_HOME".into(), at(".cargo-home")),
        ("RUSTUP_HOME".into(), at(".rustup-home")),
        ("CARGO_TARGET_DIR".into(), at("target")),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> EnvironmentPolicy {
        EnvironmentPolicy::new(
            [
                "PATH",
                "PATHEXT",
                "TEMP",
                "TMP",
                "NPM_CONFIG_CACHE",
                "CARGO_HOME",
                "GIT_PAGER",
            ],
            ["MY_SECRET"],
        )
    }

    #[test]
    fn snapshot_filters_secrets_and_expands_only_known_values() {
        let policy = policy();
        let parsed = EnvironmentSnapshot::parse_assignments(
            [
                "TEMP=C:\\tmp",
                "PATH=%TEMP%\\bin",
                "MY_SECRET=hidden",
                "echo bad",
            ],
            &policy,
        );
        assert_eq!(
            parsed.values().get("PATH"),
            Some(&r"C:\tmp\bin".to_string())
        );
        assert!(!parsed.values().contains_key("MY_SECRET"));
    }

    #[cfg(unix)]
    #[test]
    fn capture_skips_non_unicode_environment_entries() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        const LABEL: &str = "SANDBOX_TEST_NON_UNICODE_LABEL";
        if std::env::var_os(LABEL).as_deref() == Some(OsStr::from_bytes(b"\xff")) {
            let policy = EnvironmentPolicy::new([LABEL, "SANDBOX_TEST_TEXT"], [] as [&str; 0]);
            let snapshot = EnvironmentSnapshot::capture(&policy);
            assert!(!snapshot.values().contains_key(LABEL));
            assert_eq!(snapshot.values()["SANDBOX_TEST_TEXT"], "valid");
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "environment::tests::capture_skips_non_unicode_environment_entries",
            ])
            .env(LABEL, OsStr::from_bytes(b"\xff"))
            .env(OsStr::from_bytes(b"bad\xff"), "ignored")
            .env("SANDBOX_TEST_TEXT", "valid")
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn compose_merges_path_and_rejects_private_override() {
        let policy = policy();
        let shell = EnvironmentSnapshot::from_values([
            ("PATH".into(), r"C:\shell".into()),
            ("PATHEXT".into(), ".COM;.EXE;.CMD;.BAT".into()),
        ]);
        let private = BTreeMap::from([("TEMP".into(), r"C:\private".into())]);
        let values = EnvironmentSnapshot::compose(
            &policy,
            &BTreeMap::new(),
            &shell,
            &BTreeMap::new(),
            &private,
            &[r"C:\runtime".into()],
        )
        .expect("compose");
        assert_eq!(
            values.values()["PATH"],
            format!(r"C:\runtime{PATH_SEPARATOR}C:\shell")
        );
        assert_eq!(values.values()["TEMP"], r"C:\private");
        assert_eq!(values.values()["PATHEXT"], ".CMD;.BAT;.COM;.EXE");
    }

    #[test]
    fn private_session_paths_does_not_trust_workspace_gitconfig() {
        let root = if cfg!(windows) {
            Path::new(r"C:\workspace")
        } else {
            Path::new("/workspace")
        };
        let paths = private_session_paths(root);
        let expected = if cfg!(windows) { "NUL" } else { "/dev/null" };
        assert_eq!(paths["GIT_CONFIG_GLOBAL"], expected);
        assert!(!paths["GIT_CONFIG_GLOBAL"].contains(".gitconfig"));
    }
}
