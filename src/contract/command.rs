//! What a command request turns into before the host client runs it: the
//! command line of a shell, and the git configuration a sandboxed git needs.
//!
//! The SDK and the platform backends use the same command preparation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The shell a script runs in when the caller names none.
pub const DEFAULT_SHELL: &str = if cfg!(windows) { "powershell" } else { "bash" };

/// The system PowerShell used by the default shell and the Windows backend.
pub fn windows_command_shell() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    windows_command_shell_in(Path::new(&root))
}

pub fn windows_command_shell_in(system_root: &Path) -> PathBuf {
    system_root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

/// The most `safe.directory` entries one command may carry. The sandbox
/// policies allow `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n` only for `n`
/// below this limit: a repository root and the repositories under it.
pub const MAX_GIT_SAFE_DIRECTORIES: usize = 2;

/// What PowerShell runs before a script. It writes text in its console's
/// code page, such as GBK under a Chinese locale, which callers decode as
/// UTF-8; this makes it UTF-8 without a byte order mark, for its own output
/// and for text it pipes into programs. Setting the console's encoding throws
/// in a process without a console, which then keeps the code page, so that
/// part is tried and the script runs either way. It shares the script's first
/// line, so error line numbers stay the script's. Hosts can use the same
/// prefix when launching their own shell commands.
pub const POWERSHELL_UTF8_PREFIX: &str = "$OutputEncoding=[Text.UTF8Encoding]::new($false);try{[Console]::OutputEncoding=$OutputEncoding}catch{};";

/// Returns the command line that runs `script` in `shell`.
///
/// The sandbox policy resolves the shell as a registered tool name, so a path
/// names nothing more than its file name: `/usr/bin/bash` and `bash` are the
/// same request. PowerShell gets `-NoProfile -NonInteractive -Command` and
/// the script after [`POWERSHELL_UTF8_PREFIX`], and is `pwsh` outside
/// Windows. `cmd` exists only on Windows. Any other shell gets `-c`.
pub fn shell_argv(shell: &str, script: impl Into<String>) -> Result<Vec<String>, String> {
    let name = Path::new(shell)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(shell)
        .to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name).to_owned();
    let mut script = script.into();
    if cfg!(windows) && name == "powershell" {
        // Windows PowerShell can miss built-in cmdlets in a ProcessContainer
        // with a private profile. Load them directly from the system install.
        script.insert_str(0, concat!(
            r#"Import-Module -Name "$PSHOME\Modules\Microsoft.PowerShell.Management\Microsoft.PowerShell.Management.psd1","#,
            r#""$PSHOME\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1" -ErrorAction Stop;"#,
        ));
    }
    let argv = match name.as_str() {
        "" => return Err("the shell name is empty".into()),
        "powershell" | "pwsh" => vec![
            if cfg!(windows) { name } else { "pwsh".into() },
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("{POWERSHELL_UTF8_PREFIX}{script}"),
        ],
        "cmd" if cfg!(windows) => vec![name, "/d".into(), "/s".into(), "/c".into(), script],
        "cmd" => return Err("cmd is available only on Windows; use bash".into()),
        _ => vec![name, "-c".into(), script],
    };
    Ok(argv)
}

/// Returns git's command-scope configuration that marks `values` as
/// `safe.directory`.
///
/// A sandboxed git does not run as the owner of the repository: on Windows it
/// runs as the sandbox account, and on Linux a repository owned by another
/// user shows up as owned by "nobody". Git then refuses the repository
/// ("dubious ownership"). Git reads `safe.directory` only from protected
/// configuration, which includes `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n` and
/// `GIT_CONFIG_VALUE_n`, never from the repository's own config.
/// `GIT_CONFIG_COUNT` is always set, so entries inherited from the host
/// environment are ignored. Mark only repositories the user trusts: git then
/// honors their configuration.
pub fn git_safe_directory_environment(
    values: &[String],
) -> Result<BTreeMap<String, String>, String> {
    if values.len() > MAX_GIT_SAFE_DIRECTORIES {
        return Err(format!(
            "at most {MAX_GIT_SAFE_DIRECTORIES} git safe directories are supported"
        ));
    }
    let mut environment = BTreeMap::new();
    for (index, value) in values.iter().enumerate() {
        let path = value.strip_suffix("/*").unwrap_or(value);
        if value.contains(['\0', '\r', '\n']) || !Path::new(path).is_absolute() {
            return Err(format!(
                "git safe directory must be an absolute path: {value}"
            ));
        }
        environment.insert(format!("GIT_CONFIG_KEY_{index}"), "safe.directory".into());
        environment.insert(format!("GIT_CONFIG_VALUE_{index}"), value.clone());
    }
    environment.insert("GIT_CONFIG_COUNT".into(), values.len().to_string());
    Ok(environment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shell_path_becomes_its_registered_name() {
        assert_eq!(
            shell_argv("/usr/bin/bash", "echo hi").unwrap(),
            ["bash", "-c", "echo hi"]
        );
        assert_eq!(shell_argv("sh", "ls").unwrap(), ["sh", "-c", "ls"]);
        assert!(shell_argv("", "ls").is_err());
    }

    #[test]
    fn powershell_and_cmd_follow_the_platform() {
        let powershell = shell_argv("powershell", "Get-Date").unwrap();
        assert_eq!(
            powershell[1..4],
            ["-NoProfile", "-NonInteractive", "-Command"]
        );
        let pwsh = shell_argv("pwsh", "x").unwrap();
        assert_eq!(pwsh[0], "pwsh");
        assert_eq!(pwsh[4], format!("{POWERSHELL_UTF8_PREFIX}x"));
        // Only PowerShell gets the prefix.
        assert_eq!(shell_argv("bash", "x").unwrap()[2], "x");
        if cfg!(windows) {
            assert_eq!(powershell[0], "powershell");
            assert_eq!(
                shell_argv(r"C:\Windows\System32\cmd.exe", "dir").unwrap(),
                ["cmd", "/d", "/s", "/c", "dir"]
            );
        } else {
            assert_eq!(powershell[0], "pwsh");
            assert_eq!(powershell[4], format!("{POWERSHELL_UTF8_PREFIX}Get-Date"));
            assert!(shell_argv("cmd", "dir").is_err());
        }
    }

    fn absolute(name: &str) -> String {
        std::env::temp_dir()
            .join(name)
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn git_safe_directories_become_command_scope_config() {
        let repo = absolute("repo");
        let environment =
            git_safe_directory_environment(&[repo.clone(), format!("{repo}/*")]).unwrap();
        assert_eq!(environment["GIT_CONFIG_COUNT"], "2");
        assert_eq!(environment["GIT_CONFIG_KEY_0"], "safe.directory");
        assert_eq!(environment["GIT_CONFIG_VALUE_0"], repo);
        assert_eq!(environment["GIT_CONFIG_KEY_1"], "safe.directory");
        assert_eq!(environment["GIT_CONFIG_VALUE_1"], format!("{repo}/*"));
    }

    #[test]
    fn no_safe_directories_still_reset_inherited_git_config() {
        let environment = git_safe_directory_environment(&[]).unwrap();
        assert_eq!(environment.len(), 1);
        assert_eq!(environment["GIT_CONFIG_COUNT"], "0");
    }

    #[test]
    fn git_safe_directories_are_absolute_and_bounded() {
        assert!(git_safe_directory_environment(&["repo".into()]).is_err());
        assert!(git_safe_directory_environment(&["*".into()]).is_err());
        assert!(git_safe_directory_environment(&[format!("{}\n", absolute("repo"))]).is_err());
        assert!(
            git_safe_directory_environment(&[absolute("a"), absolute("b"), absolute("c")]).is_err()
        );
    }
}
