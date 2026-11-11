//! Compatibility smoke-test descriptors for common Agent workloads.
//!
//! These descriptors are data, not an ambient command runner. A Windows
//! integration harness resolves a candidate executable to an absolute path,
//! submits the request through the broker, and records the observed result.
//! Keeping the matrix in Rust makes the expected coverage versioned alongside
//! the policy and runner protocol.

use crate::error::{ErrorStage, SandboxError};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompatibilityFamily {
    Shell,
    Interpreter,
    Developer,
    FileTool,
    Crypto,
    NativeLoader,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityCase {
    pub id: String,
    pub family: CompatibilityFamily,
    pub executable_candidates: Vec<String>,
    pub args: Vec<String>,
    pub expected_stdout: String,
    pub notes: String,
}

impl CompatibilityCase {
    fn new(
        id: &str,
        family: CompatibilityFamily,
        executable_candidates: &[&str],
        args: &[&str],
        expected_stdout: &str,
        notes: &str,
    ) -> Self {
        Self {
            id: id.to_owned(),
            family,
            executable_candidates: executable_candidates.iter().map(|v| (*v).into()).collect(),
            args: args.iter().map(|v| (*v).into()).collect(),
            expected_stdout: expected_stdout.to_owned(),
            notes: notes.to_owned(),
        }
    }
}

/// The required compatibility matrix. The harness must resolve one candidate
/// for each case or record an explicit `skipped` result with the reason.
pub fn compatibility_matrix() -> Vec<CompatibilityCase> {
    vec![
        CompatibilityCase::new(
            "cmd-basic",
            CompatibilityFamily::Shell,
            &[r"%SystemRoot%\System32\cmd.exe", "cmd.exe"],
            &["/d", "/s", "/c", "echo cmd-ok"],
            "cmd-ok",
            "Command shell with /d and /s; verifies stdio and quoting.",
        ),
        CompatibilityCase::new(
            "powershell-basic",
            CompatibilityFamily::Shell,
            &[
                r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe",
                "powershell.exe",
                "pwsh.exe",
            ],
            &[
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::Out.Write('powershell-ok')",
            ],
            "powershell-ok",
            "Windows PowerShell without profile or interactive prompts.",
        ),
        CompatibilityCase::new(
            "python-basic",
            CompatibilityFamily::Interpreter,
            &["python.exe", "python3.exe"],
            &["-c", "import sys; sys.stdout.write('python-ok')"],
            "python-ok",
            "Python interpreter with isolated environment and Unicode-capable stdio.",
        ),
        CompatibilityCase::new(
            "node-basic",
            CompatibilityFamily::Interpreter,
            &["node.exe"],
            &["-e", "process.stdout.write('node-ok')"],
            "node-ok",
            "Node.js runtime with a single synchronous stdout write.",
        ),
        CompatibilityCase::new(
            "npm-basic",
            CompatibilityFamily::Interpreter,
            &[r"%SystemRoot%\System32\cmd.exe"],
            &["/d", "/s", "/c", "npm --version && echo npm-ok"],
            "npm-ok",
            "Resolves the installed npm wrapper through the ordinary Windows shell and PATH, without a custom JavaScript loader.",
        ),
        CompatibilityCase::new(
            "npm-local-install",
            CompatibilityFamily::Interpreter,
            &[r"%SystemRoot%\System32\cmd.exe"],
            &[
                "/d",
                "/s",
                "/c",
                concat!(
                    r#"cd /d "%TEMP%" && (if exist npm-local-install rmdir /s /q npm-local-install)"#,
                    r" && mkdir npm-local-install\dep && cd npm-local-install\dep && npm init -y >NUL",
                    r" && cd .. && npm init -y >NUL",
                    r" && npm install --offline --ignore-scripts --no-audit --no-fund --update-notifier=false ./dep >NUL",
                    r" && (if exist node_modules\dep\package.json if exist package-lock.json echo npm-install-ok)",
                    r#" & cd /d "%TEMP%" & rmdir /s /q "%TEMP%\npm-local-install""#,
                ),
            ],
            "npm-install-ok",
            "Installs a dependency-free local package offline in a scratch project under TEMP, without lifecycle scripts, and checks that node_modules and the lockfile were written. The scratch project is removed afterwards.",
        ),
        CompatibilityCase::new(
            "git-basic",
            CompatibilityFamily::Developer,
            &["git.exe"],
            &["--version"],
            "version",
            "Git command-line client from an administrator-staged runtime root.",
        ),
        CompatibilityCase::new(
            "ripgrep-basic",
            CompatibilityFamily::Developer,
            &["rg.exe"],
            &["--version"],
            "ripgrep",
            "Ripgrep source-search tool from an administrator-staged executable.",
        ),
        CompatibilityCase::new(
            "gcc-basic",
            CompatibilityFamily::Developer,
            &["gcc.exe"],
            &["--version"],
            "gcc",
            "GCC compiler frontend from an administrator-staged MinGW bin root.",
        ),
        CompatibilityCase::new(
            "tar-basic",
            CompatibilityFamily::FileTool,
            &[r"%SystemRoot%\System32\tar.exe", "tar.exe"],
            &["--version"],
            "tar",
            "Windows inbox tar/bsdtar archive tool.",
        ),
        CompatibilityCase::new(
            "sevenzip-basic",
            CompatibilityFamily::FileTool,
            &["7z.exe"],
            &["i"],
            "7-Zip",
            "7-Zip archive inspection tool from an administrator-staged runtime root.",
        ),
        CompatibilityCase::new(
            "cng-bcrypt-provider",
            CompatibilityFamily::Crypto,
            &[
                r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe",
                "powershell.exe",
                "pwsh.exe",
            ],
            &[
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Add-Type @'\nusing System; using System.Runtime.InteropServices;\npublic static class CngSmoke { [DllImport(\"bcrypt.dll\", CharSet=CharSet.Unicode)] public static extern int BCryptOpenAlgorithmProvider(out IntPtr h, string alg, string impl, uint flags); [DllImport(\"bcrypt.dll\")] public static extern int BCryptCloseAlgorithmProvider(IntPtr h, uint flags); }\n'@; [IntPtr]$h=[IntPtr]::Zero; $s=[CngSmoke]::BCryptOpenAlgorithmProvider([ref]$h,'SHA256',$null,0); if($s -ne 0){ exit $s }; [CngSmoke]::BCryptCloseAlgorithmProvider($h,0); [Console]::Out.Write('cng-ok')",
            ],
            "cng-ok",
            "Loads bcrypt.dll and opens/closes a CNG SHA-256 provider without persisting a key.",
        ),
        CompatibilityCase::new(
            "dll-kernel32-init",
            CompatibilityFamily::NativeLoader,
            &[
                r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe",
                "powershell.exe",
                "pwsh.exe",
            ],
            &[
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Add-Type @'\nusing System; using System.Runtime.InteropServices;\npublic static class DllSmoke { [DllImport(\"kernel32.dll\")] public static extern uint GetCurrentProcessId(); }\n'@; if([DllSmoke]::GetCurrentProcessId() -eq 0){ exit 1 }; [Console]::Out.Write('dll-ok')",
            ],
            "dll-ok",
            "Loads a system DLL through P/Invoke and verifies native initialization returns a process id.",
        ),
    ]
}

pub fn validate_matrix(matrix: &[CompatibilityCase]) -> Result<(), SandboxError> {
    let mut ids = std::collections::BTreeSet::new();
    if matrix.is_empty() {
        return Err(matrix_error("compatibility matrix is empty"));
    }
    for case in matrix {
        if case.id.trim().is_empty() || !ids.insert(case.id.clone()) {
            return Err(matrix_error(
                "compatibility case ids must be unique and non-empty",
            ));
        }
        if case.executable_candidates.is_empty() || case.args.is_empty() {
            return Err(matrix_error(format!(
                "compatibility case is incomplete: {}",
                case.id
            )));
        }
        for value in case
            .executable_candidates
            .iter()
            .chain(case.args.iter())
            .chain(std::iter::once(&case.expected_stdout))
            .chain(std::iter::once(&case.notes))
        {
            if value.contains('\0') || value.contains('\r') {
                return Err(matrix_error(format!(
                    "compatibility case contains control data: {}",
                    case.id
                )));
            }
        }
    }
    Ok(())
}

fn matrix_error(message: impl Into<String>) -> SandboxError {
    SandboxError::new(ErrorStage::Setup, "CompatibilityMatrix", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_matrix_is_unique_and_covers_requested_families() {
        let matrix = compatibility_matrix();
        validate_matrix(&matrix).expect("valid matrix");
        for id in [
            "powershell-basic",
            "cmd-basic",
            "python-basic",
            "node-basic",
            "npm-basic",
            "npm-local-install",
            "git-basic",
            "ripgrep-basic",
            "gcc-basic",
            "tar-basic",
            "sevenzip-basic",
            "cng-bcrypt-provider",
            "dll-kernel32-init",
        ] {
            assert!(matrix.iter().any(|case| case.id == id), "missing {id}");
        }
    }

    #[test]
    fn npm_cases_use_normal_shell_commands_without_loader_workarounds() {
        let case = compatibility_matrix()
            .into_iter()
            .find(|case| case.id == "npm-basic")
            .expect("npm case");
        assert!(case.args.iter().any(|arg| arg.contains("npm --version")));
        let install = compatibility_matrix()
            .into_iter()
            .find(|case| case.id == "npm-local-install")
            .expect("npm install case");
        assert!(
            install.args.iter().any(
                |arg| arg.contains("npm install --offline") && arg.contains("--ignore-scripts")
            )
        );
        for case in compatibility_matrix()
            .iter()
            .filter(|case| case.id.starts_with("npm-"))
        {
            assert!(case.args.iter().all(|arg| !arg.contains("npm-cli.js")
                && !arg.contains("preserve-symlinks")
                && !arg.contains("Module._compile")));
        }
    }
}
