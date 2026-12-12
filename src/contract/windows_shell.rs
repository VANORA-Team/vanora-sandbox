//! Exercises the SDK's shell arguments with the real Windows PowerShell.

use crate::contract::command::{DEFAULT_SHELL, shell_argv};
use std::process::Command;

#[test]
fn system_shell_preserves_literal_arguments_utf8_and_exit_code() {
    // A caller-supplied path only selects the shell name. Launch the system
    // PowerShell with the arguments the SDK would send to the backend.
    let argv = shell_argv(
        r"C:\untrusted\powershell.exe",
        r#"
        & { [Console]::Out.Write(($args -join '|')) } 'two words' 'a''b' '你好' '$(exit 1)'
        [Console]::Error.Write('probe-stderr')
        exit 23
        "#,
    )
    .unwrap();
    assert_eq!(argv[0], DEFAULT_SHELL);
    let output = Command::new(crate::default_shell_program())
        .args(&argv[1..])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "two words|a'b|你好|$(exit 1)"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("probe-stderr"));
}
