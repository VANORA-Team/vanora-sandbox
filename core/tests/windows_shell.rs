//! Executes the shared argv-to-shell boundary with real Windows processes.
#![cfg(windows)]

use agent_sandbox_core::{LauncherKind, runtime::windows_command_shell};
use std::{path::PathBuf, process::Command};

fn run(command: &[String], path: Option<&str>) -> std::process::Output {
    let shell = windows_command_shell();
    let argv = LauncherKind::WindowsShell
        .prepare_argv(&shell, &[], command)
        .unwrap();
    let mut process = Command::new(&argv[0]);
    process.args(&argv[1..]);
    if let Some(path) = path {
        let system_root = std::env::var("SystemRoot").unwrap();
        process.env(
            "PATH",
            format!(
                "{};{};{};{}",
                path,
                PathBuf::from(&system_root).join("System32").display(),
                PathBuf::from(&system_root)
                    .join(r"System32\WindowsPowerShell\v1.0")
                    .display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
    }
    process.output().unwrap()
}

#[test]
fn ordinary_script_lookup_preserves_literal_arguments_and_exit_codes() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("shell fixture {}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("argv-probe.ps1"),
        "[Console]::Out.Write((ConvertTo-Json -Compress -InputObject @($args)))",
    )
    .unwrap();
    std::fs::write(
        root.join("exit-probe.ps1"),
        "[Console]::Error.Write('probe-stderr'); exit 23",
    )
    .unwrap();
    let args = ["a b", "a'b", "你好"];
    let mut command = vec![
        "powershell".into(),
        "-NoLogo".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-File".into(),
        root.join("argv-probe.ps1").to_string_lossy().into_owned(),
    ];
    command.extend(args.iter().map(|value| (*value).to_owned()));
    let output = run(&command, Some(&root.to_string_lossy()));
    let result = serde_json::from_slice::<Vec<String>>(&output.stdout);
    let exit = run(
        &[
            "powershell".into(),
            "-NoLogo".into(),
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-File".into(),
            root.join("exit-probe.ps1").to_string_lossy().into_owned(),
        ],
        Some(&root.to_string_lossy()),
    );
    std::fs::remove_dir_all(&root).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(result.unwrap(), args);
    assert_eq!(exit.status.code(), Some(23));
    assert!(String::from_utf8_lossy(&exit.stderr).contains("probe-stderr"));
}

#[test]
fn native_command_lookup_preserves_literal_arguments() {
    let args = ["two words", "a'b", "你好"];
    let mut command = vec![
        "node".into(),
        "-e".into(),
        "process.stdout.write(JSON.stringify(process.argv.slice(1)))".into(),
        "--".into(),
    ];
    command.extend(args.iter().map(|value| (*value).to_owned()));
    let output = run(&command, None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Vec<String>>(&output.stdout).unwrap(),
        args
    );
}

#[test]
fn rejects_command_source_and_non_system_shells() {
    let shell = windows_command_shell();
    for name in [
        "npm;Write-Output bad",
        ".\\npm",
        "C:\\npm.cmd",
        "a&b",
        "-Command",
    ] {
        assert!(
            LauncherKind::WindowsShell
                .prepare_argv(&shell, &[], &[name.into()])
                .is_err(),
            "{name}"
        );
    }
    assert!(
        LauncherKind::WindowsShell
            .prepare_argv(
                &PathBuf::from(r"C:\untrusted\powershell.exe"),
                &[],
                &["node".into()]
            )
            .is_err()
    );
}
