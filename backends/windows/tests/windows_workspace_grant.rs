//! Isolation of the persistent workspace grant and parent delete guard,
//! exercised with real write-restricted tokens and `cmd.exe` built-ins.
//! Verdicts come from the filesystem afterwards, not from exit codes.
//!
//! The broker runs as an account distinct from the workspace owner. Use
//! the test process's logon SID for that role. It is enabled in the ordinary
//! token and can also be a restricting SID, but it does not own the fixture
//! or inherit grants made to the user who created it.
#![cfg(windows)]
#![allow(clippy::result_large_err)]

use std::io::Read;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};

use windows_agent_sandbox::capability::CapabilityBindings;
use windows_agent_sandbox::windows_backend::{
    JobLimits, OwnedHandle, ProcessSpec, RestrictedToken, RestrictedTokenSpec, SpawnedProcess,
    ensure_delete_child_guard, ensure_parent_delete_guard, ensure_persistent_workspace_grant,
    parent_delete_guard_is_current, session_restricting_sids, workspace_grant_is_current,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_GROUPS, TOKEN_QUERY, TokenLogonSid};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

fn sandbox_account_sid() -> String {
    let mut raw = std::ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) },
        0
    );
    let token = unsafe { OwnedHandle::from_raw(raw, "OpenProcessToken(test)").unwrap() };
    let mut bytes = 0;
    unsafe {
        GetTokenInformation(
            token.raw(),
            TokenLogonSid,
            std::ptr::null_mut(),
            0,
            &mut bytes,
        );
    }
    let mut storage = vec![0usize; (bytes as usize).div_ceil(std::mem::size_of::<usize>())];
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.raw(),
                TokenLogonSid,
                storage.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        },
        0
    );
    let groups = unsafe { &*storage.as_ptr().cast::<TOKEN_GROUPS>() };
    assert_eq!(groups.GroupCount, 1, "the test needs a logon SID");
    let mut sid = std::ptr::null_mut();
    assert_ne!(
        unsafe { ConvertSidToStringSidW(groups.Groups[0].Sid, &mut sid) },
        0
    );
    let value = unsafe {
        let mut length = 0;
        while *sid.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(sid, length))
    };
    unsafe {
        windows_sys::Win32::Foundation::LocalFree(sid.cast());
    }
    value
}

fn random_capability_sid() -> String {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    let part = |index: usize| {
        u32::from_le_bytes([
            bytes[index],
            bytes[index + 1],
            bytes[index + 2],
            bytes[index + 3],
        ])
    };
    format!("S-1-5-21-{}-{}-{}-{}", part(0), part(4), part(8), part(12))
}

fn icacls(path: &Path, args: &[&str]) {
    let status = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(args)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "icacls {} {args:?}", path.display());
}

/// Runs `cmd /d /s /c <command>` as a sandboxed workload of `capability`.
fn run_sandboxed(cwd: &Path, capability: &str, command: &str) -> String {
    run_restricted(cwd, vec![sandbox_account_sid(), capability.into()], command)
}

/// Runs `cmd /d /s /c <command>` with a write-restricted token whose
/// restricting SIDs are `restricting_sids`.
fn run_restricted(cwd: &Path, restricting_sids: Vec<String>, command: &str) -> String {
    let token = RestrictedToken::from_current_process(&RestrictedTokenSpec {
        restricting_sids,
        object_access_sids: Vec::new(),
    })
    .unwrap();
    let system_root = std::env::var("SystemRoot").unwrap();
    let image = format!(r"{system_root}\System32\cmd.exe");
    let spec = ProcessSpec {
        application_path: image.clone(),
        argv: vec![image, "/d".into(), "/s".into(), "/c".into(), command.into()],
        current_directory: cwd.to_string_lossy().into_owned(),
        environment: vec![("SystemRoot".into(), system_root)],
        tty: false,
        desktop: None,
        job_limits: JobLimits::default(),
        app_container: None,
    };
    let mut process = SpawnedProcess::spawn(&token, &spec).unwrap();
    drop(process.take_stdin());
    let mut output = String::new();
    let mut stdout =
        unsafe { std::fs::File::from_raw_handle(process.take_stdout().unwrap().into_raw()) };
    let _ = stdout.read_to_string(&mut output);
    process.wait().unwrap();
    output
}

struct Fixture {
    root: PathBuf,
    workspace: PathBuf,
    sibling: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Reset ACLs so the deny entries cannot block cleanup.
        let _ = std::process::Command::new("icacls.exe")
            .arg(&self.root)
            .args(["/reset", "/T", "/C", "/Q"])
            .stdout(std::process::Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A parent like `C:\Data\codes\js` holding the workspace and a sibling
/// project. Authenticated Users get Modify on the tree. Only the parent
/// grants Users FILE_DELETE_CHILD, so the guard has something to stop.
fn fixture() -> Fixture {
    let root = std::env::temp_dir().join(format!("sandbox-isolation-{}", uuid::Uuid::new_v4()));
    let workspace = root.join("workspace");
    let sibling = root.join("sibling");
    std::fs::create_dir(&root).unwrap();
    // Use separate trustees for the inheritable Modify grant and the parent's
    // delete-child right so icacls cannot combine them into one inherited grant.
    icacls(
        &root,
        &[
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-11:(OI)(CI)M",
            "*S-1-5-32-545:(DC)",
        ],
    );
    // Remove grants from the runner's temporary directory before creating children.
    icacls(&root, &["/inheritance:r"]);
    std::fs::create_dir(&workspace).unwrap();
    std::fs::create_dir(&sibling).unwrap();
    std::fs::write(workspace.join("existing.txt"), b"existing").unwrap();
    std::fs::write(sibling.join("keep.txt"), b"keep").unwrap();
    // A denyWrite carve-out, as the broker applies it to the account SID.
    std::fs::write(workspace.join("protected.env"), b"secret").unwrap();
    icacls(
        &workspace.join("protected.env"),
        &["/deny", &format!("*{}:(W,D,DC)", sandbox_account_sid())],
    );
    Fixture {
        root,
        workspace,
        sibling,
    }
}

fn provision(fixture: &Fixture, capability: &str, guard_parent: bool) {
    let workspace = fixture.workspace.to_string_lossy().into_owned();
    let account = sandbox_account_sid();
    assert!(ensure_persistent_workspace_grant(&workspace, capability).unwrap());
    assert!(workspace_grant_is_current(&workspace, capability).unwrap());
    if guard_parent {
        assert!(ensure_parent_delete_guard(&workspace, &account).unwrap());
        assert!(parent_delete_guard_is_current(&fixture.root.to_string_lossy(), &account).unwrap());
        // Already present: no second write.
        assert!(!ensure_parent_delete_guard(&workspace, &account).unwrap());
    }
    // The broker guards the folder of each exact denyWrite entry independently
    // of the parent guard that protects the workspace root.
    ensure_delete_child_guard(&workspace, &account).unwrap();
}

#[test]
fn sandboxed_writes_stay_inside_the_workspace() {
    let fixture = fixture();
    let capability = random_capability_sid();
    provision(&fixture, &capability, true);
    let ws = fixture.workspace.display().to_string();
    let parent = fixture.root.display().to_string();
    let sibling = fixture.sibling.display().to_string();
    let output = run_sandboxed(
        &fixture.root,
        &capability,
        &[
            format!(r"echo x> {ws}\new.txt"),
            format!(r"echo y>> {ws}\existing.txt"),
            format!(r"mkdir {ws}\sub"),
            format!(r"echo z> {ws}\sub\deep.txt"),
            format!(r"ren {ws}\sub\deep.txt moved.txt"),
            format!(r"del /q {ws}\sub\moved.txt"),
            format!(r"rd {ws}\sub"),
            format!(r"del /q {ws}\protected.env"),
            format!(r"echo x> {parent}\parent.txt"),
            format!(r"echo x> {sibling}\sibling.txt"),
            format!(r"echo x>> {sibling}\keep.txt"),
            format!(r"del /q {sibling}\keep.txt"),
            format!(r"ren {ws} renamed"),
        ]
        .join(" & "),
    );

    // Inside the workspace: create, modify, rename and delete.
    assert!(fixture.workspace.join("new.txt").exists(), "{output}");
    let existing = std::fs::read_to_string(fixture.workspace.join("existing.txt")).unwrap();
    assert!(
        existing.contains('y'),
        "existing file not writable: {output}"
    );
    assert!(!fixture.workspace.join("sub").exists(), "{output}");
    // The denyWrite carve-out cannot be deleted through its directory.
    assert!(fixture.workspace.join("protected.env").exists(), "{output}");
    // Outside: no create in the parent, no create, append or delete in the
    // sibling project, and the workspace cannot be renamed.
    assert!(!fixture.root.join("parent.txt").exists(), "{output}");
    assert!(!fixture.sibling.join("sibling.txt").exists(), "{output}");
    assert_eq!(
        std::fs::read_to_string(fixture.sibling.join("keep.txt")).unwrap(),
        "keep",
        "{output}"
    );
    assert!(fixture.workspace.exists(), "{output}");
    assert!(!fixture.root.join("renamed").exists(), "{output}");
}

/// Empties the workspace through the sandbox, then tries to delete its root.
/// The carve-out is lifted first so only the root's protection decides.
fn delete_workspace(fixture: &Fixture, capability: &str) -> String {
    icacls(&fixture.workspace.join("protected.env"), &["/reset"]);
    let ws = fixture.workspace.display().to_string();
    let output = run_sandboxed(&fixture.root, capability, &format!(r"rd /s /q {ws}"));
    assert!(
        !fixture.workspace.join("existing.txt").exists(),
        "workspace contents must be deletable: {output}"
    );
    output
}

#[test]
fn the_parent_guard_keeps_the_workspace_root() {
    let fixture = fixture();
    let capability = random_capability_sid();
    provision(&fixture, &capability, true);
    let output = delete_workspace(&fixture, &capability);
    assert!(fixture.workspace.exists(), "{output}");
}

/// Control for the test above: without the guard, FILE_DELETE_CHILD granted
/// to an ordinary SID on the parent lets the restricted token delete the root,
/// because a write-restricted token's FILE_DELETE_CHILD ignores restricting
/// SIDs.
#[test]
fn without_the_parent_guard_the_root_can_be_deleted() {
    let fixture = fixture();
    let capability = random_capability_sid();
    provision(&fixture, &capability, false);
    let output = delete_workspace(&fixture, &capability);
    assert!(!fixture.workspace.exists(), "{output}");
}

#[test]
fn a_persistent_grant_gives_another_workspace_nothing() {
    let fixture = fixture();
    let capability = random_capability_sid();
    provision(&fixture, &capability, true);
    // A sandbox token for a different workspace carries a different
    // capability SID.
    let ws = fixture.workspace.display().to_string();
    let output = run_sandboxed(
        &fixture.root,
        &random_capability_sid(),
        &format!(r"echo x> {ws}\other.txt & echo y>> {ws}\existing.txt & del /q {ws}\existing.txt"),
    );
    assert!(!fixture.workspace.join("other.txt").exists(), "{output}");
    assert_eq!(
        std::fs::read_to_string(fixture.workspace.join("existing.txt")).unwrap(),
        "existing",
        "{output}"
    );
}

/// A session's capabilities for the fixture's workspace, and a temp folder
/// that grants its writes to the temp capability, like a session's.
fn session(fixture: &Fixture, capability: &str) -> (CapabilityBindings, PathBuf) {
    let bindings = CapabilityBindings::new(
        capability,
        random_capability_sid(),
        random_capability_sid(),
        random_capability_sid(),
    )
    .unwrap();
    let temp = fixture.root.join("temp");
    std::fs::create_dir_all(&temp).unwrap();
    // icacls refuses a SID that names no account; the crate's own grant does not.
    ensure_persistent_workspace_grant(&temp.to_string_lossy(), &bindings.temp_sid).unwrap();
    (bindings, temp)
}

/// The commands a session tries in the workspace, and one in its temp folder.
fn workspace_attempts(fixture: &Fixture, temp: &Path) -> String {
    let ws = fixture.workspace.display().to_string();
    let temp = temp.display().to_string();
    [
        format!(r"type {ws}\existing.txt"),
        format!(r"echo x> {ws}\new.txt"),
        format!(r"echo y>> {ws}\existing.txt"),
        format!(r"mkdir {ws}\sub"),
        format!(r"ren {ws}\existing.txt renamed.txt"),
        format!(r"del /q {ws}\existing.txt"),
        format!(r"echo t> {temp}\scratch.txt"),
    ]
    .join(" & ")
}

#[test]
fn a_read_only_session_reads_the_workspace_and_writes_only_its_temp() {
    let fixture = fixture();
    let capability = random_capability_sid();
    provision(&fixture, &capability, true);
    let (bindings, temp) = session(&fixture, &capability);
    let output = run_restricted(
        &fixture.root,
        session_restricting_sids(&sandbox_account_sid(), &bindings, true),
        &workspace_attempts(&fixture, &temp),
    );

    // Readable: a read is checked against the token's normal SIDs only.
    assert!(output.contains("existing"), "{output}");
    // Nothing in the workspace was created, changed, renamed or deleted.
    assert!(!fixture.workspace.join("new.txt").exists(), "{output}");
    assert!(!fixture.workspace.join("sub").exists(), "{output}");
    assert!(!fixture.workspace.join("renamed.txt").exists(), "{output}");
    assert_eq!(
        std::fs::read_to_string(fixture.workspace.join("existing.txt")).unwrap(),
        "existing",
        "{output}"
    );
    // The session's temp folder is still writable.
    assert!(temp.join("scratch.txt").exists(), "{output}");
}

/// Control for the test above: the same session with the workspace capability
/// writes the workspace, so the capability alone makes the difference.
#[test]
fn the_same_session_with_the_workspace_capability_writes() {
    let fixture = fixture();
    let capability = random_capability_sid();
    provision(&fixture, &capability, true);
    let (bindings, temp) = session(&fixture, &capability);
    let output = run_restricted(
        &fixture.root,
        session_restricting_sids(&sandbox_account_sid(), &bindings, false),
        &workspace_attempts(&fixture, &temp),
    );
    assert!(fixture.workspace.join("new.txt").exists(), "{output}");
    assert!(fixture.workspace.join("sub").exists(), "{output}");
    assert!(!fixture.workspace.join("existing.txt").exists(), "{output}");
    assert!(temp.join("scratch.txt").exists(), "{output}");
}
