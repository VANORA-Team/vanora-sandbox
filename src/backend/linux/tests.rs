//! End-to-end tests: real namespaces, real mounts, real processes.
//!
//! Workload tests need both namespace creation and permission to set up the
//! runner's identity mappings. A host without those prerequisites fails the suite.

use crate::backend::linux::{LinuxHostTransport, LinuxSandboxConfig, engine::LinuxSandbox};
use crate::contract::{
    HostErrorStage, HostTransport, NetworkMode, NetworkTarget, ResourcePolicy, RunOptions,
    SandboxError, SandboxEvent, SessionId, WorkloadId,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Runs the calling test again in a process of its own. Returns whether this
/// is that process.
fn in_own_process(marker: &str) -> bool {
    if std::env::var_os(marker).is_some() {
        return true;
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg(std::thread::current().name().expect("test name"))
        .env(marker, "1")
        .status()
        .unwrap();
    assert!(status.success());
    false
}

// The user can repair the host while the embedding process keeps running.
#[test]
fn a_probe_that_failed_runs_again() {
    // Other tests of this process may have probed already.
    if !in_own_process("SANDBOX_TEST_PROBE") {
        return;
    }
    let config = Fixture::config(Path::new("/nonexistent"));
    let mut files: libc::rlimit = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut files) },
        0
    );
    let exhausted = libc::rlimit {
        rlim_cur: 0,
        ..files
    };
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &exhausted) },
        0
    );
    let error = LinuxHostTransport::probe(&config).unwrap_err();
    assert_eq!(error.stage, HostErrorStage::BackendUnavailable);
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &files) }, 0);
    LinuxHostTransport::probe(&config).unwrap();
}

#[test]
fn probing_uses_the_startup_checks_without_opening_state() {
    let root = std::env::temp_dir().join(format!("sandbox-probe-{}", SessionId::new_v4()));
    fs::create_dir(&root).unwrap();
    let mut config = LinuxSandboxConfig {
        layout: Default::default(),
        runner: "relative-runner".into(),
        state_dir: root.join("state"),
        policy_file: root.join("policy.json"),
    };
    let error = LinuxHostTransport::probe(&config).unwrap_err();
    assert_eq!(error.stage, HostErrorStage::Configuration);

    config.runner = root.join("runner");
    let error = LinuxHostTransport::probe(&config).unwrap_err();
    assert_eq!(error.stage, HostErrorStage::Configuration);

    fs::write(&config.runner, b"runner").unwrap();
    fs::set_permissions(&config.runner, fs::Permissions::from_mode(0o600)).unwrap();
    let error = LinuxHostTransport::probe(&config).unwrap_err();
    assert_eq!(error.stage, HostErrorStage::Configuration);

    config.runner = std::env::current_exe().unwrap();
    let error = LinuxHostTransport::probe(&config).unwrap_err();
    assert_eq!(error.stage, HostErrorStage::Configuration);

    config.runner = PathBuf::from(env!("CARGO_BIN_EXE_agent-sandbox"));
    LinuxHostTransport::probe(&config).unwrap();
    assert!(!config.state_dir.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn workspace_probe_checks_runner_placement_without_creating_a_session() {
    let fixture = Fixture::new();
    let install = fixture.config.runner.parent().unwrap();
    fixture.policy(&serde_json::json!({ "writeRoots": [&install] }).to_string());

    let engine = fixture.engine();
    let policy = fixture
        .config
        .policy_and_roots(&fixture.workspace, false, &ResourcePolicy::default())
        .unwrap()
        .0;
    let error = engine.validate_session_policy(&policy).unwrap_err();
    assert_eq!(error.stage, crate::contract::ErrorStage::Configuration);
    assert!(
        fs::read_dir(fixture.config.state_dir.join("sessions"))
            .unwrap()
            .next()
            .is_none(),
        "refusing a writable runner must not allocate a session"
    );

    fixture.policy(&serde_json::json!({ "readRoots": [&install] }).to_string());
    let policy = fixture
        .config
        .policy_and_roots(&fixture.workspace, false, &ResourcePolicy::default())
        .unwrap()
        .0;
    engine.validate_session_policy(&policy).unwrap();
}

struct Fixture {
    root: PathBuf,
    workspace: PathBuf,
    config: LinuxSandboxConfig,
}

impl Fixture {
    /// A workspace with a repository, outside the home folder (which every
    /// session hides), and private state.
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("host-linux-it-{}", SessionId::new_v4()));
        let workspace = root.join("workspace");
        fs::create_dir_all(workspace.join(".git")).unwrap();
        fs::write(workspace.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(workspace.join("readme.txt"), b"hello\n").unwrap();
        let root = fs::canonicalize(root).unwrap();
        let workspace = root.join("workspace");
        let config = Self::config(&root);
        fs::create_dir_all(config.policy_file.parent().unwrap()).unwrap();
        Self {
            root,
            workspace,
            config,
        }
    }

    fn policy(&self, text: &str) {
        fs::write(&self.config.policy_file, text).unwrap();
    }

    fn config(root: &Path) -> LinuxSandboxConfig {
        LinuxSandboxConfig {
            layout: Default::default(),
            runner: PathBuf::from(env!("CARGO_BIN_EXE_agent-sandbox")),
            state_dir: root.join("state/agent-sandbox"),
            policy_file: root.join("config/agent-sandbox/linux-policy.json"),
        }
    }

    fn engine(&self) -> LinuxSandbox {
        LinuxSandbox::open(self.config.clone()).unwrap()
    }
}

impl LinuxSandbox {
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        &mut self,
        session_id: SessionId,
        executable: &Path,
        argv: &[String],
        cwd: &Path,
        environment: &BTreeMap<String, String>,
        tty: bool,
        timeout: Option<Duration>,
    ) -> Result<(WorkloadId, u32), SandboxError> {
        self.spawn_unless(
            session_id,
            executable,
            argv,
            cwd,
            environment,
            tty,
            timeout,
            &mut || false,
        )
        .map(|started| started.expect("never cancelled"))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[derive(Debug, Default)]
struct Output {
    stdout: String,
    stderr: String,
    code: Option<u32>,
    failure: Option<String>,
}

fn session(engine: &mut LinuxSandbox, fixture: &Fixture, network: NetworkMode) -> SessionId {
    let policy = fixture
        .config
        .policy_and_roots(&fixture.workspace, false, &ResourcePolicy::default())
        .unwrap()
        .0;
    engine.create_session(policy, network).unwrap()
}

fn run(
    engine: &mut LinuxSandbox,
    session: SessionId,
    script: &str,
    cwd: &Path,
    timeout: Option<Duration>,
) -> Output {
    let bash = PathBuf::from("/bin/bash");
    let environment = BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]);
    engine
        .spawn(
            session,
            &bash,
            &["bash".into(), "-c".into(), script.into()],
            cwd,
            &environment,
            false,
            timeout,
        )
        .unwrap();
    engine.close_stdin(session).unwrap();
    collect(|| engine.poll_event(session).unwrap())
}

fn collect(mut next: impl FnMut() -> SandboxEvent) -> Output {
    let mut output = Output::default();
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        match next() {
            SandboxEvent::Stdout { bytes, .. } => {
                output.stdout.push_str(&String::from_utf8_lossy(&bytes))
            }
            SandboxEvent::Stderr { bytes, .. } => {
                output.stderr.push_str(&String::from_utf8_lossy(&bytes))
            }
            SandboxEvent::Exited { code, .. } => {
                output.code = code;
                return output;
            }
            SandboxEvent::Failed { error, .. } => {
                output.failure = Some(error.message);
                return output;
            }
            _ => {}
        }
    }
    panic!("workload did not end: {output:?}");
}

#[test]
fn writes_reach_only_the_workspace_and_protected_paths_stay_read_only() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        r#"
        echo made > made.txt && echo workspace-ok
        echo x > .git/HEAD 2>/dev/null || echo git-refused
        echo APP_MODE=test > .env && echo env-written
        mkdir .agent-sandbox 2>/dev/null || echo host-mkdir-refused
        echo '{}' > .agent-sandbox/settings.json 2>/dev/null || echo host-write-refused
        test -d .agent-sandbox && echo host-placeholder-present
        for target in /etc/x /usr/x; do touch "$target" 2>/dev/null && echo "wrote $target"; done
        # This workspace lives under /tmp, so its parent inside the sandbox is
        # the session's private /tmp: writable, but not the host's folder.
        touch ../x
        echo done
        "#,
        &fixture.workspace,
        None,
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    for expected in [
        "workspace-ok",
        "git-refused",
        "env-written",
        "host-mkdir-refused",
        "host-write-refused",
        "host-placeholder-present",
        "done",
    ] {
        assert!(out.stdout.contains(expected), "missing {expected}: {out:?}");
    }
    assert!(!out.stdout.contains("wrote"), "{out:?}");
    assert_eq!(
        fs::read_to_string(fixture.workspace.join("made.txt")).unwrap(),
        "made\n"
    );
    assert_eq!(
        fs::read_to_string(fixture.workspace.join(".git/HEAD")).unwrap(),
        "ref: refs/heads/main\n"
    );
    assert_eq!(
        fs::read_to_string(fixture.workspace.join(".env")).unwrap(),
        "APP_MODE=test\n",
        "a writable root keeps ordinary dotfiles writable"
    );
    assert!(
        !fixture.workspace.join(".agent-sandbox").exists(),
        "host placeholder must be released after the command"
    );
    assert!(!fixture.root.join("x").exists());
    engine.release_session(session).unwrap();
}

#[test]
fn existing_host_directory_and_submodules_stay_read_only_and_capabilities_are_dropped() {
    let fixture = Fixture::new();
    let checkout = fixture.root.join("readonly-checkout");
    fs::create_dir(&checkout).unwrap();
    fixture.policy(&serde_json::json!({ "readRoots": [&checkout] }).to_string());
    for name in ["worktree", "metadata", "common", "external-metadata"] {
        fs::create_dir(fixture.workspace.join(name)).unwrap();
    }
    fs::write(
        fixture.workspace.join("worktree/.git"),
        "gitdir: ../metadata\n",
    )
    .unwrap();
    fs::write(fixture.workspace.join("metadata/commondir"), "../common\n").unwrap();
    fs::write(
        checkout.join(".git"),
        "gitdir: ../workspace/external-metadata\n",
    )
    .unwrap();
    fs::create_dir_all(fixture.workspace.join(".agent-sandbox/plugins")).unwrap();
    fs::write(fixture.workspace.join(".agent-sandbox/mcp.json"), b"{}\n").unwrap();
    fs::create_dir_all(fixture.workspace.join(".git/modules/sub")).unwrap();
    // Local Git clones can share objects with a repository outside the
    // writable grants. The object must stay readable and immutable here.
    let object = fixture.root.join("source-object");
    fs::write(&object, b"original").unwrap();
    fs::hard_link(&object, fixture.workspace.join(".git/modules/sub/object")).unwrap();
    fs::create_dir_all(fixture.workspace.join("sub")).unwrap();
    fs::create_dir_all(fixture.workspace.join("target/nested/a/b/c/d/.git")).unwrap();
    fs::write(
        fixture.workspace.join("sub/.git"),
        b"gitdir: ../.git/modules/sub\n",
    )
    .unwrap();
    fs::write(
        fixture.workspace.join(".gitmodules"),
        b"[submodule \"sub\"]\n\tpath = sub\n",
    )
    .unwrap();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        r#"
        echo '{}' > .agent-sandbox/mcp.json 2>/dev/null || echo host-edit-refused
        touch .agent-sandbox/lsp.json 2>/dev/null || echo host-create-refused
        echo 'gitdir: /tmp' > sub/.git 2>/dev/null || echo subgit-refused
        test "$(cat .git/modules/sub/object)" = original || exit 1
        echo changed > .git/modules/sub/object 2>/dev/null || echo object-refused
        touch target/nested/a/b/c/d/.git/config 2>/dev/null || echo nested-refused
        touch metadata/HEAD 2>/dev/null || echo worktree-refused
        touch common/config 2>/dev/null || echo common-refused
        touch external-metadata/config 2>/dev/null || echo external-refused
        grep -E '^(Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):' /proc/self/status
        "#,
        &fixture.workspace,
        None,
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    for expected in [
        "host-edit-refused",
        "host-create-refused",
        "subgit-refused",
        "object-refused",
        "nested-refused",
        "worktree-refused",
        "common-refused",
        "external-refused",
        "NoNewPrivs:\t1",
        "CapInh:\t0000000000000000",
        "CapPrm:\t0000000000000000",
        "CapEff:\t0000000000000000",
        "CapBnd:\t0000000000000000",
        "CapAmb:\t0000000000000000",
    ] {
        assert!(out.stdout.contains(expected), "missing {expected}: {out:?}");
    }
    assert_eq!(
        fs::read_to_string(fixture.workspace.join(".agent-sandbox/mcp.json")).unwrap(),
        "{}\n"
    );
    assert!(!fixture.workspace.join(".agent-sandbox/lsp.json").exists());
    assert_eq!(fs::read(object).unwrap(), b"original");
    assert_eq!(
        fs::read_to_string(fixture.workspace.join("sub/.git")).unwrap(),
        "gitdir: ../.git/modules/sub\n"
    );
    engine.release_session(session).unwrap();
}

fn git(folder: &Path, arguments: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(folder)
        .args(arguments)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {arguments:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

// `git status` at the root runs Git in the folder of a submodule, with the
// configuration of the repository there. A repository that the user works in
// must not be exchanged for another one either.
#[test]
fn a_command_cannot_put_a_repository_where_git_on_the_host_expects_one() {
    let fixture = Fixture::new();
    git(&fixture.workspace, &["init", "-q"]);
    for path in ["deps/engine", "gone/lib"] {
        let entry = format!("160000,{},{path}", "1".repeat(40));
        git(
            &fixture.workspace,
            &["update-index", "--add", "--cacheinfo", &entry],
        );
    }
    for folder in ["deps/engine", "packages/lib/.git", "src"] {
        fs::create_dir_all(fixture.workspace.join(folder)).unwrap();
    }
    let status = || git(&fixture.workspace, &["status", "--porcelain"]);
    let before = status();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        r#"
        try() { if eval "$2" 2>/dev/null; then echo "$1 allowed"; else echo "$1 refused"; fi; }
        try submodule 'mkdir deps/engine/.git'
        try submodule-parent 'mv deps old-deps'
        try missing-submodule 'mkdir -p gone/lib/.git'
        try nested 'mv packages/lib packages/old'
        try nested-parent 'mv packages old-packages'
        try ordinary 'mv src src2 && mv src2 src && mkdir packages/other'
        try new-repository 'git init -q src/new'
        "#,
        &fixture.workspace,
        None,
    );
    assert_eq!(
        out.stdout.lines().collect::<Vec<_>>(),
        [
            "submodule refused",
            "submodule-parent refused",
            "missing-submodule refused",
            "nested refused",
            "nested-parent refused",
            "ordinary allowed",
            "new-repository allowed",
        ],
        "{out:?}"
    );
    engine.release_session(session).unwrap();
    assert!(!fixture.workspace.join("gone").exists());
    fs::remove_dir_all(fixture.workspace.join("src/new")).unwrap();
    assert_eq!(status(), before);
}

#[test]
fn the_user_can_create_a_repository_while_a_command_runs() {
    let fixture = Fixture::new();
    fs::remove_dir_all(fixture.workspace.join(".git")).unwrap();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let script = "echo ready; read -r _; echo x > .git/config 2>/dev/null || echo refused";
    engine
        .spawn(
            session,
            Path::new("/bin/bash"),
            &["bash".into(), "-c".into(), script.into()],
            &fixture.workspace,
            &BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]),
            false,
            None,
        )
        .unwrap();
    let mut ready = false;
    let out = collect(|| {
        let event = engine.poll_event(session).unwrap();
        if !ready && matches!(event, SandboxEvent::Stdout { .. }) {
            ready = true;
            git(&fixture.workspace, &["init", "-q"]);
            git(&fixture.workspace, &["add", "readme.txt"]);
            engine.write_stdin(session, b"\n").unwrap();
        }
        event
    });
    assert_eq!(out.stdout, "ready\nrefused\n", "{out:?}");
    engine.release_session(session).unwrap();
    assert_eq!(git(&fixture.workspace, &["ls-files"]), "readme.txt\n");
}

#[test]
fn a_read_only_session_reads_the_workspace_and_writes_only_its_tmp() {
    let fixture = Fixture::new();
    let cache = fixture.root.join("cache");
    fs::create_dir(&cache).unwrap();
    fixture.policy(&format!(r#"{{"writeRoots":["{}"]}}"#, cache.display()));
    let mut engine = fixture.engine();
    let (policy, _) = fixture
        .config
        .policy_and_roots(&fixture.workspace, true, &ResourcePolicy::default())
        .unwrap();
    let session = engine.create_session(policy, NetworkMode::Offline).unwrap();
    let script = format!(
        r#"
        cat readme.txt
        echo made > made.txt 2>/dev/null || echo workspace-refused
        echo x >> readme.txt 2>/dev/null || echo edit-refused
        rm readme.txt 2>/dev/null || echo delete-refused
        mkdir sub 2>/dev/null || echo mkdir-refused
        echo x > .git/HEAD 2>/dev/null || echo git-refused
        echo SECRET=1 > .env 2>/dev/null || echo env-refused
        test -e .env || echo no-env-file
        touch "{cache}/x" 2>/dev/null || echo write-root-refused
        for target in /etc/x /usr/x; do touch "$target" 2>/dev/null && echo "wrote $target"; done
        echo scratch > /tmp/scratch && cat /tmp/scratch
        echo done
        "#,
        cache = cache.display()
    );
    let out = run(&mut engine, session, &script, &fixture.workspace, None);
    assert_eq!(out.code, Some(0), "{out:?}");
    for expected in [
        "hello",
        "workspace-refused",
        "edit-refused",
        "delete-refused",
        "mkdir-refused",
        "git-refused",
        "env-refused",
        "no-env-file",
        "write-root-refused",
        "scratch",
        "done",
    ] {
        assert!(out.stdout.contains(expected), "missing {expected}: {out:?}");
    }
    assert!(!out.stdout.contains("wrote"), "{out:?}");
    assert_eq!(
        fs::read_to_string(fixture.workspace.join("readme.txt")).unwrap(),
        "hello\n"
    );
    let mut left: Vec<_> = fs::read_dir(&fixture.workspace)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    left.sort();
    assert_eq!(left, [".git", "readme.txt"]);
    assert_eq!(fs::read_dir(&cache).unwrap().count(), 0);
    engine.release_session(session).unwrap();

    // The same workspace is writable again in an ordinary session.
    let session = self::session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        "echo made > made.txt && echo workspace-ok",
        &fixture.workspace,
        None,
    );
    assert!(out.stdout.contains("workspace-ok"), "{out:?}");
    engine.release_session(session).unwrap();
}

#[test]
fn home_is_hidden_and_the_session_keeps_its_own_tmp_and_home() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let real_home = engine.host().home.clone();
    let out = run(
        &mut engine,
        session,
        &format!(
            "ls -A '{}' | wc -l; echo $HOME; echo kept > /tmp/state; echo cfg > ~/.config-test",
            real_home.display()
        ),
        &fixture.workspace,
        None,
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    assert_eq!(
        out.stdout.lines().next(),
        Some("0"),
        "home must look empty: {out:?}"
    );
    assert!(out.stdout.contains("/tmp/home"), "{out:?}");
    let out = run(
        &mut engine,
        session,
        "cat /tmp/state ~/.config-test",
        &fixture.workspace,
        None,
    );
    assert_eq!(out.stdout, "kept\ncfg\n", "{out:?}");
    // Another session sees none of it.
    let other = self::session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        other,
        "cat /tmp/state 2>&1 || echo absent",
        &fixture.workspace,
        None,
    );
    assert!(out.stdout.contains("absent"), "{out:?}");
    engine.release_all().unwrap();
    assert_eq!(
        fs::read_dir(fixture.config.state_dir.join("sessions"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn nothing_outlives_the_command_and_processes_are_private() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let marker = format!("host-it-{}", SessionId::new_v4().simple());
    let host_pid = std::process::id();
    let out = run(
        &mut engine,
        session,
        &format!(
            "(exec -a {marker} sleep 300) & nohup bash -c 'exec -a {marker} sleep 300' >/dev/null 2>&1 & \
             setsid bash -c 'exec -a {marker} sleep 300' & test ! -e /proc/{host_pid} && echo private"
        ),
        &fixture.workspace,
        None,
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    assert_eq!(
        out.stdout.trim(),
        "private",
        "the sandbox must not see host processes: {out:?}"
    );
    let leftover = Command::new("pgrep")
        .args(["-f", &marker])
        .output()
        .unwrap();
    assert!(
        leftover.stdout.is_empty(),
        "background processes survived: {:?}",
        String::from_utf8_lossy(&leftover.stdout)
    );
}

// Killing the embedding process bypasses all ordinary cleanup callbacks.
// A direct TCP channel lets the host witness the detached child's death.
#[test]
fn a_crashed_host_ends_detached_children_and_recovers_its_session() {
    // Run this test in a second process so SIGKILL bypasses the owner's Drop.
    // Only the parent owns the fixture and removes the temporary workspace.
    const ENDPOINT: &str = "SANDBOX_TEST_CRASH_ENDPOINT";
    if let Ok(endpoint) = std::env::var(ENDPOINT) {
        let addr: std::net::SocketAddr = endpoint.parse().unwrap();
        let root = std::env::current_dir().unwrap();
        let workspace = root.join("workspace");
        let config = Fixture::config(&root);
        let (policy, _) = config
            .policy_and_roots(&workspace, false, &ResourcePolicy::default())
            .unwrap();
        let mut engine = LinuxSandbox::open(config).unwrap();
        let session = engine
            .create_session(policy, NetworkMode::Unrestricted)
            .unwrap();
        let script = format!(
            "setsid bash -c 'exec 8<>/dev/tcp/{}/{}; echo ready >&8; read -r line <&8' & wait",
            addr.ip(),
            addr.port()
        );
        let out = run(&mut engine, session, &script, &workspace, None);
        panic!("detached child exited before the host was killed: {out:?}");
    }

    let fixture = Fixture::new();
    fixture.policy(r#"{"network":"unrestricted"}"#);
    let listener = proxy_upstream();
    let mut host = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg(std::thread::current().name().expect("test name"))
        .current_dir(&fixture.root)
        .env(ENDPOINT, listener.local_addr().unwrap().to_string())
        .spawn()
        .unwrap();
    let mut child = accept_upstream(&listener);
    let mut ready = [0; 6];
    child.read_exact(&mut ready).unwrap();
    assert_eq!(&ready, b"ready\n");
    host.kill().unwrap();
    host.wait().unwrap();
    assert_eq!(child.read(&mut [0]).unwrap(), 0);

    let placeholder = fixture.workspace.join(".agent-sandbox");
    let sessions = fixture.config.state_dir.join("sessions");
    assert!(placeholder.exists());
    assert_eq!(fs::read_dir(&sessions).unwrap().count(), 1);
    let mut engine = fixture.engine();
    assert!(!placeholder.exists());
    assert_eq!(fs::read_dir(&sessions).unwrap().count(), 0);
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        "echo recovered",
        &fixture.workspace,
        None,
    );
    assert_eq!(out.stdout, "recovered\n", "{out:?}");
    engine.release_session(session).unwrap();
}

/// Python's event loop wakes itself with `send` on a socketpair, and threads
/// and children start with the `clone` that the syscall filter inspects.
#[test]
fn event_loops_threads_and_children_work_offline() {
    if !Path::new("/usr/bin/python3").exists() {
        eprintln!("skipping: there is no /usr/bin/python3");
        return;
    }
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        r#"exec /usr/bin/python3 - <<'PY'
import asyncio

async def main():
    print(await asyncio.to_thread(lambda: "thread"))
    child = await asyncio.create_subprocess_exec("echo", "child")
    assert await child.wait() == 0

asyncio.run(main())
PY"#,
        &fixture.workspace,
        Some(Duration::from_secs(30)),
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    assert!(
        out.stdout.contains("thread") && out.stdout.contains("child"),
        "{out:?}"
    );
    engine.release_session(session).unwrap();
}

#[test]
fn offline_sessions_have_only_loopback() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '; (exec 3<>/dev/tcp/1.1.1.1/53) 2>/dev/null && echo connected",
        &fixture.workspace,
        None,
    );
    assert_eq!(out.stdout.trim(), "lo", "{out:?}");
    // The policy caps the request: offline by default even if asked.
    let policy = fixture
        .config
        .policy_and_roots(&fixture.workspace, false, &ResourcePolicy::default())
        .unwrap()
        .0;
    assert_eq!(
        policy.effective_network(Some(NetworkMode::Unrestricted)),
        NetworkMode::Offline
    );
}

fn proxy_upstream() -> TcpListener {
    // Use a different loopback address than the runner listener so the two
    // endpoints cannot accidentally share an address even if their ports match.
    let listener = TcpListener::bind(("127.0.0.2", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

fn accept_upstream(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                return stream;
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("upstream was not reached: {error}"),
        }
    }
}

#[test]
fn proxy_only_uses_private_loopback_and_managed_egress() {
    let fixture = Fixture::new();
    fixture.policy(
        r#"{"network":"proxy-only","proxyDomains":{"127.0.0.2":"allow"},"allowLocalBinding":true}"#,
    );
    let listener = proxy_upstream();
    let upstream = listener.local_addr().unwrap();
    let resources = ResourcePolicy {
        domains: vec![NetworkTarget {
            host: upstream.ip().to_string(),
            port: upstream.port(),
        }],
        ..Default::default()
    };
    let mut host = LinuxHostTransport::open_with(fixture.config.clone(), &fixture.workspace)
        .unwrap()
        .with_resources(&resources)
        .unwrap();
    let profile = host.resolve_profile("workspace").unwrap();
    let mut options = RunOptions::new(&fixture.workspace);
    options.network = Some(NetworkMode::ProxyOnly);
    let session = host.create_session(&profile, &options).unwrap();
    let server = std::thread::spawn(move || {
        let mut stream = accept_upstream(&listener);
        let mut request = String::new();
        BufReader::new(&mut stream).read_line(&mut request).unwrap();
        assert_eq!(request, "GET /approved HTTP/1.1\r\n");
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nvia-proxy\n",
            )
            .unwrap();
    });
    let bash = host.resolve_tool("workspace", "bash").unwrap();
    let script = format!(
        r#"
        set -eu
        test "$HTTP_PROXY" = "$http_proxy"
        test "$HTTPS_PROXY" = "$HTTP_PROXY"
        test "$https_proxy" = "$HTTP_PROXY"
        test -z "${{NO_PROXY+x}}${{no_proxy+x}}${{ALL_PROXY+x}}${{HtTp_PrOxY+x}}${{npm_config_proxy+x}}"
        test ! -e /proc/self/fd/3
        endpoint=${{http_proxy#http://}}
        test "${{endpoint%:*}}" = 127.0.0.1
        port=${{endpoint##*:}}
        # Host loopback is not the sandbox loopback.
        if (exec 8<>/dev/tcp/127.0.0.2/{upstream_port}) 2>/dev/null; then exit 10; fi
        exec 8<>/dev/tcp/127.0.0.1/$port
        printf 'GET http://denied.invalid/ HTTP/1.1\r\nHost: denied.invalid\r\n\r\n' >&8
        IFS= read -r -t 5 status <&8
        [[ "$status" = 'HTTP/1.1 403 '* ]]
        exec 8>&-
        exec 8<>/dev/tcp/127.0.0.1/$port
        printf 'CONNECT 127.0.0.2:1 HTTP/1.1\r\nHost: 127.0.0.2:1\r\n\r\n' >&8
        IFS= read -r -t 5 status <&8
        [[ "$status" = 'HTTP/1.1 403 '* ]]
        exec 8>&-
        exec 8<>/dev/tcp/127.0.0.1/$port
        printf 'GET http://{upstream}/approved HTTP/1.1\r\nHost: {upstream}\r\n\r\n' >&8
        cat <&8
    "#,
        upstream_port = upstream.port()
    );
    let environment = [
        ("HTTP_PROXY", "http://127.0.0.2:1"),
        ("HtTp_PrOxY", "http://127.0.0.2:2"),
        ("NO_PROXY", "*"),
        ("no_proxy", "*"),
        ("ALL_PROXY", "http://127.0.0.2:3"),
        ("npm_config_proxy", "http://127.0.0.2:4"),
    ]
    .into_iter()
    .map(|(name, value)| (name.into(), value.into()))
    .collect();
    host.spawn(
        session,
        &bash,
        &["bash".into(), "-c".into(), script],
        &fixture.workspace,
        &environment,
        false,
        Some(Duration::from_secs(10)),
    )
    .unwrap();
    let out = collect(|| host.read_event(session).unwrap());
    assert_eq!(out.code, Some(0), "{out:?}");
    assert!(out.stdout.starts_with("HTTP/1.1 200 OK\r\n"), "{out:?}");
    assert!(out.stdout.ends_with("via-proxy\n"), "{out:?}");
    server.join().unwrap();
    host.release_session(session).unwrap();
}

#[test]
fn ending_a_proxy_workload_closes_its_upstream_tunnel() {
    for action in ["exit", "cancel", "release", "timeout"] {
        let fixture = Fixture::new();
        let mut policy = serde_json::json!({
            "network":"proxy-only",
            "proxyDomains":{"127.0.0.2":"allow"},
            "allowLocalBinding":true,
        });
        if action == "timeout" {
            policy["timeoutMs"] = 1000.into();
        }
        fixture.policy(&policy.to_string());
        let mut engine = fixture.engine();
        let session = session(&mut engine, &fixture, NetworkMode::ProxyOnly);
        let bash = PathBuf::from("/bin/bash");
        let listener = proxy_upstream();
        let upstream = listener.local_addr().unwrap();
        let script = format!(
            r#"
        set -eu
        exec 8<>/dev/tcp/127.0.0.1/${{http_proxy##*:}}
        printf 'CONNECT {upstream} HTTP/1.1\r\nHost: {upstream}\r\n\r\n' >&8
        IFS= read -r status <&8
        [[ "$status" = 'HTTP/1.1 200 '* ]]
        printf R >&8
        read -r done
    "#
        );
        engine
            .spawn(
                session,
                &bash,
                &["bash".into(), "-c".into(), script],
                &fixture.workspace,
                &BTreeMap::new(),
                false,
                Some(Duration::from_secs(20)),
            )
            .unwrap();
        let mut tunnel = accept_upstream(&listener);

        let mut ready = [0; 1];
        tunnel.read_exact(&mut ready).unwrap();
        assert_eq!(ready, *b"R");
        match action {
            "exit" => engine.write_stdin(session, b"done\n").unwrap(),
            "cancel" => engine.terminate(session, "test").unwrap(),
            "release" => engine.release_session(session).unwrap(),
            "timeout" => {}
            _ => unreachable!(),
        }
        // Keep the event stream idle until the upstream observes revocation.
        assert_eq!(
            tunnel.read(&mut ready).unwrap(),
            0,
            "{action} left the tunnel open"
        );
        if action != "release" {
            let out = collect(|| engine.poll_event(session).unwrap());
            match action {
                "timeout" => assert_eq!(
                    out.failure.as_deref(),
                    Some("workload timed out"),
                    "{out:?}"
                ),
                "cancel" => assert_eq!(out.code, Some(1), "{out:?}"),
                _ => assert_eq!(out.code, Some(0), "{out:?}"),
            }
            engine.release_session(session).unwrap();
        }
    }
}

// Unlike the ordinary workspace fixtures, this exercises a grant across
// two independent transports and verifies its effects from a real shell.
#[test]
fn scoped_roots_expose_only_the_approved_data_for_one_instance() {
    let fixture = Fixture::new();
    let sdk = fixture.root.join("sdk");
    let build = fixture.root.join("build");
    fs::create_dir(&sdk).unwrap();
    fs::create_dir(&build).unwrap();
    fs::write(sdk.join("input"), "hello").unwrap();
    fs::write(sdk.join("secret"), "hidden").unwrap();
    fs::write(build.join("locked"), "protected").unwrap();
    let resources = ResourcePolicy {
        read_roots: vec![sdk.clone()],
        write_roots: vec![build.clone()],
        deny_read: vec![sdk.join("secret")],
        deny_write: vec![build.join("locked")],
        ..Default::default()
    };
    let open =
        || LinuxHostTransport::open_with(fixture.config.clone(), &fixture.workspace).unwrap();
    let run = |mut host: LinuxHostTransport, script: &str| {
        let profile = host.resolve_profile("workspace").unwrap();
        let options = RunOptions::new(&fixture.workspace);
        let session = host.create_session(&profile, &options).unwrap();
        let bash = host.resolve_tool("workspace", "bash").unwrap();
        host.spawn(
            session,
            &bash,
            &["bash".into(), "-c".into(), script.into()],
            &fixture.workspace,
            &BTreeMap::from([
                ("SDK".into(), sdk.to_string_lossy().into_owned()),
                ("BUILD".into(), build.to_string_lossy().into_owned()),
            ]),
            false,
            None,
        )
        .unwrap();
        let out = collect(|| host.read_event(session).unwrap());
        assert_eq!(out.code, Some(0), "{out:?}");
        host.release_session(session).unwrap();
    };
    run(
        open().with_resources(&resources).unwrap(),
        r#"
        set -eu
        cat "$SDK/input" > "$BUILD/output"
        if touch "$SDK/bad" || cat "$SDK/secret" || echo changed > "$BUILD/locked" ||
            mkdir "$BUILD/.git"; then exit 1; fi
        test -f "$BUILD/output"
    "#,
    );
    assert_eq!(fs::read_to_string(build.join("output")).unwrap(), "hello");
    assert_eq!(
        fs::read_to_string(build.join("locked")).unwrap(),
        "protected"
    );
    assert!(!build.join(".git").exists());
    run(
        open(),
        r#"test ! -e "$SDK/input" && test ! -e "$BUILD/output""#,
    );
    let validate = |resources: &ResourcePolicy, read_only| {
        fixture
            .config
            .policy_and_roots(&fixture.workspace, read_only, resources)
            .unwrap_err()
            .stage
    };
    assert_eq!(validate(&resources, true), HostErrorStage::PolicyDenied);
    let mut overlap = resources.clone();
    overlap.tool_roots.push(build.clone());
    assert_eq!(validate(&overlap, false), HostErrorStage::PolicyDenied);
    // An explicit Linux read root still limits a dynamic write, even when
    // its configured name is an alias or the same as the workspace.
    let alias = fixture.root.join("host-sdk");
    std::os::unix::fs::symlink(&build, &alias).unwrap();
    for (read, write) in [(&alias, &build), (&fixture.workspace, &fixture.workspace)] {
        fixture.policy(&serde_json::json!({ "readRoots": [read] }).to_string());
        let requested = ResourcePolicy {
            write_roots: vec![write.clone()],
            ..Default::default()
        };
        assert_eq!(validate(&requested, false), HostErrorStage::PolicyDenied);
    }
    fixture.policy("{}");
    let mut denied = resources;
    denied.domains.push(NetworkTarget {
        host: "denied.invalid".into(),
        port: 443,
    });
    assert_eq!(validate(&denied, false), HostErrorStage::PolicyDenied);
    fixture
        .policy(r#"{"network":"proxy-only","proxyDomains":{"*":"allow","denied.invalid":"deny"}}"#);
    assert_eq!(validate(&denied, false), HostErrorStage::PolicyDenied);
}

// Proxy mode uses a private network namespace. Only a direct-network
// policy can connect to a host listener without the proxy handshake.
#[test]
fn explicit_host_network_keeps_filesystem_isolation() {
    let fixture = Fixture::new();
    fixture.policy(r#"{"network":"unrestricted"}"#);
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Unrestricted);
    let listener = proxy_upstream();
    let upstream = listener.local_addr().unwrap();
    let out = run(
        &mut engine,
        session,
        &format!(
            "echo direct >/dev/tcp/{}/{} && ! touch .git/rejected",
            upstream.ip(),
            upstream.port()
        ),
        &fixture.workspace,
        None,
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    let mut message = String::new();
    accept_upstream(&listener)
        .read_to_string(&mut message)
        .unwrap();
    assert_eq!(message, "direct\n");
    assert!(!fixture.workspace.join(".git/rejected").exists());
}

#[test]
fn sdk_reports_policy_denied_instead_of_silently_running_an_offline_session() {
    let fixture = Fixture::new();
    let mut host =
        LinuxHostTransport::open_with(fixture.config.clone(), &fixture.workspace).unwrap();
    let profile = host.resolve_profile("workspace").unwrap();
    let mut options = RunOptions::new(&fixture.workspace);
    options.network = Some(NetworkMode::ProxyOnly);
    let error = host.create_session(&profile, &options).unwrap_err();
    assert_eq!(error.stage, HostErrorStage::PolicyDenied);

    options.network = Some(NetworkMode::Unrestricted);
    assert_eq!(
        host.create_session(&profile, &options).unwrap_err().stage,
        HostErrorStage::PolicyDenied
    );

    fixture.policy(r#"{"network":"proxy-only"}"#);
    let profile = host.resolve_profile("workspace").unwrap();
    options.network = Some(NetworkMode::ProxyOnly);
    let proxy = host.create_session(&profile, &options).unwrap();
    host.release_session(proxy).unwrap();

    // Direct networking must expose the resolver files. Give the read-only
    // preflight a protected alias of one of them so only that mode fails.
    fixture.policy(r#"{"network":"unrestricted"}"#);
    let mut preflight = fixture.config.clone();
    preflight.state_dir = fixture.root.join("protected");
    std::os::unix::fs::symlink("/etc/hosts", &preflight.state_dir).unwrap();
    let limits = |requested| {
        preflight.network_limits(
            &fixture.workspace,
            false,
            &ResourcePolicy::default(),
            None,
            requested,
        )
    };
    let offline = limits(NetworkMode::Offline).unwrap();
    assert_eq!(offline.ceiling, NetworkMode::Offline);
    assert!(!offline.has_proxy_destinations);
    assert_eq!(
        limits(NetworkMode::Unrestricted).unwrap_err().stage,
        HostErrorStage::PolicyDenied
    );
}

#[test]
fn proxy_startup_errors_are_reported_by_the_confined_launcher() {
    use crate::backend::linux::spec::{MAX_SPEC_BYTES, RUNNER_PROTOCOL_VERSION};

    let mut fixture = Fixture::new();
    fixture.config.runner = fixture.root.join("pretend-runner");
    let prologue = format!(
        "#!/bin/sh\nset -e\nPATH=/usr/bin:/bin dd bs={MAX_SPEC_BYTES} count=1 of=/dev/null <&3 2>/dev/null\n"
    );
    fs::write(&fixture.config.runner, &prologue).unwrap();
    fs::set_permissions(&fixture.config.runner, fs::Permissions::from_mode(0o700)).unwrap();
    fixture.policy(r#"{"network":"proxy-only"}"#);
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::ProxyOnly);
    let offer = format!(r#"{{"type":"proxy_listener","version":{RUNNER_PROTOCOL_VERSION}}}"#);
    let cases = [
        (
            Some(r#"{"type":"started","pid":1}"#),
            "invalid runner startup message or proxy handoff",
        ),
        (
            Some(offer.as_str()),
            "invalid runner startup message or proxy handoff",
        ),
        (Some("{"), "the runner sent an invalid message:"),
        (
            Some(
                r#"{"type":"error","stage":"seccomp","message":"cannot install the syscall filter: Invalid argument (os error 22)"}"#,
            ),
            "sandbox seccomp failed: cannot install the syscall filter: Invalid argument (os error 22)",
        ),
        (None, "the sandbox runner ended before starting the command"),
    ];
    for (packet, expected) in cases {
        // Read the spec first so an early fake-runner exit cannot race the host's send.
        let script = match packet {
            Some(packet) => format!("{prologue}printf '%s' '{packet}' >&3\n"),
            None => prologue.clone(),
        };
        fs::write(&fixture.config.runner, script).unwrap();
        let error = engine
            .spawn(
                session,
                Path::new("/bin/sh"),
                &["sh".into()],
                &fixture.workspace,
                &BTreeMap::new(),
                false,
                None,
            )
            .unwrap_err();
        assert_eq!(error.stage, crate::contract::ErrorStage::Workload);
        assert!(error.message.starts_with(expected), "{packet:?}: {error:?}");
        assert!(matches!(
            engine.poll_event(session).unwrap(),
            SandboxEvent::NoEvent
        ));
    }
    engine.release_session(session).unwrap();
}

#[test]
fn a_proxy_session_can_restart_after_a_command_fails_to_exec() {
    let fixture = Fixture::new();
    fixture.policy(r#"{"network":"proxy-only"}"#);
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::ProxyOnly);
    let missing = fixture.workspace.join("missing-command");
    let error = engine
        .spawn(
            session,
            &missing,
            &["missing-command".into()],
            &fixture.workspace,
            &BTreeMap::new(),
            false,
            None,
        )
        .unwrap_err();
    assert!(
        error
            .message
            .starts_with("sandbox exec failed: cannot start "),
        "{error:?}"
    );
    let enoent = io::Error::from_raw_os_error(libc::ENOENT).to_string();
    assert!(error.message.ends_with(enoent.as_str()), "{error:?}");
    assert!(matches!(
        engine.poll_event(session).unwrap(),
        SandboxEvent::NoEvent
    ));

    let out = run(
        &mut engine,
        session,
        r#"test -n "$http_proxy""#,
        &fixture.workspace,
        None,
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    engine.release_session(session).unwrap();
}

/// Without a limit in the policy file, a command may write more than the host
/// keeps in memory at a time, and none of it is lost.
#[test]
fn output_is_not_limited_by_default() {
    const BYTES: usize = 80 * 1024 * 1024;
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    engine
        .spawn(
            session,
            Path::new("/bin/sh"),
            &[
                "sh".into(),
                "-c".into(),
                format!("head -c {BYTES} /dev/zero"),
            ],
            &fixture.workspace,
            &BTreeMap::new(),
            false,
            None,
        )
        .unwrap();
    let mut read = 0;
    let code = loop {
        match engine.poll_event(session).unwrap() {
            SandboxEvent::Stdout { bytes, .. } => read += bytes.len(),
            SandboxEvent::Exited { code, .. } => break code,
            SandboxEvent::Started { .. } | SandboxEvent::NoEvent => {}
            event => panic!("unexpected event: {event:?}"),
        }
    };
    assert_eq!((code, read), (Some(0), BYTES));
    engine.release_session(session).unwrap();
}

#[test]
fn timeouts_termination_and_limits_end_the_workload() {
    let fixture = Fixture::new();
    fixture.policy(r#"{"maxOutputBytes": 4096, "maxProcesses": 16}"#);
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        "sleep 60",
        &fixture.workspace,
        Some(Duration::from_millis(500)),
    );
    assert_eq!(
        out.failure.as_deref(),
        Some("workload timed out"),
        "{out:?}"
    );

    let out = run(
        &mut engine,
        session,
        "yes | head -c 100000",
        &fixture.workspace,
        None,
    );
    assert_eq!(
        out.failure.as_deref(),
        Some("workload exceeded policy maxOutputBytes"),
        "{out:?}"
    );

    let bash = PathBuf::from("/bin/bash");
    engine
        .spawn(
            session,
            &bash,
            &["bash".into(), "-c".into(), "sleep 60".into()],
            &fixture.workspace,
            &BTreeMap::new(),
            false,
            None,
        )
        .unwrap();
    engine.terminate(session, "test").unwrap();
    let out = collect(|| engine.poll_event(session).unwrap());
    // Exit code 1, as the Windows runner reports for a terminated Job.
    assert_eq!(
        (out.code, out.failure.as_deref()),
        (Some(1), None),
        "{out:?}"
    );

    // The session is still usable after all of that.
    let out = run(&mut engine, session, "echo alive", &fixture.workspace, None);
    assert_eq!(out.stdout, "alive\n", "{out:?}");
}

#[test]
fn deny_patterns_protect_existing_files_and_quarantine_new_ones() {
    let fixture = Fixture::new();
    fixture.policy(r#"{"denyWrite": [".env", "*.pem"], "denyRead": ["private", "absent"]}"#);
    fs::write(fixture.workspace.join("old.pem"), b"old").unwrap();
    fs::create_dir(fixture.workspace.join("private")).unwrap();
    fs::write(fixture.workspace.join("private/key"), b"k").unwrap();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        "if touch absent || cat absent; then exit 1; fi
         echo x >> old.pem 2>/dev/null || echo old-refused; echo new > new.pem; ls private | wc -l",
        &fixture.workspace,
        None,
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    assert!(out.stdout.contains("old-refused"), "{out:?}");
    assert!(
        out.stdout.trim_end().ends_with('0'),
        "denyRead folder must look empty: {out:?}"
    );
    assert!(out.stderr.contains("quarantine"), "{out:?}");
    assert_eq!(fs::read(fixture.workspace.join("old.pem")).unwrap(), b"old");
    assert!(!fixture.workspace.join("new.pem").exists());
    assert!(!fixture.workspace.join("absent").exists());
    assert_eq!(
        fs::read(fixture.workspace.join("private/key")).unwrap(),
        b"k"
    );

    // Releasing an active session must enforce the same quarantine even
    // when the host never requests the terminal event.
    engine
        .spawn(
            session,
            Path::new("/bin/sh"),
            &[
                "sh".into(),
                "-c".into(),
                "echo new > released.pem && printf R && read done".into(),
            ],
            &fixture.workspace,
            &BTreeMap::new(),
            false,
            None,
        )
        .unwrap();
    loop {
        match engine.poll_event(session).unwrap() {
            SandboxEvent::Stdout { .. } => break,
            SandboxEvent::Started { .. } | SandboxEvent::NoEvent => {}
            event => panic!("write did not complete: {event:?}"),
        }
    }
    assert!(fixture.workspace.join("released.pem").is_file());
    engine.release_session(session).unwrap();
    assert!(!fixture.workspace.join("released.pem").exists());
}

#[test]
fn a_start_cancelled_once_the_sandbox_is_built_runs_nothing_and_keeps_the_session() {
    let fixture = Fixture::new();
    fixture.policy(r#"{"denyWrite": [".env", "*.pem"]}"#);
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let bash = PathBuf::from("/bin/bash");
    let environment = BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]);
    let env_file = fixture.workspace.join(".env");
    let mut asked = 0;
    let started = engine
        .spawn_unless(
            session,
            &bash,
            &["bash".into(), "-c".into(), "touch ran".into()],
            &fixture.workspace,
            &environment,
            false,
            None,
            &mut || {
                asked += 1;
                true
            },
        )
        .unwrap();
    assert!(started.is_none());
    assert_eq!(asked, 1);
    assert!(!fixture.workspace.join("ran").exists());
    assert!(!env_file.exists(), "the placeholder must be released");
    let out = run(&mut engine, session, "echo again", &fixture.workspace, None);
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (Some(0), "again\n"),
        "{out:?}"
    );
}

#[test]
fn aliases_of_protected_files_refuse_the_command() {
    for alias in ["symlink", "workspace", "write-root", "hidden", "read-root"] {
        let fixture = Fixture::new();
        let mut engine = fixture.engine();
        let output = fixture.root.join("output");
        fs::create_dir(&output).unwrap();
        let sdk = fixture.workspace.join("sdk");
        fs::create_dir(&sdk).unwrap();
        fixture.policy(
            &serde_json::json!({"writeRoots":[output], "readRoots":[sdk], "denyRead":["private"]})
                .to_string(),
        );
        fs::write(fixture.workspace.join("private"), "hidden").unwrap();
        let session = session(&mut engine, &fixture, NetworkMode::Offline);
        // Check the final view on launch, including aliases made after approval.
        let head = fixture.workspace.join(".git/HEAD");
        match alias {
            "symlink" => std::os::unix::fs::symlink(
                "/etc/hostname",
                fixture.workspace.join(".agent-sandbox"),
            ),
            "read-root" => {
                fs::write(sdk.join("input"), "readonly").unwrap();
                fs::hard_link(sdk.join("input"), output.join("alias"))
            }
            "workspace" => fs::hard_link(head, fixture.workspace.join("alias")),
            "write-root" => fs::hard_link(head, output.join("alias")),
            "hidden" => fs::hard_link(
                fixture.workspace.join("private"),
                fixture.workspace.join(".git/alias"),
            ),
            _ => unreachable!(),
        }
        .unwrap();
        let result = engine.spawn(
            session,
            Path::new("/bin/sh"),
            &["sh".into(), "-c".into(), "touch ran".into()],
            &fixture.workspace,
            &BTreeMap::new(),
            false,
            None,
        );
        if result.is_ok() {
            collect(|| engine.poll_event(session).unwrap());
        }
        assert!(
            result.is_err() && !fixture.workspace.join("ran").exists(),
            "{alias}: {result:?}"
        );
        engine.release_session(session).unwrap();
    }
}

// A reused session must not follow a replacement directory, even when
// its absolute name and all of its parents still look valid.
#[test]
fn replacing_a_root_invalidates_an_open_session() {
    let fixture = Fixture::new();
    let root = fixture.root.join("output");
    fs::create_dir(&root).unwrap();
    fixture.policy(&serde_json::json!({"writeRoots": [&root]}).to_string());
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    fs::rename(&root, fixture.root.join("original")).unwrap();
    fs::create_dir(&root).unwrap();
    let write = format!("touch '{}/unexpected'", root.display());
    let result = engine.spawn(
        session,
        Path::new("/bin/sh"),
        &["sh".into(), "-c".into(), write],
        &fixture.workspace,
        &BTreeMap::new(),
        false,
        None,
    );
    if result.is_ok() {
        collect(|| engine.poll_event(session).unwrap());
    }
    assert!(
        result.is_err() && !root.join("unexpected").exists(),
        "{result:?}"
    );
    engine.release_session(session).unwrap();
}

/// A command whose host needs a terminal: input written to the pseudo-terminal
/// reaches the program, which runs with a controlling terminal and the window
/// size the host set, and whose streams arrive merged on stdout.
#[test]
fn a_pseudo_terminal_carries_input_a_controlling_terminal_and_a_window_size() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let sh = PathBuf::from("/bin/sh");
    let environment = BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]);
    // The program waits for its first line, so the resize below lands before
    // `stty size` runs.
    let script = "\
        read line
        test -t 0 && test -t 1 && echo tty
        stty size
        echo ctty > /dev/tty && echo ctty-ok
        echo got:$line
        echo merged >&2";
    engine
        .spawn(
            session,
            &sh,
            &["sh".into(), "-c".into(), script.into()],
            &fixture.workspace,
            &environment,
            true,
            Some(Duration::from_secs(30)),
        )
        .unwrap();
    assert!(
        engine.resize(session, 0, 0).is_err(),
        "a zero-sized terminal must be refused"
    );
    engine.resize(session, 40, 100).unwrap();
    engine.write_stdin(session, b"hello\n").unwrap();
    let out = collect(|| engine.poll_event(session).unwrap());
    for expected in ["tty", "40 100", "ctty-ok", "got:hello"] {
        assert!(out.stdout.contains(expected), "missing {expected}: {out:?}");
    }
    // A terminal merges stderr into stdout and echoes the input.
    assert!(out.stdout.contains("merged"), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    assert_eq!(out.code, Some(0), "{out:?}");
    engine.release_session(session).unwrap();
}

/// A terminal has no end of input: closing the host's writer leaves the
/// command running, so it must be terminated (see the Terminals section of
/// the Linux backend guide).
#[test]
fn a_pseudo_terminal_stays_open_when_the_host_closes_stdin() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let sh = PathBuf::from("/bin/sh");
    let environment = BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]);
    engine
        .spawn(
            session,
            &sh,
            &["sh".into(), "-c".into(), "cat".into()],
            &fixture.workspace,
            &environment,
            true,
            Some(Duration::from_secs(30)),
        )
        .unwrap();
    engine.write_stdin(session, b"first\n").unwrap();
    engine.close_stdin(session).unwrap();
    assert!(
        engine.write_stdin(session, b"second\n").is_err(),
        "writing after close_stdin must fail"
    );
    // `cat` reads until end of file, which a terminal does not give it.
    let mut output = String::new();
    for _ in 0..10 {
        match engine.poll_event(session).unwrap() {
            SandboxEvent::Stdout { bytes, .. } | SandboxEvent::Stderr { bytes, .. } => {
                output.push_str(&String::from_utf8_lossy(&bytes))
            }
            SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. } => {
                panic!("closing stdin must not end a terminal workload: {output}")
            }
            _ => {}
        }
        if output.contains("first") {
            break;
        }
        std::thread::yield_now();
    }
    assert!(
        output.contains("first"),
        "no output before the end: {output}"
    );
    engine.terminate(session, "test").unwrap();
    let out = collect(|| engine.poll_event(session).unwrap());
    assert_eq!(
        (out.code, out.failure.as_deref()),
        (Some(1), None),
        "{out:?}"
    );
    engine.release_session(session).unwrap();
}

/// Pipes keep the two streams apart; only a terminal merges them.
#[test]
fn pipes_keep_stdout_and_stderr_apart() {
    let fixture = Fixture::new();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        "echo out; echo err >&2",
        &fixture.workspace,
        None,
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    assert_eq!(out.stdout, "out\n", "{out:?}");
    assert_eq!(out.stderr, "err\n", "{out:?}");
    engine.release_session(session).unwrap();
}
