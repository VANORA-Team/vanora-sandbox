//! End-to-end tests: real namespaces, real mounts, real processes.
//!
//! Workload tests need both namespace creation and permission to set up the
//! runner's identity mappings. Set `VANORA_SANDBOX_REQUIRE_E2E=1` to require
//! this support from the test host.
#![cfg(target_os = "linux")]

use agent_sandbox_core::{
    CreateSessionRequest, HostError, HostErrorStage, HostTransport, NetworkMode, NetworkPolicy,
    NetworkTarget, Policy, PolicySource, ProcessLimits, ResourcePolicy, RunOptions, SandboxBackend,
    SandboxEvent, SessionConstraints, SpawnRequest,
};
use linux_agent_sandbox::policy::{HostContext, LinuxPolicyConfig, ResolvedPolicy};
use linux_agent_sandbox::{
    LinuxBackend, LinuxHostTransport, LinuxSandbox, LinuxSandboxConfig, namespaces_available,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[test]
fn probing_uses_the_startup_checks_without_opening_state() {
    let root = std::env::temp_dir().join(format!("sandbox-probe-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    let mut config = LinuxSandboxConfig {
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

    config.runner = PathBuf::from(env!("CARGO_BIN_EXE_linux-sandbox-bridge"));
    let expected = namespaces_available()
        .map_err(|message| HostError::new(HostErrorStage::BackendUnavailable, message));
    assert_eq!(LinuxHostTransport::probe(&config), expected);
    assert!(!config.state_dir.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn workspace_probe_checks_runner_placement_without_creating_a_session() {
    let fixture = Fixture::without_namespace_probe();
    let install = fixture.config.runner.parent().unwrap();
    fixture.policy(
        &serde_json::json!({ "readRoots": [&install], "writeRoots": [&install] }).to_string(),
    );

    let rejected = fixture.bridge_probe(Some(&fixture.workspace));
    if rejected["stage"] == "namespaces" {
        report_unavailable(rejected["reason"].as_str().unwrap());
        return;
    }
    assert_eq!(rejected["ok"], false, "{rejected}");
    assert_eq!(rejected["stage"], "policy", "{rejected}");
    assert!(
        fs::read_dir(fixture.config.state_dir.join("sessions"))
            .unwrap()
            .next()
            .is_none(),
        "refusing a writable runner must not allocate a session"
    );

    if !sandbox_workloads_available() {
        return;
    }
    fixture.policy(&serde_json::json!({ "readRoots": [&install] }).to_string());
    let ready = fixture.bridge_probe(Some(&fixture.workspace));
    assert_eq!(ready["ok"], true, "{ready}");
    assert_eq!(ready["workspace"], fixture.workspace.to_str().unwrap());
}

fn report_unavailable(reason: &str) {
    assert!(
        std::env::var("VANORA_SANDBOX_REQUIRE_E2E").as_deref() != Ok("1"),
        "Linux sandbox end-to-end prerequisites: {reason}"
    );
    eprintln!("skipping sandbox workloads: {reason}");
}

fn sandbox_workloads_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        // Check the real launcher once so all fixtures use the same gate.
        let probe = Fixture::without_namespace_probe().bridge_probe(None);
        if probe["ok"] == true {
            return true;
        }
        let reason = probe["reason"].as_str().unwrap();
        assert!(
            probe["stage"] == "namespaces",
            "unexpected sandbox preflight failure: {probe}"
        );
        report_unavailable(reason);
        false
    })
}

struct Fixture {
    root: PathBuf,
    workspace: PathBuf,
    config: LinuxSandboxConfig,
}

impl Fixture {
    /// A workspace with a repository, outside the home folder (which every
    /// session hides), and private state.
    fn new() -> Option<Self> {
        sandbox_workloads_available().then(Self::without_namespace_probe)
    }

    fn without_namespace_probe() -> Self {
        let root = std::env::temp_dir().join(format!("vanora-linux-it-{}", uuid::Uuid::new_v4()));
        let workspace = root.join("workspace");
        fs::create_dir_all(workspace.join(".git")).unwrap();
        fs::write(workspace.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(workspace.join("readme.txt"), b"hello\n").unwrap();
        let root = fs::canonicalize(root).unwrap();
        let workspace = root.join("workspace");
        let config = LinuxSandboxConfig {
            runner: PathBuf::from(env!("CARGO_BIN_EXE_linux-sandbox-bridge")),
            state_dir: root.join("state/vanora/sandbox"),
            policy_file: root.join("config/vanora/sandbox/linux-policy.json"),
        };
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

    fn bridge_probe(&self, workspace: Option<&Path>) -> serde_json::Value {
        let mut command = Command::new(env!("CARGO_BIN_EXE_linux-sandbox-bridge"));
        command
            .arg("--probe")
            .env("HOME", &self.root)
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("PATH", &self.workspace);
        if let Some(workspace) = workspace {
            command.arg("--workspace").arg(workspace);
        }
        let output = command.output().unwrap();
        let result: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("invalid probe output ({error}): {output:?}"));
        let expected_code = if result["ok"].as_bool().unwrap() {
            0
        } else {
            1
        };
        assert_eq!(output.status.code(), Some(expected_code), "{result}");
        result
    }

    fn engine(&self) -> LinuxSandbox {
        LinuxSandbox::open(self.config.clone()).unwrap()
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

fn session(engine: &mut LinuxSandbox, fixture: &Fixture, network: NetworkMode) -> uuid::Uuid {
    let policy = engine.resolve_policy(&fixture.workspace).unwrap();
    engine.create_session(policy, network).unwrap()
}

fn run(
    engine: &mut LinuxSandbox,
    session: uuid::Uuid,
    script: &str,
    cwd: &Path,
    timeout: Option<Duration>,
) -> Output {
    let bash = engine
        .session_policy(session)
        .unwrap()
        .resolve_tool("bash")
        .unwrap();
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
    let Some(fixture) = Fixture::new() else {
        return;
    };
    // Mandatory protections survive a host policy with no user deny rules.
    fixture.policy(r#"{"denyWrite":[]}"#);
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        r#"
        echo made > made.txt && echo workspace-ok
        echo x > .git/HEAD 2>/dev/null || echo git-refused
        echo SECRET=1 > .env 2>/dev/null || echo env-refused
        test -e .env && echo env-placeholder-present
        mkdir .vanora 2>/dev/null || echo vanora-mkdir-refused
        echo '{}' > .vanora 2>/dev/null || echo vanora-write-refused
        test -e .vanora && echo vanora-placeholder-present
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
        "env-refused",
        "env-placeholder-present",
        "vanora-mkdir-refused",
        "vanora-write-refused",
        "vanora-placeholder-present",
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
    assert!(
        !fixture.workspace.join(".env").exists(),
        "placeholder must be released after the command"
    );
    assert!(
        !fixture.workspace.join(".vanora").exists(),
        "vanora placeholder must be released after the command"
    );
    assert!(!fixture.root.join("x").exists());
    engine.release_session(session).unwrap();
}

#[test]
fn existing_vanora_directory_and_submodules_stay_read_only_and_capabilities_are_dropped() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    fs::create_dir_all(fixture.workspace.join(".vanora/plugins")).unwrap();
    fs::write(fixture.workspace.join(".vanora/mcp.json"), b"{}\n").unwrap();
    fs::create_dir_all(fixture.workspace.join(".git/modules/sub")).unwrap();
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
        echo '{}' > .vanora/mcp.json 2>/dev/null || echo vanora-edit-refused
        touch .vanora/lsp.json 2>/dev/null || echo vanora-create-refused
        echo 'gitdir: /tmp' > sub/.git 2>/dev/null || echo subgit-refused
        touch target/nested/a/b/c/d/.git/config 2>/dev/null || echo nested-refused
        grep -E '^(Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):' /proc/self/status
        "#,
        &fixture.workspace,
        None,
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    for expected in [
        "vanora-edit-refused",
        "vanora-create-refused",
        "subgit-refused",
        "nested-refused",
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
        fs::read_to_string(fixture.workspace.join(".vanora/mcp.json")).unwrap(),
        "{}\n"
    );
    assert!(!fixture.workspace.join(".vanora/lsp.json").exists());
    assert_eq!(
        fs::read_to_string(fixture.workspace.join("sub/.git")).unwrap(),
        "gitdir: ../.git/modules/sub\n"
    );
    engine.release_session(session).unwrap();
}

#[test]
fn a_read_only_session_reads_the_workspace_and_writes_only_its_tmp() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let cache = fixture.root.join("cache");
    fs::create_dir(&cache).unwrap();
    fixture.policy(&format!(r#"{{"writeRoots":["{}"]}}"#, cache.display()));
    let mut engine = fixture.engine();
    let policy = engine
        .resolve_policy(&fixture.workspace)
        .unwrap()
        .read_only()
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
        test -e .env || echo no-env-placeholder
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
        "no-env-placeholder",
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
    let Some(fixture) = Fixture::new() else {
        return;
    };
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
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let marker = format!("vanora-it-{}", uuid::Uuid::new_v4().simple());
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
    let leftover = std::process::Command::new("pgrep")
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
fn a_crashed_bridge_ends_detached_children() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    fixture.policy(r#"{"network":"unrestricted"}"#);
    let listener = proxy_upstream();
    let addr = listener.local_addr().unwrap();
    let mut bridge = Command::new(env!("CARGO_BIN_EXE_linux-sandbox-bridge"))
        .env("XDG_STATE_HOME", fixture.root.join("state"))
        .env("XDG_CONFIG_HOME", fixture.root.join("config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let script = format!(
        "setsid bash -c 'exec 8<>/dev/tcp/{}/{}; echo ready >&8; exec sleep 30' & wait",
        addr.ip(),
        addr.port()
    );
    let request = serde_json::json!({
        "command": script, "cwd": fixture.workspace, "network_access": true
    });
    writeln!(bridge.stdin.as_mut().unwrap(), "{request}").unwrap();
    let mut child = accept_upstream(&listener);
    let mut ready = [0; 6];
    child.read_exact(&mut ready).unwrap();
    assert_eq!(&ready, b"ready\n");
    bridge.kill().unwrap();
    bridge.wait().unwrap();
    assert_eq!(child.read(&mut [0]).unwrap(), 0);
}

#[test]
fn offline_sessions_have_only_loopback() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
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
    let policy = engine.resolve_policy(&fixture.workspace).unwrap();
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
    let Some(fixture) = Fixture::new() else {
        return;
    };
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
fn releasing_a_proxy_session_closes_its_upstream_tunnel() {
    proxy_tunnel_is_closed(true);
}

fn proxy_tunnel_is_closed(release: bool) {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    fixture.policy(
        r#"{"network":"proxy-only","proxyDomains":{"127.0.0.2":"allow"},"allowLocalBinding":true}"#,
    );
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::ProxyOnly);
    let bash = engine
        .session_policy(session)
        .unwrap()
        .resolve_tool("bash")
        .unwrap();
    let listener = proxy_upstream();
    let upstream = listener.local_addr().unwrap();
    let script = format!(
        r#"
        set -eu
        exec 8<>/dev/tcp/127.0.0.1/${{http_proxy##*:}}
        printf 'CONNECT {upstream} HTTP/1.1\r\nHost: {upstream}\r\n\r\n' >&8
        IFS= read -r -t 5 status <&8
        [[ "$status" = 'HTTP/1.1 200 '* ]]
        echo ready
        sleep 60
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
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut output = Vec::new();
    while !output.ends_with(b"ready\n") {
        assert!(Instant::now() < deadline, "CONNECT did not become ready");
        match engine.poll_event(session).unwrap() {
            SandboxEvent::Stdout { bytes, .. } => output.extend(bytes),
            event @ (SandboxEvent::Exited { .. } | SandboxEvent::Failed { .. }) => {
                panic!("workload ended before CONNECT was ready: {event:?}");
            }
            _ => {}
        }
    }
    if release {
        engine.release_session(session).unwrap();
    } else {
        engine.terminate(session, "test").unwrap();
        let out = collect(|| engine.poll_event(session).unwrap());
        assert_eq!(out.code, Some(1), "{out:?}");
    }
    assert_eq!(
        tunnel.read(&mut [0]).unwrap(),
        0,
        "the upstream should see EOF"
    );
    if !release {
        engine.release_session(session).unwrap();
    }
}

// Unlike the ordinary workspace fixtures, this exercises a grant across
// two independent transports and verifies its effects from a real shell.
#[test]
fn scoped_roots_expose_only_the_approved_data_for_one_instance() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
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
            mkdir "$BUILD/.git" || rm -f "$BUILD/.env"; then exit 1; fi
        test -f "$BUILD/output"
    "#,
    );
    assert_eq!(fs::read_to_string(build.join("output")).unwrap(), "hello");
    assert_eq!(
        fs::read_to_string(build.join("locked")).unwrap(),
        "protected"
    );
    assert!(!build.join(".git").exists() && !build.join(".env").exists());
    run(
        open(),
        r#"test ! -e "$SDK/input" && test ! -e "$BUILD/output""#,
    );
    let validate = |resources: &ResourcePolicy, read_only| {
        LinuxHostTransport::validate_resources(
            &fixture.config,
            &fixture.workspace,
            read_only,
            resources,
        )
        .unwrap_err()
        .stage
    };
    assert_eq!(validate(&resources, true), HostErrorStage::PolicyDenied);
    let mut overlap = resources.clone();
    overlap.tool_roots.push(build.clone());
    assert_eq!(validate(&overlap, false), HostErrorStage::PolicyDenied);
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
    let Some(fixture) = Fixture::new() else {
        return;
    };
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
    if let Err(reason) = namespaces_available() {
        report_unavailable(&reason);
        return;
    }
    let fixture = Fixture::without_namespace_probe();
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
}

#[test]
fn proxy_startup_errors_are_reported_by_the_confined_launcher() {
    use linux_agent_sandbox::spec::{MAX_SPEC_BYTES, RUNNER_PROTOCOL_VERSION};

    let Some(mut fixture) = Fixture::new() else {
        return;
    };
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
        assert_eq!(error.stage, agent_sandbox_core::ErrorStage::Workload);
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
    let Some(fixture) = Fixture::new() else {
        return;
    };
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

#[test]
fn timeouts_termination_and_limits_end_the_workload() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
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

    let bash = engine
        .session_policy(session)
        .unwrap()
        .resolve_tool("bash")
        .unwrap();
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
    let Some(fixture) = Fixture::new() else {
        return;
    };
    fixture.policy(r#"{"denyWrite": [".env", "*.pem"], "denyRead": ["private"]}"#);
    fs::write(fixture.workspace.join("old.pem"), b"old").unwrap();
    fs::create_dir(fixture.workspace.join("private")).unwrap();
    fs::write(fixture.workspace.join("private/key"), b"k").unwrap();
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let out = run(
        &mut engine,
        session,
        "echo x >> old.pem 2>/dev/null || echo old-refused; echo new > new.pem; ls private | wc -l",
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
    assert_eq!(
        fs::read(fixture.workspace.join("private/key")).unwrap(),
        b"k"
    );
}

#[test]
fn a_start_cancelled_once_the_sandbox_is_built_runs_nothing_and_keeps_the_session() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    fixture.policy(r#"{"denyWrite": [".env", "*.pem"]}"#);
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let bash = engine
        .session_policy(session)
        .unwrap()
        .resolve_tool("bash")
        .unwrap();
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
    for symlink in [true, false] {
        let fixture = Fixture::without_namespace_probe();
        if symlink {
            std::os::unix::fs::symlink("/etc/hostname", fixture.workspace.join(".env")).unwrap();
        } else {
            fs::hard_link(
                fixture.workspace.join(".git/HEAD"),
                fixture.workspace.join("alias"),
            )
            .unwrap();
        }
        let mut engine = fixture.engine();
        let session = session(&mut engine, &fixture, NetworkMode::Offline);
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
            "{result:?}"
        );
        engine.release_session(session).unwrap();
    }
}

// A reused session must not follow a replacement directory, even when
// its absolute name and all of its parents still look valid.
#[test]
fn replacing_a_root_invalidates_an_open_session() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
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

#[test]
fn the_portable_backend_runs_an_inline_policy() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let host = HostContext::from_environment(fixture.config.state_dir.clone(), vec![]).unwrap();
    let workspace = fixture.workspace.to_string_lossy().into_owned();
    // The defaults resolve for this workspace; the backend applies the same rules.
    ResolvedPolicy::resolve(&LinuxPolicyConfig::default(), &fixture.workspace, &host).unwrap();
    let mut backend = LinuxBackend::new(fixture.config.clone());
    let capabilities = backend.capabilities();
    assert_eq!(capabilities.backend, agent_sandbox_core::BackendKind::Linux);
    let session = backend
        .create_session(CreateSessionRequest {
            agent_id: "test".into(),
            policy: PolicySource::Inline(Policy {
                workspace: workspace.clone(),
                read_roots: vec![workspace.clone()],
                write_roots: vec![workspace.clone()],
                deny_read: vec![],
                deny_write: vec![format!("{workspace}/.env")],
                network: NetworkPolicy {
                    mode: NetworkMode::Offline,
                    proxy_ports: vec![],
                    allow_local_binding: true,
                },
                process: ProcessLimits {
                    max_processes: 64,
                    max_output_bytes: 1 << 20,
                    timeout_ms: 60_000,
                    tty: false,
                },
                environment_allow: vec!["PATH".into()],
            }),
            constraints: SessionConstraints {
                timeout_ms: Some(30_000),
                ..Default::default()
            },
        })
        .unwrap();
    assert_eq!(session.backend, agent_sandbox_core::BackendKind::Linux);
    let refused = backend.spawn(SpawnRequest {
        session_id: session.session_id,
        argv: vec!["bash".into(), "-c".into(), "true".into()],
        cwd: workspace.clone(),
        environment: BTreeMap::from([("SECRET_TOKEN".into(), "x".into())]),
        tty: false,
    });
    assert!(refused.is_err(), "unlisted environment must be refused");
    let refused = backend.spawn(SpawnRequest {
        session_id: session.session_id,
        argv: vec!["/usr/bin/bash".into(), "-c".into(), "true".into()],
        cwd: workspace.clone(),
        environment: BTreeMap::new(),
        tty: false,
    });
    assert!(refused.is_err(), "a path is not a registered tool");
    backend
        .spawn(SpawnRequest {
            session_id: session.session_id,
            argv: vec!["bash".into(), "-c".into(), "echo portable; exit 3".into()],
            cwd: workspace,
            environment: BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]),
            tty: false,
        })
        .unwrap();
    let out = collect(|| backend.poll_event(session.session_id).unwrap());
    assert_eq!(out.stdout, "portable\n");
    assert_eq!(out.code, Some(3));
    backend.release_session(session.session_id).unwrap();
}

/// A command whose host needs a terminal: input written to the pseudo-terminal
/// reaches the program, which runs with a controlling terminal and the window
/// size the host set, and whose streams arrive merged on stdout.
#[test]
fn a_pseudo_terminal_carries_input_a_controlling_terminal_and_a_window_size() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let sh = engine
        .session_policy(session)
        .unwrap()
        .resolve_tool("sh")
        .unwrap();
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
/// `backends/linux/README.md`).
#[test]
fn a_pseudo_terminal_stays_open_when_the_host_closes_stdin() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut engine = fixture.engine();
    let session = session(&mut engine, &fixture, NetworkMode::Offline);
    let sh = engine
        .session_policy(session)
        .unwrap()
        .resolve_tool("sh")
        .unwrap();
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
    let Some(fixture) = Fixture::new() else {
        return;
    };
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
