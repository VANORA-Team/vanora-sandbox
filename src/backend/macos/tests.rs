//! These checks require the actual macOS kernel and /usr/bin/sandbox-exec.

use super::MacosHostTransport;
use crate::contract::{
    ErrorStage, HostErrorStage, NetworkMode, NetworkTarget, ResourcePolicy, RunOptions,
    SandboxEvent, SandboxHost, SandboxHostConfig, WorkloadHandle,
};
use std::{
    fs,
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
    workspace: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self> {
        let root = std::env::temp_dir()
            .canonicalize()?
            .join(format!("seatbelt-{}", uuid::Uuid::new_v4()));
        let workspace = root.join("work (a) \"b\"");
        fs::create_dir_all(&workspace)?;
        Ok(Self { root, workspace })
    }

    fn host(&self, read_only: bool, policy: &ResourcePolicy) -> Result<SandboxHost> {
        let backend = MacosHostTransport::open(&self.workspace, read_only, policy)?;
        Ok(SandboxHost::connect_with_transport(
            SandboxHostConfig::in_process("workspace", &self.workspace)?,
            Box::new(backend),
        )?)
    }

    fn run(&self, host: &SandboxHost, script: &str, mode: NetworkMode) -> Result<WorkloadHandle> {
        let mut options = RunOptions::new(&self.workspace);
        options.network = Some(mode);
        Ok(host.run(&["bash".into(), "-c".into(), script.into()], options)?)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn collect(mut child: WorkloadHandle, expected: Option<u32>) -> Result<String> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for event in child.events() {
        match event? {
            SandboxEvent::Stdout { bytes, .. } => stdout.extend(bytes),
            SandboxEvent::Stderr { bytes, .. } => stderr.extend(bytes),
            SandboxEvent::Exited { code, .. } => {
                assert_eq!(code, expected, "{}", String::from_utf8_lossy(&stderr));
                return Ok(String::from_utf8(stdout)?);
            }
            SandboxEvent::Failed { error, .. } => return Err(error.into()),
            _ => {}
        }
    }
    panic!("command produced no terminal event");
}

#[test]
fn macos_seatbelt_resource_scope_is_bound_to_each_command() -> Result<()> {
    let mut f = Fixture::new()?;
    let sdk = f.root.join("SDK");
    let output = f.root.join("output");
    fs::create_dir(&sdk)?;
    fs::create_dir(&output)?;
    fs::create_dir_all(f.workspace.join("nested/.git"))?;
    for directory in ["worktree", "metadata", "common", "copied"] {
        fs::create_dir(f.workspace.join(directory))?;
    }
    fs::write(f.workspace.join("worktree/.git"), "gitdir: ../metadata\n")?;
    fs::write(f.workspace.join("metadata/commondir"), "../common\n")?;
    // A copied submodule names metadata that only its old place had.
    let stale = f.workspace.join("copied/.git");
    fs::write(&stale, "gitdir: ../.git/modules/copied\n")?;
    fs::write(sdk.join("input"), "data")?;
    fs::write(f.workspace.join("hidden"), "private")?;
    fs::write(f.workspace.join("immutable"), "frozen")?;
    symlink(&sdk, f.workspace.join("alias"))?;
    let policy = ResourcePolicy {
        read_roots: vec![sdk.clone()],
        write_roots: vec![output.clone()],
        deny_read: vec![f.workspace.join("hidden")],
        deny_write: vec![f.workspace.join("immutable")],
        ..Default::default()
    };
    assert!(MacosHostTransport::open(&f.workspace, true, &policy).is_err());
    let ordinary = f.host(false, &ResourcePolicy::default())?;
    let granted = f.host(false, &policy)?;
    let mut active = f.run(
        &granted,
        r#"
        set -eu
        cat ../SDK/input > ../output/result
        printf local > local
        if printf changed > alias/input; then exit 11; fi
        if cat hidden; then exit 12; fi
        if printf changed > immutable; then exit 13; fi
        if mkdir .agent-sandbox; then exit 14; fi
        if touch nested/.GiT/new; then exit 15; fi
        printf env > nested/.env
        if mv nested moved; then exit 17; fi
        if touch metadata/new; then exit 21; fi
        if touch common/new; then exit 22; fi
        if ln immutable link && printf changed > link; then exit 23; fi
        if ln hidden another && cat another; then exit 24; fi
        if mkdir -p .git/modules/copied; then exit 25; fi
        test -z "${SSH_AUTH_SOCK-}${GITHUB_TOKEN-}"
        printf ready
        read -r done
        test "$done" = done
        "#,
        NetworkMode::Offline,
    )?;
    let check = r#"
        if cat ../SDK/input; then exit 18; fi
        if printf changed > ../output/result; then exit 19; fi
        if cat alias/input; then exit 20; fi
        "#;
    collect(f.run(&ordinary, check, NetworkMode::Offline)?, Some(0))?;
    active.write_stdin(b"done\n")?;
    assert_eq!(collect(active, Some(0))?, "ready");
    collect(f.run(&ordinary, check, NetworkMode::Offline)?, Some(0))?;
    assert_eq!(fs::read_to_string(output.join("result"))?, "data");
    assert_eq!(fs::read_to_string(f.workspace.join("local"))?, "local");
    assert_eq!(fs::read_to_string(f.workspace.join("immutable"))?, "frozen");
    fs::hard_link(f.workspace.join("hidden"), f.workspace.join("public"))?;
    assert!(f.run(&granted, "cat public", NetworkMode::Offline).is_err());
    fs::remove_file(f.workspace.join("public"))?;
    fs::write(&stale, "gitdir: ../elsewhere\n")?;
    assert!(
        f.run(&granted, "mkdir elsewhere", NetworkMode::Offline)
            .is_err()
    );
    fs::remove_file(&stale)?;
    fs::rename(&output, f.root.join("old-output"))?;
    fs::create_dir(&output)?;
    assert!(
        f.run(&granted, "touch ../output/invalid", NetworkMode::Offline)
            .is_err()
    );
    assert!(!output.join("invalid").exists());

    let checkout = f.root.join(".agent-sandbox/tasks/checkout");
    f.workspace = checkout.join("src");
    fs::create_dir_all(&f.workspace)?;
    fs::write(checkout.join("private"), "hidden")?;
    let managed = ResourcePolicy {
        managed_checkout: Some(checkout.clone()),
        ..Default::default()
    };
    let mut expanded = managed.clone();
    expanded.read_roots.push(f.root.clone());
    let alias = f.root.join("alias");
    symlink(&checkout, &alias)?;
    let mut redirected = managed.clone();
    redirected.managed_checkout = Some(alias);
    for request in [&ResourcePolicy::default(), &expanded, &redirected] {
        let rejected = MacosHostTransport::open(&f.workspace, false, request);
        assert_eq!(rejected.err().unwrap().stage, HostErrorStage::PolicyDenied);
    }
    let host = f.host(false, &managed)?;
    collect(
        f.run(
            &host,
            "if cat ../private || mkdir .agent-sandbox; then exit 1; fi; touch result",
            NetworkMode::Offline,
        )?,
        Some(0),
    )?;
    assert!(f.workspace.join("result").is_file());
    Ok(())
}

#[test]
fn macos_seatbelt_read_only_preserves_private_storage_pipes_and_pty() -> Result<()> {
    let f = Fixture::new()?;
    let host = f.host(true, &ResourcePolicy::default())?;
    let script = r#"
        set -eu
        if touch write-test 2>/dev/null; then exit 10; fi
        touch "$HOME/one" "$TMPDIR/two" "$XDG_CACHE_HOME/three"
        printf message > /dev/stderr
        printf message | tee /dev/stderr > /dev/null
        # sem_open and sem_unlink, as Python's multiprocessing calls them. A
        # Perl that was built without syscall() cannot check this.
        /usr/bin/perl -e '
            my $name = "/seatbelt-$$";
            my $opened = eval { syscall(268, $name, 0x200, 0600, 1) };
            exit 0 unless defined $opened;
            $opened != -1 or die "sem_open: $!";
            syscall(270, $name) != -1 or die "sem_unlink: $!";
        '
        printf '%s' "$HOME"
    "#;
    let private = collect(f.run(&host, script, NetworkMode::Offline)?, Some(0))?;
    assert!(!private.is_empty() && !Path::new(&private).exists());
    assert!(!f.workspace.join("write-test").exists());

    for tty in [false, true] {
        let mut options = RunOptions::new(&f.workspace);
        options.tty = tty;
        let mut child = host.run(&[
            "bash".into(), "-c".into(),
            r#"read -r value || exit 21; if test -t 0; then stty size; else echo pipe; fi; echo "reply-$value"; exit 23"#.into()
        ], options)?;
        if tty {
            child.resize(31, 101)?;
        }
        child.write_stdin(b"hello\n")?;
        let stdout = collect(child, Some(23))?;
        assert!(
            stdout.contains(if tty { "31 101" } else { "pipe" }),
            "{stdout}"
        );
        assert!(stdout.contains("reply-hello"), "{stdout}");
    }
    Ok(())
}

#[test]
fn macos_seatbelt_only_the_authenticated_proxy_port_is_reachable() -> Result<()> {
    let f = Fixture::new()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let host = f.host(true, &ResourcePolicy::default())?;
    let direct = format!("nc -nz -G 1 127.0.0.1 {port}");
    collect(
        f.run(&host, &format!("! {direct}"), NetworkMode::Offline)?,
        Some(0),
    )?;
    collect(f.run(&host, &direct, NetworkMode::Unrestricted)?, Some(0))?;
    assert!(f.run(&host, "true", NetworkMode::ProxyOnly).is_err());

    let policy = ResourcePolicy {
        domains: vec![NetworkTarget {
            host: "example.test".into(),
            port: 443,
        }],
        ..Default::default()
    };
    let restricted = f.host(true, &policy)?;
    // An IP-only check misses broken DNS. Exercise the system resolver
    // socket without sending a query or relying on Internet access.
    let resolver = r#"/usr/bin/perl -MIO::Socket::UNIX -e '
        IO::Socket::UNIX->new(Peer => "/private/var/run/mDNSResponder") or exit 1;
    '"#;
    for (sandbox, mode, status) in [
        (&host, NetworkMode::Unrestricted, 0),
        (&host, NetworkMode::Offline, 1),
        (&restricted, NetworkMode::ProxyOnly, 1),
    ] {
        collect(f.run(sandbox, resolver, mode)?, Some(status))?;
    }
    let body = r#"
        set -eu
        proxy="$HTTPS_PROXY"
        unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
        if nc -nz -G 1 127.0.0.1 PORT; then exit 11; fi
        status=$(/usr/bin/curl -s -o /dev/null -w '%{http_code}' -x "$proxy" http://example.test:80/)
        test "$status" = 403
        printf '%s' "${proxy##*:}"
    "#.replace("PORT", &port.to_string());
    let used = collect(f.run(&restricted, &body, NetworkMode::ProxyOnly)?, Some(0))?;
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, used.parse::<u16>()?)).is_err());
    Ok(())
}

#[test]
fn macos_seatbelt_reaps_detached_descendants_at_exit_cancel_and_timeout() -> Result<()> {
    let f = Fixture::new()?;
    let host = f.host(false, &ResourcePolicy::default())?;
    // The grandchild calls setsid and abandons the shell's process group.
    // A read on a private pipe holds it alive until the sandbox stops it.
    for action in ["exit", "cancel", "timeout"] {
        let script = r#"
            set -eu
            /usr/bin/perl -MPOSIX -e '
              pipe(my $r, my $w) or die;
              pipe(my $signal, my $ready) or die;
              my $pid = fork(); die unless defined $pid;
              if (!$pid) {
                defined(POSIX::setsid()) or die;
                syswrite($ready, "R", 1) == 1 or die;
                sysread($r, my $s, 1);
                exit 1;
              }
              close $ready;
              sysread($signal, my $ok, 1) == 1 or die;
              print "$pid\n";
            '
            if test "$1" != exit; then read -r done; fi
        "#;
        let mut options = RunOptions::new(&f.workspace);
        if action == "timeout" {
            options.timeout = Some(Duration::from_secs(2));
        }
        let mut command = host.run(
            &[
                "bash".into(),
                "-c".into(),
                script.into(),
                "fixture".into(),
                action.into(),
            ],
            options,
        )?;
        let mut output = Vec::new();
        let mut timed_out = false;
        loop {
            match command.next_event() {
                Ok(SandboxEvent::Stdout { bytes, .. }) => {
                    output.extend(bytes);
                    if action == "cancel" && output.contains(&b'\n') {
                        command.cancel("test cancellation")?;
                    }
                }
                Err(error) if error.stage == HostErrorStage::Timeout => timed_out = true,
                Err(error) => return Err(error.into()),
                Ok(SandboxEvent::Exited { .. }) => break,
                Ok(SandboxEvent::Failed { error, .. }) if error.stage == ErrorStage::Timeout => {
                    timed_out = true;
                    break;
                }
                Ok(SandboxEvent::Failed { error, .. }) => return Err(error.into()),
                _ => {}
            }
        }
        assert_eq!(timed_out, action == "timeout");
        let pid = String::from_utf8(output)?.trim().parse::<libc::pid_t>()?;
        // launchd may still have a zombie to reap after the process has
        // released every descriptor and lost the ability to execute.
        // SAFETY: proc_pidinfo writes at most the supplied structure size.
        let live = unsafe {
            let mut info = std::mem::zeroed::<libc::proc_bsdinfo>();
            let size = std::mem::size_of_val(&info) as libc::c_int;
            let n = libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                std::ptr::addr_of_mut!(info).cast(),
                size,
            );
            if n != size {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::ESRCH)
                );
            }
            n == size && info.pbi_status != 5
        };
        assert!(!live, "{action} left a descendant");
    }
    Ok(())
}
