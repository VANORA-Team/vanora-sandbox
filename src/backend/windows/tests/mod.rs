//! Exercise the linked MXC SDK when native ProcessContainer isolation is available.

mod support;

use super::{
    WindowsHostTransport,
    launcher::{Area, HostPaths, remove_abandoned_areas},
    placeholder,
    policy::{Policy, canonical},
};
use crate::contract::{
    Capability, HostErrorStage, NetworkMode, ResourcePolicy, SandboxEvent, SessionId,
    command::shell_argv,
};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    net::TcpListener,
    os::windows::fs::OpenOptionsExt,
    path::Path,
    process::Command,
    time::Duration,
};
use support::{Fixture, run, run_options};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE, FILE_READ_ATTRIBUTES,
};

#[test]
fn host_executable_does_not_block_a_writable_workspace() {
    let workspace = Fixture::new();
    let executable = workspace.0.join("host.exe");
    fs::write(&executable, b"host image").unwrap();
    let host = HostPaths {
        executable: canonical(&executable).unwrap(),
        ..HostPaths::open().unwrap()
    };
    let policy = Policy::new(&workspace.0, false, &ResourcePolicy::default()).unwrap();

    let request = policy
        .request(
            &host,
            "cmd.exe /c exit 0".into(),
            &workspace.0,
            &BTreeMap::new(),
            NetworkMode::Offline,
            None,
        )
        .unwrap()
        .config
        .into_request()
        .unwrap();
    let filesystem = request.filesystem.unwrap();
    assert!(
        filesystem
            .readwrite_paths
            .contains(&policy.workspace.display().to_string())
    );
    assert!(
        filesystem
            .readonly_paths
            .contains(&host.executable.display().to_string())
    );
}

#[test]
fn strict_proxy_is_refused_before_any_command_runs() {
    let workspace = Fixture::new();
    let mut policy = ResourcePolicy::default();
    policy.domains.push(crate::contract::NetworkTarget {
        host: "example.com".into(),
        port: 443,
    });
    let result = WindowsHostTransport::open(&workspace.0, false, &policy);
    assert_eq!(result.err().unwrap().stage, HostErrorStage::PolicyDenied);
}

#[test]
fn command_scope_enforces_protected_paths_and_extra_directory_grants() {
    let (parent, sdk, build) = (Fixture::new(), Fixture::new(), Fixture::new());
    let layout = crate::HostLayout::new(".demo", "demo/sandbox").unwrap();
    let checkout = parent.0.join(r".demo\tasks\checkout");
    let workspace = Fixture(checkout.join("src"));
    fs::create_dir_all(workspace.0.join(r"nested\.git")).unwrap();
    fs::write(workspace.0.join(r"nested\.git\config"), "kept").unwrap();
    for folder in [r"target\build", r"target\incremental"] {
        fs::create_dir_all(workspace.0.join(folder)).unwrap();
    }
    let artifact = workspace.0.join(r"target\build\artifact");
    fs::write(&artifact, "original").unwrap();
    fs::hard_link(&artifact, workspace.0.join(r"target\incremental\artifact")).unwrap();
    fs::write(sdk.0.join("header"), "sdk").unwrap();
    // Both checkouts store Git metadata inside the writable build tree.
    for name in ["metadata", "common"] {
        let dir = build.0.join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("config"), "kept").unwrap();
    }
    fs::write(
        sdk.0.join(".git"),
        format!("gitdir: {}\n", build.0.join("metadata").display()),
    )
    .unwrap();
    fs::write(
        workspace.0.join(r"nested\.git\commondir"),
        format!("{}\n", build.0.join("common").display()),
    )
    .unwrap();
    // The repositories of these worktrees no longer exist.
    for (name, target) in [
        ("moved", build.0.join(r"gone\worktree")),
        ("wsl", "/repo".into()),
    ] {
        fs::create_dir(workspace.0.join(name)).unwrap();
        fs::write(
            workspace.0.join(name).join(".git"),
            format!("gitdir: {}\n", target.display()),
        )
        .unwrap();
    }
    let extra = ResourcePolicy {
        layout,
        managed_checkout: Some(checkout.clone()),
        read_roots: vec![sdk.0.clone()],
        write_roots: vec![build.0.clone()],
        deny_read: vec![workspace.0.join("hidden")],
        ..Default::default()
    };
    let mut expanded = extra.clone();
    expanded.write_roots.push(checkout);
    let ungranted = ResourcePolicy {
        layout,
        ..Default::default()
    };
    for policy in [&ungranted, &expanded] {
        let rejected = WindowsHostTransport::open(&workspace.0, false, policy);
        assert_eq!(rejected.err().unwrap().stage, HostErrorStage::PolicyDenied);
    }
    fs::write(workspace.0.join("hidden"), "secret").unwrap();
    let Some(host) = workspace.host(false, &extra) else {
        return;
    };
    // This host has no terminal entry point. It must still run piped commands.
    let advertised = host.capabilities().unwrap();
    assert!(!advertised.capabilities.contains(&Capability::Pseudoconsole));
    // A direct command must resolve as one registered tool name. Paths are
    // forbidden, and shell syntax cannot start a second command.
    for (name, stage) in [
        (r"C:\npm.cmd", HostErrorStage::PolicyDenied),
        (r".\npm", HostErrorStage::PolicyDenied),
        ("npm;Write-Output bad", HostErrorStage::ToolNotFound),
    ] {
        let result = host.run(&[name.into()], run_options(&workspace.0));
        assert_eq!(result.err().unwrap().stage, stage, "{name}");
    }
    let script = format!(
        r#"
        $ErrorActionPreference='Stop'
        if ([IO.File]::ReadAllText('nested\.git\config') -ne 'kept') {{exit 1}}
        if ([IO.File]::ReadAllText('{sdk}\header') -ne 'sdk') {{exit 2}}
        try {{ $null = [IO.File]::ReadAllText('hidden'); exit 3 }}
        catch {{ if ($_.Exception.GetBaseException().HResult -ne -2147024891) {{ throw }} }}
        foreach ($p in @('.git','.demo','nested\.git\config','moved\.git','wsl\.git','{sdk}\header')) {{
            try {{ [IO.File]::WriteAllText($p,'replaced');exit 4 }} catch [UnauthorizedAccessException] {{}}
        }}
        try {{ $null = [IO.Directory]::CreateDirectory('{build}\gone\worktree');exit 6 }} catch [UnauthorizedAccessException] {{}}
        foreach ($p in @('{build}\metadata\config','{build}\common\config')) {{
            if ([IO.File]::ReadAllText($p) -ne 'kept') {{exit 5}}
            try {{ [IO.File]::WriteAllText($p,'replaced') }} catch [UnauthorizedAccessException] {{}}
        }}
        [IO.File]::WriteAllText('result','ok')
        [IO.File]::WriteAllText('{build}\out','ok')
        [IO.File]::WriteAllText('target\incremental\artifact','rebuilt')
        [Console]::Write([Console]::ReadLine())
        [Console]::Error.Write('error')
        exit 17
    "#,
        sdk = sdk.0.to_string_lossy().replace('\'', "''"),
        build = build.0.to_string_lossy().replace('\'', "''")
    );
    let result = run(&host, &workspace.0, &script);
    for name in ["metadata", "common"] {
        assert_eq!(
            fs::read(build.0.join(name).join("config")).unwrap(),
            b"kept",
            "{name}"
        );
    }
    assert_eq!(result, (17, "line".into(), "error".into()));
    assert_eq!(fs::read(workspace.0.join("result")).unwrap(), b"ok");
    assert_eq!(fs::read(build.0.join("out")).unwrap(), b"ok");
    assert_eq!(fs::read(artifact).unwrap(), b"rebuilt");
    host.close().unwrap();
    let limited = workspace
        .host(
            true,
            &ResourcePolicy {
                layout,
                managed_checkout: extra.managed_checkout.clone(),
                ..Default::default()
            },
        )
        .unwrap();
    let result = run(
        &limited,
        &workspace.0,
        &format!(
            r#"
        $ErrorActionPreference='Stop'
        try {{ $null = [IO.File]::ReadAllText('{}\out'); exit 4 }}
        catch {{ if ($_.Exception.GetBaseException().HResult -ne -2147024891) {{ throw }} }}
        [IO.File]::WriteAllText((Join-Path $env:TEMP 'private'),(Write-Output 'ok'))
        try {{ [IO.File]::Delete('result');exit 5 }} catch [UnauthorizedAccessException] {{}}
        exit 0
    "#,
            build.0.to_string_lossy().replace('\'', "''")
        ),
    );
    assert_eq!(result.0, 0, "{result:?}");
    assert!(workspace.0.join("result").exists());
}

#[test]
fn host_loopback_stays_closed_even_for_direct_egress() {
    let workspace = Fixture::new();
    let config = crate::SandboxConfig::new(&workspace.0);
    let direct = NetworkMode::Unrestricted;
    let Some(host) = workspace.host(false, &ResourcePolicy::default()) else {
        // Hosts without native isolation must never advertise direct networking.
        assert_eq!(
            config
                .network_limits(Some(direct), &[], direct)
                .unwrap_err()
                .stage,
            HostErrorStage::BackendUnavailable
        );
        assert_eq!(
            config
                .network_limits(Some(direct), &[], NetworkMode::Offline)
                .unwrap()
                .ceiling,
            NetworkMode::Offline
        );
        return;
    };
    assert_eq!(
        config
            .network_limits(Some(direct), &[], direct)
            .unwrap()
            .ceiling,
        direct
    );
    let advertised = host.capabilities().unwrap().capabilities;
    assert!(advertised.contains(&Capability::NetworkIsolation));
    assert!(advertised.contains(&Capability::DirectNetwork));
    assert!(!advertised.contains(&Capability::ProxyDomains));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let command = shell_argv(
        "powershell",
        format!(
            r#"
        $ErrorActionPreference='Stop'
        $null = [Console]::ReadLine()
        $client = [Net.Sockets.TcpClient]::new()
        try {{ $client.Connect('127.0.0.1',{port});exit 1 }}
        catch [Net.Sockets.SocketException] {{exit 0}}
    "#
        ),
    )
    .unwrap();
    // Proxy-only would require a loopback exception, even without a domain grant.
    let mut proxy = run_options(&workspace.0);
    proxy.network = Some(NetworkMode::ProxyOnly);
    assert_eq!(
        host.run(&command, proxy).err().unwrap().stage,
        HostErrorStage::PolicyDenied
    );
    for mode in [None, Some(direct)] {
        let mut options = run_options(&workspace.0);
        options.network = mode;
        options.timeout = Some(Duration::from_secs(60));
        let mut child = host.run(&command, options).unwrap();
        // Loopback stays closed in both modes. Verify that the actual
        // workload received internetClient only for the explicit request.
        let SandboxEvent::Started { process_id, .. } = child.next_event().unwrap() else {
            panic!("missing MXC workload PID");
        };
        super::network::verify(process_id, mode.unwrap_or(NetworkMode::Offline)).unwrap();
        child.close_stdin().unwrap();
        let events = child.events().collect::<Result<Vec<_>, _>>().unwrap();
        assert!(
            matches!(
                events.last(),
                Some(SandboxEvent::Exited { code: Some(0), .. })
            ),
            "{mode:?}: {events:?}"
        );
    }
}

#[test]
fn entries_that_another_program_is_deleting_do_not_stop_a_command() {
    let workspace = Fixture::new();
    let Some(host) = workspace.host(false, &ResourcePolicy::default()) else {
        return;
    };
    fs::write(workspace.0.join("file"), "").unwrap();
    fs::create_dir(workspace.0.join("folder")).unwrap();
    let held = ["file", "folder"].map(|name| {
        let open = |access, flags| {
            OpenOptions::new()
                .access_mode(access)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | flags)
                .open(workspace.0.join(name))
                .unwrap()
        };
        // Windows keeps the entry in its folder and refuses to open it until
        // the first of these handles closes.
        let held = open(FILE_READ_ATTRIBUTES, 0);
        drop(open(DELETE, FILE_FLAG_DELETE_ON_CLOSE));
        held
    });
    assert_eq!(fs::read_dir(&workspace.0).unwrap().count(), 2);
    let result = run(&host, &workspace.0, "exit 0");
    assert_eq!(result.0, 0, "{result:?}");
    drop(held);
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
    let workspace = Fixture::new();
    let denied = workspace.0.join("denied");
    let policy = ResourcePolicy {
        deny_write: vec![denied.clone()],
        ..Default::default()
    };
    let Some(host) = workspace.host(false, &policy) else {
        return;
    };
    // Windows PowerShell starts new processes slowly, so one command tries all.
    let script = r"
        function Try-Change($name, $change) {
            try { $null = & $change; Write-Output ($name + ' allowed') }
            catch { Write-Output ($name + ' refused') }
        }
        function Move-Folder($from, $to) { [IO.Directory]::Move($from, $to) }
        function New-Folder($path) { [IO.Directory]::CreateDirectory($path) }
        $null = New-Folder 'evil'; [IO.File]::WriteAllText('evil-file', 'x')
    ";
    let no_repository = script.to_owned()
        + r"
        foreach ($name in '.git', '.agent-sandbox') {
            Try-Change $name { Move-Folder 'evil' $name }
            Try-Change ($name + ' entry') { [IO.File]::WriteAllText($name + '\config', 'x') }
        }
        Try-Change 'denied' { [IO.File]::Move('evil-file', 'denied') }
        exit 0";
    let result = run(&host, &workspace.0, &no_repository);
    let refused = [
        ".git refused",
        ".git entry refused",
        ".agent-sandbox refused",
        ".agent-sandbox entry refused",
        "denied refused",
    ];
    assert_eq!(result.1.lines().collect::<Vec<_>>(), refused, "{result:?}");
    for name in [".git", ".agent-sandbox", "denied"] {
        assert!(!workspace.0.join(name).exists(), "{name} was left behind");
    }

    git(&workspace.0, &["init", "-q"]);
    for path in ["deps/engine", "gone/lib"] {
        let entry = format!("160000,{},{path}", "1".repeat(40));
        git(
            &workspace.0,
            &["update-index", "--add", "--cacheinfo", &entry],
        );
    }
    for folder in [r"deps\engine", r"packages\lib\.git", "src"] {
        fs::create_dir_all(workspace.0.join(folder)).unwrap();
    }
    let status = || git(&workspace.0, &["status", "--porcelain"]);
    let before = status();
    let repository = script.to_owned()
        + r"
        Try-Change 'submodule' { New-Folder 'deps\engine\.git' }
        Try-Change 'submodule moved' { Move-Folder 'deps\engine' 'old-engine' }
        Try-Change 'submodule parent' { Move-Folder 'deps' 'old-deps' }
        Try-Change 'missing submodule' { New-Folder 'gone\lib\.git' }
        Try-Change 'nested' { Move-Folder 'packages\lib' 'packages\old' }
        Try-Change 'nested parent' { Move-Folder 'packages' 'old-packages' }
        Try-Change 'ordinary' { Move-Folder 'src' 'src2'; Move-Folder 'src2' 'src' }
        Try-Change 'new repository' { New-Folder 'src\new\.git' }
        exit 0";
    let result = run(&host, &workspace.0, &repository);
    assert_eq!(
        result.1.lines().collect::<Vec<_>>(),
        [
            "submodule refused",
            "submodule moved refused",
            "submodule parent refused",
            "missing submodule refused",
            "nested refused",
            "nested parent refused",
            "ordinary allowed",
            "new repository allowed",
        ],
        "{result:?}"
    );
    assert!(!workspace.0.join("gone").exists());
    fs::remove_dir_all(workspace.0.join(r"src\new")).unwrap();
    assert_eq!(status(), before);
}

#[test]
fn the_user_can_create_and_clone_a_repository_while_a_command_runs() {
    let workspace = Fixture::new();
    fs::write(workspace.0.join("file"), "text").unwrap();
    let Some(host) = workspace.host(false, &ResourcePolicy::default()) else {
        return;
    };
    let script = r"
        Write-Output ready; $null = [Console]::ReadLine()
        try { [IO.File]::WriteAllText('.git\config', 'x'); exit 1 }
        catch [UnauthorizedAccessException] { exit 0 }";
    let mut child = host
        .run(
            &shell_argv("powershell", script).unwrap(),
            run_options(&workspace.0),
        )
        .unwrap();
    while !matches!(child.next_event().unwrap(), SandboxEvent::Stdout { .. }) {}
    git(&workspace.0, &["init", "-q"]);
    git(&workspace.0, &["add", "file"]);
    // This starts another Git with the new folder as its working directory.
    let elsewhere = Fixture::new();
    let source = workspace.0.to_string_lossy();
    let source = source.strip_prefix(r"\\?\").unwrap_or(&source);
    git(&elsewhere.0, &["clone", "-q", source, "copy"]);
    child.write_stdin(b"\n").unwrap();
    let events = child.events().collect::<Result<Vec<_>, _>>().unwrap();
    assert!(
        matches!(
            events.last(),
            Some(SandboxEvent::Exited { code: Some(0), .. })
        ),
        "{events:?}"
    );
    assert_eq!(git(&workspace.0, &["ls-files"]), "file\n");
}

#[test]
fn placeholders_go_with_the_last_command_unless_the_user_fills_them() {
    let workspace = Fixture::new();
    let [folder, file, own] = ["folder", "file", "own"].map(|name| workspace.0.join(name));
    let names = [
        (folder.clone(), true),
        (file.clone(), false),
        (own.clone(), true),
    ];
    // An empty folder of the user is no placeholder.
    fs::create_dir(&own).unwrap();
    let areas = [(); 2].map(|()| Area::new([]).unwrap());
    for area in &areas {
        placeholder::take(&area.root, &names).unwrap();
    }
    let [first, second] = areas;
    drop(first);
    assert!(folder.is_dir() && file.is_file());
    drop(second);
    assert!(!folder.exists() && !file.exists() && own.exists());

    let area = Area::new([]).unwrap();
    placeholder::take(&area.root, &names).unwrap();
    fs::write(folder.join("HEAD"), "data").unwrap();
    fs::write(&file, "data").unwrap();
    drop(area);
    assert_eq!(fs::read(folder.join("HEAD")).unwrap(), b"data");
    assert_eq!(fs::read(&file).unwrap(), b"data");
}

#[test]
fn only_the_private_folders_of_ended_hosts_are_removed() {
    let running = Area::new([]).unwrap();
    // What a killed host leaves behind, and the folder of an older version
    // that does not tell whether its host still runs.
    let [ended, unknown] = [(); 2].map(|()| {
        let name = format!("agent-sandbox-mxc-{}", SessionId::new_v4());
        let area = Fixture(std::env::temp_dir().join(name));
        fs::create_dir_all(area.0.join(r"work\home")).unwrap();
        fs::write(area.0.join(r"work\home\cache"), "data").unwrap();
        area
    });
    let workspace = Fixture::new();
    let [left, used] = ["left", "used"].map(|name| workspace.0.join(name));
    placeholder::take(&ended.0, &[(left.clone(), true), (used.clone(), true)]).unwrap();
    placeholder::take(&running.root, &[(used.clone(), true)]).unwrap();
    fs::write(ended.0.join("lock"), "").unwrap();
    // The host of another test can be removing the same folder right now.
    let removed = (0..1000).any(|_| {
        remove_abandoned_areas();
        !ended.0.exists()
    });
    assert!(removed);
    assert!(!left.exists() && used.exists());
    assert!(unknown.0.join(r"work\home\cache").exists());
    assert!(running.work.join("tmp").exists());
}

#[test]
fn a_new_hard_link_cannot_reuse_a_previously_valid_workspace() {
    let workspace = Fixture::new();
    let read_only = workspace.0.join("read-only");
    fs::create_dir(&read_only).unwrap();
    let policy = ResourcePolicy {
        read_roots: vec![read_only.clone()],
        ..Default::default()
    };
    let Some(host) = workspace.host(false, &policy) else {
        return;
    };
    let external = Fixture::new();
    let alias = workspace.0.join("alias");
    let config = crate::SandboxConfig::new(&workspace.0).resources(policy);
    let command = shell_argv("powershell", "exit 0").unwrap();
    for original in [external.0.join("private"), read_only.join("protected")] {
        fs::write(&original, b"kept").unwrap();
        fs::hard_link(&original, &alias).unwrap();
        // A previous host check must never stand in for a new workspace policy check.
        assert_eq!(
            crate::Sandbox::probe(&config).unwrap_err().stage,
            HostErrorStage::PolicyDenied
        );
        assert_eq!(
            host.run(&command, run_options(&workspace.0))
                .err()
                .unwrap()
                .stage,
            HostErrorStage::PolicyDenied
        );
        fs::remove_file(&alias).unwrap();
    }
}
