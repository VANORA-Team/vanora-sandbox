//! Exercise the linked MXC SDK when native ProcessContainer isolation is available.

mod support;

use super::{
    WindowsHostTransport,
    launcher::HostPaths,
    policy::{Policy, canonical},
};
use crate::contract::{
    Capability, HostErrorStage, NetworkMode, ResourcePolicy, SandboxEvent, command::shell_argv,
};
use std::{collections::BTreeMap, fs, net::TcpListener, time::Duration};
use support::{Fixture, run, run_options};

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
        foreach ($p in @('.git','.demo','nested\.git\config','{sdk}\header')) {{
            try {{ [IO.File]::WriteAllText($p,'replaced');exit 4 }} catch [UnauthorizedAccessException] {{}}
        }}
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
