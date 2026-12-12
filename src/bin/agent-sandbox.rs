use agent_sandbox::{BackendCapabilities, BackendKind, PLATFORM_BACKEND};

fn main() {
    // Bubblewrap binds the host executable to this path for its PID 1 launcher.
    #[cfg(target_os = "linux")]
    if std::env::args_os().next().as_deref() == Some(std::ffi::OsStr::new("/linux-sandbox-runner"))
    {
        std::process::exit(agent_sandbox::platform::runner::main());
    }
    #[cfg(windows)]
    agent_sandbox::platform::run_mxc_pty_if_requested();
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.iter().any(|arg| arg == "--print-interface") {
        let value = serde_json::json!({
            "schema_version": 1,
            "frontend": "agent-sandbox",
            "backend_selection": "build-target",
            "portable_api": "Sandbox",
            "platform_backend": PLATFORM_BACKEND,
            "supported_backends": ["windows", "linux", "macos", "other"],
            "capability_protocol_version": BackendCapabilities::PROTOCOL_VERSION,
            "host_client": {
                "protocol_version": agent_sandbox::contract::host_client::HOST_CLIENT_PROTOCOL_VERSION,
                "transports": ["mxc-process-container", "bubblewrap-seccomp", "seatbelt"],
                "authority": "trusted-host-policy",
                "resources": ["toolRoots", "readRoots", "writeRoots", "denyRead", "denyWrite", "domains"]
            },
            "default": BackendCapabilities::unavailable(
                BackendKind::Other,
                "no platform backend was selected",
            ),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&value).expect("serialize interface")
        );
        return;
    }
    eprintln!(
        "agent-sandbox: the platform bridges run commands; use --print-interface for the contract"
    );
    std::process::exit(78);
}
