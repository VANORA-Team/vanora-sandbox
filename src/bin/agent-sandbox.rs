use agent_sandbox::{BackendCapabilities, BackendKind, PLATFORM_BACKEND};

fn main() {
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
                "transports": [
                    "authenticated-windows-service-pipe",
                    "authenticated-sidecar-pipe",
                    "linux-in-process-user-namespaces"
                ],
                "authority": "broker-or-windows-service-or-linux-user-policy"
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
