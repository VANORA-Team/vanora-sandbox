use agent_sandbox::{BackendCapabilities, BackendKind};

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.iter().any(|arg| arg == "--print-interface") {
        let value = serde_json::json!({
            "schema_version": 1,
            "frontend": "agent-sandbox",
            "backend_selection": "external",
            "supported_backends": ["windows", "linux", "macos", "other"],
            "capability_protocol_version": BackendCapabilities::PROTOCOL_VERSION,
            "service_protocol": {
                "api_version": "v1",
                "http": ["GET /v1/capabilities", "POST /v1/sessions", "POST /v1/sessions/{id}/workloads", "GET /v1/sessions/{id}/events", "POST /v1/sessions/{id}/stdin", "POST /v1/sessions/{id}/terminate", "DELETE /v1/sessions/{id}"],
                "websocket": "GET /v1/stream",
                "grpc": "agent.sandbox.v1.AgentSandbox",
                "authentication": "bearer-required"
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
    eprintln!("agent-sandbox: select a platform backend; use --print-interface for the contract");
    std::process::exit(78);
}
