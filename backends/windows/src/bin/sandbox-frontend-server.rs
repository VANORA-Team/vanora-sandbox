//! Authenticated HTTP/gRPC/WebSocket facade for the Windows service backend.
//!
//! The pipe is trusted configuration, never a request field. The service
//! bearer token must be supplied explicitly; an empty token is rejected.

#[cfg(windows)]
use agent_sandbox::{WindowsControlPipeTransport, WindowsFrontendBackend};
#[cfg(windows)]
use agent_sandbox_frontend::service::{ServiceConfig, serve};

#[cfg(windows)]
#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let pipe = value(&args, "--pipe").or_else(|| std::env::var("AGENT_SANDBOX_CONTROL_PIPE").ok());
    // Do not accept bearer credentials on the command line: Windows exposes
    // process command lines to other administrative observers.
    let token = std::env::var("AGENT_SANDBOX_BEARER_TOKEN").ok();
    let http = value(&args, "--http").unwrap_or_else(|| "127.0.0.1:8790".into());
    let grpc = value(&args, "--grpc").unwrap_or_else(|| "127.0.0.1:8791".into());
    let (Some(pipe), Some(token)) = (pipe, token) else {
        eprintln!(
            "usage: set AGENT_SANDBOX_BEARER_TOKEN, then sandbox-frontend-server --pipe \\\\.\\pipe\\agent-sandbox-control [--http 127.0.0.1:8790] [--grpc 127.0.0.1:8791]"
        );
        std::process::exit(64);
    };
    let transport = match WindowsControlPipeTransport::connect(&pipe) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("control pipe authentication failed: {error}");
            std::process::exit(78);
        }
    };
    let backend = WindowsFrontendBackend::new(transport);
    let config = match ServiceConfig::new(parse_addr(&http), parse_addr(&grpc), token) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("invalid service configuration: {error}");
            std::process::exit(64);
        }
    };
    if let Err(error) = serve(backend, config).await {
        eprintln!("frontend service stopped: {error}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

#[cfg(windows)]
fn parse_addr(value: &str) -> std::net::SocketAddr {
    value.parse().unwrap_or_else(|_| {
        eprintln!("invalid listen address: {value}");
        std::process::exit(64);
    })
}

#[cfg(not(windows))]
fn main() {
    eprintln!("sandbox-frontend-server is only available in the Windows backend");
    std::process::exit(78);
}
