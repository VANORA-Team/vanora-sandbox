//! Broker entry point. Direct invocation remains fail-closed; `--service`
//! enters the Windows SCM lifecycle and refuses readiness until provisioning
//! supplies a real coordinator application.

#[cfg(windows)]
fn main() {
    use agent_sandbox::error::{ErrorStage, SandboxError};
    use agent_sandbox::service_host::{ServiceApplication, ServiceHostConfig, run_service};
    use std::path::PathBuf;

    struct ProvisioningRequired;

    impl ServiceApplication for ProvisioningRequired {
        fn start(&mut self) -> Result<(), SandboxError> {
            Err(SandboxError::new(
                ErrorStage::Setup,
                "sandbox-broker",
                "Windows coordinator provisioning is not installed; service remains degraded",
            ))
        }

        fn stop(&mut self) -> Result<(), SandboxError> {
            Ok(())
        }
    }

    if std::env::args().any(|argument| argument == "--service") {
        let state_path = std::env::var_os("SANDBOX_SERVICE_STATE")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(r"C:\ProgramData\WindowsAgentSandbox\service-state.json")
            });
        if let Err(error) = run_service(
            Box::new(ProvisioningRequired),
            ServiceHostConfig {
                service_name: "WindowsAgentSandboxBroker".into(),
                runtime_version: env!("CARGO_PKG_VERSION").into(),
                state_path,
            },
        ) {
            eprintln!("sandbox-broker service: {error}");
            std::process::exit(78);
        }
        return;
    }
    eprintln!("sandbox-broker: use --service; provisioning is required before readiness");
    std::process::exit(78);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("sandbox-broker: Windows Service backend is required; refusing to run commands");
    std::process::exit(78);
}
