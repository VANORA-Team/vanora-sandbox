//! Broker entry point. Direct invocation remains fail-closed; `--service`
//! enters the Windows SCM lifecycle and refuses readiness until provisioning
//! supplies a real coordinator application.

#[cfg(windows)]
fn main() {
    use agent_sandbox::service_config::ProvisioningConfig;
    use agent_sandbox::service_host::{ServiceHostConfig, run_service};
    use agent_sandbox::windows_backend::ProvisionedServiceApplication;
    use std::path::PathBuf;

    if std::env::args().any(|argument| argument == "--service") {
        let config_path = std::env::var_os("SANDBOX_PROVISIONING_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(r"C:\ProgramData\WindowsAgentSandbox\provisioning.json")
            });
        let config = match ProvisioningConfig::load(&config_path) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("sandbox-broker config: {error}");
                std::process::exit(78);
            }
        };
        let state_path = config.service_state.clone();
        let application = match ProvisionedServiceApplication::from_config(config.clone()) {
            Ok(application) => application,
            Err(error) => {
                eprintln!("sandbox-broker provisioning: {error}");
                std::process::exit(78);
            }
        };
        if let Err(error) = run_service(
            Box::new(application),
            ServiceHostConfig {
                service_name: "WindowsAgentSandboxBroker".into(),
                runtime_version: config.runtime_version,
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
