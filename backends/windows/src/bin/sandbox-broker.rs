//! Broker entry point. Direct invocation remains fail-closed; `--service`
//! enters the Windows SCM lifecycle and refuses readiness until provisioning
//! supplies a real coordinator application.

#[cfg(windows)]
fn main() {
    let role_args = std::env::args().collect::<Vec<_>>();
    if role_args
        .get(1)
        .is_some_and(|role| role == "--profile-guardian")
    {
        if let Err(error) =
            windows_agent_sandbox::windows_backend::run_profile_guardian(&role_args[2..])
        {
            eprintln!(
                "sandbox-broker profile guardian: {:?}",
                windows_agent_sandbox::service_diagnostics::FailureSummary::from(&error)
            );
            std::process::exit(78);
        }
        return;
    }
    if std::env::args().any(|argument| argument == "--print-compatibility-matrix") {
        let matrix = windows_agent_sandbox::compatibility::compatibility_matrix();
        windows_agent_sandbox::compatibility::validate_matrix(&matrix)
            .expect("built-in compatibility matrix must be valid");
        println!(
            "{}",
            serde_json::to_string_pretty(&matrix).expect("serialize matrix")
        );
        return;
    }
    use std::path::PathBuf;
    use windows_agent_sandbox::service_config::ProvisioningConfig;
    use windows_agent_sandbox::service_host::{
        DEFAULT_SERVICE_NAME, ServiceHostConfig, install_service, run_service, uninstall_service,
        validate_service_name,
    };
    use windows_agent_sandbox::windows_backend::ProvisionedServiceApplication;

    let args = std::env::args().collect::<Vec<_>>();
    if args.iter().any(|argument| argument == "--sidecar") {
        let value = |name: &str| {
            args.windows(2)
                .find(|pair| pair[0] == name)
                .map(|pair| pair[1].clone())
        };
        let config = value("--config").unwrap_or_else(|| {
            eprintln!("sandbox-broker: --sidecar requires --config");
            std::process::exit(78);
        });
        let pipe = value("--control-pipe").unwrap_or_else(|| {
            eprintln!("sandbox-broker: --sidecar requires --control-pipe");
            std::process::exit(78);
        });
        let parent_pid = value("--parent-pid")
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or_else(|| {
                eprintln!("sandbox-broker: --sidecar requires a numeric --parent-pid");
                std::process::exit(78);
            });
        if let Err(error) = windows_agent_sandbox::service_host::run_sidecar(
            std::path::Path::new(&config),
            &pipe,
            parent_pid,
        ) {
            eprintln!("sandbox-broker sidecar: {error:?}");
            std::process::exit(1);
        }
        return;
    }
    let names = args
        .iter()
        .enumerate()
        .filter(|(_, arg)| *arg == "--service-name")
        .collect::<Vec<_>>();
    let service_name = match names.as_slice() {
        [] => DEFAULT_SERVICE_NAME,
        [(index, _)] => match args.get(index + 1).filter(|name| !name.starts_with("--")) {
            Some(name) => name.as_str(),
            None => {
                eprintln!("sandbox-broker: --service-name requires a value");
                std::process::exit(78);
            }
        },
        _ => {
            eprintln!("sandbox-broker: --service-name must be specified once");
            std::process::exit(78);
        }
    };
    if let Err(error) = validate_service_name(service_name) {
        eprintln!("sandbox-broker: {error}");
        std::process::exit(78);
    }
    let argument = |name: &str| {
        args.windows(2)
            .find(|pair| pair[0] == name)
            .map(|pair| PathBuf::from(&pair[1]))
    };
    let default_config = || {
        std::env::var_os("SANDBOX_PROVISIONING_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\Vanora\Sandbox\provisioning.json"))
    };
    if args.iter().any(|argument| argument == "--audit-recovery") {
        let config_path = argument("--config").unwrap_or_else(default_config);
        let config = match ProvisioningConfig::load(&config_path) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("sandbox-broker recovery audit: {error}");
                std::process::exit(78);
            }
        };
        let registry = match windows_agent_sandbox::recovery::RecoveryRegistry::load_trusted(
            &config.recovery_registry,
        ) {
            Ok(registry) => registry,
            Err(error) => {
                eprintln!("sandbox-broker recovery audit: {error}");
                std::process::exit(78);
            }
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&registry.audit_summary()).expect("serialize audit")
        );
        return;
    }
    if args
        .iter()
        .any(|argument| argument == "--audit-capabilities")
    {
        let config_path = argument("--config").unwrap_or_else(default_config);
        let config = match ProvisioningConfig::load(&config_path) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("sandbox-broker capability audit: {error}");
                std::process::exit(78);
            }
        };
        let registry =
            match windows_agent_sandbox::capability_registry::CapabilityRegistry::load_trusted(
                &config.capability_registry,
            ) {
                Ok(registry) => registry,
                Err(error) => {
                    eprintln!("sandbox-broker capability audit: {error}");
                    std::process::exit(78);
                }
            };
        println!(
            "{}",
            serde_json::to_string_pretty(&registry.audit_summary()).expect("serialize audit")
        );
        return;
    }
    if args
        .iter()
        .any(|argument| argument == "--print-security-posture")
    {
        let config_path = argument("--config").unwrap_or_else(default_config);
        let config = match ProvisioningConfig::load(&config_path) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("sandbox-broker security posture: {error}");
                std::process::exit(78);
            }
        };
        let matrix = windows_agent_sandbox::compatibility::compatibility_matrix();
        let mxc_status = if config.read_isolation_backend
            == windows_agent_sandbox::read_isolation::ReadIsolationBackendKind::Mxc
        {
            "required-and-unavailable-fail-closed"
        } else {
            "not-selected"
        };
        let lpac_status = if config.app_container_less_privileged {
            "enabled-with-explicit-staged-roots"
        } else {
            "not-enabled"
        };
        let posture = serde_json::json!({
            "schema_version": 1,
            "runtime_version": config.runtime_version,
            "control_protocol_version": windows_agent_sandbox::control::CONTROL_PROTOCOL_VERSION,
            "runner_protocol_version": windows_agent_sandbox::ipc::PROTOCOL_VERSION,
            "read_isolation_backend": config.read_isolation_backend.as_str(),
            "app_container_less_privileged": config.app_container_less_privileged,
            "lpac_runtime_root_count": config.lpac_runtime_roots.len(),
            "mxc_provider": mxc_status,
            "lpac_runtime_staging": lpac_status,
            "read_scope": "account-permissions-plus-deny-read",
            "profile_provider_power_loss_atomicity": "not-claimable-with-userenv-provider",
            "external_nic_gpo_provider_matrix": "target-host-required",
            "enforcement": "partial",
            "control_pipe_configured": config.control_pipe_name.is_some(),
            "policy_catalog_configured": true,
            "compatibility_case_count": matrix.len(),
            // Mirrors "Known limits" in SECURITY.md.
            "limitations": [
                "reads-follow-account-permissions-not-read-roots",
                "git-bash-processes-visible-across-sessions",
                "everyone-writable-objects-are-writable",
                "network-enforcement-depends-on-host-wfp-providers",
                "extra-firewall-filters-found-by-periodic-check",
                "workspace-files-can-carry-code-into-user-runs",
                "denied-glob-matches-quarantined-at-command-end",
                "profile-load-not-power-loss-atomic"
            ]
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&posture).expect("serialize posture")
        );
        return;
    }
    if args.iter().any(|argument| argument == "--install-service") {
        let config_path = argument("--config").unwrap_or_else(default_config);
        let binary = std::env::current_exe().map_err(|error| error.to_string());
        let binary = match binary {
            Ok(binary) => binary,
            Err(error) => {
                eprintln!("sandbox-broker install: {error}");
                std::process::exit(78);
            }
        };
        if let Err(error) = install_service(
            service_name,
            "Vanora Agent Sandbox Broker",
            &binary,
            &config_path,
        ) {
            eprintln!("sandbox-broker install: {error}");
            std::process::exit(78);
        }
        return;
    }
    if args
        .iter()
        .any(|argument| argument == "--uninstall-service")
    {
        if let Err(error) = uninstall_service(service_name) {
            eprintln!("sandbox-broker uninstall: {error}");
            std::process::exit(78);
        }
        return;
    }
    if args.iter().any(|argument| argument == "--service") {
        let config_path = argument("--config").unwrap_or_else(default_config);
        use windows_agent_sandbox::service_diagnostics::{
            FailureSummary, ServiceDiagnostics, ServiceEvent,
        };
        use windows_agent_sandbox::service_state::ServiceLifecycle;
        let bootstrap = match ServiceDiagnostics::bootstrap(&config_path) {
            Ok(diagnostics) => diagnostics,
            Err(error) => {
                eprintln!(
                    "sandbox-broker bootstrap: {:?}",
                    FailureSummary::from(&error)
                );
                std::process::exit(78);
            }
        };
        if let Err(error) =
            bootstrap.transition(ServiceLifecycle::Starting, ServiceEvent::BootstrapStarting)
        {
            bootstrap.report_failure(ServiceEvent::BootstrapFailed, &error);
            std::process::exit(78);
        }
        let config = match ProvisioningConfig::load(&config_path) {
            Ok(config) => config,
            Err(error) => {
                bootstrap.report_failure(ServiceEvent::BootstrapFailed, &error);
                std::process::exit(78);
            }
        };
        if let Err(error) = bootstrap.event(
            ServiceLifecycle::Starting,
            ServiceEvent::BootstrapConfigLoaded,
        ) {
            bootstrap.report_failure(ServiceEvent::BootstrapFailed, &error);
            std::process::exit(78);
        }
        if let Err(error) =
            ServiceDiagnostics::new(config.service_state.clone(), &config.runtime_version)
        {
            bootstrap.report_failure(ServiceEvent::BootstrapFailed, &error);
            std::process::exit(78);
        }
        let state_path = config.service_state.clone();
        let application = match ProvisionedServiceApplication::from_config(config.clone()) {
            Ok(application) => application,
            Err(error) => {
                bootstrap.report_failure(ServiceEvent::BootstrapFailed, &error);
                std::process::exit(78);
            }
        };
        if let Err(error) = run_service(
            Box::new(application),
            ServiceHostConfig {
                service_name: service_name.into(),
                runtime_version: config.runtime_version,
                state_path,
                control_pipe_name: config.control_pipe_name,
                control_user_sid: config.control_user_sid,
                control_min_integrity_level: config.control_min_integrity_level,
            },
        ) {
            eprintln!("sandbox-broker service: {:?}", FailureSummary::from(&error));
            std::process::exit(78);
        }
        return;
    }
    eprintln!("sandbox-broker: use --service; provisioning is required before readiness");
    std::process::exit(78);
}

#[cfg(not(windows))]
fn main() {
    if std::env::args().any(|argument| argument == "--print-compatibility-matrix") {
        let matrix = windows_agent_sandbox::compatibility::compatibility_matrix();
        windows_agent_sandbox::compatibility::validate_matrix(&matrix)
            .expect("built-in compatibility matrix must be valid");
        println!(
            "{}",
            serde_json::to_string_pretty(&matrix).expect("serialize matrix")
        );
        return;
    }
    eprintln!("sandbox-broker: Windows Service backend is required; refusing to run commands");
    std::process::exit(78);
}
