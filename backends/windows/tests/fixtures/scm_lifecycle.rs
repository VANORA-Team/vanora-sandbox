//! Trusted SCM timing fixture. No workload execution or privileged policy API.
#[cfg(windows)]
fn main() {
    use std::path::PathBuf;
    use windows_agent_sandbox::service_host::{
        ServiceApplication, ServiceHostConfig, install_service, run_service, uninstall_service,
    };
    use windows_agent_sandbox::{ErrorStage, SandboxError};
    #[derive(serde::Deserialize)]
    struct Config {
        state_path: PathBuf,
        cleanup_marker: PathBuf,
        start_delay_ms: u64,
        stop_delay_ms: u64,
        fail_start: bool,
    }
    struct Application(Config);
    impl ServiceApplication for Application {
        fn start(&mut self) -> Result<(), SandboxError> {
            std::thread::sleep(std::time::Duration::from_millis(self.0.start_delay_ms));
            if self.0.fail_start {
                Err(SandboxError::new(
                    ErrorStage::Setup,
                    "SCMFixtureStart",
                    "injected startup failure",
                )
                .with_win32_error(1064))
            } else {
                Ok(())
            }
        }
        fn stop(&mut self) -> Result<(), SandboxError> {
            std::thread::sleep(std::time::Duration::from_millis(self.0.stop_delay_ms));
            std::fs::write(&self.0.cleanup_marker, b"cleaned").map_err(|_| {
                SandboxError::new(ErrorStage::Setup, "SCMFixtureStop", "cannot record cleanup")
            })
        }
    }
    let args = std::env::args().collect::<Vec<_>>();
    let value = |key: &str| args.windows(2).find(|pair| pair[0] == key).unwrap()[1].clone();
    let name = value("--service-name");
    if args.iter().any(|arg| arg == "--uninstall-service") {
        uninstall_service(&name).unwrap();
        return;
    }
    let path = PathBuf::from(value("--config"));
    if args.iter().any(|arg| arg == "--install-service") {
        install_service(
            &name,
            "Windows Agent Sandbox SCM timing fixture",
            &std::env::current_exe().unwrap(),
            &path,
        )
        .unwrap();
        return;
    }
    let config: Config = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let host = ServiceHostConfig {
        service_name: name,
        runtime_version: "scm-test".into(),
        state_path: config.state_path.clone(),
        control_pipe_name: None,
        control_user_sid: None,
        control_min_integrity_level: 8192,
    };
    run_service(Box::new(Application(config)), host).unwrap();
}
#[cfg(not(windows))]
fn main() {
    panic!("Windows SCM fixture only");
}
