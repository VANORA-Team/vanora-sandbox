//! Builds one command's sandbox and runs the command in it. Started by the
//! bridge (or any `LinuxSandbox` host) with a control socket on descriptor 3;
//! see `linux_agent_sandbox::runner`.

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(linux_agent_sandbox::runner::main());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("linux-sandbox-runner is only available on Linux");
    std::process::exit(78);
}
