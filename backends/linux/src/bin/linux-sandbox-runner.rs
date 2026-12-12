//! Trusted PID 1 started inside Bubblewrap with a control socket on fd 3.
//! See `linux_agent_sandbox::runner`.

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(linux_agent_sandbox::runner::main());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("linux-sandbox-runner is only available on Linux");
    std::process::exit(78);
}
