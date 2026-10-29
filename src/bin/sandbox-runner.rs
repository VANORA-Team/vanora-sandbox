//! Development entry point for the runner.
//!
//! Runner IPC is implemented in the library.  The process launcher will be
//! added only together with Restricted Token, Job Object and stdio setup.

fn main() {
    eprintln!(
        "sandbox-runner: restricted-token backend is not installed; refusing to launch workload"
    );
    std::process::exit(78);
}
