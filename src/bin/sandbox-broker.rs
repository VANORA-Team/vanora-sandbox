//! Development entry point for the broker service.
//!
//! The privileged Windows service is intentionally not started by this binary
//! yet.  It exits non-zero until provisioning and the Windows backend are
//! installed, so callers cannot mistake a development shell for a sandbox.

fn main() {
    eprintln!("sandbox-broker: Windows service backend is not installed; refusing to run commands");
    std::process::exit(78);
}
