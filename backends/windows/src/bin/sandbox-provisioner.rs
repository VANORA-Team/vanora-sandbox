//! The administrator bootstrap, upgrade and tool-root grants. The program lives in
//! [`windows_agent_sandbox::entry::provisioner`] so hosts can ship it built from the
//! same crate as their client.

fn main() {
    windows_agent_sandbox::entry::provisioner::main();
}
