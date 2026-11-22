//! The broker service. The program lives in
//! [`windows_agent_sandbox::entry::broker`] so hosts can ship it built from the
//! same crate as their client.

fn main() {
    windows_agent_sandbox::entry::broker::main();
}
