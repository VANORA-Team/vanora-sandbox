//! The workload runner the broker starts as the sandbox account. The program lives in
//! [`windows_agent_sandbox::entry::runner`] so hosts can ship it built from the
//! same crate as their client.

fn main() {
    windows_agent_sandbox::entry::runner::main();
}
