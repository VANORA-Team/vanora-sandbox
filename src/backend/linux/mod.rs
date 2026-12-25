//! Linux backend for the Agent Sandbox contract.
//!
//! System Bubblewrap creates per-command namespaces and an explicit mount
//! tree. A trusted PID 1 launcher handles proxy handoff, terminals, seccomp
//! and process cleanup. See the Linux backend guide for requirements.

/// Restrictions shared by the backend and the portable host report.
pub const LIMITATIONS: &[&str] = &[
    "commands-run-as-the-user-uid-inside-a-user-namespace",
    "system-runtime-directories-remain-readable",
    "with-host-network-unix-sockets-outside-hidden-folders-stay-connectable",
    "max-processes-counts-threads",
    "a-pseudo-terminal-merges-stderr-into-stdout",
    "closing-stdin-does-not-end-a-pseudo-terminal",
];

pub(crate) mod embedded;
pub(crate) mod engine;
mod namespaces;
mod plan;
mod policy;
mod proxy_transport;
mod runner;
mod seccomp;
pub(crate) mod spec;
mod state;

pub(crate) use engine::{LinuxHostTransport, LinuxSandboxConfig};
use namespaces::namespaces_available;
pub(crate) use plan::finds_other_spellings;
