//! The programs of the Windows sandbox, as library entry points.
//!
//! Each `main` is the whole program of the executable of the same name:
//! [`broker::main`] is `sandbox-broker.exe`, the service that owns the
//! sandbox accounts, workspaces and sessions; [`runner::main`] is
//! `sandbox-runner.exe`, which the broker starts as the sandbox account to run
//! one workload; [`provisioner::main`] is `sandbox-provisioner.exe`, which an
//! administrator runs to install, upgrade or remove the service, and which
//! grants and suggests tool roots as the user.
//!
//! They live in the library so a host that embeds the client side through
//! `agent-sandbox` can ship these executables next to its own, built from the
//! same crate: the control and runner protocols of the service then always
//! match the client the host links. The executables of this crate are thin
//! wrappers around them.

pub mod broker;
pub mod provisioner;
pub mod runner;
