//! Core, platform-neutral pieces of the Windows Agent sandbox.
//!
//! This crate intentionally does not perform privileged Windows operations.  It
//! provides the immutable policy snapshot, broker API types, authenticated
//! runner protocol, and structured failures that the Windows service will use.
#![allow(clippy::result_large_err)]

//! A caller must not fall back to the ambient user when a broker operation
//! fails.

pub mod api;
pub mod capability;
pub mod capability_registry;
pub mod compatibility;
pub mod control;
pub mod coordinator;
pub mod entry;
pub mod error;
pub mod firewall;
#[cfg(windows)]
pub mod git_metadata;
pub mod ipc;
pub mod phase_timing;
pub mod policy;
pub mod policy_catalog;
pub mod provisioning;
pub mod read_isolation;
#[cfg(windows)]
pub mod recovery;
pub mod runner;
pub mod runner_runtime;
pub mod service_config;
pub mod service_diagnostics;
#[cfg(windows)]
pub mod service_host;
pub mod service_state;
pub mod setup;

#[cfg(windows)]
pub mod windows_backend;
pub mod workspace;

#[cfg(windows)]
pub mod frontend_adapter;
#[cfg(windows)]
pub mod host_client;

pub use api::{Broker, BrokerConfig, InMemoryBroker, Session, SessionId};
pub use control::{
    ControlFrame, ControlFrameDecoder, ControlMessage, ControlPeerIdentity, ControlReply,
    ControlReplyFrame,
};
pub use error::{ErrorStage, SandboxError};
pub use policy::{Policy, PolicySnapshot};

#[cfg(windows)]
pub use frontend_adapter::{
    WindowsControlPipeTransport, WindowsControlTransport, WindowsFrontendBackend,
};
#[cfg(windows)]
pub use host_client::WindowsHostTransport;
#[cfg(windows)]
pub use windows_backend::WindowsUserSandbox;
