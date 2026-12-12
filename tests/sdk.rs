//! Run the SDK's internal tests with the executable Cargo supplies to integration tests.

#[path = "../src/lib.rs"]
mod sdk;

pub use sdk::*;

#[cfg(target_os = "linux")]
#[path = "../src/backend/linux/tests.rs"]
mod linux;
