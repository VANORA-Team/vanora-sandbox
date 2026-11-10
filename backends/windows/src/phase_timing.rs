//! Opt-in timing of session phases, for diagnosing where session setup and
//! cleanup spend their time.
//!
//! Disabled unless [`configure`] receives a log path; the service enables it
//! when `phase-timing.enabled` exists in its state directory. Each record is
//! one line, `<session>\t<phase>\t<microseconds>`. Phases measured on a thread
//! without a session scope are logged with the nil session id.

use std::cell::Cell;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use uuid::Uuid;

/// The log path. The file is opened for each record, so whoever collects the
/// log may delete it and the next record starts a new one.
static SINK: OnceLock<Mutex<PathBuf>> = OnceLock::new();

thread_local! {
    static SESSION: Cell<Option<Uuid>> = const { Cell::new(None) };
}

/// Starts appending records to `log`. Later calls are ignored.
pub fn configure(log: &Path) {
    let _ = SINK.set(Mutex::new(log.to_owned()));
}

pub fn enabled() -> bool {
    SINK.get().is_some()
}

/// Records `elapsed` for `phase` under the current thread's session.
pub fn record(phase: &str, elapsed: Duration) {
    let Some(sink) = SINK.get() else {
        return;
    };
    let session = SESSION.with(Cell::get).unwrap_or_default();
    if let Ok(path) = sink.lock() {
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&*path) {
            let _ = writeln!(file, "{session}\t{phase}\t{}", elapsed.as_micros());
        }
    }
}

/// Runs `operation` and records how long it took.
pub fn measure<T>(phase: &str, operation: impl FnOnce() -> T) -> T {
    if !enabled() {
        return operation();
    }
    let start = Instant::now();
    let result = operation();
    record(phase, start.elapsed());
    result
}

/// Attributes records on this thread to `session` until dropped.
pub struct SessionScope {
    previous: Option<Uuid>,
}

impl SessionScope {
    pub fn enter(session: Uuid) -> Self {
        Self {
            previous: SESSION.with(|current| current.replace(Some(session))),
        }
    }
}

impl Drop for SessionScope {
    fn drop(&mut self) {
        SESSION.with(|current| current.set(self.previous));
    }
}
