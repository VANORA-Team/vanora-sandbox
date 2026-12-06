//! Linux namespace readiness and diagnostics shared by the host and runner.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::OnceLock;

const PROBE_NAMESPACES: &str = "user, mount, PID, network";
const PROBE_FLAGS: libc::c_int =
    libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWNET;

/// Whether this process may create the namespaces a sandbox needs. Probed once
/// in a forked child so the caller's namespaces are untouched.
pub fn namespaces_available() -> Result<(), String> {
    static PROBE: OnceLock<Result<(), String>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            probe_namespaces(|| {
                if unsafe { libc::unshare(PROBE_FLAGS) } == 0 {
                    Ok(())
                } else {
                    Err(unsafe { *libc::__errno_location() })
                }
            })
        })
        .clone()
}

/// Runs a check that uses only async-signal-safe operations following `fork`.
fn probe_namespaces(check: impl FnOnce() -> Result<(), libc::c_int>) -> Result<(), String> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(format!(
            "cannot open the namespace probe pipe: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: pipe2 returned two new descriptors, each owned by one File.
    let (mut reader, writer) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!(
            "cannot fork the namespace probe: {}",
            io::Error::last_os_error()
        ));
    }
    if pid == 0 {
        // Write the entire errno in one atomic pipe write. Leave both descriptors
        // to _exit so the child runs no Rust destructors after the fork.
        if let Err(errno) = check() {
            let bytes = errno.to_ne_bytes();
            loop {
                let written =
                    unsafe { libc::write(writer.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
                if written == bytes.len() as isize {
                    unsafe { libc::_exit(1) };
                }
                if written >= 0 || unsafe { *libc::__errno_location() } != libc::EINTR {
                    unsafe { libc::_exit(2) };
                }
            }
        }
        unsafe { libc::_exit(0) };
    }

    drop(writer);
    let mut status = 0;
    while unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(format!("cannot reap the namespace probe: {error}"));
        }
    }
    match status {
        status if libc::WIFSIGNALED(status) => Err(format!(
            "namespace probe was terminated by signal {}",
            libc::WTERMSIG(status)
        )),
        status if libc::WIFEXITED(status) => match libc::WEXITSTATUS(status) {
            0 => Ok(()),
            1 => {
                let mut bytes = [0; size_of::<libc::c_int>()];
                reader
                    .read_exact(&mut bytes)
                    .map_err(|error| format!("cannot read the namespace probe error: {error}"))?;
                Err(unshare_error(
                    "sandbox host process",
                    PROBE_NAMESPACES,
                    io::Error::from_raw_os_error(libc::c_int::from_ne_bytes(bytes)),
                ))
            }
            code => Err(format!(
                "namespace probe exited with status {code} without reporting an error"
            )),
        },
        _ => Err(format!(
            "namespace probe returned unexpected wait status {status}"
        )),
    }
}

pub(crate) fn unshare_error(context: &str, namespaces: &str, error: io::Error) -> String {
    let process = std::env::current_exe()
        .map(|path| format!("{context} ({})", path.display()))
        .unwrap_or_else(|_| context.to_owned());
    let (name, hint) = match error.raw_os_error() {
        Some(libc::EPERM) => (
            "EPERM",
            "Check kernel namespace settings and the AppArmor or container seccomp policy for this process",
        ),
        Some(libc::EACCES) => (
            "EACCES",
            "Check the AppArmor or other access-control policy for this process",
        ),
        Some(libc::ENOSPC) => (
            "ENOSPC",
            "Check namespace quotas under /proc/sys/user and namespace nesting limits",
        ),
        Some(libc::EINVAL) => (
            "EINVAL",
            "Check whether the running kernel supports the requested namespaces",
        ),
        _ => return format!("{process}: unshare({namespaces}) failed: {error}"),
    };
    format!("{process}: unshare({namespaces}) failed with {name}: {error}. {hint}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_probe_preserves_errno_and_describes_the_failed_call() {
        assert_eq!(probe_namespaces(|| Ok(())), Ok(()));
        for (errno, name, hint) in [
            (libc::EPERM, "EPERM", "seccomp"),
            (libc::ENOSPC, "ENOSPC", "namespace quotas"),
            (1024, "os error 1024", "failed"),
        ] {
            let error = probe_namespaces(|| Err(errno)).unwrap_err();
            assert!(error.starts_with("sandbox host process"), "{error}");
            assert!(
                error.contains(&format!("unshare({PROBE_NAMESPACES}) failed")),
                "{error}"
            );
            assert!(error.contains(name) && error.contains(hint), "{error}");
        }
    }
}
