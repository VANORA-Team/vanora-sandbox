# macOS Seatbelt backend

Use the [Rust API](../../../README.md#embedding-as-a-rust-library) to call
`agent_sandbox::init()` and open a `Sandbox`. On macOS the backend runs
each registered executable under `/usr/bin/sandbox-exec` with a fresh
profile. No helper daemon, entitlement, elevated user or host permission
changes are required.

## What a command can access

- The command starts in the canonical workspace. In read-only mode the only
  writable directories are its own temporary home, cache and scratch space.
  Workspace-write mode also permits the workspace and approved write roots.
- The backend opens the configured directories and checks the names against
  the original device and inode before releasing the command. Host policy
  paths must be absolute and may not contain parent traversal. Rule parameters
  travel as separate `-D` arguments. Only fixed policy forms and generated
  parameter names become SBPL source.
- The tool search path contains `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`,
  `/usr/local/bin`, `/opt/homebrew/bin` and explicit tool roots. These are
  read-only, as are the Apple runtime, developer tools and Homebrew library
  directories listed in [policy.rs](policy.rs). The backend clears the
  inherited environment and accepts a bounded set of names. Shell commands
  use Bash without the host's startup files.
- Commands can create and use named POSIX semaphores, which Python's
  `multiprocessing` needs for its locks. macOS shares these names between all
  processes, inside and outside the sandbox.
- Hidden paths deny access even under a broader grant. The policy protects
  nested Git metadata, including paths referenced by Git worktree files,
  and denies writes to workspace `.agent-sandbox` entries. It hides common
  credential directories. The preflight checks existing links and
  rejects nested volumes, unsupported protected symlinks and hard links
  crossing access boundaries. New hard links are disabled. A worktree whose
  metadata directory does not exist is accepted unless a command could create
  that directory. The preflight skips directories of another user that you can
  neither list nor enter.
- Offline is the default. Direct connections and system DNS lookups require
  `unrestricted` mode. In `proxy-only` mode the host resolves approved
  destinations. Each grant specifies an exact host and port. A command can
  reach only its own loopback port. The backend reserves the port in both
  address families and provides a random HTTP Basic credential in the proxy
  URLs. The [host proxy](../../contract/managed_proxy.rs) checks each
  destination and the resolved addresses before connecting. Private and
  loopback upstreams are unavailable. A CONNECT tunnel authorizes a socket
  destination only. It cannot validate TLS names or application content.

## Admission and cleanup

The probe runs a real shell. It tests private storage and attempts to reach a
separate, listening host socket. The proxy probe also checks connectivity to
its own endpoint. A command waits on a gate until the supervisor verifies an
allowed and a forbidden marker using the system's `sandbox_check` function.
Missing tools, unavailable inspection APIs and failed probes prevent launch.

Pipe and PTY sessions use a dedicated process group. On exit, timeout,
cancellation or release the supervisor stops the group and checks for detached
descendants using their inherited marker policy, user ID and process start
time. It then shuts down the proxy and removes the temporary directory.

Enforcement is reported as partial. macOS privacy controls can further limit
access. The host user, trusted tool installations and host-side changes to
granted directories remain part of the trust boundary. Seatbelt uses path
rules and the supervisor inspects processes by PID. There is no PID namespace,
atomic protection against concurrent host changes, or recovery after a host
crash. The Seatbelt profile language and process inspection interface can
change across macOS releases. The [base profile](base.sbpl) follows the
deny-by-default approach of the [Codex Seatbelt policy](https://github.com/openai/codex/blob/main/codex-rs/sandboxing/src/seatbelt_base_policy.sbpl).

## Native verification

Run from the SDK root on macOS with `sandbox-exec`, Bash, `nc`,
`curl` and Perl available.

```sh
cargo test --locked
```

The tests run real commands against disposable directories and local sockets.
They cover concurrent resource scopes, protected paths, root replacement,
pipes, PTY input and resize, network isolation, and cleanup of a descendant
that has created its own session. A cross-target compilation checks types
only. It cannot verify the active macOS kernel's enforcement.
