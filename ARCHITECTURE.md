# Architecture

This document explains how Vanora Sandbox (`agent-sandbox`) executes a command
from request preparation through process teardown on Windows and Linux, how
failures are handled, and how the crates and wire protocols fit together.

For platform-specific implementation internals, see
[backends/windows/ARCHITECTURE.md](backends/windows/ARCHITECTURE.md) and
[backends/linux/README.md](backends/linux/README.md). For the threat model and
platform limitations, see [SECURITY.md](SECURITY.md).

## Integration surfaces

Both platforms share the same front half (`agent-sandbox-core`): command
validation, environment composition, session reuse, cancellation, and timeout
handling. Hosts reach that engine through one of three surfaces:

1. **In-process Rust library (`agent-sandbox`)** — The primary path used by
   Vanora and Rust hosts. `Sandbox::open` opens the build target's transport
   directly (`WindowsHostTransport` over the broker's named pipe on Windows;
   `LinuxHostTransport` over the in-process engine on Linux) without spawning a
   bridge process.
2. **C ABI (`agent_sandbox::host_client_ffi`)** — A panic-safe C ABI (v1.1)
   around a Rust-opened `Sandbox`, delivering UTF-8 JSON events into
   caller-owned buffers.
3. **JSON-lines bridge executables (`sandbox-bridge.exe`,
   `linux-sandbox-bridge`)** — Standalone processes for non-Rust hosts. Each
   wraps `SandboxHost` behind a shared JSON-lines protocol and maintains its
   session across requests.

Behind the host client, the operating systems diverge. Windows relies on a
privileged broker service (`LocalSystem`) managing a dedicated local account and
kernel security objects. Linux requires no privilege: the host process plans
each command's filesystem view and a helper binary constructs unprivileged
namespaces around the workload.

## Components

| Component | Platform | Runs as | Responsibility |
| --- | --- | --- | --- |
| Host application (e.g., Vanora) | Both | Calling user | Decides when commands run sandboxed, pools `Sandbox` instances for concurrent commands, and handles user approvals for out-of-sandbox actions. |
| Host client (`SandboxHost`) | Both | Calling user (in-process or in bridge) | Validates requests, builds shell command lines and sanitized environments, reuses sessions, enforces timeouts and pre-start cancellation, and guarantees at-most-once dispatch. |
| `sandbox-bridge.exe` / `linux-sandbox-bridge` | Windows / Linux | Calling user | Optional process wrapper for non-Rust hosts translating JSON-lines requests into `SandboxHost` calls and streaming events back. |
| `sandbox-broker.exe` | Windows | `LocalSystem` (Windows service) | Owns every privileged object: per-session logons, write-restricted tokens, NTFS ACLs, WFP firewall filters, private desktops, Job objects, workspace grants, and the crash-recovery journal. |
| `sandbox-runner.exe` | Windows | `VanoraSandboxRuntime` | Lives for one session; derives a per-workload primary token, spawns one command at a time in a Job object (pipes or ConPTY), and tears down its process tree on exit. |
| `sandbox-provisioner.exe` | Windows | Administrator (provisioning) / Calling user (tool roots) | Installs, upgrades, reinstalls, and uninstalls the service and accounts; suggests and synchronizes user-profile tool roots. |
| `linux-sandbox-runner` | Linux | Calling user, then private user namespace | Lives for one command; creates unprivileged namespaces, hands off any `proxy-only` listener socket to the host, builds the read-only mount tree as PID 1, drops capabilities, installs seccomp, runs the command, and kills every remaining child. |
| Confined workload | Both | Windows: `VanoraSandboxRuntime`<br>Linux: calling UID in private userns (zero capabilities, `no_new_privs`) | Executes the registered tool or shell script under the active policy. |

On Windows, the broker is the sole privileged component and the security
boundary between callers and system objects. It learns the caller's identity by
impersonating the named-pipe client on every frame rather than trusting request
fields. On Linux, no component is privileged; isolation rests on unprivileged
namespaces, read-only bind mounts computed before the command exists, dropped
capabilities, and seccomp filters.

## Command lifecycle

### 1. Request and environment preparation

The host submits a `Command` (either a registered tool argv or a shell script)
with an optional working directory, environment variables, `NetworkMode`
(default `Offline`), timeout, stdin payload, PTY flag, and optional
`git_safe_directories`.

`agent-sandbox-core` prepares the invocation before any OS object is touched:

- **Shell resolution**: `Command::shell` selects `DEFAULT_SHELL` (`powershell`
  on Windows, `bash` elsewhere). Shell paths are reduced to their lowercase
  executable name; `powershell`/`pwsh` invocations pass `-NoProfile
  -NonInteractive -Command` with a UTF-8 output encoding preamble; `cmd` uses
  `cmd /d /s /c` on Windows and is refused on other platforms; other registered
  shells use `<shell> -c`.
- **Git safe directories**: Up to two absolute folders (optionally ending in
  `/*`) are encoded into `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` for
  `safe.directory`, and `GIT_CONFIG_COUNT` is always emitted (including `"0"`
  when empty) so inherited host `GIT_CONFIG_*` entries cannot leak in.
- **Environment composition**: Every caller-supplied variable must pass the
  policy's allowlist and secret filter (blocking names containing `TOKEN`,
  `PASSWORD`, `SECRET`, `PRIVATE_KEY`, `CREDENTIAL`, or `API_KEY`). Private
  tool cache and state paths (`.npm-cache`, `.cargo-home`, `.rustup-home`,
  `.pip-cache`, etc.) are anchored under the **workspace root** (falling back to
  `cwd` if no workspace root is set) unless overridden by an allowlisted caller
  value such as `RUSTUP_HOME`. Non-overridable hardening defaults set
  `GIT_CONFIG_GLOBAL` to `NUL` (Windows) or `/dev/null` (Unix),
  `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`, `GIT_PAGER=cat`,
  `PAGER=cat`, `CI=1`, `PYTHONNOUSERSITE=1`, `PYTHONUNBUFFERED=1`, non-interactive
  npm flags, and `CARGO_NET_OFFLINE=true` / `NPM_CONFIG_OFFLINE=true` whenever
  the command runs offline.

### 2. Workspace resolution

- **Windows**: When a client connects to the broker, it requests
  `OpenWorkspace` for the target folder under the selected profile (default
  `workspace`). The transport resolves the folder's canonical path (no reparse
  points or 8.3 short names) and runs `AccessCheck` for `WRITE_DAC` using the
  caller's impersonation token before dispatching an internal
  `CheckedWorkspace` request. The catalog returns the innermost existing
  workspace containing the folder, or derives a new workspace policy from the
  published profile if the folder passes path safety rules (refusing drive
  roots, UNC paths, system folders, whole user profiles, broker directories,
  and 24 protected profile folders — both inside and containing them — with an
  explicit exception for `.vanora\subagent-worktrees\<checkout>`). An outer
  workspace may contain existing inner workspaces and inherits all of their
  `denyRead` and `denyWrite` entries. New workspaces are durably recorded in
  `state\workspaces.json` before any session uses them.
- **Linux**: The workspace is passed directly to `Sandbox::open` (or in the
  bridge request's `workspace` field, optionally pinned by `linux-policy.json`).

### 3. Session creation

If `SandboxHost` does not yet hold an idle session matching `(policy_hash,
network)`, it creates one. Read-only mode is bound into the transport and
resolved policy hash, so writable and read-only sandboxes never share a session.

**Windows** executes seven ordered, journalled stages inside `SessionProvisioner`:

1. **`verify_host`**: Confirms the runtime account SID, runner binary presence,
   and Windows Defender Firewall profile state. (The setup marker and runner
   SHA-256 are verified at service startup.)
2. **`bind_capabilities`**: Allocates random non-SAM SIDs for the session, temp
   directory, and network plan, and looks up or creates the standing per-workspace
   local group (`AgentSandbox-workspace-<key>`).
3. **`create_temp`**: Creates a private directory under
   `C:\ProgramData\Vanora\Sandbox\temp`, performs a dedicated batch logon
   (`LogonUserW`) for the session's unique logon SID, and grants temp access to
   that logon SID and the session temp SID.
4. **`apply_acl`**: Ensures persistent workspace grants, parent delete-child
   guards, and `.git` (root, nested, and submodule) deny-write guards; creates
   `<temp>\home\AppData\{Roaming,Local}` once; applies `denyRead`, exact
   `denyWrite` placeholders, and `denyWrite` denies; starts the read monitor.
5. **`apply_firewall`**: Installs or reference-counts the account's persistent
   WFP filter plan.
6. **`create_runtime`**: Builds the session's write-restricted token (omitting
   the workspace SID for read-only sessions), copies the caller's validated
   `PreferredUILanguages`, and creates a private non-interactive window station
   and desktop.
7. **`runner_handshake`**: Creates the runner pipe and Job object, starts
   `sandbox-runner.exe` suspended with `SystemOnlySecurity` and a restricted
   runner token DACL, assigns it to the Job, resumes it, and verifies
   `SpawnReady` (session ID, PID, policy hash, runner image hash).

Every mutation is journalled before it runs. If any stage fails, completed
stages roll back in reverse order and the command does not start.

**Linux** creates lightweight, unprivileged sessions in-process:

1. Loads `~/.config/vanora/sandbox/linux-policy.json` (plus Vanora `toolRoots`
   when configured), validates root boundaries against sensitive home paths,
   state directories, and policy files, and seals the canonical policy hash. In
   read-only mode, `writeRoots` are cleared so the workspace is bound read-only.
2. Validates that the `linux-sandbox-runner` binary (configured path and
   canonical target) lies outside every writable root and session directory.
3. Creates a private `0700` session directory under
   `~/.local/state/vanora/sandbox/sessions/` with an exclusive `flock`,
   containing `tmp` and `tmp/home`.

Namespaces are created per command rather than held across idle commands.

### 4. Pre-command checks and cancellation

Before launching a command in an active session:

- **Windows**: The broker reacquires the session's idle placeholders, verifies
  session readiness, profile guardian health, and firewall filters by key, and
  confirms that the denied path set and each denied file's volume/file identity
  and DACL still match. If a check fails (for example, an editor replaced
  `.env` via rename while idle), the broker refuses the spawn and `SandboxHost`
  releases the stale session and retries once in a fresh session.
- **Linux**: The engine re-resolves canonical roots and `cwd`, scans `.git`
  paths (top-level, `.gitmodules` submodules, and bounded nested repositories),
  `<workspace>/.vanora`, and `denyWrite`/`denyRead` entries, creates or adopts
  xattr-marked placeholders for missing exact `denyWrite` paths, and builds a
  literal `MountOp` plan.

When called through `Sandbox::run_unless`, the host client checks the caller's
cancellation callback immediately before starting the workload — after Windows
session creation (which may wait for first-time workspace ACL propagation) and
after Linux planning/placeholders, before spawning `linux-sandbox-runner`. A
cancelled request starts no process and keeps the session ready for reuse.

### 5. Execution and streaming

- **Windows**: The broker sends `SpawnRequest` over Runner IPC v1, injecting
  session `TEMP`/`TMP`/`HOME`/`USERPROFILE`/`APPDATA`/`LOCALAPPDATA`,
  `USERNAME`, and machine system variables (`SystemDrive`, `ProgramFiles`,
  `ProgramData`, etc.). The runner validates the request, derives a per-workload
  primary token (`RestrictedToken::for_workload`) granting only `SYSTEM`, the
  session's logon SID, the session SID, and `OWNER RIGHTS: READ_CONTROL`, and
  starts the command in a fresh Job object on pipes or ConPTY. Output streams
  through a bounded channel enforcing `maxOutputBytes`, is coalesced by the
  broker up to 192 KiB per control-pipe read, and uses hex framing on the
  runner pipe (and on the control pipe when the client requests `hex-output`).
- **Linux**: The engine spawns `linux-sandbox-runner` with a cleared
  environment and a `SOCK_SEQPACKET` control socket on fd `3`. The runner
  enters unprivileged `user`, `mount`, `PID`, `IPC`, `UTS`, and `cgroup`
  namespaces (plus `net` for `offline` and `proxy-only`). In `proxy-only`
  mode, it brings up loopback inside the new network namespace, binds
  `127.0.0.1:0`, transfers the listening socket fd to the host via `SCM_RIGHTS`
  before forking init, strips inherited proxy variables, and injects
  `HTTP_PROXY`/`HTTPS_PROXY` pointing at that listener. It then forks PID 1
  (`init`, armed with `PR_SET_PDEATHSIG=SIGKILL`), which builds the read-only
  host bind tree (`MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV`),
  applies the `MountOp` plan via `openat2(..., RESOLVE_NO_SYMLINKS)` and
  `mount_setattr`, mounts fresh `/proc` and minimal `/dev`, calls `pivot_root`,
  sets `RLIMIT_NPROC`, `RLIMIT_CORE=0`, a fresh session keyring, and
  `no_new_privs`, drops all user-namespace capabilities, installs the seccomp
  BPF filter, and executes the command.

Command timeouts are measured from workload start, never including workspace
grant or sandbox setup time.

### 6. Completion and cleanup

When the main process exits, every descendant process (background jobs,
detached children, `nohup`, `setsid`, `start /b`) is terminated and reaped
before completion is reported:

- **Windows**: The runner terminates the command's Job object and waits for all
  processes to exit. Before trusting exit, the broker independently verifies
  the Job's active process list and also enforces a broker-side workload
  deadline (`timeout + 5 s` grace).
- **Linux**: PID 1 sends `SIGKILL` to every remaining process in the PID
  namespace (`kill(-1, SIGKILL)`), reaps them, and reports the exit status; the
  kernel destroys the namespaces when init exits. Any host-side `proxy-only`
  worker is stopped and joined.

Before delivering the terminal event, the backend performs two cleanup steps:

1. **Quarantine**: Files or directories matching a `denyWrite` glob pattern
   (or an unplaceable exact path, or on Windows a replaced denied object
   identity) that appeared during the command are moved to the quarantine folder
   (`C:\ProgramData\Vanora\Sandbox\state\quarantine\<session>` on Windows;
   `~/.local/state/vanora/sandbox/quarantine/<session>` on Linux) with their
   original paths recorded in `manifest.tsv`.
2. **Release placeholders**: Empty exact-path placeholders (such as `.env` or
   `.vanora`) are released between commands unless another active session still
   holds them, so user tools can create those files normally while the sandbox
   is idle.

### 7. Session reuse and termination

A `Sandbox` keeps its sessions open between commands so repeated invocations
avoid session setup overhead. Commands in the same session share the session's
private temp and `HOME` directory.

A `Sandbox` runs at most one command per `NetworkMode` at a time (a second
concurrent command in the same mode fails with `WorkloadStartFailed`, while a
command in a different mode uses its own session). Opening multiple `Sandbox`
instances runs commands concurrently in independent sessions.

When `Sandbox::close()` is called, or when the last clone and `WorkloadHandle`
are dropped:

- **Windows**: Closing the control connection causes the broker to terminate
  the session's runner, delete its temp directory, release its ACL ledger
  references and desktop, and remove its recovery lease. Persistent workspace
  grants and idle WFP filters remain in place until uninstall or plan change.
- **Linux**: The engine releases any held placeholders and removes the session
  directory and its temp folder.

## Failure and recovery behavior

| Failure scenario | System response |
| --- | --- |
| Caller cancels during setup (`run_unless`) | Command never starts; returns `Terminated`; session remains reusable. |
| Caller cancels while running (`WorkloadHandle::cancel`) | Process tree is killed; `SandboxHost` drains the terminal event before reusing the session. Bridges report `exit` code `1`. |
| Caller timeout expires | Command is terminated and fails with `Timeout` (bridges emit `{"type":"timeout"}`); session remains reusable. |
| Policy `timeoutMs` or `maxOutputBytes` exceeded | Command is terminated and fails with `Error`; on Windows, a requested timeout exceeding `timeoutMs` is refused upfront. |
| Denied file replaced while session idle | Windows: pre-spawn verification refuses the command and `SandboxHost` retries once in a new session. Linux: each command builds fresh mounts from current disk state. |
| Idle Windows broker restarts | `Sandbox` detects `Transport`/`BrokerUnavailable` before dispatch, reopens the connection once, and runs the command. Once dispatch may have reached the broker, errors become non-retryable `WorkloadStartFailed` so a command is never executed twice. |
| Host or bridge process crashes | Windows: closing the named pipe makes the broker release all sessions owned by that connection. Linux: closing the control socket makes `linux-sandbox-runner` kill init and tear down the namespace; the next startup reclaims unlocked session dirs and journalled placeholders. |
| Windows broker crashes | Runner Job objects close and kill active workloads. Windows SCM restarts the service (up to bounded retries); on startup the broker replays `recovery.json` and reconciles the profile guardian lease before accepting connections. |
| Linux runner or PID 1 killed | Kernel destroys the PID and mount namespaces; host releases placeholders and reports `Error`. |
| Operating system crash | Windows: broker replays `recovery.json` at boot and adopts or unloads any stale profile hive. Linux: next startup removes unlocked session directories; orphaned placeholders are recognized by their `user.vanora-sandbox-placeholder` xattr and cleaned up safely. |
| Session creation stage fails | Completed stages roll back in reverse order; the command is never run unsandboxed. |

## Authorization and trust boundaries

- **Windows broker boundary**:
  - *Caller identity*: Verified per frame via `ImpersonateNamedPipeClient`;
    only the provisioned user SID at Medium integrity or higher is admitted.
  - *Policy authority*: Administrator-published `state\policies.json` referenced
    by ID and SHA-256 hash. Callers may only narrow limits, roots, network, or
    read-only mode.
  - *Workspace authority*: New folders are opened only when the caller's own
    token holds `WRITE_DAC` on the canonical path and the folder passes
    protected-path rules.
  - *Tool authority*: The first argv element must match a registered tool name
    in the administrator's tool registry.
  - *Session ownership*: Sessions are bound to the creating user SID and
    control-pipe connection (capped at 32 active sessions per caller and 64
    concurrent control connections).
- **Linux namespace boundary**:
  - *Policy authority*: `$XDG_CONFIG_HOME/vanora/sandbox/linux-policy.json` and
    configured `toolRoots`. Callers may only tighten the policy.
  - *Runner integrity*: Writable sessions refuse to start if the runner binary
    or its configured path lies inside any write root or session directory.
  - *Tool authority*: The first argv element must match a registered tool name
    (default system tools or entries in `tools`); arbitrary executable paths
    are rejected.

## Protocols

All protocols are strictly local and open no host network listening ports.

| Boundary | Platform | Wire format and version |
| --- | --- | --- |
| Non-Rust host <-> bridge | Both | JSON lines over stdin/stdout. Requests carry `command`, `cwd`, `shell`, `profile`, `timeout_ms`, `network_access`, `network` (`offline` / `proxy-only` on Linux), `read_only`, `env`, `git_safe_directories`, plus `pipe_name` (Windows) or `workspace` (Linux). `{"type":"cancel"}` cancels an in-flight command. Events stream as `preparing`, `started`, `stdout`, `stderr`, terminal `exit` / `timeout` / `error`, optional `timing` (with `SANDBOX_BRIDGE_TIMING=1`), and `done`, plus `cleanup` on release failure. `--probe` reports backend readiness and supported features (`["read-only"]` on Windows; `["read-only", "proxy-only"]` on Linux). |
| Client <-> broker | Windows | **Control Protocol v2** over local named pipe: 4-byte little-endian length prefix + JSON (max 1 MiB). Opens with `Hello` advertising features (`read-only`, `hex-output`); monotonic sequence numbers and a 1,024-entry request-ID replay window. Messages: `Hello`, `OpenWorkspace`, `ListPolicies`, `ListTools`, `ResolveTool`, `ListRuntimeProfiles`, `ResolveRuntime`, `GetRuntimeStatus`, `CreateSession`, `Spawn`, `ReadEvent`, `WriteStdin`, `CloseStdin`, `Resize`, `Terminate`, `GetStatus`, `ReleaseSession`. |
| Broker <-> runner | Windows | **Runner IPC v1** over private named pipe: same 4-byte length + JSON framing (max 1 MiB). Begins with `SpawnReady` (seq 0) verifying session ID, PID, policy hash, and runner SHA-256; output frames use hex encoding. |
| Host <-> runner | Linux | **Runner Protocol v2** over `AF_UNIX` `SOCK_SEQPACKET` socketpair on fd `3`: one JSON `RunSpec` (max 128 KiB) containing the mount plan, argv, environment, seccomp mode, and limits. For `proxy-only`, runner sends `ProxyListener` + `SCM_RIGHTS` listener fd and waits for `ProxyAck`. Lifecycle messages: `started`, then `exited` or `error`. Workload I/O flows over separate pipes or PTY descriptors. |
| Host <-> C ABI | Both | **Host ABI v1.1** (`agent_sandbox::host_client_ffi`): panic-safe `extern "C"` functions copying JSON-encoded `SandboxEvent`s and UTF-8 error messages into caller-owned buffers. |

## Crates

Dependencies flow strictly in one direction so backends never create cycles
with the facade:

```text
downstream host (e.g., Vanora)
      |
      v
agent-sandbox  ---------->  backends/<target os>
      |                            |
      +----> agent-sandbox-core <--+
```

| Crate | Path | Role |
| --- | --- | --- |
| `agent-sandbox` | `/` | Public portable facade (`Sandbox`, `SandboxConfig`, `Command`, `SandboxProbe`), C ABI (`host_client_ffi`), `agent-sandbox --print-interface` CLI, and optional `windows-programs` / `linux-programs` entry-point re-exports (`programs`). |
| `agent-sandbox-core` | `core/` | Internal portable contract: `SandboxBackend`, `HostTransport`, `SandboxHost`, policy/capability/event types, shell/Git preparation, environment sanitization, and runtime profiles. |
| `windows-agent-sandbox` | `backends/windows/` | Windows broker service, runner, provisioner, bridge, and `WindowsHostTransport`. |
| `linux-agent-sandbox` | `backends/linux/` | Linux in-process engine, runner, managed HTTP proxy, seccomp filters, bridge, and `LinuxHostTransport`. |
| `macos-agent-sandbox` | `backends/macos/` | Fail-closed placeholder refusing all operations on macOS. |
