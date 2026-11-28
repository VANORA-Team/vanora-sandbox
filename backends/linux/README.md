# Linux backend guide

The Linux backend confines each command in fresh, unprivileged Linux
namespaces with dropped capabilities and seccomp BPF syscall filtering. It
requires no root privileges, no setuid helper, no background daemon, and no
host installation step.

Rust hosts (including Vanora) run the backend in-process via `agent-sandbox`
and ship `linux-sandbox-runner` alongside their executable. Non-Rust hosts can
drive the same engine through `linux-sandbox-bridge`, which implements the
shared JSON-lines protocol ([ARCHITECTURE.md](../../ARCHITECTURE.md#protocols)).

## What a sandboxed command can and cannot do

| Action | Result |
| --- | --- |
| Create, edit, rename, or delete files inside the workspace | Allowed (`read-only` mode mounts the workspace read-only and drops `writeRoots`) |
| Write through `.git` (top-level, `.gitmodules` submodules, and bounded nested repositories) | Refused: mounted read-only (see [Known limits](#known-limits)) |
| Write through `<workspace>/.env` or `<workspace>/.vanora` | Refused: mounted read-only, or guarded by a command-scoped placeholder when absent |
| Create a file matching a `denyWrite` glob pattern (e.g., `*.pem`) | Moved to quarantine when the command exits |
| Write outside the workspace, `writeRoots`, and private `/tmp` | Refused: the rest of the filesystem is mounted read-only (`nosuid`, `nodev`) |
| Read your home directory (`~/.ssh`, `~/.aws`, browser profiles, credentials) | Refused: hidden behind an empty read-only `tmpfs` mount |
| Read `/root`, `/run` (D-Bus, Docker, Wayland sockets), `/mnt`, `/media`, `$XDG_RUNTIME_DIR` | Refused: hidden behind empty read-only `tmpfs` mounts (on WSL2 this also hides Windows drives under `/mnt`) |
| Read system directories (`/usr`, `/etc`, `/opt`) | Allowed, read-only |
| Connect to the network or resolve hostnames | Refused by default (`offline`: private network namespace + seccomp). `proxy-only` routes allowed destinations through a host-managed HTTP proxy. |
| Listen on `127.0.0.1` | Refused in `offline` mode; in `proxy-only` mode any workload listener remains confined to the sandbox's private network namespace |
| Leave background or detached processes running (`&`, `nohup`, `setsid`) | Killed by sandbox PID 1 when the main process exits |
| Inspect or signal host processes | Refused: isolated PID namespace |
| Escalate privileges (`sudo`, setuid binaries, file capabilities, nested mounts) | Refused: capabilities dropped, `no_new_privs`, `nosuid`, locked mounts, and seccomp mount/namespace syscall denials |
| Exceed `maxProcesses` threads | Refused by `RLIMIT_NPROC`, accounted per user namespace (Linux 5.14+) |

## How a command runs

```text
Host (`agent-sandbox` in-process, or `linux-sandbox-bridge`)
   |  policy resolution, mount planning, placeholders, optional HTTP proxy
   |  SOCK_SEQPACKET control socket (fd 3, Runner Protocol v2) + stdio / PTY
   v
linux-sandbox-runner (monitor, unprivileged)
   |  unshare: user, mount, PID, IPC, UTS, cgroup [, net]
   |  (proxy-only: binds sandbox loopback listener & hands fd via SCM_RIGHTS)
   v
init (PID 1 inside sandbox, PR_SET_PDEATHSIG=SIGKILL)
   |  builds read-only mount tree via openat2(RESOLVE_NO_SYMLINKS) + mount_setattr + pivot_root
   |  sets RLIMIT_NPROC, RLIMIT_CORE=0, fresh session keyring, no_new_privs
   |  drops all userns capabilities, installs seccomp BPF filter
   v
Confined command (e.g. bash -c <command>)
```

1. **The host computes the entire plan.** It resolves `linux-policy.json` (plus
   configured tool roots), canonicalizes roots, scans `.git` (top-level,
   `.gitmodules` submodules, and bounded nested repositories), `<workspace>/.vanora`,
   and `denyWrite`/`denyRead` paths, creates or adopts missing-file placeholders,
   and emits a literal list of `MountOp` instructions. `linux-sandbox-runner`
   validates canonical paths and makes no policy decisions.
2. **The runner creates unprivileged namespaces.** Started with a cleared
   environment, the monitor process calls `unshare` for `user`, `mount`, `PID`,
   `IPC`, `UTS`, and `cgroup` namespaces (plus `net` for `offline` and
   `proxy-only`), maps only the calling UID and GID (`setgroups = deny`), and —
   in `proxy-only` mode — binds a loopback listener inside the new network
   namespace and hands its file descriptor to the host over `SCM_RIGHTS` before
   forking init.
3. **PID 1 builds the filesystem view and hardens the process.** Init binds the
   host root read-only (`MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV`),
   mounts the session's private `/tmp` and `/var/tmp`, hides `hiddenRoots`
   behind empty read-only `tmpfs` mounts, binds write roots read-write (or
   workspace read-only in a read-only session), binds read roots read-only,
   applies read-only bind mounts to `.git`, `.vanora`, `denyWrite` matches, and
   placeholders, masks `denyRead` paths, mounts fresh `/proc` and minimal
   read-only `/dev`, and detaches the old root with `pivot_root`. Every source
   and target is opened via `openat2` (`O_PATH | O_NOFOLLOW`,
   `RESOLVE_NO_SYMLINKS`) and applied via `/proc/self/fd` and `mount_setattr`.
   Before `execve`, the child drops all ambient, bounding, effective, permitted,
   and inheritable capabilities, locks `SECBIT_NOROOT`, enables `no_new_privs`,
   sets `RLIMIT_NPROC` and `RLIMIT_CORE=0`, joins an empty session keyring, and
   installs the mode-specific seccomp BPF filter.
4. **Init reaps the entire process tree.** When the main command exits, init
   kills every remaining process in the PID namespace (`kill(-1, SIGKILL)`),
   reaps them, and reports the exit status. If the host control socket closes,
   the monitor kills init; if the monitor dies, `PR_SET_PDEATHSIG=SIGKILL`
   kills init and the kernel tears down all namespaces.
5. **The host finalizes cleanup.** It drains output, stops any `proxy-only`
   proxy workers, quarantines newly appeared `denyWrite` pattern matches and
   unplaceable exact paths, and releases idle placeholders.

### Sessions

Each open `Sandbox` (or running `linux-sandbox-bridge`) holds one session per
`(policy_hash, network)` across commands. A session owns a private `0700`
directory under `~/.local/state/vanora/sandbox/sessions/` (`$XDG_STATE_HOME` is
honored) mounted as `/tmp` and `/var/tmp` with `HOME=/tmp/home`, so sequential
commands within a session share `/tmp` and `$HOME` while staying isolated from
other sessions.

## Requirements

- **Kernel**: Linux **5.12** or newer (`openat2` and `mount_setattr`; per-user-namespace
  `RLIMIT_NPROC` accounting requires Linux 5.14+).
- **Architectures**: `x86_64`, `aarch64`, `loongarch64`, and `riscv64` (native
  ABI seccomp BPF filters; `x32` ABI is blocked on `x86_64`).
- **Unprivileged user namespaces**: Host policy (such as Ubuntu 24.04+ AppArmor
  user-namespace restrictions or container runtime settings) must permit
  unprivileged user namespace creation in **both** startup contexts:
  1. the calling host process (e.g., `vanora`, an application embedding
     `agent-sandbox`, or `linux-sandbox-bridge`), which performs a forked
     namespace readiness check without executing the runner; and
  2. `linux-sandbox-runner`, which creates namespaces for each command.

  An AppArmor profile that grants user-namespace creation only to
  `linux-sandbox-runner` does not authorize the host readiness probe. If
  namespace creation is denied, the backend fails closed and refuses to run
  commands rather than falling back to unsandboxed execution.

## Building

Requires Rust 1.85 or newer:

```sh
cargo build --release --locked -p linux-agent-sandbox \
  --bin linux-sandbox-runner --bin linux-sandbox-bridge
```

Install the built binaries in a trusted directory **outside** the workspace and
every sandbox-writable root. Do not point a sandbox at `target/release` inside
a repository checkout that is also a writable workspace: writable sessions
refuse to start if the runner's configured path or resolved target lies inside
any write root or session directory.

By default, the host locates `linux-sandbox-runner` next to its own executable.
Set `VANORA_SANDBOX_RUNNER` (or `SandboxConfig::runner`) to an absolute trusted
path to override this location.

## Checking readiness

Verify a deployment from the exact user account, AppArmor profile, and
container context in which it will run:

```sh
linux-sandbox-bridge --probe --workspace /path/to/project
```

The command prints one JSON line without modifying the project and exits `0`
when ready (`1` on failure, `2` on invalid arguments). It runs five stages in
order:

1. `namespaces` — forks from the calling process to test user/mount/PID/network
   namespace creation under the active host policy.
2. `configuration` — loads environment paths (`HOME`, `XDG_CONFIG_HOME`,
   `XDG_STATE_HOME`, `VANORA_SANDBOX_RUNNER`, `VANORA_AGENT_DIR`).
3. `runner` — confirms `linux-sandbox-runner` is an executable regular file and
   opens the state directory (running stale-session recovery).
4. `policy` — (when `--workspace` is provided) resolves and validates the
   workspace policy and checks that the runner is outside all write roots.
5. `sandbox` — executes `sh -c 'exit 0'` in an isolated scratch directory under
   the system temp folder.

A successful probe also lists `"features": ["read-only", "proxy-only"]`.

Rust hosts embedding `agent-sandbox` can call `Sandbox::probe(&config)` for a
lightweight check that verifies runner availability and namespace support
without opening the state directory or validating workspace policy.

## Configuration

Host-enforced Linux policy lives at
`~/.config/vanora/sandbox/linux-policy.json` (`$XDG_CONFIG_HOME` is honored).
All fields are optional, unknown fields are rejected, relative paths resolve
against `workspace`, and `~/` expands against `$HOME`. The file is re-read when
a new session is created.

```json
{
  "readRoots": ["~/.cargo/bin", "~/.rustup", "~/.nvm/versions/node/v22"],
  "writeRoots": [],
  "hiddenRoots": ["/home", "/root", "/run", "/mnt", "/media"],
  "denyRead": [],
  "denyWrite": [".env", ".vanora", "certs/*.pem"],
  "network": "offline",
  "maxProcesses": 4096,
  "maxOutputBytes": 67108864,
  "timeoutMs": 1800000,
  "tools": {
    "pwsh": "/opt/microsoft/powershell/7/pwsh"
  }
}
```

| Field | Default | Meaning |
| --- | --- | --- |
| `workspace` | from host / request | Pins the workspace path. Must be absolute or `~/...` if specified. |
| `readRoots` | `[]` | Read-only directories re-exposed inside `hiddenRoots` (such as user-installed toolchains). Cannot be `/`, contain `$HOME`, or overlap the state directory, policy files, or sensitive credential paths (`.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`, `.config`, `.cargo/credentials*`, `.vanora`, etc.): list `~/.cargo/bin`, not `~/.cargo`. |
| `writeRoots` | `[]` | Additional writable directories alongside `workspace`. Subject to the same forbidden-path checks as `readRoots`. |
| `hiddenRoots` | `["/home", "/root", "/run", "/mnt", "/media"]` | Directories replaced with empty read-only `tmpfs` mounts. `$HOME` and `$XDG_RUNTIME_DIR` are always appended. `/` is rejected. |
| `denyRead` | `[]` | Exact paths masked inside the sandbox (globs `*`/`?` are rejected; symlinks fail closed). |
| `denyWrite` | `[".env", ".vanora"]` | Exact paths or case-sensitive `*`/`?` patterns (`*` also matches `/`). `<workspace>/.vanora` and existing `.git` paths (top-level, `.gitmodules` submodules, and bounded nested repositories) are always mounted read-only. |
| `network` | `"offline"` | Host-trusted network policy: `"offline"`, `"proxy-only"`, or `"unrestricted"`. A caller may always request `"offline"`, or the exact mode configured here (`"proxy-only"` requires `"network": "proxy-only"` with `proxyDomains`; `"unrestricted"` does not grant `"proxy-only"`, and `"proxy-only"` cannot request direct networking). |
| `proxyDomains` | `{}` | Destination rules for `"proxy-only"` (must be empty in other modes; duplicate keys are rejected). Empty means no egress. |
| `allowLocalBinding` | `false` | In `"proxy-only"`, permits proxied connections to host loopback only when the destination also has an exact `"allow"` rule in `proxyDomains`. Does not permit other private networks. |
| `maxProcesses` | `4096` | `RLIMIT_NPROC` ceiling inside the sandbox (Linux counts threads). |
| `maxOutputBytes` | `67108864` (64 MiB) | Combined stdout/stderr byte limit per command. |
| `timeoutMs` | `1800000` (30 min) | Maximum command wall-clock duration. |
| `environmentAllow` | built-in allowlist | Replaces the default list of environment variable names a command may receive. |
| `tools` | `bash`, `sh`, `dash`, `zsh`, `git`, `node`, `python3` (from `/usr/local/bin`, `/usr/bin`, `/bin`) | Maps registered command names to absolute executable paths; entries add to or override defaults. |

**Notes on `toolRoots` and `denyWrite` globs:**

- The Linux backend automatically merges `toolRoots` from
  `$VANORA_AGENT_DIR/sandbox.json` (default `~/.vanora/agent/sandbox.json`)
  into `readRoots`. If your Vanora configuration stores `toolRoots` in
  `~/.vanora/sandbox.json`, list those folders directly in `readRoots` inside
  `linux-policy.json` (or set `VANORA_AGENT_DIR` to `~/.vanora`).
- Exact `denyWrite` entries cost no directory scan. Glob patterns walk writable
  roots before and after each command; prefer patterns with a literal directory
  prefix (such as `certs/*.pem`) rather than leading wildcards (such as
  `*.pem`) so the walk skips unrelated directories like `node_modules` and
  `target`.
- Files quarantined after a command are stored in
  `~/.local/state/vanora/sandbox/quarantine/<session>/` with original paths
  recorded in `manifest.tsv`. Across filesystems (`EXDEV`), regular files are
  copied and unlinked while directories are removed.

### Proxy-only egress

To allow controlled outbound HTTP/HTTPS access without granting direct host
networking, set `"network": "proxy-only"` with an allowlist in
`linux-policy.json` and request `proxy-only` from the host:

```json
{
  "network": "proxy-only",
  "proxyDomains": {
    "index.crates.io": "allow",
    "static.crates.io": "allow",
    "*.github.com": "allow",
    "gist.github.com": "deny"
  }
}
```

How `proxy-only` works:

- **Namespace & socket isolation**: The runner creates a private network
  namespace with no route to the host network, binds a TCP listener on
  `127.0.0.1:0`, and passes that listener fd to the host process via
  `SCM_RIGHTS` before forking init. Seccomp (`ProxyRouted` mode) restricts
  `socket()` to `AF_INET`/`AF_INET6` and `socketpair()` to `AF_UNIX`
  stream/seqpacket, blocking standalone host Unix-socket connections.
- **Proxy environment injection**: The runner strips inherited proxy variables
  and sets `HTTP_PROXY`, `http_proxy`, `HTTPS_PROXY`, and `https_proxy` to the
  sandbox loopback listener. Changing proxy variables inside the command cannot
  open an alternate outbound route.
- **Rule syntax** (up to 4,096 rules; `"deny"` always takes precedence over
  `"allow"`; default deny):
  - Exact hostname or public IP literal (e.g., `"index.crates.io"`, `"[2606:4700:4700::1111]"`)
  - `*.example.com` — matches one subdomain label only (excludes apex)
  - `**.example.com` — matches the apex and all descendant subdomains
  - `*` — valid only for `"allow"` (prefer narrow domain rules)
- **Supported HTTP surface**: HTTP/1.0 and HTTP/1.1 `CONNECT host:port`
  tunnels and bodyless `http://` `GET`/`HEAD` requests (max 16 KiB header).
  `POST`/`PUT`/`DELETE`/`PATCH`/`OPTIONS`, request bodies, `Transfer-Encoding`,
  and `Upgrade` are rejected; the proxy does not follow redirects (passing
  `3xx` responses back to the client so any redirected target is checked
  against `proxyDomains`). Forwarded headers are restricted to a small
  allowlist (`accept`, `accept-encoding`, `accept-language`, `authorization`,
  `cookie`, `if-modified-since`, `if-none-match`, `range`, `user-agent`).
- **DNS and IP validation**: The host resolves names with a trailing dot (no
  search-suffix expansion) and rejects the entire answer if **any** returned
  address is non-public (blocking loopback, RFC 1918, CGNAT `100.64.0.0/10`,
  link-local, multicast, ULA, IPv4-mapped IPv6, NAT64, and reserved ranges).
  The host dials strictly from the vetted IP list. With
  `"allowLocalBinding": true`, exact `"allow"` rules for `localhost` or a
  loopback IP literal may reach host loopback; wildcard rules never unlock
  loopback, and other private networks remain blocked.
- **No silent fallback**: If the host policy does not allow `proxy-only`, or if
  the proxy fails, the command fails closed and never falls back to direct
  networking.

## Terminals

Hosts embedding `agent-sandbox` or `linux-agent-sandbox` can request a
pseudo-terminal with `Command::tty(true)` (`linux-sandbox-bridge` always runs
commands over pipes):

- The host opens a PTY pair (`posix_openpt`), sets the slave as standard input,
  output, and error, and the confined child calls `setsid()` and `TIOCSCTTY`
  (failing closed if acquiring the controlling terminal fails), enabling job
  control and `Ctrl+C`.
- A terminal merges stderr into stdout, echoes input, and translates `\n` to
  `\r\n`.
- `write_stdin` sends bytes to the PTY master; `close_stdin` closes only the
  host writer handle (PTYs cannot be half-closed — send `0x04` / `Ctrl+D` for
  EOF, or rely on timeout/cancellation).
- `resize(rows, cols)` applies `TIOCSWINSZ` (both dimensions must be non-zero).

Confinement is identical between pipes and PTYs.

## Using the bridge

Non-Rust hosts can drive the Linux backend through `linux-sandbox-bridge`:

```sh
echo '{"command":"cargo check","cwd":"/path/to/project","workspace":"/path/to/project","timeout_ms":120000}' \
  | linux-sandbox-bridge --parent-pid $$
```

CLI flags:

- `--probe [--workspace <dir>]` — checks readiness and exits.
- `--parent-pid <pid>` — monitors the parent process (via `pidfd_open`, with
  `kill(pid, 0)` fallback only if `pidfd_open` is unsupported) and cancels any
  running command, releases the session, and exits if the parent disappears.

Request JSON fields (one JSON object per line; unknown Windows fields such as
`pipe_name` are ignored):

| Field | Meaning |
| --- | --- |
| `command`, `cwd` | Required command string and working directory. |
| `workspace` | Optional project root (overridden if `linux-policy.json` pins `workspace`; defaults to `cwd`). |
| `shell` | `bash` (default), `sh`, `zsh`, `dash`, or `powershell`/`pwsh` (mapped to registered `pwsh`). Path inputs use basename only; `cmd` is refused. |
| `network` | Optional `"offline"` or `"proxy-only"`. Overrides `network_access`. |
| `network_access` | Legacy boolean; `true` requests `unrestricted` (granted only when host policy sets `"network": "unrestricted"`). Keep omitted or `false` when using `network`. |
| `read_only` | Optional boolean. When `true`, mounts the workspace read-only, drops `writeRoots`, and creates no placeholders. |
| `timeout_ms` | Optional per-command timeout counted from `started`. |
| `env` | Optional string map; bridge forwards `PATH`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TERM`, `TZ`, `CI`, and `RUSTUP_HOME`. Setting `VANORA_SANDBOX_SHELL` inside `env` overrides `shell` and is stripped before forwarding. |
| `git_safe_directories` | Optional array of up to two absolute paths (optional trailing `/*`). |
| `profile` | Optional; only `"workspace"` is valid. |

Send `{"type":"cancel"}` on stdin to cancel an in-flight command. The bridge
emits `preparing`, `started`, `stdout`, `stderr`, terminal `exit` (`1` on
cancel, `128 + signal` on signal) / `timeout` / `error`, optional `timing`
(when `SANDBOX_BRIDGE_TIMING=1`), and `done`, plus `cleanup` if session release
fails.

### Differences between the Linux and Windows bridges

| Behavior | `sandbox-bridge.exe` (Windows) | `linux-sandbox-bridge` (Linux) |
| --- | --- | --- |
| Command stdin | Left open | Closed immediately (EOF) |
| Session authority | Broker service (reconnects once on idle restart) | In-process engine |
| Default `shell` | `powershell` (`bash` and `cmd` also supported) | `bash` (`powershell` maps to `pwsh`; `cmd` refused) |
| Forwarded `env` keys | `PATH`, `PATHEXT`, `SYSTEMROOT`, `COMSPEC`, `TEMP`, `TMP`, `CI`, `RUSTUP_HOME` | `PATH`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TERM`, `TZ`, `CI`, `RUSTUP_HOME` |
| Workspace selection | Resolved by broker from `cwd` (`OpenWorkspace`) | `workspace` field (or `linux-policy.json`) |
| `--probe` features | `["read-only"]` | `["read-only", "proxy-only"]` |
| `read_only` enforcement | Write-restricted token omits workspace SID | Read-only bind mounts (nothing on host writable) |

## Crash recovery

Kernel namespaces clean up automatically when processes exit. On-disk state
(session directories and exact-path placeholders) is recovered automatically:

- Each session holds an exclusive `flock` on its directory under
  `~/.local/state/vanora/sandbox/sessions/`. On startup, any session whose lock
  is free has its journalled placeholders released and its directory deleted.
- Placeholders are created under temporary names (`.vanora-placeholder-<uuid>`),
  tagged with the extended attribute `user.vanora-sandbox-placeholder`
  identifying their session, recorded in `journal.json`, and renamed into place
  with `RENAME_NOREPLACE`.
- If an operating system crash loses an unflushed journal, a subsequent command
  needing the path identifies and removes the orphan only when the file is a
  regular zero-byte file bearing a valid placeholder xattr whose owning session
  lock is free and which no other session holds. User files are never removed.

| Event | Outcome |
| --- | --- |
| Host or bridge killed (`SIGKILL` / crash) | Closing the control socket causes `linux-sandbox-runner` to kill init and collapse the namespaces. The next startup cleans up the unlocked session directory and placeholders. |
| Runner monitor or sandbox PID 1 killed | Kernel destroys the namespace; the host reports `error`, releases placeholders, and keeps the session usable. |
| `--parent-pid` process exits | Bridge cancels any active command, releases the session, and exits. |
| Operating system crash | Next startup deletes unlocked session directories; orphaned placeholders are reclaimed via their xattr marker on next use. |

## Known limits

- **Shared host UID**: Isolation relies on namespaces, mounts, capability
  drops, and seccomp rather than a distinct OS account.
- **Path-based write protection vs. aliases**: Read-only bind mounts protect
  the mounted path, not pre-existing hard links or bind mounts pointing to the
  same inode inside writable roots. Use `read-only` mode or a disposable copy
  when running untrusted workloads.
- **Denylist read hiding**: Everything outside `hiddenRoots` and `denyRead`
  readable by your account remains readable inside the sandbox.
- **Bounded nested `.git` scan**: Undeclared nested repositories deeper than
  depth 4, past 10,000 entries / 50 ms, or inside skipped build/cache folders
  (`node_modules`, `target`, `.venv`, `.cache`, etc.) are not auto-protected,
  and `.vanora` is auto-protected only in `workspace` (not extra `writeRoots`).
- **`unrestricted` networking exposes host Unix sockets**: When host policy
  explicitly enables `unrestricted` networking, commands share the host network
  namespace and may connect to abstract or non-hidden filesystem Unix sockets.
- **`proxy-only` scope**: `CONNECT` is an opaque TCP tunnel (no TLS SNI or
  payload inspection), only `CONNECT` and bodyless `GET`/`HEAD` are supported,
  and `allowLocalBinding` exposes host loopback services for exact-allowed
  loopback rules.
- **Post-command quarantine**: Newly created `denyWrite` glob matches exist
  until the command exits; across filesystems (`EXDEV`), quarantined
  directories are removed rather than copied.
- **User xattrs for OS-crash orphans**: Filesystems without `user.*` extended
  attributes fall back to journal-only placeholder tracking.
- **Tools under hidden folders**: Executables reached via symlinks inside
  hidden folders require their link target's directory to be listed in
  `readRoots`.
