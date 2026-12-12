# Linux backend guide

The Linux backend starts each workload with system Bubblewrap and a native
seccomp BPF program. It requires an unprivileged, non-setuid installation at
`/usr/bin/bwrap`. No service or privileged provisioning is involved.

Vanora dispatches its own trusted launcher inside the sandbox. Other Rust
hosts can install `linux-sandbox-runner` alongside their executable. Non-Rust
hosts may use the optional `linux-sandbox-bridge` JSON-lines interface.

## What a sandboxed command can and cannot do

| Action | Result |
| --- | --- |
| Create, edit, rename, or delete files inside the workspace | Allowed (`read-only` mode mounts the workspace read-only and drops `writeRoots`) |
| Write through `.git` (top-level, `.gitmodules` submodules, and nested repositories) | Refused: mounted read-only (see [Known limits](#known-limits)) |
| Write through `.env`, `.git` or `.vanora` at a writable root | Refused: mounted read-only, or guarded by a command-scoped placeholder when absent |
| Create a file matching a `denyWrite` glob pattern (e.g., `*.pem`) | Moved to quarantine when the command exits |
| Write outside the workspace, `writeRoots`, and private `/tmp` | Refused: the rest of the filesystem is mounted read-only (`nosuid`, `nodev`) |
| Read your home directory (`~/.ssh`, `~/.aws`, browser profiles, credentials) | Refused: hidden behind an empty read-only `tmpfs` mount |
| Read `/root`, `/run` (D-Bus, Docker, Wayland sockets), `/mnt`, `/media`, `$XDG_RUNTIME_DIR` | Refused: hidden behind empty read-only `tmpfs` mounts (on WSL2 this also hides Windows drives under `/mnt`) |
| Read system directories | `/usr`, `/etc`, `/bin`, `/sbin`, and standard library directories are available read-only. Grant additional tool locations explicitly |
| Connect to the network or resolve hostnames | Refused by default (`offline`: private network namespace + seccomp). `proxy-only` routes allowed destinations through a host-managed HTTP proxy. |
| Listen on `127.0.0.1` | Refused in `offline` mode; in `proxy-only` mode any workload listener remains confined to the sandbox's private network namespace |
| Leave background or detached processes running (`&`, `nohup`, `setsid`) | Killed by sandbox PID 1 when the main process exits |
| Inspect or signal host processes | Refused: isolated PID namespace |
| Escalate privileges (`sudo`, setuid binaries, file capabilities, nested mounts) | Refused: capabilities dropped, `no_new_privs`, `nosuid`, locked mounts, and seccomp mount/namespace syscall denials |
| Exceed `maxProcesses` threads | Refused by `RLIMIT_NPROC`, accounted per user namespace (Linux 5.14+) |

## How a command runs

1. The host resolves the workspace and Linux policy together with the
   application's approved roots and proxy destinations. It captures root
   handles, verifies identities before each launch and rejects unexpected
   substitutions. Exact protected names are reserved before execution.
2. The host executes `/usr/bin/bwrap` with a cleared environment. Bubblewrap
   creates user, PID, mount, IPC, UTS and cgroup namespaces. Only direct
   networking shares the host network namespace. The filesystem starts
   empty. Bubblewrap mounts system runtime directories, fresh `/proc` and
   `/dev`, private temporary directories, then the approved roots and masks.
   The host opens bind sources with `openat2(RESOLVE_NO_SYMLINKS)` and
   passes descriptors using `--bind-fd` and `--ro-bind-fd`.
3. Bubblewrap executes the trusted launcher at `/linux-sandbox-runner` as
   PID 1. It verifies the mount paths, exchanges messages with the host
   through a private socket on fd 3 and hands over any proxy listener.
   It sets resource limits, joins a fresh session keyring and forks once.
   The command child acquires a controlling terminal when requested, closes
   the control socket, enables `no_new_privs`, clears capabilities and
   installs the network-specific syscall filter before `execve`.
4. PID 1 reaps all descendants, including detached jobs, before reporting the
   command's exit status. Cancellation and host death tear down the PID
   namespace via Bubblewrap's `--die-with-parent`. The host drains output,
   stops proxy workers and releases placeholders. The quarantine step covers
   newly created pattern matches and unplaceable custom deny entries.

### Sessions

Each open `Sandbox` (or running `linux-sandbox-bridge`) holds one session per
`(policy_hash, network)` across commands. A session owns a private `0700`
directory under `~/.local/state/vanora/sandbox/sessions/` (`$XDG_STATE_HOME` is
honored) mounted as `/tmp` and `/var/tmp` with `HOME=/tmp/home`, so sequential
commands within a session share `/tmp` and `$HOME` while staying isolated from
other sessions.

## Requirements

- System Bubblewrap at `/usr/bin/bwrap` with `--bind-fd`, `--ro-bind-fd`
  and `--as-pid-1`, including distributions that backport these features.
  The executable and its parent directories must be root-owned
  and protected against group and other writes. The backend never searches
  the workspace or command PATH.
- Linux with `openat2`, `close_range(CLOSE_RANGE_CLOEXEC)`, unprivileged
  user namespaces, seccomp and the other namespaces listed above. Use
  Linux 5.14+ for per-user-namespace process accounting.
- A supported native ABI (`x86_64`, `aarch64`, `loongarch64`, `riscv64`).
  On x86-64 the seccomp filter refuses the x32 ABI.
- Host policy, including any AppArmor profile and enclosing container
  restrictions, must permit the system Bubblewrap launch and syscall filter.
  Check the actual user's readiness result before enabling command execution.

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

Rust hosts call `agent_sandbox::init()` before parsing arguments or starting
threads. The backend uses the host executable and stages a verified copy
outside writable roots when needed. Standalone deployments use
`linux-sandbox-runner` next to the host executable. Only trusted Rust code
can set a different path through `SandboxConfig::runner`.

## Checking readiness

Verify a deployment from the exact user account, AppArmor profile, and
container context in which it will run:

```sh
linux-sandbox-bridge --probe --workspace /path/to/project
```

The command prints one JSON line without modifying the project and exits `0`
when ready (`1` on failure, `2` on invalid arguments). It runs five stages in
order:

1. `namespaces` runs a minimal shell in Bubblewrap with the native offline
   seccomp filter, an isolated PID namespace and a read-only root.
2. `configuration` resolves `HOME`, `XDG_CONFIG_HOME` and `XDG_STATE_HOME`.
3. `runner` verifies the launcher and opens state for recovery.
4. `policy` checks the workspace, applicable root boundaries and launcher
   placement if a workspace was provided.
5. `sandbox` runs a complete launcher handshake and shell command in a
   temporary workspace.

The bridge feature list describes its request vocabulary. A particular
network request still requires authorization. Rust hosts can use
`Sandbox::probe` for the platform check and
`LinuxHostTransport::validate_resources` to preflight an approved policy
without opening persistent state.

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
| `readRoots` | `[]` | Read-only directories exposed inside the sandbox (such as user-installed toolchains). Cannot be `/`, contain `$HOME`, or overlap the state directory, policy files, or sensitive credential paths (`.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`, `.config`, `.cargo/credentials*`, `.vanora`, etc.): list `~/.cargo/bin`, not `~/.cargo`. |
| `writeRoots` | `[]` | Additional writable directories alongside `workspace`. Subject to the same forbidden-path checks as `readRoots`. |
| `hiddenRoots` | `["/home", "/root", "/run", "/mnt", "/media"]` | Directories replaced with empty read-only `tmpfs` mounts. `$HOME` and `$XDG_RUNTIME_DIR` are always appended. `/` is rejected. |
| `denyRead` | `[]` | Exact paths masked inside the sandbox (globs `*`/`?` are rejected; symlinks fail closed). |
| `denyWrite` | `[".env", ".vanora"]` | Exact paths or case-sensitive `*`/`?` patterns (`*` also matches `/`). Every write root protects `.git`, `.env` and `.vanora`, including when this list is empty. |
| `network` | `"offline"` | Host-trusted network policy: `"offline"`, `"proxy-only"`, or `"unrestricted"`. A caller may always request `"offline"`, or the exact mode configured here (`"proxy-only"` requires `"network": "proxy-only"` with `proxyDomains`; `"unrestricted"` does not grant `"proxy-only"`, and `"proxy-only"` cannot request direct networking). |
| `proxyDomains` | `{}` | Destination rules for `"proxy-only"` (must be empty in other modes; duplicate keys are rejected). Empty means no egress. |
| `allowLocalBinding` | `false` | In `"proxy-only"`, permits proxied connections to host loopback only when the destination also has an exact `"allow"` rule in `proxyDomains`. Does not permit other private networks. |
| `maxProcesses` | `4096` | `RLIMIT_NPROC` ceiling inside the sandbox (Linux counts threads). |
| `maxOutputBytes` | `67108864` (64 MiB) | Combined stdout/stderr byte limit per command. |
| `timeoutMs` | `1800000` (30 min) | Maximum command wall-clock duration. |
| `environmentAllow` | built-in allowlist | Replaces the default list of environment variable names a command may receive. |
| `tools` | `bash`, `sh`, `dash`, `zsh`, `git`, `node`, `python3` (from `/usr/local/bin`, `/usr/bin`, `/bin`) | Maps registered command names to absolute executable paths; entries add to or override defaults. |

**Notes on `toolRoots` and `denyWrite` globs:**

- Vanora resolves `toolRoots` once and supplies them to the SDK via
  `ResourcePolicy`. Standalone bridge users should place tool directories
  in `readRoots` in the Linux policy. A scoped grant adds only the approved
  read and write directories for its sandbox instance. Read-only and tool
  grants cannot overlap writable directories. Close a one-shot instance as
  soon as its command ends.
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

- **Namespace & socket isolation**: Bubblewrap creates a private network
  namespace with no route to the host network. PID 1 binds a TCP listener on
  `127.0.0.1:0`, and passes that listener fd to the host process via
  `SCM_RIGHTS` before forking the workload. Seccomp (`ProxyRouted` mode) restricts
  `socket()` to `AF_INET`/`AF_INET6` and `socketpair()` to `AF_UNIX`
  stream/seqpacket, blocking standalone host Unix-socket connections.
- **Proxy environment injection**: The runner strips inherited proxy variables
  and sets `HTTP_PROXY`, `http_proxy`, `HTTPS_PROXY`, and `https_proxy` to the
  sandbox loopback listener. Changing proxy variables inside the command cannot
  open an alternate outbound route.
- **Per-call destinations** are exact `NetworkTarget { host, port }` pairs.
  Each target must pass the trusted `proxyDomains` policy. With scoped
  destinations, even another port on an allowed host is denied. The
  standalone bridge uses the host policy without an additional target list.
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

Each JSON line accepts the following request fields.

| Field | Meaning |
| --- | --- |
| `command`, `cwd` | Required command string and working directory. |
| `workspace` | Optional project root, defaulting to `cwd`. Must match a pinned `workspace` in `linux-policy.json`. |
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
| Host or bridge killed (`SIGKILL` / crash) | Bubblewrap terminates PID 1 on parent death, destroying the PID namespace. The next startup cleans up the unlocked session directory and placeholders. |
| Bubblewrap monitor or sandbox PID 1 killed | Kernel destroys the namespace; the host reports `error`, releases placeholders, and keeps the session usable. |
| `--parent-pid` process exits | Bridge cancels any active command, releases the session, and exits. |
| Operating system crash | Next startup deletes unlocked session directories; orphaned placeholders are reclaimed via their xattr marker on next use. |

## Known limits

- **Shared host UID**: Isolation relies on namespaces, mounts, capability
  drops, and seccomp rather than a distinct OS account.
- **Protected aliases** cause startup refusal when protected files, including
  children of protected directories, have multiple hard links. A mount at or
  below a directory grant also causes a refusal. Keep trusted
  tools and grants on filesystems where path identities are stable.
- **Workspace scanning** visits real directories under each writable root for
  nested repositories and existing protected entries. Very large build caches
  can increase startup cost. Missing reserved names get placeholders at the
  writable root itself. A non-repository can temporarily contain an empty
  `.git` file, which may affect Git's discovery of parent repositories.
- **Runtime visibility** includes system configuration under `/etc` and the
  installed runtime under `/usr`. Avoid keeping credentials in these locations.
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
