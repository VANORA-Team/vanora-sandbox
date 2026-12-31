# Linux backend guide

The Linux backend starts each workload with system Bubblewrap and a native
seccomp BPF program. It requires an unprivileged, non-setuid installation at
`/usr/bin/bwrap`. No service or privileged provisioning is involved.

Call `agent_sandbox::init()` at the start of the host's `main`, before
parsing arguments or starting threads. The [Rust API](../../../README.md#embedding-as-a-rust-library)
uses the same executable for the host and the sandbox's PID 1 launcher.

## What a sandboxed command can and cannot do

| Action | Result |
| --- | --- |
| Create, edit, rename, or delete files inside the workspace | Allowed in workspace-write mode. Read-only mode mounts the workspace and policy `writeRoots` read-only. |
| Write through an existing `.git` entry or its linked Git metadata | Refused for protected repositories and worktrees (see [Known limits](#known-limits)) |
| Write through `.git` or `.agent-sandbox` at a writable root | Refused: mounted read-only, or guarded by a command-scoped placeholder when absent |
| Create a repository in the directory of a submodule | Refused: the directory is mounted read-only until it has a repository |
| Rename or remove a directory that contains a protected entry | Refused: the directory is a mount point (see [Known limits](#known-limits)) |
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
3. Bubblewrap mounts the host executable read-only at the internal path
   `/linux-sandbox-runner`. If a writable root contains the executable,
   the backend first stages a verified copy in private state and removes
   copies of other builds that no process uses. Bubblewrap
   starts that executable as PID 1. The embedded launcher verifies the
   mount paths, exchanges messages with the host through a private socket
   on fd 3 and hands over any proxy listener.
   It sets resource limits, joins a fresh session keyring and forks once.
   The command child acquires a controlling terminal when requested, closes
   the control socket, enables `no_new_privs`, clears capabilities and
   installs the network-specific syscall filter before `execve`.
4. PID 1 reaps all descendants, including detached jobs, before reporting the
   command's exit status. Cancellation and host death tear down the PID
   namespace. The host drains output, stops proxy workers, releases
   placeholders and quarantines new matches for `denyWrite` glob patterns.

### Sessions

Each open `Sandbox` can reuse an idle session for the same
`(policy_hash, network)` across commands. A session owns a private `0700`
directory under `~/.local/state/agent-sandbox/sessions/` (`$XDG_STATE_HOME` is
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
- A supported native ABI (`x86_64`, `aarch64`, `loongarch64`, `powerpc64le`, `riscv64`).
  On x86-64 the seccomp filter refuses the x32 ABI.
- Host policy, including any AppArmor profile and enclosing container
  restrictions, must permit the system Bubblewrap launch and syscall filter.
  Check the actual user's readiness result before enabling command execution.

## Checking readiness

Run `Sandbox::probe(&config)` under the user account, AppArmor profile and
container restrictions that will apply to real commands. The probe validates
the workspace, resource grants and launcher location. It also runs a shell
under Bubblewrap with the native offline seccomp filter. It does not create
a session or stage the executable. A process remembers a check that passed.
One that failed runs again, so the host can be repaired without a restart.

Open the same configuration with `Sandbox::open(config)` and check
`Sandbox::capabilities` before dispatch. Direct networking and managed
proxy access require separate policy approval and runtime checks.

Run `cargo test --locked` from the SDK root. The [Linux tests](tests.rs)
exercise real namespaces, mounts, process cleanup, terminal I/O and network
isolation.

## Configuration

These paths and the protected `.agent-sandbox` name assume the default
[host layout](../../../README.md#deployment).

Host-enforced Linux policy lives at
`~/.config/agent-sandbox/linux-policy.json` (`$XDG_CONFIG_HOME` is honored).
All fields are optional, unknown fields are rejected, relative paths resolve
against `workspace`, and `~/` expands against `$HOME`. The file is re-read when
a new session is created.

```json
{
  "readRoots": ["~/.cargo/bin", "~/.rustup", "~/.nvm/versions/node/v22"],
  "writeRoots": [],
  "hiddenRoots": ["/home", "/root", "/run", "/mnt", "/media"],
  "denyRead": [],
  "denyWrite": [".env", ".agent-sandbox", "certs/*.pem"],
  "network": "offline",
  "maxProcesses": 4096,
  "tools": {
    "pwsh": "/opt/microsoft/powershell/7/pwsh"
  }
}
```

| Field | Default | Meaning |
| --- | --- | --- |
| `workspace` | from `SandboxConfig` | Pins the workspace path. Must be absolute or `~/...` if specified. |
| `readRoots` | `[]` | Read-only directories exposed inside the sandbox (such as user-installed toolchains). Cannot be `/`, contain `$HOME`, or overlap the state directory, policy files, or sensitive credential paths (`.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`, `.config`, `.cargo/credentials*`, `.agent-sandbox`, etc.): list `~/.cargo/bin`, not `~/.cargo`. |
| `writeRoots` | `[]` | Additional writable directories alongside `workspace`. Subject to the same forbidden-path checks as `readRoots`. |
| `hiddenRoots` | `["/home", "/root", "/run", "/mnt", "/media"]` | Directories replaced with empty read-only `tmpfs` mounts. `$HOME` and `$XDG_RUNTIME_DIR` are always appended. `/` is rejected. |
| `denyRead` | `[]` | Exact paths masked inside the sandbox (globs `*`/`?` are rejected; symlinks inside a writable root fail closed). |
| `denyWrite` | `[]` | Exact paths or case-sensitive `*`/`?` patterns (`*` also matches `/`). Every write root protects `.git` and `.agent-sandbox`, including when this list is empty. |
| `network` | `"offline"` | Host-trusted network policy: `"offline"`, `"proxy-only"`, or `"unrestricted"`. A caller may always request `"offline"`, or the exact mode configured here (`"proxy-only"` requires `"network": "proxy-only"` with `proxyDomains`; `"unrestricted"` does not grant `"proxy-only"`, and `"proxy-only"` cannot request direct networking). |
| `proxyDomains` | `{}` | Destination rules for `"proxy-only"` (must be empty in other modes; duplicate keys are rejected). Empty means no egress. |
| `allowLocalBinding` | `false` | In `"proxy-only"`, permits proxied connections to host loopback only when the destination also has an exact `"allow"` rule in `proxyDomains`. Does not permit other private networks. |
| `maxProcesses` | `4096` | `RLIMIT_NPROC` ceiling inside the sandbox (Linux counts threads). |
| `maxOutputBytes` | no limit | Ends a command whose stdout and stderr together exceed this many bytes. |
| `timeoutMs` | no limit | Ends a command after this wall-clock duration, even if the caller set a longer timeout or none. |
| `environmentAllow` | built-in allowlist | Replaces the default list of environment variable names a command may receive. |
| `tools` | `bash`, `sh`, `dash`, `zsh`, `git`, `node`, `python3` (from `/usr/local/bin`, `/usr/bin`, `/bin`) | Maps registered command names to absolute executable paths; entries add to or override defaults. |

At most 64 MiB of output wait in memory for the host. A command that is
further ahead pauses until the host reads.

### Tool roots and write restrictions

- Tool roots supplied through `ResourcePolicy::tool_roots` stay read-only
  and cannot overlap writable directories. An additional write grant also
  cannot overlap a `readRoots` entry from `linux-policy.json`.
- Ordinary `ResourcePolicy` read and write grants can nest. The most specific
  grant applies, including the workspace. For example, a read grant on a
  directory containing the workspace leaves the workspace writable in
  workspace-write mode. All grants apply to the entire `Sandbox` instance.
  Close a one-shot instance as soon as its command ends.
- Exact `denyRead` and `denyWrite` paths under writable roots are protected
  before launch. A missing entry gets a temporary placeholder for the read
  mask or read-only mount. If its parent directory is missing, the backend
  refuses the command. Create the parent before requesting that policy.
- A denied path applies to the file it names, also when it leads there
  through symbolic links outside the writable roots or through another mount.
  In a pattern this covers the directories before the first wildcard. An exact
  path through a link inside a writable root is refused, since a command could
  replace the link. Name the file itself instead.
- `denyWrite` glob patterns walk writable roots before and after each
  command. Use a literal directory prefix
  such as `certs/*.pem` so the walk skips unrelated directories like
  `node_modules` and `target`.
- Files quarantined after a command are stored in
  `~/.local/state/agent-sandbox/quarantine/<session>/` with original paths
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
- The launcher strips inherited proxy variables
  and sets `HTTP_PROXY`, `http_proxy`, `HTTPS_PROXY`, and `https_proxy` to the
  sandbox loopback listener. Changing proxy variables inside the command cannot
  open an alternate outbound route.
- The host can restrict `ResourcePolicy::domains` to exact
  `NetworkTarget { host, port }` pairs. Each target must pass the trusted
  `proxyDomains` policy. With a target list, even another port on an
  allowed host is denied. An empty list leaves the policy rules in force.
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
  `cookie`, `if-match`, `if-modified-since`, `if-none-match`, `if-range`,
  `if-unmodified-since`, `range`, `user-agent`).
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

Use `Command::tty(true)` with `Sandbox::run` to request a pseudo-terminal.
The returned workload handle accepts input and window-size changes.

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

## Crash recovery

Kernel namespaces clean up automatically when processes exit. On-disk state
(session directories and exact-path placeholders) is recovered automatically:

- Each session holds an exclusive `flock` on its directory under
  `~/.local/state/agent-sandbox/sessions/`. On startup, any session whose lock
  is free has its journalled placeholders released and its directory deleted.
- Placeholders are created with `mkdirat` or `O_EXCL`, which never replace an
  existing entry on any filesystem. They are tagged with the extended attribute
  `user.agent-sandbox-sandbox-placeholder` identifying their session and
  recorded in `journal.json`.
- If a crash leaves a placeholder that no journal names, a subsequent command
  needing the path identifies and removes the orphan only when it is a
  zero-byte file or an empty directory bearing a valid placeholder xattr whose
  owning session lock is free and which no other session holds. User files are
  never removed.

| Event | Outcome |
| --- | --- |
| Host killed (`SIGKILL` / crash) | The workload stops. The next startup cleans up the unlocked session directory and placeholders. |
| Bubblewrap monitor or sandbox PID 1 killed | The kernel destroys the namespace. The host reports the failure and releases placeholders. |
| Operating system crash | Next startup deletes unlocked session directories; orphaned placeholders are reclaimed via their xattr marker on next use. |

## Known limits

- **Shared host UID**: Isolation relies on namespaces, mounts, capability
  drops, and seccomp rather than a distinct OS account.
- **Hard links** to write-protected files are allowed when no alias is writable
  in the sandbox. Shared Git objects can therefore remain linked to an external
  clone. Before launch the backend checks read-only grants for hard links
  and searches writable roots and private temporary storage for aliases.
  Files covered by `denyRead` still require a single
  link. A mount at or below a directory grant also causes a refusal.
- **Workspace scanning** visits real directories under each writable root for
  nested repositories and existing protected entries. Very large build caches
  can increase startup cost. The scan starts over while directories vanish, as
  when another program deletes `node_modules`. If that lasts longer than about
  five seconds, the command is refused. For separate read-only grants the
  backend checks
  only the root's own `.git` entry. It follows `gitdir` and `commondir` pointers
  to protect metadata inside writable roots. If a pointer names a directory that
  does not exist, as in a worktree created on another system, the pointer itself
  stays protected. A placeholder takes the first missing name on the way to the
  directory if a command could otherwise create it.
- **Unreadable directories** of another user, such as a database directory a
  container created, are not searched if a command cannot enter them either.
  Below a writable root, one that can be entered refuses the command, and so
  does any unreadable directory that you own.
- **Missing names** get automatic placeholders for `.git` and
  `.agent-sandbox` at each writable root. They are empty directories, which Git
  and other host programs can use as if they were missing. A missing path that
  only the policy names gets an empty file.
  Commands can create these names in subdirectories where they were absent at
  launch unless the policy lists those exact paths.
- **Submodules** are read from the Git index of the repository that contains the
  writable root, at any depth. An index in a format that the backend does not
  know refuses the command.
- **Directories above protected entries** are mounted over themselves, so that a
  command cannot put others in their place. Hard links and `rename` do not work
  across their borders (`EXDEV`). `mv` copies instead. For repositories that
  are not submodules, this covers up to 256 directories, those closest to the
  writable root first.
- **Changes by the host** while a command runs can end the protection of an
  entry. If you delete or replace a protected entry, its mount goes with it.
- **Windows drives in WSL**, such as `/mnt/c`, and other shared drives that ignore
  letter case find a protected entry by other names too, such as `.GIT` or
  `GIT~1`. A mount protects only one of them, so the backend refuses writable
  roots there. `finds_other_spellings` tells the host, which can open the
  workspace read-only. Keep projects on a case-sensitive filesystem, in WSL
  below your Linux home directory.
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
- **User xattrs for crash orphans**: Filesystems without `user.*` extended
  attributes fall back to journal-only placeholder tracking.
- **Tools under hidden folders**: Executables reached via symlinks inside
  hidden folders require their link target's directory to be listed in
  `readRoots`.
