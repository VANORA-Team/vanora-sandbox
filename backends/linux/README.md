# Linux backend

The Linux backend runs each sandboxed command in fresh, unprivileged Linux
namespaces. It needs no root, no setuid helper, no service and no installation
step. The kernel must allow unprivileged user namespaces (see
[Requirements](#requirements)).

Vanora talks to it through `linux-sandbox-bridge`, which speaks the same
JSON-lines protocol as the Windows `sandbox-bridge.exe`
([ARCHITECTURE.md](../../ARCHITECTURE.md#protocols)), so the host drives both
platforms the same way.

## What a sandboxed command can and cannot do

| The command tries to... | Result |
| --- | --- |
| Create, edit, rename or delete files in the project | Allowed |
| Write through the workspace's `.git` path (`git add`, `commit`, `checkout`) | Refused: the path is mounted read-only (see [Known limits](#known-limits)) |
| Write through the project's `.env` path | Refused, even when it does not exist yet (a placeholder is mounted read-only while the command runs) |
| Create a file matching a `denyWrite` pattern such as `*.pem` | Moved to quarantine when the command ends |
| Write anywhere outside the project and its own `/tmp` | Refused: the rest of the file system is read-only |
| Read your home folder (`~/.ssh`, `~/.aws`, browser data) | Refused: it is hidden behind an empty folder |
| Read `/root`, `/run` (D-Bus, Docker, Wayland sockets), `/mnt`, `/media` | Refused: hidden the same way. On WSL this hides the Windows drives under `/mnt` |
| Read `/usr`, `/etc`, `/opt` | Allowed, read-only |
| Connect to the network or resolve a name | Refused by default: offline commands have a private network namespace and cannot open IP sockets |
| Listen on `127.0.0.1` | Refused offline; in a proxy-only namespace any workload listener stays local to that namespace |
| Leave a background process running (`&`, `nohup`, `setsid`) | Killed when the command ends |
| See or signal your other processes | Refused: the command has its own PID namespace |
| Gain privileges (`sudo`, set-uid programs, file capabilities) | Refused: `no_new_privs` and `nosuid` mounts |
| Start more than `maxProcesses` threads | Refused by `RLIMIT_NPROC`, counted inside the sandbox only |

## How a command runs

```text
Vanora ── one JSON line ──> linux-sandbox-bridge          (runs as you)
                              │ policy, session, mount plan, placeholders
                              │ socketpair + stdio pipes
                              v
                            linux-sandbox-runner          (monitor, runs as you)
                              │ unshare: user, mount, PID, IPC, UTS, cgroup [, net]
                              v
                            init = PID 1 of the sandbox   (builds the mount tree)
                              │ fork + exec, no capabilities, no_new_privs
                              v
                            bash -c <command>
```

1. **The bridge decides everything.** It resolves the policy for the
   workspace, resolves symbolic links, checks `.git` and the `denyWrite`
   entries, places missing-file placeholders, and computes a literal mount plan
   (`MountOp`s). The runner executes that plan and makes no policy decision of
   its own.
2. **The runner builds the namespaces.** It maps only your own uid and gid
   into a new user namespace and forks init into the new PID namespace.
3. **Init builds the file system view**, using the same sequence as
   bubblewrap:
   - bind the whole host tree read-only, with `nosuid` and `nodev`;
   - bind a private `/tmp` and `/var/tmp`;
   - put empty tmpfs mounts over the hidden folders;
   - bind the workspace and write roots read-write, and read roots read-only
     (in a read-only session, the workspace read-only and no write roots);
   - mount `.git`, `denyWrite` matches and placeholders read-only;
   - mask `denyRead` paths;
   - mount a fresh `/proc` and a minimal `/dev`.

   It then calls `pivot_root` into the new tree and detaches the host tree.
   Every mount source and target is opened with `RESOLVE_NO_SYMLINKS` and
   mounted through its `/proc/self/fd` path, so a symbolic link a command
   plants cannot redirect a later mount.
4. **Init runs the command and reaps everything.** When the command's main
   process exits, init kills every other process in the namespace and then
   reports the exit status. If init dies for any reason, the kernel kills the
   whole namespace.
5. **The bridge finishes the command.** It drains stdout and stderr, removes
   the placeholders, quarantines new `denyWrite` matches, and reports `exit`.

Killing the runner kills the sandbox, because init has
`PR_SET_PDEATHSIG = SIGKILL`. The runner also kills init when the bridge closes
its control socket, so a crashed bridge, even one killed with `kill -9`, takes
its commands with it.

### Sessions

A bridge keeps one session between commands, as on Windows. A session fixes
the policy and network mode, and owns a private folder that every command sees
as `/tmp`, with `HOME=/tmp/home` inside it. Commands in one session therefore
share `/tmp` and `~` like commands in one terminal. Other sessions cannot see
them. Session folders live in `~/.local/state/vanora/sandbox/sessions/`, mode
0700, and are deleted when the session is released.

### Crash recovery

Namespaces need no cleanup: the kernel ends a sandbox's processes and mounts
with it, whichever process dies. What can outlive a crashed bridge is files: a
session's temp folder and the empty placeholders it placed in the workspace.

- Each session holds an `flock` on its folder. Whenever a bridge starts, it
  releases every session whose lock is free: it removes the placeholders that
  session's journal lists and deletes its folder.
- Every placeholder is created under a temporary name
  (`.vanora-placeholder-<random>`), recorded in the session's journal, and only
  then renamed into place. It also carries the extended attribute
  `user.vanora-sandbox-placeholder` naming its session, as the Windows backend
  marks its placeholders with an NTFS stream.
- The journal is replaced atomically but not flushed to disk, which costs
  nothing when the bridge crashes (the data is already in the page cache) but
  may lose it when the operating system crashes. A placeholder no journal
  names is still recognized by its marker: the next command that needs the
  same path removes it, and any half-created temporary file, when the file is
  empty, carries the marker, belongs to a session whose lock is free, and is
  held by no other session.

A file that fails any of those tests is left alone. Your own `.env` (no
marker), a placeholder someone wrote to (not empty), a placeholder another
running session holds, and a file with a forged marker are never removed.

| Event | Outcome |
| --- | --- |
| The bridge is killed (`kill -9`, `SIGTERM`, a crash) | The runner sees its control socket close and kills the sandbox. The next bridge start releases the session and its placeholders. |
| The runner's monitor or the sandbox's PID 1 is killed | The namespace dies; the bridge reports `error`, releases the placeholders and serves the next command in the same session. |
| The host given by `--parent-pid` exits | The bridge cancels the command, releases its session and exits. |
| The operating system crashes | The next bridge start removes stale session folders; the next command in the workspace removes the orphaned placeholder by its marker. |

## Requirements

- Linux 5.12 or newer (`openat2`, `mount_setattr`; `RLIMIT_NPROC` is counted
  per user namespace from 5.14).
- Host policy must allow unprivileged user namespace creation both for the
  application's namespace probe and for the runner. Inside containers, the
  container runtime must also permit nested user namespaces.

`LinuxBackend::capabilities()` checks namespace creation once per calling
process, in a forked child that does not execute the runner. Where AppArmor
restricts user namespaces, a profile granting that permission only to
`linux-sandbox-runner` does not satisfy this check. If the probe is refused,
the backend reports itself unavailable rather than running commands
unsandboxed. See [Checking readiness](#checking-readiness) to verify a
specific deployment.

## Building

```sh
cargo build --release -p linux-agent-sandbox
# target/release/linux-sandbox-bridge and target/release/linux-sandbox-runner
```

Keep both binaries in a trusted installation folder outside the workspace
and any other sandbox-writable roots. The bridge finds the runner next to
itself; set `VANORA_SANDBOX_RUNNER` to use another trusted path. A writable
session refuses to start if its write roots contain the runner or its
configured path. The binaries carry a `linux-` prefix because the Windows
crate already builds `sandbox-bridge` and `sandbox-runner` in this workspace.

## Using it from Vanora

Vanora's built-in sandbox extension drives the bridge on Linux as it drives
`sandbox-bridge.exe` on Windows: the agent's `bash` tool and the `!` commands
you type run in the sandbox, and a command the sandbox refuses by design (such
as `git commit`, which writes `.git`) runs outside only after you approve it.

| Command | On Linux |
| --- | --- |
| `/sandbox install`, `upgrade`, `reinstall` | Builds the bridge and runner from `VANORA_SANDBOX_SOURCE_ROOT` (or verifies the packaged ones against their manifest) and runs `--probe`. No administrator rights. |
| `/sandbox status` | Re-runs the probe for the current folder and shows the bridge, the writable workspace and the policy file. |
| `/sandbox suggest`, `sync` | Proposes tool folders from `PATH`; checks `toolRoots`. Changes apply from the next command, because the policy hash changes and the bridge starts a new session. |
| `/sandbox uninstall` | Forgets the configuration. The quarantine is kept. |

Vanora sends the folder it runs in as `workspace` and its agent folder as
`VANORA_AGENT_DIR`, so the bridge reads the same `toolRoots`. Package the
binaries for a Vanora release with `npm run build:sandbox:linux --
--sandbox-root <this checkout>` in the Vanora repository.

## Checking readiness

```sh
linux-sandbox-bridge --probe --workspace /home/me/project
```

prints one JSON line and exits 0 when commands can run. The first check
(`stage: "namespaces"` on failure) forks from the bridge without executing the
runner, so it tests the bridge's host policy context. The probe then checks
configuration (`"configuration"`) and runner availability (`"runner"`),
resolves the workspace policy (`"policy"`), and builds and runs a real sandbox
(`"sandbox"`). The last step runs `sh -c 'exit 0'` in a fresh folder under the
system temp folder, so the project is never touched.

Run the probe under the same account, confinement and container settings as
the deployed bridge. If namespace creation is refused, review the failure
stage and any host audit logs with your administrator. Keep host protections
in place: use an approved environment that supports both the probe and the
runner, or leave the backend unavailable. Do not treat a runner profile or a
probe from a different launch context as proof of readiness.

A ready bridge also lists its `features`. A host must send `read_only` only to
a bridge that lists `read-only`: an older bridge ignores the field and runs
the command with a writable workspace.

## Using the bridge

```sh
echo '{"command":"cargo test","cwd":"/home/me/project","timeout_ms":600000}' \
  | linux-sandbox-bridge --parent-pid $$
```

The request fields are those of the Windows bridge. On Linux:

| Field | Meaning |
| --- | --- |
| `command`, `cwd`, `timeout_ms`, `env`, `git_safe_directories` | As on Windows. `env` passes only `PATH`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TERM`, `TZ`, `CI` and `RUSTUP_HOME`. |
| `shell` | `bash` (default), `sh`, `zsh`, `dash`, or `powershell`/`pwsh`, which needs `pwsh` registered under `tools`. A path counts only by its file name. |
| `workspace` | New and optional: the project folder. Without it, the policy file's `workspace` is used, then `cwd`. |
| `network_access` | Legacy: `true` requests direct host networking. It is granted only when the policy file says `"network": "unrestricted"`. |
| `network` | Optional explicit `offline` or `proxy-only` request. Overrides `network_access`. Omit `network_access` or keep it `false` when requesting a restricted mode, so older bridges do not request unrestricted networking. |
| `read_only` | New and optional. With `true`, the workspace and the policy's `writeRoots` are visible but not writable; the command can write only the session's private `/tmp`. No placeholder is put in the workspace. A change of this field starts a new session. |
| `profile` | Only `workspace` exists. |
| `pipe_name`, `broker_path`, `trusted_config` | Accepted and ignored; there is no broker. |

The bridge closes the command's stdin right away, so a command that reads stdin
sees end of file instead of waiting for its timeout. The bridge request has no
field for stdin or for a terminal; a host that embeds the crate gets both (see
[Terminals](#terminals)).

The events and their order are those of the Windows bridge: `preparing` as
soon as a request arrives, `started` when the command runs, `stdout` and
`stderr` while it runs, then `exit` with its code (or `error`, or `timeout`),
with `SANDBOX_BRIDGE_TIMING=1` a `timing` line, and finally `done`. Between
`preparing` and `started` the bridge builds the sandbox, which takes a few
milliseconds (more with a `denyWrite` pattern, see
[Performance](#performance)); a request that fails there gets `error` and no
`started`. A command's timeout counts from `started`.

A cancelled command reports `exit` with code 1, as the Windows runner does for
a terminated Job object. A cancel that arrives while the sandbox is being built
is checked once more right before the runner starts, so the command never
starts; it too reports `exit` with code 1, and the session serves the next
command. A command ended by a signal reports `128 + n`, as a shell does.
`scripts/protocol-e2e.py` checks all of this. Where the two bridges differ:

| Behaviour | Windows `sandbox-bridge.exe` | `linux-sandbox-bridge` |
| --- | --- | --- |
| Command's stdin | Left open; a command that reads it waits until its timeout | Closed at once (end of file) |
| Session authority | Broker service, reconnects once after a broker restart | In-process engine; nothing to reconnect |
| Default `shell` | `powershell`; `cmd` and `bash` too | `bash`; `powershell` maps to `pwsh`; `cmd` is refused |
| `env` names passed through | `PATH`, `PATHEXT`, `SYSTEMROOT`, `COMSPEC`, `TEMP`, `TMP`, `CI`, `RUSTUP_HOME` | `PATH`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TERM`, `TZ`, `CI`, `RUSTUP_HOME` |
| Workspace | Worked out from `cwd`: the workspace that contains it, or a new one the broker opens | `workspace` field per request |
| Readiness check | Service state (`sc.exe query`); `--probe` only says whether the broker answers and which features it has | `--probe`, which also runs a real sandboxed command |
| `read_only` | Enforced by the session's token, which lacks the workspace's write capability. Needs a service that lists `read-only`; `sandbox-bridge.exe --probe` reports it. Files the sandbox account owns and what `Everyone` may write stay writable. | Enforced by mounts: nothing on the host is writable. `--probe` lists `read-only`. |

## Terminals

The bridge always runs a command on pipes. A host that embeds the crate
(`LinuxHostTransport`, or `SandboxHost` over it) can ask for a terminal
instead:

- `tty: true` gives the command a pseudo-terminal. The engine opens the pair
  with `posix_openpt`; the runner's standard input, output and error become the
  slave, and the command becomes a session leader with `TIOCSCTTY`, so job
  control and `^C` work as in a shell. A terminal that cannot be made the
  controlling terminal refuses the command instead of running it without job
  control.
- A terminal merges stderr into stdout, echoes what the host writes, and turns
  `\n` into `\r\n`: a workload reports what a terminal shows, not the bytes
  the program wrote.
- `write_stdin` writes to the terminal. `close_stdin` only stops the host from
  writing, because a pseudo-terminal cannot be half-closed: it is not end of
  input. A program that reads until end of file needs a `^D` (`0x04` byte) or
  an end to the workload through its timeout or `terminate`.
- `resize(rows, cols)` applies `TIOCSWINSZ`; both dimensions must be non-zero.
  A workload without a terminal ignores the request.

The isolation is the same with a terminal as with pipes.

## Configuration

The policy file is `~/.config/vanora/sandbox/linux-policy.json`
(`$XDG_CONFIG_HOME` is honoured). Every field is optional. Relative paths are
resolved against the workspace, and `~/` against your home folder. The file is
re-read for every new session, and a change gives the next command a new
session.

```json
{
  "readRoots": ["~/.cargo/bin", "~/.rustup", "~/.nvm/versions/node/v22"],
  "writeRoots": [],
  "hiddenRoots": ["/home", "/root", "/run", "/mnt", "/media"],
  "denyRead": [],
  "denyWrite": [".env", "*.pem"],
  "network": "offline",
  "maxProcesses": 4096,
  "maxOutputBytes": 67108864,
  "timeoutMs": 1800000,
  "tools": { "pwsh": "/opt/microsoft/powershell/7/pwsh" }
}
```

| Field | Default | Meaning |
| --- | --- | --- |
| `workspace` | from the request | Fixes the project folder. |
| `readRoots` | `[]` | Folders inside hidden folders that commands may read, typically tool installations under your home folder. Vanora's `toolRoots` in `~/.vanora/agent/sandbox.json` (`$VANORA_AGENT_DIR`) are added automatically. A read root may not contain the home folder, the sandbox state folder, Vanora's configuration folder, or a credential store such as `~/.ssh`, `~/.config` or `~/.cargo/credentials.toml`: list `~/.cargo/bin`, not `~/.cargo`. |
| `writeRoots` | `[]` | Writable folders besides the workspace. None may contain your home folder, the sandbox state folder or this file. |
| `hiddenRoots` | as above | Folders replaced by an empty read-only folder. Your home folder and `$XDG_RUNTIME_DIR` are always added. |
| `denyRead` | `[]` | Exact paths masked inside the sandbox. |
| `denyWrite` | `[".env", ".vanora"]` | Exact paths or `*`/`?` patterns. `*` also matches `/`, and matching is case-sensitive. The workspace's `.vanora` path and existing `.git` paths (including submodules and nested repositories) are always mounted read-only; see [Known limits](#known-limits) for aliases. A pattern costs a walk of the writable folders before and after every command; see [Performance](#performance). |
| `network` | `offline` | The network mode the trusted host policy permits: `offline`, `proxy-only`, or `unrestricted`. A frontend cannot use a proxy-only policy to request direct access. |
| `proxyDomains` | `{}` | Domain rules for `proxy-only`. No allow rule means no egress. Repeated keys are invalid. |
| `allowLocalBinding` | `false` | In `proxy-only`, enables connections to host loopback only when the destination also has an exact allow rule. Does not permit other private networks. |
| `maxProcesses` | 4096 | `RLIMIT_NPROC` inside the sandbox. Linux counts threads, so this is higher than the Windows process limit. |
| `maxOutputBytes`, `timeoutMs` | 64 MiB, 30 min | The command is ended when it exceeds either. |
| `environmentAllow` | see `policy.rs` | Replaces the list of variable names a command may receive. |
| `tools` | `bash sh dash zsh git node python3` from `/usr/local/bin`, `/usr/bin`, `/bin` | Command name to absolute executable. |

Quarantined files go to `~/.local/state/vanora/sandbox/quarantine/<session>/`,
and `manifest.tsv` there records where each one came from.

### Proxy-only egress

Set `"network": "proxy-only"` in the host policy and have the frontend request
`proxy-only`. The runner still creates a private network namespace with no
route to the host network. It gives the command a loopback HTTP proxy and
passes the listening socket to the host before starting the command. The host
checks every proxy request against `proxyDomains`; the command cannot select
an alternate outbound socket by changing its proxy variables.

For example, a policy can allow a package index and its download endpoint:

```json
{
  "network": "proxy-only",
  "proxyDomains": {
    "index.crates.io": "allow",
    "static.crates.io": "allow"
  }
}
```

Rules match exact names, `*.example.com` (one subdomain label), or
`**.example.com` (the domain and descendants). `*` is valid only for `allow`;
prefer narrow rules. A matching `deny` takes precedence. The host resolves
names, rejects non-public addresses by default, and dials an address from
that same checked answer. The proxy supports HTTP CONNECT and bodyless HTTP
GET/HEAD, not transparent routing or general UDP. A CONNECT tunnel is opaque:
this is a destination policy, not an inspection of TLS names, HTTP content,
or traffic relayed by an allowed service.

## Known limits

- **Commands run with your uid.** Isolation comes from namespaces, not from a
  separate account. Anything the kernel checks against the uid alone, and that
  is reachable inside the sandbox, behaves as it does for you.
- **Path-based write protection does not guarantee file integrity.** The
  read-only mounts for `.git` and `denyWrite` protect those paths, not the
  underlying data if a pre-existing alias (such as a hard link or bind mount)
  remains reachable through a writable mount. Review the workspace and every
  extra `writeRoots` entry for aliases to protected data. Use `read_only` when
  host writes are unnecessary. For untrusted workloads that need to write,
  prefer a disposable workspace with independent copies and keep authoritative
  data and its aliases outside all writable roots.
- **Reads are limited by hiding folders, not by an allow list.** Everything
  outside `hiddenRoots` that you can read, the command can read too. Hide
  folders with sensitive data, or list them under `denyRead`.
- **With the unrestricted host network, filesystem and abstract Unix sockets
  can remain reachable.** A read-only mount does not stop `connect()`. The
  defaults hide `/run`, `/tmp` and your home folder, which hold the usual
  filesystem sockets (Docker, D-Bus, X11, Wayland, ssh-agent). Hide or deny
  other socket paths when using unrestricted networking. Offline and
  proxy-only commands cannot initiate standalone Unix-socket connections.
- **New `denyWrite` pattern matches exist until the command ends.** They are
  quarantined afterwards, not refused at creation. This is the same as on
  Windows.
- **The parent of a workspace under `/tmp` is the session's private `/tmp`.**
  A command can write there, but the host's `/tmp` is untouched.
- **A terminal is not a pipe.** With `tty: true`, stderr is part of stdout,
  input is echoed and line endings are translated (see [Terminals](#terminals)).
  The isolation is unchanged.
- **Placeholder markers need user extended attributes.** On a file system
  without them, a placeholder is identified by its journal alone, so after an
  operating system crash one may be left behind as an empty file. ext4, tmpfs
  and WSL's drvfs (`/mnt/c`) support them.
- **Tools under hidden folders need a read root.** A tool reached through a
  symbolic link needs its link target listed, because hidden folders do not
  keep links.

## Performance

Measured with `scripts/bridge-bench.py`, which follows the Windows ROADMAP
method. N clients start together, each sends `echo hi` through the bridge, 5
commands per client (20 for one client), and the first command creates the
session. Latency runs from the request to the bridge's `done` line. The figures
are medians of 3 rounds: release build, WSL2 (Linux 6.6) on an AMD Ryzen 9
7945HX, with a workspace under the home folder and the default policy (`.env`
placeholder included). All 1,170 commands succeeded.

| Clients | Persistent p50 | p95 | Throughput | One-shot p50 | One-shot throughput |
| --- | --- | --- | --- | --- | --- |
| 1 | 5.5 ms | 6.7 ms | 165 cmd/s | 8.9 ms | 103 cmd/s |
| 5 | 7.1 ms | 13.3 ms | 546 | 11.6 ms | 368 |
| 10 | 8.7 ms | 15.3 ms | 831 | 13.4 ms | 541 |
| 20 | 16.6 ms | 23.2 ms | 932 | 25.2 ms | 658 |

With one client, a command spends 4.1 ms building its namespaces and mount
tree and starting the program, and 1.3 ms running and reporting its end. The
same `bash -c 'echo hi'` takes 1.2 ms unsandboxed. On real work the cost stays
at that constant few milliseconds:

| Command | Outside | In the sandbox |
| --- | --- | --- |
| `git status` (Vanora repository) | 8.1 ms | 12.2 ms |
| `node -e 0` | 21.3 ms | 26.0 ms |
| `tsc --noEmit` (Vanora monorepo) | 3.76 s | 3.94 s (+4.8%) |

Throughput stops growing beyond about 10 clients. The extra time is in
building the sandbox (4.1 ms at 1 client, 10.5 ms at 20), which is kernel work
on new mount namespaces. 830 to 930 commands per second is far above what
parallel agent tool calls produce.

Two fixes came out of these measurements:

- The runner's monitor noticed the end of init only on its next 200 ms poll,
  while the host waited for it, so every command took at least 200 ms. It now
  waits on a pidfd for init, which becomes readable the moment init exits.
  A command dropped from 214 ms to 15.7 ms (one client, before the second fix).
- The placeholder journal was `fsync`ed twice per command under the
  machine-wide placeholder lock, which serialized all sessions at about 117
  commands per second. The journal only has to outlive the bridge process,
  which page-cache writes do (see `write_journal`), so it is no longer synced;
  the placeholder marker covers the operating-system crash it no longer does
  (see [Crash recovery](#crash-recovery)). One client: 15.7 ms to 5.2 ms.

### `denyWrite` patterns

The figures above use the default `denyWrite`, `[".env"]`, which has no
pattern. A pattern such as `*.pem` makes every command walk the writable
folders twice: before it starts, to protect existing matches, and after it
ends, to quarantine new ones. Every existing match is also mounted read-only
on its own. The walk lists each entry once and costs about 1.3 µs per entry
(release build, same machine, warm cache). For a workspace of 42,000 entries
(Vanora's checkout with `node_modules` and a debug `target`) that is 57 ms per
walk, so a command took about 115 ms longer. The cost grows with the number of
entries: generated folders such as `node_modules` and `target` dominate it.

The walk skips what cannot hold a new match. A folder outside every pattern's
literal start is never entered: `certs/*.pem` walks only `certs`, and on the
workspace above cost under 0.1 ms instead of 57 ms. The contents of `.git`, of
other protected folders and of matching folders are skipped too, because they
are mounted read-only as a whole. A pattern that starts with `*` can match in
any folder, so it walks all of them. Prefer patterns that start with the
folder that holds the files.

Reproduce with:

```sh
python3 scripts/bridge-bench.py --bridge target/release/linux-sandbox-bridge \
  --workspace ~/some-project --mode persistent --out results.jsonl
```

## Tests

```sh
cargo fmt -p linux-agent-sandbox -- --check
cargo clippy -p linux-agent-sandbox --all-targets --locked -- -D warnings
cargo test -p linux-agent-sandbox --locked -- --nocapture
```

The unit tests cover policy resolution, proxy request handling, mount planning, placeholders (including
orphans identified by their marker and user files that must survive),
quarantine and recovery. `tests/linux_sandbox.rs` runs real sandboxes: write
and read isolation, `.git`/`.env` protection, process-tree cleanup, offline
networking, timeouts and limits, quarantine, symbolic-link refusal,
pseudo-terminals (input, controlling terminal, window size and the end of input
they do not have) beside pipes that keep the streams apart, concurrent sessions
sharing a placeholder, and the portable `SandboxBackend` contract. The
proxy-only tests check both approved traffic through the proxy and refusal
of direct traffic using local fixtures. The subprocess seccomp tests check
native kernel filtering independently of namespace setup. The real sandbox
tests skip, with a message, when the kernel refuses user namespaces; check
the test output before treating a pass as full isolation verification.

Release acceptance harnesses run the release bridge from outside, as Vanora
does. Each takes the bridge, a workspace under your home folder and a scratch
`XDG_STATE_HOME`, and exits non-zero on any failure:

| Script | Checks |
| --- | --- |
| `scripts/crash-e2e.py <bridge> <workspace> <user-workspace> <state>` | 26 checks: `kill -9` and `SIGTERM` of the bridge, killing the monitor or the sandbox's PID 1, the `--parent-pid` host exiting, and an operating system crash that loses the journal. No process or runner survives, placeholders are removed, and a user's `.env` in another workspace is untouched. |
| `scripts/isolation-e2e.py <bridge> <workspace> <state> <clients>` | 15 isolation facts per session plus host-side checks, alone or under concurrent load (`20`): writes, `.git`/`.env`, hidden folders, network, processes, escapes, keyring, and other sessions' files and processes. |
| `scripts/protocol-e2e.py <bridge> <workspace> <state>` | 22 protocol behaviours: those shared with the Windows bridge (including `preparing`/`started` and a cancel while the sandbox is built), and `read_only`. |
| `scripts/bridge-bench.py` | The performance figures above. |
