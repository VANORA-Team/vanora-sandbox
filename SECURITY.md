# Security model

This document defines the Vanora Sandbox threat model, details the confinement
mechanisms enforced on each platform, explains how to inspect an installation's
posture, and lists known boundaries and limitations.

## Threat model

Every command run inside the sandbox is treated as untrusted — whether
influenced by untrusted repository files, prompt injection, or an agent error.
Confinement is enforced by operating-system boundaries regardless of the command
text.

A sandboxed command must not:

- **Act with your identity**: read your home directory, credentials, or tokens,
  or signal your processes.
- **Write outside allowed roots**: modify files outside the workspace's
  configured write roots and the session's private temporary directory, or
  modify protected `.git`, `.env`, and `.vanora` paths.
- **Persist code across sessions**: write startup hooks or configuration into
  shared account profiles or registries that later sessions execute.
- **Reach unauthorized networks**: open outbound connections, listen on ports,
  or bypass a `proxy-only` destination policy.
- **Interfere with sibling sessions**: inspect or tamper with another session's
  processes, temporary files, clipboard, or window station.
- **Outlive its invocation**: keep background or detached processes running
  after the command ends or after the host crashes.
- **Escalate policy or caller scope**: widen policy limits, execute
  unregistered entry binaries, or control another caller's session.

### Out of scope

The sandbox confines unprivileged workloads started by an authorized host. It
does **not** defend against an attacker who already holds administrator, root,
or `SYSTEM` privileges, kernel or driver vulnerabilities, firmware compromise,
physical access, or a compromised host process itself.

## Core invariants

- **Fail-closed execution**: If any setup, verification, or policy check fails,
  the command is refused. The sandbox never falls back to the caller's token,
  fewer namespaces, disabled seccomp filters, or direct networking.
- **Monotonic narrowing**: Callers reference an administrator- or host-trusted
  policy and may only tighten it (narrower roots, lower limits, stricter
  network mode, or `read-only`).
- **Verified runner boundaries**: On Windows, `sandbox-runner.exe` is hashed
  against the setup marker at service startup, launched suspended with
  `SYSTEM`-only process/thread DACLs, bound to a Job object, and verified via
  its `SpawnReady` handshake (session ID, PID, policy hash, image hash) before
  accepting work. On Linux, the host computes the entire mount plan and checks
  that the runner binary resides outside all writable roots; the runner
  validates canonical absolute paths and makes no policy decisions.

## Enforcement by platform

### Windows enforcement

| Domain | Mechanism |
| --- | --- |
| **Identity** | Commands run under the dedicated local account `VanoraSandboxRuntime`, never the calling user. Each session performs a fresh batch logon (`LogonUserW`), yielding a unique logon SID. |
| **Token** | Write-restricted token (`DISABLE_MAX_PRIVILEGE \| WRITE_RESTRICTED`). Writes must pass both the normal SID check and a restricting SID list (`account`, `workspace` unless read-only, random `session`/`temp`/`network` SIDs, `RESTRICTED`, and `Everyone`). |
| **Workspace writes** | Each workspace has a standing local group (`AgentSandbox-workspace-<key>`) with persistent read/write/execute (no `DELETE` on root, no `FILE_DELETE_CHILD` anywhere). Only the session's own workspace group enters its restricting SIDs. The workspace's parent folder and each exact `denyWrite` parent folder carry a non-inheritable `DENY FILE_DELETE_CHILD` for the sandbox account. Deleted workspaces have their groups removed, and broker group memberships are capped at 512. |
| **Runtime workspace admission** | `OpenWorkspace` resolves the folder's canonical path (rejecting reparse points and 8.3 short names) and verifies `WRITE_DAC` with the caller's impersonation token. It rejects drive roots, UNC paths, system directories, the profiles directory, whole user profiles, broker directories, and 24 sensitive profile directories (`AppData`, `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`, `.config`, `.pki`, `.vanora`, `.cargo`, `.rustup`, PowerShell profile folders, `.local\bin`, `scoop`, `.dotnet\tools`, `go\bin`, `.m2`, `.gradle`, `.nuget`, `.vscode`) — both inside and containing them — with an explicit exception for checkouts strictly below `<profile>\.vanora\subagent-worktrees\`. Outer workspaces containing inner workspaces inherit all inner `denyRead`/`denyWrite` entries. Active opened workspaces are capped at 256 (1,024 recorded). |
| **Protected files** | Top-level `.git` (directory or `gitdir:` file and its in-workspace target) and nested/submodule `.git` entries owned outside the sandbox account (discovered by a bounded walk) carry an inherited deny-write ACE. Default `denyWrite` protects `<workspace>\.env` and `<workspace>\.vanora`. Ownership of guarded objects owned by the sandbox account, `Everyone`, or `RESTRICTED` is transferred to `Administrators` before applying denies. All ACL mutations run through handle-pinned `BoundObject` checks without following reparse points; missing exact paths are guarded during execution by handle-pinned hidden placeholders (`.vanora-sandbox-placeholder-<uuid>` with `:vanora-sandbox-sentinel` ADS); newly created glob matches or replaced protected identities are quarantined via handle-pinned moves at command end. |
| **Read-only sessions** | Omits the workspace group SID from restricting SIDs (requires the `SnapshotAcl` backend). Workspace writes fail the restricting check while reads continue to pass normal SID checks; only the session's temp directory remains writable. |
| **Reads** | Governed by `VanoraSandboxRuntime`'s standard Windows ACLs (which have no access to the calling user's profile) plus explicit `denyRead` ACEs. |
| **Account profile & registry** | At service startup, `VanoraSandboxRuntime`'s profile folder and every key under `HKEY_USERS\<sid>` and `HKEY_USERS\<sid>_Classes` receive inheritable deny-write ACEs so sessions cannot plant persistent startup hooks (such as `cmd` `AutoRun`). Commands receive a private session home (`HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`) under the session temp folder, created once before the first command. |
| **Network** | Persistent Windows Filtering Platform (WFP) filters across 6 ALE layers (IPv4 and IPv6 connect, accept, listen) matching `ALE_USER_ID` for `VanoraSandboxRuntime`. Verified by key before every command and fully enumerated every 5 seconds. |
| **Processes** | Every command runs in a kill-on-close Job object. The runner kills the Job and waits for full process-tree exit before reporting completion; the broker independently inspects remaining Job members and enforces a broker-side workload deadline (`timeout + 5 s`). |
| **Runner isolation** | `sandbox-runner.exe` and its primary thread are created with `SYSTEM`-only DACLs, and its primary token DACL grants only `SYSTEM` and limited `TOKEN_QUERY \| TOKEN_DUPLICATE` to the session's logon SID. For each command, the runner derives a separate workload primary token (`RestrictedToken::for_workload`) granting `SYSTEM`, the session's logon SID, the session SID, and `OWNER RIGHTS: READ_CONTROL`. Commands cannot open the runner, inspect its memory, duplicate its handles, or access its pipe. |
| **Desktop** | Each session receives a private non-interactive window station (`CWF_CREATE_ONLY`, `WSF_VISIBLE == 0`) and private desktop granted only to its logon SID and session SID (`WinSta0` is never modified). |
| **Caller & session isolation** | Control pipe uses `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, no `FILE_CREATE_PIPE_INSTANCE` for clients, and per-frame `ImpersonateNamedPipeClient` requiring the provisioned user SID at Medium integrity or higher. Sessions are owned by their creator SID and pipe connection (max 32 active sessions per caller, 64 connections). |
| **Crash recovery** | Every privileged mutation is written to `recovery.json` before execution. A restarted broker terminates leftover runners, rebuilds the shared ACL ledger, removes stale filters and desktops, deletes orphaned temp folders, and reconciles the profile guardian lease before accepting traffic. |

### Linux enforcement

| Domain | Mechanism |
| --- | --- |
| **Identity & capabilities** | Private user namespace mapping only the calling UID and GID (`setgroups = deny`). Before `execve`, the child clears ambient capabilities, drops the entire bounding set (`0..=63`), locks `SECBIT_NOROOT` / `NO_SETUID_FIXUP` / `KEEP_CAPS`, zeroes effective/permitted/inheritable capability sets via `capset`, sets `PR_SET_NO_NEW_PRIVS`, sets `RLIMIT_CORE = 0`, joins an empty session keyring, and closes inherited descriptors above stderr (`close_range`). |
| **Syscall filtering (seccomp)** | Native-ABI seccomp BPF filter (`x86_64` with x32 blocked, `aarch64`, `loongarch64`, `riscv64`) returning `EPERM` on 21 dangerous syscalls in all modes (`io_uring_*`, `request_key`, `ptrace`, `process_vm_readv`/`writev`, `pidfd_getfd`, `mount`, `umount2`, `pivot_root`, `chroot`, `unshare`, `setns`, `open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`), plus socket/network restrictions in `offline` and `proxy-only` modes. |
| **Filesystem & mounts** | Fresh mount namespace per command: host root recursively bind-mounted read-only (`MOUNT_ATTR_RDONLY \| MOUNT_ATTR_NOSUID \| MOUNT_ATTR_NODEV`), private session `/tmp` and `/var/tmp` (`HOME=/tmp/home`), fresh `/proc` (`nosuid,nodev,noexec`), minimal read-only `/dev`, and `pivot_root` detaching the original root. Every mount source and target is opened via `openat2` (`O_PATH \| O_NOFOLLOW`, `RESOLVE_NO_SYMLINKS`) and applied via `/proc/self/fd` and `mount_setattr`. Mounts inherited into the user namespace are kernel-locked. |
| **Workspace & root boundaries** | Workspace and `writeRoots` are bound read-write. No read or write root may be `/`, contain `$HOME`, or overlap the sandbox state directory, policy files, or 17 sensitive home paths (`.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`, `.password-store`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `.cargo/credentials*`, `.config`, `.local/share/keyrings`, `.mozilla`, `.vanora`), checked both lexically and canonically. |
| **Protected files** | `.git` across write roots, `.gitmodules` submodules (strict), bounded undeclared nested `.git` directories, `<workspace>/.vanora`, and `denyWrite` entries (default `[".env", ".vanora"]`) are bind-mounted read-only. Missing exact paths receive `0600` placeholders stamped with `user.vanora-sandbox-placeholder` and bound read-only during execution. Symlinked protected exact paths or strict `.git` paths fail closed. Newly appeared glob matches and unplaceable exact paths are quarantined after command exit. |
| **Read-only sessions** | `writeRoots` are dropped, the workspace is mounted read-only, and no placeholders are created. Only the session's private `/tmp` and `/var/tmp` are writable. |
| **Reads** | `$HOME`, `$XDG_RUNTIME_DIR`, `/home`, `/root`, `/run`, `/mnt`, and `/media` are hidden behind empty read-only `tmpfs` mounts. Explicit `readRoots` (tool directories) are bound back read-only; exact `denyRead` entries are masked (symlinks fail closed). |
| **Network** | `offline` uses a private network namespace (`CLONE_NEWNET`) plus seccomp blocking IP sockets and network syscalls (`socket`/`socketpair` limited to `AF_UNIX`). `proxy-only` also uses `CLONE_NEWNET` and seccomp (`socket` limited to `AF_INET`/`AF_INET6`; `socketpair` limited to `AF_UNIX` stream/seqpacket), handing a sandbox-loopback listener fd via `SCM_RIGHTS` to a host-side HTTP proxy that enforces `proxyDomains`, rejects non-public IPs (unless `allowLocalBinding` with an exact loopback allow rule), and dials strictly from vetted DNS answers. `unrestricted` requires explicit host policy opt-in and is never used as a fallback. |
| **Processes, IPC & desktop** | Private PID, IPC, UTS, and cgroup namespaces; `/run` and `/tmp` hiding removes host X11, Wayland, Docker, and D-Bus sockets. PID 1 arms `PR_SET_PDEATHSIG=SIGKILL`, enforces `RLIMIT_NPROC`, and kills every remaining process in the namespace when the main process exits. |
| **Crash recovery** | Closing the control socket causes `linux-sandbox-runner` to kill init and collapse the namespaces. Session folders hold an `flock` so subsequent startups clean up dead sessions and journalled placeholders; xattr markers identify OS-crash orphans without touching user files. |

### macOS

`macos-agent-sandbox` is a fail-closed placeholder that reports every security
domain as `Unavailable` and returns `Unsupported` for all operations.

## Host integration layer (Vanora)

When used inside Vanora, host-side controls complement OS confinement:

- **Out-of-sandbox approvals**: Commands that require modifying `.git` (such as
  `git commit`) or reaching blocked networks require approval under the
  session's approval policy. Standing prefix rules apply only to literal
  commands and never match compound shell operators (`;`, `&&`, `|`,
  redirection, or command substitution).
- **Host file-tool guards**: Vanora's host-side `write` and `edit` tools treat
  `.git` and `.env` as protected paths and write-protect `<workspace>/.vanora`
  by default.
- **Git repository trust (Windows)**: Because sandboxed commands run as
  `VanoraSandboxRuntime`, Git refuses untrusted repositories owned by another
  user. Vanora automatically grants `safe.directory` for repositories you own or
  already trust in your global Git configuration, and provides `vanora sandbox
  trust` (`/sandbox trust`) for other repositories. `GIT_CONFIG_GLOBAL` is
  isolated to `NUL` (Windows) and `/dev/null` (Unix) so sandboxed commands
  cannot inject global Git configuration through a workspace `.gitconfig`. Any
  repository hooks or local config honored by sandboxed Git still execute inside
  the sandbox.

## Posture and readiness inspection

### Windows inspection

Run from an elevated prompt (read-only; outputs redacted JSON containing no
passwords, command arguments, or private paths):

```powershell
$config = 'C:\ProgramData\Vanora\Sandbox\provisioning.json'
& 'C:\ProgramData\Vanora\Sandbox\broker\sandbox-broker.exe' --print-security-posture --config $config
& 'C:\ProgramData\Vanora\Sandbox\broker\sandbox-broker.exe' --audit-recovery --config $config
& 'C:\ProgramData\Vanora\Sandbox\broker\sandbox-broker.exe' --audit-capabilities --config $config
```

- `--print-security-posture`: Reports protocol versions, active read-isolation
  backend, enforcement status, and machine-readable limitation identifiers.
- `--audit-recovery`: Lists pending recovery leases, shared grants, and
  unresolved cleanup items.
- `--audit-capabilities`: Summarizes persisted capability state.

### Linux inspection

```sh
linux-sandbox-bridge --probe --workspace /path/to/project
```

Prints one JSON line without modifying the project, verifying user-namespace
creation in the calling context, configuration loading, runner availability and
path trust, workspace policy resolution, and end-to-end execution in an
isolated scratch directory. Rust hosts can perform a lightweight readiness
check without opening a workspace via `Sandbox::probe`.

## Known limits

### Shared limitations

- **Writable workspaces can influence future unsandboxed runs**: Because a
  `workspace-write` session can modify project files (`package.json`, build
  scripts, Makefiles, Git hooks under `.husky/`), review agent edits before
  running project scripts or approving out-of-sandbox commands such as `git
  commit` outside the sandbox.
- **`denyWrite` glob matches exist until command exit**: Files created during a
  command that match a `denyWrite` glob pattern (such as `*.pem`) are moved to
  quarantine only after the command's process tree exits. Exact paths (`.env`,
  `.vanora`) are protected live via placeholders.
- **Nested `.git` discovery is bounded**: Undeclared nested repositories deeper
  than the walk limits (Linux: depth 4, 10,000 entries, 50 ms; Windows: depth
  8, 50,000 entries, 200 ms) or located inside skipped build/cache directories
  (such as `node_modules`, `target`, `.venv`, `.cache`) are not automatically
  write-protected.

### Windows limitations

- **Reads follow account ACLs rather than `readRoots`**: The default
  `SnapshotAcl` backend does not restrict reads to an explicit allowlist. Any
  path readable by a standard local user (for example `C:\Program Files` or a
  folder granting `Users` read access) is readable unless explicitly denied via
  `denyRead` or host ACLs.
- **Opened workspaces are readable across sessions**: Because
  `VanoraSandboxRuntime` is a permanent member of each workspace's standing
  group and Windows evaluates reads against normal SIDs only, a session in one
  workspace can read files (including `.env`) in other opened workspaces.
  Writes remain restricted to the session's own workspace.
- **Git Bash processes can see and signal Git Bash in sibling sessions**:
  MSYS2 creates signal pipes using the account SID, which must remain in
  restricting SIDs for Git Bash to function. As a result, `ps` and `kill` in
  Git Bash can observe and signal Git Bash processes in concurrent sessions.
  Native Windows cross-session process access is refused.
- **`Everyone`-writable objects are writable**: `Everyone` and `RESTRICTED`
  must remain restricting SIDs so `user32`, .NET, and MSYS2 initialize in
  session 0. Any machine path granting `Everyone` write access is writable from
  the sandbox; add known paths to `denyWrite` if needed.
- **Read-only sessions have specific NTFS exceptions**: Removing the workspace
  SID blocks ordinary writes to the workspace, but does not prevent:
  - rewriting permissions on files owned by `VanoraSandboxRuntime` (such as
    files created by an earlier writable session), because Windows grants owners
    implicit `WRITE_DAC`;
  - writing to directories that grant `Everyone` write access;
  - deleting entries inside directories that grant `FILE_DELETE_CHILD` (part of
    `Full Control`, not `Modify`) to `Users` or `Authenticated Users` (except
    the workspace parent and exact `denyWrite` parent folders, which carry an
    explicit deny).
- **Default installed policy is offline and non-listening**: Callers cannot
  enable networking or local listening unless an administrator publishes a
  policy permitting it.
- **DNS Client service and SMB redirector bypass per-account WFP filters**:
  WFP `ALE_USER_ID` filters match connections initiated by
  `VanoraSandboxRuntime` directly. Name lookups performed by the system DNS
  Client service and `\\host\share` requests sent through the SMB redirector
  originate from system services and are not blocked by per-account filters. Do
  not rely on the Windows firewall layer to prevent DNS-based exfiltration.
- **Host WFP provider precedence**: Another WFP provider or Group Policy rule
  with a higher-weight permit can override sandbox filters.
- **Unexpected extra firewall filters are detected periodically**: Pre-command
  verification checks every required filter by key; full machine filter
  enumeration to detect unauthorized extra filters in the sandbox sublayer runs
  at plan installation and every 5 seconds in the service health check.
- **Profile load/unload is not power-loss atomic**: The profile guardian
  unloads `VanoraSandboxRuntime`'s hive on normal stop or broker crash. After a
  power loss (or if both processes terminate before unload completes), the next
  broker startup adopts the still-loaded hive until the next reboot.
- **Provisioning does not harden the host OS**: The provisioner configures only
  the sandbox accounts, service, install tree, policy catalog, and WFP
  namespace.

### Linux limitations

- **Commands run under your UID**: Isolation is provided by namespaces, mount
  views, capability drops, and seccomp rather than a separate OS account.
- **Path-based write protection does not defeat pre-existing aliases**: Read-only
  bind mounts protect access through the mounted path (`.git`, `.env`,
  `.vanora`), not the underlying inode if a pre-existing hard link or bind
  mount inside a writable root points to the same data. Use `read-only` mode or
  a disposable copy when working with untrusted directory trees.
- **Reads use denylist hiding (`hiddenRoots` + `denyRead`)**: Anything outside
  hidden paths that your user can read remains readable inside the sandbox
  (including configuration files if `$XDG_CONFIG_HOME` or `$VANORA_AGENT_DIR`
  is placed outside `$HOME` and `hiddenRoots`, though they remain read-only).
- **`unrestricted` networking can reach host Unix sockets**: When host policy
  explicitly enables `unrestricted` networking, commands share the host network
  namespace and may reach host abstract Unix sockets or any non-hidden
  filesystem Unix socket (`connect()` is not blocked by read-only mounts).
  `offline` and `proxy-only` modes block standalone Unix-socket connections.
- **`proxy-only` enforces destination rules, not application payloads**:
  `CONNECT` tunnels are opaque (no TLS SNI or payload inspection), and an
  allowed upstream service may relay traffic. Enabling `allowLocalBinding`
  exposes host loopback services for explicitly exact-allowed loopback names or
  IPs. Only `CONNECT` and bodyless HTTP `GET`/`HEAD` are supported.
- **Extra `writeRoots` do not auto-protect `.vanora`**: `<workspace>/.vanora`
  is always protected, whereas additional `writeRoots` only protect `.vanora`
  if matched by `denyWrite`.
- **Orphan placeholder recovery across OS crashes requires user xattrs**: On
  filesystems without `user.*` extended attributes, a placeholder whose journal
  was lost during a power failure may remain as an empty file. Common
  filesystems (`ext4`, `tmpfs`, WSL `drvfs`) support user xattrs.
- **Host LSM policy must allow namespaces in both probe and runner contexts**:
  The readiness probe forks from the host process without executing
  `linux-sandbox-runner`. On systems where AppArmor restricts unprivileged user
  namespaces, permitting namespaces only for `linux-sandbox-runner` does not
  authorize the host probe. Keep confinement fail-closed until host policy
  permits the actual launch context.
- **Supported architectures**: Seccomp BPF filters target `x86_64`, `aarch64`,
  `loongarch64`, and `riscv64`.
