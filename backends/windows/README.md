# Windows backend guide

This guide covers installing, operating, configuring, and troubleshooting the
Windows sandbox backend (`windows-agent-sandbox`). For internal broker and
kernel mechanisms, see [ARCHITECTURE.md](ARCHITECTURE.md). For network,
desktop, and service lifecycle specifics, see
[NETWORK_ISOLATION.md](NETWORK_ISOLATION.md),
[DESKTOP_SCOPE.md](DESKTOP_SCOPE.md), and
[SCM_LIFECYCLE.md](SCM_LIFECYCLE.md).

## Requirements

- Windows 10, 11, or Windows Server (`x86_64`).
- Administrator privileges for initial provisioning, upgrades, reinstallation,
  and uninstallation (regular command execution and tool-root syncing run
  without elevation).

Rust hosts (including Vanora) connect to the broker service in-process via
`agent-sandbox` and package `sandbox-broker.exe`, `sandbox-runner.exe`, and
`sandbox-provisioner.exe`. Non-Rust hosts can use `sandbox-bridge.exe` over
JSON lines.

## What gets installed

`sandbox-provisioner.exe` provisions the host in one elevated run (invoked
automatically by `vanora sandbox install` / `/sandbox install`):

| Component | Details |
| --- | --- |
| Local account `VanoraSandboxRuntime` | Dedicated local account under which sandboxed commands execute (`SeBatchLogonRight`, non-expiring, user cannot change password). Its random password is encrypted with machine-scope DPAPI in `state\password.dpapi`. |
| Local account `VanoraSandboxOffline` | Provisioned alongside and recorded in `setup.json`; currently unused by the broker. |
| Service `WindowsAgentSandboxBroker` | Runs `sandbox-broker.exe --service` as `LocalSystem` with `SERVICE_AUTO_START`, depending on `BFE`, `MpsSvc`, and `ProfSvc`. Configured for bounded crash recovery (restart after 5 s, then 30 s, then stop; daily reset). |
| Control pipe `\\.\pipe\agent-sandbox-control` | Local named pipe (`PIPE_REJECT_REMOTE_CLIENTS`) admitting only the provisioned user at Medium integrity or higher, with client pipe-instance creation withheld. |
| Install root `C:\ProgramData\Vanora\Sandbox` | Owned by `Administrators` with an explicit protected DACL. `SYSTEM` and `Administrators` have full control; `VanoraSandboxRuntime` has read/execute on the root, `broker\`, and `runner\`; `state\` and `temp\` are closed to it. |

Additional per-workspace objects are created by the broker on first use:

| Runtime object | Details |
| --- | --- |
| Local group `AgentSandbox-workspace-<key>` | One standing local group per workspace; `VanoraSandboxRuntime` is a member and the workspace write grant names this group. Deleted automatically when the workspace disappears or on uninstall. |
| Workspace NTFS guards | Persistent read/write/execute grant for the workspace group (no `DELETE` on root, no `FILE_DELETE_CHILD` anywhere), non-inheritable `DENY FILE_DELETE_CHILD` on the workspace's parent folder and exact `denyWrite` parent folders, and inherited deny-write on `.git` (including nested/submodule repositories). |
| WFP firewall objects | Persistent WFP provider, sublayer, and ALE filters implementing the active network plan. |

### Installation directory layout

```text
C:\ProgramData\Vanora\Sandbox\
  provisioning.json             Service config: paths, accounts, pipe, caller SID, firewall group, catalog path
  broker\
    sandbox-broker.exe          Staged service binary (SHA-256 recorded in setup.json)
  runner\
    sandbox-runner.exe          Staged runner binary (SHA-256 recorded in setup.json)
  state\
    setup.json                  Setup marker: account names, broker & runner SHA-256 hashes, firewall version
    policies.json               Administrator policy catalog
    workspaces.json             Workspaces opened at runtime
    password.dpapi              Machine-scope DPAPI blob for VanoraSandboxRuntime
    recovery.json               Crash-recovery journal of active sessions
    capabilities.json           Persisted capability metadata
    service-state.json          Current lifecycle state (starting / ready / degraded / stopping / stopped)
    service-state.events.jsonl  Rotating diagnostic event log (max 4 MiB + .1)
    service-state.profile-lease.json  Profile guardian lease state (paired with .profile-lock)
    quarantine\<session>\       Quarantined files matching denyWrite globs or replaced paths, plus manifest.tsv
  temp\                         Per-session temporary folders and private homes (deleted on session release)
```

## Installing, upgrading, and uninstalling

All path arguments passed to `sandbox-provisioner.exe` must be absolute.

| Operation | Via Vanora | Standalone elevated `sandbox-provisioner.exe` |
| --- | --- | --- |
| **Install** | `vanora sandbox install` (`/sandbox install`) | `sandbox-provisioner.exe --install-root C:\ProgramData\Vanora\Sandbox --broker <abs>\sandbox-broker.exe --runner <abs>\sandbox-runner.exe --workspace <abs-project>` |
| **Upgrade binaries** | `vanora sandbox upgrade` (`/sandbox upgrade`) | `sandbox-provisioner.exe --upgrade --install-root C:\ProgramData\Vanora\Sandbox --broker <abs>\sandbox-broker.exe --runner <abs>\sandbox-runner.exe` |
| **Reinstall from scratch** | `vanora sandbox reinstall` (`/sandbox reinstall`) | Install command with `--reinstall` |
| **Uninstall** | `vanora sandbox uninstall` (`/sandbox uninstall`) | `sandbox-provisioner.exe --uninstall --install-root C:\ProgramData\Vanora\Sandbox [--tool-roots-record <abs-record>]` |

Optional flags:

- `--pipe <name>` and `--service-name <name>` override the default control pipe
  and service name on install/reinstall (`--service-name` is also accepted by
  `--upgrade` and `--uninstall`).
- `--output-file <abs-path>` creates a new file (refusing existing files and
  reparse points) and mirrors stdout, stderr, and panic output for elevated UAC
  invocations where console redirection is unavailable.
- `--force` (with `--uninstall`) proceeds even if `recovery.json` still lists
  pending leases, though uninstall still refuses while any `sandbox-runner.exe`
  process is alive.

### Source binary trust checks

Before staging binaries or elevating, `sandbox-provisioner.exe` verifies
`--broker`, `--runner`, and its own executable:

- None of the binaries may reside inside a workspace explicitly selected for
  provisioning, the published workspace, or any runtime-opened workspace.
- Neither the binaries nor their parent directories may be owned by or grant
  write/delete/ACL-modification rights to `Everyone`, `Users`,
  `Authenticated Users`, `RESTRICTED`, `VanoraSandboxRuntime`, or any
  `AgentSandbox-*` workspace group.
- Each binary is hashed before copying, copied to a staging file, re-hashed to
  confirm integrity, atomically renamed into place, and recorded in `setup.json`.

Never install directly from a workspace's `target\release` build output; copy
the binaries to a trusted directory outside all workspaces first.

### Lifecycle behavior

- **Install**: Creates the local accounts, sets protected install-root ACLs,
  stages verified binaries, writes `policies.json`, registers system shells and
  discovered tools (`powershell`, `cmd`, Git for Windows `bash`, `node`, `git`),
  denies `VanoraSandboxRuntime` read access to Visual Studio's `VCTIP.EXE`
  telemetry helper (preventing build delays), installs `WindowsAgentSandboxBroker`,
  and starts it. Without `--workspace`, the catalog supplies a template and the
  broker derives the actual workspace policy on first use.
- **Upgrade**: Refuses while `recovery.json` has active sessions. Stops the
  service, backs up existing binaries, verifies and stages the new broker and
  runner, updates `setup.json` hashes, adds newly required environment variable
  names to `policies.json`, updates `VCTIP.EXE` denies, ensures
  `SERVICE_AUTO_START` and service dependencies, and restarts the service —
  rolling back automatically if the new service fails to start. Accounts,
  DPAPI secrets, workspace records, and policy customizations are preserved.
  Run `upgrade` after updating Vanora or installing/updating Visual Studio.
- **Reinstall**: Stops the service, waits up to 30 seconds for runners to exit,
  refuses if `recovery.json` still has open sessions, saves a timestamped
  backup (`policies.json.<UTC>.bak`), carries over valid administrator policy
  customizations, rebases them when an explicit workspace changes, revokes grants
  on the old published workspace if changed, rotates the account password safely,
  and restarts the service.
- **Uninstall**: Stops and deletes the service, revokes workspace grants on the
  published workspace and all workspaces in `workspaces.json`, revokes verified
  tool-root grants from `--tool-roots-record`, deletes all broker-owned
  `AgentSandbox-*` local groups, removes `VCTIP.EXE` denies, cleans empty WFP
  objects, revokes `SeBatchLogonRight`, deletes the accounts, and safely
  deletes `C:\ProgramData\Vanora\Sandbox` (removing internal links first).
  When invoked through `vanora sandbox uninstall`, `~/.vanora/sandbox.json` is
  kept and `sandbox-tool-roots.json` is removed.

## Policy and workspaces

`C:\ProgramData\Vanora\Sandbox\state\policies.json` is the authoritative policy
catalog loaded by the broker at startup. Provisioning writes a default
`workspace` profile:

```json
{
  "id": "workspace",
  "allowed_user_sids": ["<your SID>"],
  "policy": {
    "workspace": "C:\\work\\project",
    "readRoots": ["C:\\work\\project", "C:\\Windows"],
    "writeRoots": ["C:\\work\\project"],
    "denyRead": [],
    "denyWrite": [
      "C:\\work\\project\\.env",
      "C:\\work\\project\\.vanora"
    ],
    "network": {
      "mode": "offline",
      "proxyPorts": [],
      "allowLocalBinding": false
    },
    "process": {
      "tty": true,
      "preserveDescendants": false,
      "maxProcesses": 128,
      "maxOutputBytes": 67108864,
      "timeoutMs": 1800000
    },
    "environment": {
      "allow": ["PATH", "PATHEXT", "SYSTEMROOT", "..."]
    }
  }
}
```

Edit `policies.json` as an administrator and restart `WindowsAgentSandboxBroker`
to change defaults. Callers can only narrow a policy (stricter roots, smaller
output budget, shorter timeout, `offline`, or `read-only`); a command asking
for a timeout above `timeoutMs` is refused upfront.

`denyWrite` and `denyRead` accept exact paths and glob patterns (such as
`C:\work\project\**\*.pem`).

### Workspaces

Commands are not restricted to the single folder passed at install time. When a
client opens a folder, the broker resolves `OpenWorkspace`:

- If the folder lies inside an existing workspace, the innermost matching
  workspace is used.
- Otherwise, the broker derives a new workspace grant from the published
  profile (moving `readRoots`, `writeRoots`, and `denyWrite` entries under the
  new folder) and records it in `state\workspaces.json` before any session uses
  it.

A folder is admitted as a new workspace only when:

1. the caller's own Windows token holds `WRITE_DAC` on the folder (checked via
   `AccessCheck` under client impersonation);
2. the path is canonical (no junctions, symbolic links, or 8.3 short names);
3. it is not a drive root, UNC/network path, system folder (`Windows`,
   `Program Files`, `ProgramData`), the profiles root (`C:\Users`), a whole
   user profile, or any broker directory;
4. it neither resides inside nor contains any of the 24 protected profile
   directories (`AppData`, `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`,
   `.docker`, `.config`, `.pki`, `.vanora`, `.cargo`, `.rustup`, PowerShell
   profile folders including under OneDrive, `.local\bin`, `scoop`,
   `.dotnet\tools`, `go\bin`, `.m2`, `.gradle`, `.nuget`, `.vscode`) — with an
   explicit exception for isolated checkouts strictly below
   `<profile>\.vanora\subagent-worktrees\`.

An outer folder may contain existing inner workspaces; the outer workspace
inherits every `denyRead` and `denyWrite` entry from the contained workspaces
below it, while commands run inside an inner folder continue using the inner
workspace. Up to 256 active opened workspaces (1,024 recorded) and 512 broker
local groups are supported; deleted folders are pruned automatically.

First use of a new workspace propagates read/write/execute ACLs to existing
files once; in large trees (such as repositories with build artifacts) this can
take minutes, after which subsequent sessions start rapidly. Every session can
read all opened workspaces; see [SECURITY.md](../../SECURITY.md#windows-limitations).

### Read-only sessions

Read-only mode uses the same published policy with the `read_only` constraint
(in Vanora, choose the `read-only` preset in `/permissions` or pass
`--sandbox-mode read-only`; in Rust, call `SandboxConfig::read_only(true)`).
An administrator can also set `"readOnly": true` on a policy in `policies.json`
to make every session under that policy read-only.

See [ARCHITECTURE.md](ARCHITECTURE.md#read-only-sessions) and
[SECURITY.md](../../SECURITY.md#windows-limitations) for the token mechanism
and its NTFS edge cases.

## Tool roots

Because `VanoraSandboxRuntime` has no access to your user profile, tools
installed under `%USERPROFILE%` (Scoop, `%USERPROFILE%\.cargo\bin`, pnpm, uv,
nvm) cannot run inside the sandbox until granted as *tool roots*. Since you own
these folders, syncing requires no elevation:

```powershell
# Inspect PATH under %USERPROFILE% and print JSON proposals (changes nothing):
sandbox-provisioner.exe --suggest-tool-roots `
  --tool-roots-record $env:USERPROFILE\.vanora\agent\sandbox-tool-roots.json

# Synchronize the complete granted set (grants additions, revokes removals):
sandbox-provisioner.exe --sync-tool-roots `
  --tool-roots-record $env:USERPROFILE\.vanora\agent\sandbox-tool-roots.json `
  --tool-root C:\Users\me\scoop\apps\nodejs --tool-root C:\Users\me\.cargo\bin
```

In Vanora, run `vanora sandbox suggest --add` (`/sandbox suggest add`) to
append suggested tool folders to `toolRoots` and synchronize immediately, or
edit `toolRoots` in `~/.vanora/sandbox.json` and run `vanora sandbox sync`
(`/sandbox sync`).

How tool-root grants work:

- Each tool root receives an inherited read-and-execute ACE for
  `VanoraSandboxRuntime` (existing matching roots are skipped to avoid
  re-walking large trees).
- Ancestor folders between `%USERPROFILE%` and each tool root (for example
  `scoop` and `scoop\apps`) receive a non-inherited
  `FILE_READ_ATTRIBUTES | SYNCHRONIZE` grant so tools like Node can resolve
  real paths without gaining directory listing or file read access.
- Every modified folder is recorded in the tool-roots record before ACLs are
  changed so interrupted syncs can resume and uninstall revokes everything.
- Drive roots, UNC paths, `C:\Users`, whole user profiles, `AppData` (`Local`,
  `LocalLow`, `Roaming`), the install root, the record folder (`.vanora`), and
  junctions are refused. Grant narrow tool directories only — never grant
  `%USERPROFILE%\.cargo` (which holds `credentials.toml`) or `.ssh`.
- `--suggest-tool-roots` maps Scoop's moving `apps\<app>\current` junctions to
  the stable `apps\<app>` parent, follows Scoop shims, proposes `RUSTUP_HOME`
  (or `%USERPROFILE%\.rustup`) when `rustup.exe` is present in `.cargo\bin`,
  and skips `WindowsApps` aliases.

## Supported workflows and expected refusals

### Supported inside the sandbox

- **Shells**: Git for Windows `bash` (installed for all users under Program
  Files or on `PATH` at provisioning time), Windows PowerShell (`powershell`),
  and `cmd` — including pipes, subshells, here-documents, multi-line scripts,
  and per-session `/tmp` / `%TEMP%`.
- **Developer toolchains**: Read-only Git (`status`, `diff`, `log`, `show`,
  `blame`, `grep`, `branch`, `rev-parse`, `worktree list`), Node.js, offline
  npm/pnpm, TypeScript, Rust/Cargo, MSVC (`cl.exe`/`link.exe`), Python, and
  native test runners.
- **Process control**: Live stdout/stderr streaming, interactive cancellation,
  per-command timeouts, and guaranteed cleanup of background or detached
  children (`start /b`, `Start-Process`, `nohup`, `setsid`, Node `detached`).
- **ConPTY**: Supported through `Command::tty(true)` in the Rust API. Under
  ConPTY, stderr merges into stdout, output includes terminal control
  sequences, and closing input sends a hang-up rather than pipe EOF; commands
  requiring clean EOF or separate streams should use pipes.

### Refused by design

| Operation | Reason | Resolution |
| --- | --- | --- |
| `git add`, `commit`, `checkout`, `merge`, `rebase`, `stash` | `.git` is write-protected | Approve running the command outside the sandbox. |
| `npm install` from registry, `git fetch`, `curl`, `Invoke-WebRequest` | Default policy is `offline` | Approve running outside the sandbox, or publish a `proxy-only` policy. |
| Dev servers (`vite`, `next dev`, `node server.js`) | Default policy sets `allowLocalBinding: false` | Run outside the sandbox, or publish a policy permitting specific loopback ports. |
| Writing `<workspace>\.env` or `<workspace>\.vanora` | Protected in default `denyWrite` | Edit directly or approve host-side file tools. |
| Writing outside the workspace or into `%USERPROFILE%` | Only workspace write roots and session temp are writable | Target the workspace or approve outside execution. |
| Writing workspace files in `read-only` mode | Workspace write capability is withheld | Switch to `workspace-write` (e.g., `/permissions` in Vanora). |
| Visible GUI windows | Sessions run on a private non-interactive desktop | Run GUI tools outside the sandbox. |

## Diagnostics and inspection

Reading files under `C:\ProgramData\Vanora\Sandbox\state\` requires
administrator rights.

| Need | Command or file |
| --- | --- |
| Service and readiness status | `vanora sandbox status` (`/sandbox status`) or `sc.exe query WindowsAgentSandboxBroker`. On startup or health-check failure, the service stops with a nonzero exit code and writes `degraded` plus a redacted summary to `state\service-state.json` (history in `state\service-state.events.jsonl`). |
| Pipe handshake and features | `sandbox-bridge.exe --probe [--pipe <name>]` prints one JSON line reporting `"features": ["read-only"]` without creating a session. |
| Security posture | `sandbox-broker.exe --print-security-posture --config C:\ProgramData\Vanora\Sandbox\provisioning.json` (elevated, read-only). |
| Pending recovery / capability audit | `sandbox-broker.exe --audit-recovery --config ...` and `--audit-capabilities --config ...` (elevated, read-only). |
| Quarantined files | `state\quarantine\<session>\manifest.tsv` maps each quarantined file back to its original path. |
| Session stage timing | Create an empty `state\phase-timing.enabled` file and restart the service to append `<session>\t<phase>\t<microseconds>` rows to `state\phase-timing.log`. Delete the file and restart to disable. |
| Bridge per-request timing | Run `sandbox-bridge.exe` with `SANDBOX_BRIDGE_TIMING=1` to emit a `timing` JSON line before `done`. |

### Maintenance utilities

If an interrupted manual setup leaves host artifacts behind, two elevated
helpers on `sandbox-provisioner.exe` clean them up safely:

- `sandbox-provisioner.exe --cleanup-empty-firewall` removes the sandbox WFP
  provider when no filters remain under it.
- `sandbox-provisioner.exe --revoke-batch-right <SID>` revokes
  `SeBatchLogonRight` from the specified account SID.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Sandbox reported unavailable | The service is missing or stopped. Run `vanora sandbox status` to see whether to run `vanora sandbox install`, start the service (`sc.exe start WindowsAgentSandboxBroker` elevated), or inspect `state\service-state.json` after an error. |
| `read-only` mode unavailable | The installed service predates `read-only` support. Run `vanora sandbox upgrade` (or `sandbox-provisioner.exe --upgrade`). |
| All workspace writes fail with `Access is denied` | The session is running in `read-only` mode. Switch to `workspace-write` in `/permissions` (or pass `--sandbox-mode workspace-write`). |
| `git` fails with `detected dubious ownership` | The repository is neither owned by your account nor listed in your global `safe.directory`. Run `vanora sandbox trust` (`/sandbox trust`) in the repository. |
| `git add` / `git commit` fails with `Permission denied` on `.git` | Expected: `.git` is write-protected inside the sandbox. Approve out-of-sandbox execution when prompted. |
| Program works in your shell but fails inside the sandbox (`command not found` / `EPERM`) | The tool lives under `%USERPROFILE%` outside granted `toolRoots`. Run `vanora sandbox suggest --add` (`/sandbox suggest add`). |
| Git Bash unavailable after installing Git for Windows | The sandbox registers shells at provisioning time (for all-users Git installs). Run `vanora sandbox reinstall` to register Git Bash. |
| `npm install`, `git fetch`, or a dev server fails with `EACCES` | The default policy is `offline` with `allowLocalBinding: false`. Run the command outside the sandbox or publish a custom policy. |
| Editor or Node cannot create `.env` during a running command | A command-scoped hidden placeholder occupies `.env` while a sandboxed command is running; it is released as soon as the command finishes. |
| Newly created file disappeared after a command | It matched a `denyWrite` glob pattern while a command ran and was quarantined under `state\quarantine\<session>\`. |
| Build links (`cl.exe` / `link.exe`) run slower after a Visual Studio update | Visual Studio replaced `VCTIP.EXE`. Run `vanora sandbox upgrade` to reapply the read-deny entry. |
