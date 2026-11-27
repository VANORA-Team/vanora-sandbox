# Windows backend guide

This guide is for people who install, operate or develop the sandbox. It covers
what the installer creates, how to upgrade and remove it, how to let sandboxed
commands use tools from your profile, how to see what the sandbox is doing, and
how to run the tests. How the pieces work is described in
[ARCHITECTURE.md](ARCHITECTURE.md).

## What gets installed

`sandbox-provisioner.exe` sets up everything in one elevated run. Vanora's
`/sandbox install` calls it for you.

| Item | Details |
| --- | --- |
| Account `VanoraSandboxRuntime` | The local account sandboxed commands run as. It gets the right to log on as a batch job. Its password is random and stored only as a machine-scope DPAPI blob. |
| Account `VanoraSandboxOffline` | Created alongside and recorded in the setup marker; the current service does not use it. |
| Service `WindowsAgentSandboxBroker` | Runs `sandbox-broker.exe --service` as LocalSystem. Starts at boot, after the Base Filtering Engine (`BFE`), Windows Defender Firewall (`MpsSvc`) and User Profile (`ProfSvc`) services. Restarts after a crash: once after 5 seconds, once after 30 seconds, then gives up until the next day. |
| Named pipe `\\.\pipe\agent-sandbox-control` | Where the bridge connects. Only the user who ran the install, at medium integrity or higher, may connect. |
| Folder `C:\ProgramData\Vanora\Sandbox` | Full control for SYSTEM and Administrators only. The sandbox account may read and run the root, `broker\` and `runner\`; `state\` and `temp\` are closed to it. Layout below. |

The broker creates the rest when the first session of a workspace starts:

| Item | Details |
| --- | --- |
| Group `AgentSandbox-<key>` | One per workspace; the runtime account is a member, and the workspace's write grant names this group. Uninstall removes the grant but leaves the group. |
| Permissions on the workspace | A write grant for the workspace group, a delete guard on the workspace's parent folder, and a deny-write on `.git`. |
| Firewall provider and filters | The WFP provider, sublayer and filters for the network plan. They stay installed until the plan changes or the service stops. |

```text
C:\ProgramData\Vanora\Sandbox\
  provisioning.json     service configuration: paths, account, pipe, caller SID,
                        firewall group, policy catalog location
  broker\               sandbox-broker.exe (the service binary)
  runner\               sandbox-runner.exe; its SHA-256 is recorded in the setup marker
  state\
    setup.json          setup marker: account names, runner hash, firewall rule version
    policies.json       the policy catalog (see below)
    workspaces.json     the folders the broker opened as workspaces (see below)
    password.dpapi      the runtime account's password, encrypted for this machine
    recovery.json       the recovery journal of open sessions
    service-state.json  starting / ready / degraded / stopping / stopped
    quarantine\         files that matched a denied pattern, by session
  temp\                 one folder per open session, deleted when it ends
```

## Installing, upgrading and removing

| Task | From Vanora | By hand, from an elevated prompt |
| --- | --- | --- |
| Install | `/sandbox install` | `sandbox-provisioner.exe --install-root C:\ProgramData\Vanora\Sandbox --broker <path>\sandbox-broker.exe --runner <path>\sandbox-runner.exe --workspace <project>` |
| Upgrade the binaries | `/sandbox upgrade` | `sandbox-provisioner.exe --upgrade --install-root C:\ProgramData\Vanora\Sandbox --broker <path>\sandbox-broker.exe --runner <path>\sandbox-runner.exe` |
| Rebuild the installation | `/sandbox reinstall` | the install command with `--reinstall` |
| Remove everything | `/sandbox uninstall` | `sandbox-provisioner.exe --uninstall --install-root C:\ProgramData\Vanora\Sandbox --tool-roots-record <record>` |

All paths given to the installer must be absolute. `--output-file <path>`
copies everything the provisioner prints to a new file (it refuses an existing
file or a link); Vanora uses it because it starts the provisioner itself with
UAC, so the prompt names `sandbox-provisioner.exe`, and an elevated console
cannot be redirected.

Before it stages anything, the installer checks where its programs come from
and where they go:

- The broker, the runner and the provisioner itself must not lie inside the
  workspace being installed, the published workspace or any workspace the
  broker opened, and neither the files nor their folder may be owned by, or
  grant write access to, `Everyone`, `Users`, `Authenticated Users`,
  `RESTRICTED`, the sandbox account or a workspace group: whoever can change
  them could have the service run their program as LocalSystem. Install from a
  release folder outside every workspace, such as one under your profile.
- The install root and every folder above it must be owned by SYSTEM,
  Administrators or TrustedInstaller. The installer creates missing folders
  itself, re-owns the whole install root to Administrators and gives it an
  exact, protected permission list before it copies anything in.
- Each program is hashed, copied to a temporary file, hashed again and renamed
  into place; the broker's and the runner's hashes go into the setup marker.

- **Install** creates the accounts, the folder, the policy for the given
  workspace and the service, then starts it. `--pipe` and `--service-name`
  override the defaults. Other folders become workspaces when commands run in
  them (see [Workspaces](#workspaces)).
- **Upgrade** stops the service, replaces the broker and runner, records the new
  runner hash, adds environment names that newer versions of the host client
  send to the policy, sets the service to start at boot (installations from
  before this change were manual-start), and starts the service again. If the service does not
  come back, it restores the previous binaries; if a restore fails it keeps
  the backup, names it, leaves the service stopped and exits with an error. Accounts, the password, the
  policy and the recovery state are kept. Upgrade refuses to run while sessions
  are open; Vanora closes its bridges first.
- **Reinstall** rebuilds the managed state. It keeps a timestamped backup of
  `policies.json` (`policies.json.<time>.bak`) and carries a valid existing
  catalog over, with its paths moved to the new workspace, so `denyRead`,
  `denyWrite` and network edits survive; the output says which it did. The new
  account password is written, protected, to a pending file before it is set,
  and the previous one is restored if storing it fails. When it is given another
  `--workspace` than before, the old one's grant, parent guard and `.git` deny
  are removed. Workspaces the broker opened stay. It first stops the service and
  waits for its runners to exit, which ends running commands, and refuses if the
  recovery journal still has open sessions afterwards.
- **Uninstall** stops and deletes the service, revokes the permissions of the
  installed workspace, of every workspace in `workspaces.json` and of the tool
  roots, deletes the broker's local groups, and deletes the accounts and the
  folder (removing links inside it first, so nothing outside is deleted). It
  revokes only tool-root entries that name the sandbox account and a root in
  scope; others in the record are reported and skipped. It refuses while
  the recovery journal still has open sessions; `--force` overrides that, but not
  while a runner process is still alive. In Vanora, `/sandbox uninstall` also
  deletes `sandbox.json`.

Vanora's bridge is not installed: Vanora runs it from the build output or the
packaged binaries. A running bridge locks its own executable, which is why
Vanora closes all bridges before it rebuilds or upgrades.

## The policy

`state\policies.json` holds the policy the service enforces. The installer
writes one policy, `workspace`, for the workspace you installed with:

```json
{
  "id": "workspace",
  "allowed_user_sids": ["<your SID>"],
  "policy": {
    "workspace": "C:\\work\\project",
    "readRoots": ["C:\\work\\project", "C:\\Windows"],
    "writeRoots": ["C:\\work\\project"],
    "denyRead": [],
    "denyWrite": ["C:\\work\\project\\.env"],
    "network": {"mode": "offline", "proxyPorts": [], "allowLocalBinding": false},
    "process": {"tty": true, "preserveDescendants": false, "maxProcesses": 128,
                "maxOutputBytes": 67108864, "timeoutMs": 1800000},
    "environment": {"allow": ["PATH", "PATHEXT", "SYSTEMROOT", "..."]}
  }
}
```

The service reads the catalog at start. To change it, edit the file as an
administrator and restart the service. Callers can only make a policy stricter:
narrower read or write roots, a shorter timeout, a smaller output budget,
offline, read-only. They cannot add paths, ports or environment names. A command
that asks for a timeout longer than `timeoutMs` (30 minutes) is refused.

`denyWrite` and `denyRead` accept exact paths and glob patterns such as
`C:\work\project\**\*.pem`. `denyWrite` patterns are matched inside the write
roots, `denyRead` patterns inside the read roots.

### Workspaces

The policy names one workspace, but commands may run in other folders too. The
bridge asks the broker for the workspace of each command's folder. The broker
returns the workspace that contains the folder; when none does, it opens a new
one: the root of the git repository the folder is in, or else the folder
itself. A new workspace gets the published policy with its folder in place of
the published workspace, so `C:\work\other` gets `readRoots`
`["C:\\work\\other", "C:\\Windows"]`, `writeRoots` `["C:\\work\\other"]` and
`denyWrite` `["C:\\work\\other\\.env"]`, and everything else unchanged. Its
first command waits for the workspace grant, like the installed workspace's
first command.

The broker opens a folder only when:

- you may change the folder's permissions yourself (checked with the token
  your request arrives with), so the broker grants nothing you could not;
- the path is the folder's real path: no junction or link on it, and no short
  (8.3) names;
- it is not a drive root, a network path, the Windows folder, a Program Files
  folder, ProgramData, the profiles folder, a whole profile, or inside a
  profile's `AppData`, `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`,
  `.config`, `.pki` or `.vanora` folder;
- it overlaps no other workspace and none of the service's own folders.

Otherwise the command gets an error that lists each reason, and Vanora offers to
run it outside the sandbox. Opened folders are recorded in
`state\workspaces.json` before a session uses them; the service opens them
again when it starts, and uninstall removes their grants. The broker keeps at
most 256. Every session can read every workspace, see
[SECURITY.md](../../SECURITY.md#windows-2).

### Read-only sessions

A read-only session comes from the same policy. Vanora asks for one with
`/sandbox mode read-only`, and the bridge passes it on as a constraint: the
session's commands can read the workspace but not change it, and only their
temp folder is writable. Add `"readOnly": true` to a policy to make every
session of it read-only. [ARCHITECTURE.md](ARCHITECTURE.md#read-only-sessions)
explains the mechanism and what such a session can still write.

## Letting sandboxed commands use your tools

Your user profile grants nothing to the sandbox account, so tools installed
under `%USERPROFILE%` (Scoop, `.cargo\bin`, pnpm, uv) cannot run in the sandbox
even when they are on `PATH`. Grant their folders as *tool roots*. You own those
folders, so this needs no elevation:

```powershell
# Propose folders from your PATH. Prints JSON and changes nothing.
sandbox-provisioner.exe --suggest-tool-roots `
  --tool-roots-record $env:USERPROFILE\.vanora\agent\sandbox-tool-roots.json

# Make this list the complete set: grant new folders, revoke ones no longer listed.
sandbox-provisioner.exe --sync-tool-roots `
  --tool-roots-record $env:USERPROFILE\.vanora\agent\sandbox-tool-roots.json `
  --tool-root C:\Users\me\scoop\apps\nodejs --tool-root C:\Users\me\.cargo\bin
```

In Vanora, `/sandbox suggest` lets you pick from the proposals and saves them in
`toolRoots`; Vanora syncs them at every start and on `/sandbox sync`.

What a sync does:

- Each tool root gets one inherited read-and-execute entry for the sandbox
  account. Roots that already have it are skipped, because re-granting would walk
  the whole tree again.
- Each folder between your profile and a tool root (for
  `C:\Users\me\scoop\apps\nodejs`, that is `scoop` and `scoop\apps`) gets a
  read-attributes entry, without inheritance. It lets path resolution step
  through the folder, which Node needs before it loads `npm-cli.js`, but does not
  allow listing it or reading anything in it.
- Every folder that may hold an entry is recorded before anything changes, so an
  interrupted sync is finished by the next one, and uninstall can revoke
  everything.
- One failing folder does not stop the others; the command exits non-zero and
  prints the reason.

Some folders are refused: drive roots, network paths, the profiles folder, a
whole profile, `AppData` and its `Local`, `LocalLow` and `Roaming` children, the
installation folder, the folder holding the record (Vanora keeps credentials
there), and folders that are junctions. Grant tool folders only. In particular,
do not grant `%USERPROFILE%\.cargo` as a whole (`credentials.toml` holds
registry tokens), or `.ssh`.

How suggestions are chosen:

- Only `PATH` folders under your profile are considered; machine-wide folders
  are normally readable already.
- Scoop's `apps\<app>\current` is a junction that moves on every update, so the
  stable root `apps\<app>` is proposed instead. Scoop shims are followed to the
  application they point at.
- If `.cargo\bin` contains `rustup.exe`, the rustup home is proposed too.
- `WindowsApps` is skipped, because its aliases only work for the user who
  installed them.
- Only the folder holding the executable is covered. A launcher that runs
  something from a parent folder (VS Code's `bin\code.cmd` runs `..\Code.exe`)
  needs that folder added by hand.

## Seeing what the sandbox does

| Question | Where to look |
| --- | --- |
| Is the service ready? | `/sandbox status` or `sc.exe query WindowsAgentSandboxBroker` show whether it runs. A service that fails at start or in a health check stops itself with a nonzero `WIN32_EXIT_CODE`, which `/sandbox status` reports; `state\service-state.json` then says `degraded`, with an error summary. |
| Does the service answer, and does it support read-only sessions? | `sandbox-bridge.exe --probe` (add `--pipe <name>` for a pipe other than the default). It prints one JSON line, with `"features":["read-only"]` when both the bridge and the installed service support them, and creates no session. |
| What is enforced, and which limits apply? | `sandbox-broker.exe --print-security-posture --config <install-root>\provisioning.json` (elevated, read-only). |
| Are sessions or permission changes left over? | `sandbox-broker.exe --audit-recovery --config ...` (elevated, read-only). |
| What did the sandbox quarantine? | `state\quarantine\<session>\manifest.tsv` lists each moved file and where it came from. |
| Where does session time go? | Create `state\phase-timing.enabled` and restart the service. Each phase is appended to `state\phase-timing.log` as tab-separated `<session> <phase> <microseconds>`. Delete the file and restart to turn it off. |
| Where does a command's time go? | Run the bridge with `SANDBOX_BRIDGE_TIMING=1`; it adds a `timing` line per request: when the spawn was accepted, when the process started, first output, end. |

Reading the installation folder needs administrator rights.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Vanora says the sandbox is unavailable | The service is not running or not installed. Run `/sandbox status`: it says whether the service is missing, was never started since boot (installations from before automatic start; run `/sandbox upgrade` once), or stopped after an error. Start it with `sc.exe start WindowsAgentSandboxBroker` from an elevated prompt, or run `/sandbox install` if it is missing. After an error, `state\service-state.json` names the failing check. |
| `/sandbox mode read-only` says the sandbox does not support read-only mode | The installed service is older than Vanora's bridge, or the bridge itself is. Run `/sandbox upgrade`. `sandbox-bridge.exe --probe` shows what the pair supports. |
| Every write fails with "Access is denied" | The session is read-only. Switch back with `/sandbox mode workspace-write`. |
| `git` fails with "detected dubious ownership" | The repository is not trusted. Run `/trust` in Vanora. |
| `git add` or `git commit` fails with "Permission denied" on `.git` | By design. The agent should ask to run it outside the sandbox; approve it there. |
| A tool works in your terminal but not in the sandbox ("command not found", `EPERM`) | Its folder is under your profile and not a tool root. Run `/sandbox suggest`. |
| `npm install`, `git fetch` or a dev server fails with `EACCES` | The policy is offline and does not allow listening. Run the command outside the sandbox. |
| Your editor or `node` cannot create `.env` while a command runs | The placeholder occupies the name during the command. It disappears when the command ends. |
| A file you created disappeared | It matched a denied pattern while a sandboxed command ran and was quarantined. It is in `state\quarantine`. |
| Upgrade fails with "access denied" on `sandbox-bridge.exe` | A bridge is still running. Close Vanora sessions, or wait 30 seconds for idle bridges to exit. |

## Developing

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked --all-targets
```

The tests run without elevation. They start real runner processes, create
private desktops, Job objects, pipes and firewall plans with test SIDs, and
apply workspace grants in temporary folders. `windows_workspace_grant.rs` runs
`cmd` under the tokens of a writable and a read-only session;
`windows_bridge.rs` runs the real bridge against a broker that only records
what it is asked and can be made slow, for `read_only` and for a cancel that
arrives while a session is still being created.

The administrator harnesses in [`scripts`](scripts) need an elevated
PowerShell and an installation that already has its account, password and
policy (the installer creates those):

| Script | What it does |
| --- | --- |
| `windows-service-e2e.ps1` | Installs a service from `-BrokerBinary` for `-ConfigPath`, checks `starting` then `ready`, a clean stop with the stopped marker, and that a killed service process recovers to `ready` after a restart. It refuses an existing service unless `-ResetExisting` is given, and removes the service afterwards unless `-KeepInstalled` is given. Use it on a test machine. |
| `windows-control-e2e.ps1` | A client over the control pipe: `Hello`, the policy list, a session, two `cmd` commands with events until each exits, release. `-Mode LeaveActive` leaves the session open. |
| `windows-compatibility-preflight.ps1` | Reports which tools exist, without starting them, to `compatibility-preflight.json` in the current folder. |
| `windows-compatibility-e2e.ps1` | Runs the compatibility matrix through the service. `-IncludeConPty` adds ConPTY rows. |
| `windows-service-isolated-e2e.ps1` | Runs the service script (with `-KeepInstalled`), then the control and compatibility scripts against that service, then `cargo test` (skip it with `-SkipRustTests`). The service stays installed afterwards. |
| `windows-wfp-e2e.ps1` | Firewall filters with throwaway SIDs, and real loopback traffic with a temporary account; writes its reports under `target\`. |

The control and compatibility scripts write a JSON report when given
`-ReportPath`. See [COMPATIBILITY_MATRIX.md](COMPATIBILITY_MATRIX.md) for the
matrix and [ARCHITECTURE.md](ARCHITECTURE.md#code-map) for where things live in
the code.

Two maintenance helpers exist for cleanup after a failed installation:
`--cleanup-empty-firewall` removes the sandbox's firewall provider when it no
longer holds any filters, and `--revoke-batch-right <SID>` takes the batch logon
right away from an account.
