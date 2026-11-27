# Windows internals

This document explains the mechanisms behind each guarantee in
[SECURITY.md](../../SECURITY.md): what the broker builds for a session, which
Windows feature carries which protection, and why some choices that look odd are
necessary. It is written for people changing the code. The data flow of a single
command is described in [ARCHITECTURE.md](../../ARCHITECTURE.md), and operating
the service in [README.md](README.md).

## Terms used here

| Term | Meaning |
| --- | --- |
| SID | Security identifier: the number Windows uses for a user, a group or a logon. Permissions name SIDs. |
| ACE, DACL | An access control entry allows or denies rights to one SID; an object's DACL is its list of ACEs. A deny ACE wins over an allow. |
| Logon SID | A SID Windows creates for one logon. Two logons of the same account have different logon SIDs. |
| Restricted token | A token with an extra list of *restricting SIDs*. In a *write-restricted* token, a write must be allowed both for one of the normal SIDs (the user, its groups, its logon SID) and for one of the restricting SIDs. Reads are checked against the normal SIDs only. |
| Job object | A Windows container for processes. Killing the Job kills every process in it, and kill-on-close kills them when the last handle closes. |
| WFP | Windows Filtering Platform, the kernel layer the Windows firewall is built on. |
| ConPTY | The Windows pseudo console, used for commands that need a terminal. |
| Session | Everything the broker builds for one bridge connection: a logon, a temp folder, permissions, a desktop, a Job object and a runner. Several commands run in it, one at a time. |

## Components

```mermaid
flowchart LR
    SCM[Service control manager] --> H[sandbox-broker.exe]
    H --> A[ProvisionedServiceApplication]
    A --> CAT[Policy catalog]
    A --> CP[Control pipe server]
    A --> SP[SessionProvisioner]
    CP --> SP
    SP --> C[WindowsCoordinatorBackend]

    C --> ACCT[Account, logons, profile guardian]
    C --> ACL[Permissions and shared ledger]
    C --> DENY[Placeholders, glob index, quarantine]
    C --> NET[WFP filters]
    C --> DESK[Window station and desktop]
    C --> PROC[Restricted token, Job object]
    C --> PIPE[Runner pipe]

    PIPE <-->|runner IPC v1| R[sandbox-runner.exe]
    R --> W[command process tree]

    A --> CFG[(provisioning.json, setup marker, policy catalog)]
    C --> REC[(recovery.json)]
    H --> STATE[(service-state.json, diagnostics log)]
```

The bridge sends a policy reference, optional stricter limits and the command.
It never sends paths to grant, SIDs, tokens, permission masks or firewall rules.
The broker reads its own configuration and catalog, learns who the caller is from
Windows, and creates every privileged object itself. The runner receives a
prepared token, desktop, Job object and pipe, and runs one command at a time.

## The service

### Starting

`ProvisionedServiceApplication::start()` runs one ordered transaction and
reports Running only when all of it succeeded:

1. Read the policy catalog and refuse any policy whose workspace, read roots or
   write roots overlap the service's own files: its state, configuration,
   binaries or catalog.
2. Read the setup marker, the runner image and the encrypted password.
3. Check the runner's final path, attributes and SHA-256 against the marker.
4. Log the sandbox account on as a batch job and record its SID.
5. Load the account's profile through the profile guardian, and make the profile
   and its registry hive read-only for the account (see
   [Account profile](#account-profile)).
6. Create the firewall backend and the coordinator, and replay the recovery
   journal: terminate leftover runners, rebuild shared permission state, remove
   leftover filters, temp folders and desktops.
7. Start accepting connections on the control pipe, after the service manager
   reports Running.

A failure at any step stops what was started, writes `degraded` with a safe error
summary to `service-state.json`, and keeps the service out of Running. Start,
stop, the readiness heartbeat and crash recovery are described in
[SCM_LIFECYCLE.md](SCM_LIFECYCLE.md).

### The control pipe

The control pipe accepts up to 64 connections, each served on its own thread, so
a slow request or a long wait for output occupies only that connection.

- The broker creates the pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE` and keeps
  instances open for its whole lifetime, so no other process can claim the name.
- The pipe's security descriptor gives the caller read, write-data and
  write-attributes, but not the right to create another instance, so a client
  cannot pose as the server to other clients.
- For every frame the broker briefly impersonates the client
  (`ImpersonateNamedPipeClient`), captures the token attached to that message,
  and reverts. It admits the frame only if the token's user SID is the
  configured caller and its integrity level is at least medium. The SID and
  integrity level may not change within a connection; if they do, the broker
  closes it.
- A connection must start with `Hello`. Request sequence numbers must increase,
  and a request id may not repeat within the last 1024 requests.
- The reply to `Hello` lists the broker's optional features, currently only
  `read-only`. A client uses a feature only when it is listed: a broker from
  before the feature refuses the frame that carries it, because requests may
  not contain unknown fields. For the same reason a client leaves an optional
  field out of a request that does not use it, so a newer bridge keeps working
  with an older service.
- Each session records the user SID that created it, and a request that names a
  session from any other user is refused. The connection that created a session
  also tracks it: when the connection ends for any reason, the broker releases
  its sessions.

### Locking

Control requests run concurrently. Start and stop take the application's write
lock only after the listener is down. Inside the coordinator:

- the map of sessions is locked only to look up, insert or remove an entry;
- each session has its own lock, so starting, stopping or cleaning up one
  session never waits for another;
- shared state (the recovery journal, the firewall plan reference counts, the
  shared permission ledger) has short locks of its own, and code holding them
  never takes a session lock.

Slow work happens outside the shared locks: journal writes are grouped (see
[Recovery](#recovery)), and the per-command check of denied files copies what it
needs under the ledger lock and does the file I/O after releasing it.

## Policies, tools and capabilities

### Policy

`Policy::resolve()` normalizes every path and rejects relative paths, device
namespaces, `GLOBALROOT`, `..`, reserved DOS names, trailing dots or spaces and
stray colons. It sorts and deduplicates the roots, requires the workspace to be
inside both the read and the write roots, refuses deny entries that would remove
the workspace or a whole root, requires non-zero limits, and computes the SHA-256
of the canonical JSON. That hash identifies the policy: the session, its runner
handshake, its deny lists and its network plan are all bound to it.

The catalog lists, for each policy, the SIDs allowed to use it. A caller sends
`PolicyReference { id, hash }` and optional `SessionConstraints` (narrower read
or write roots, fewer processes, a smaller output budget, a shorter timeout,
offline, no local binding, fewer environment names, read-only). Constraints can
only make the policy
stricter. A caller can name only a policy that lists its SID, and the hash must
match.

`readOnly` is a field of the policy itself. An administrator can publish a
policy with `"readOnly": true`, and the `read_only` constraint sets it for one
session; nothing unsets it. The field is left out of the canonical JSON when
false, so policies written before it existed keep their hash, and a read-only
session has a hash of its own.

### Workspaces opened at run time

`OpenWorkspace { profile, cwd, root }` asks for the workspace of a command in
`cwd` under the published policy `profile`.

1. **The transport checks the folders.** Before dispatch, the connection
   thread turns the request into `CheckedWorkspace`, a message that cannot be
   decoded from a client frame (`#[serde(skip_deserializing)]`), so only the
   transport can build it. For `root` and then `cwd`, it resolves the folder's
   real path (`canonical_directory`: no reparse point on any component, and
   `GetFinalPathNameByHandleW` must return the same path, which also refuses
   short names), reads the folder's owner, DACL and label as SYSTEM, and calls
   `AccessCheck` with the impersonation token captured from the request for
   `WRITE_DAC`. A folder whose permissions the caller could change itself is
   one it could have granted the sandbox access to; anything else is refused.
2. **The catalog decides** (`AuthorizedPolicyCatalog::open_workspace`). The
   innermost workspace of `profile`, or of a grant derived from it, that
   contains `cwd` wins. Otherwise the first candidate that contains `cwd`,
   passed the transport's check, passes `WorkspaceRules` (no drive root,
   network path, system folder, profiles folder, whole profile, or a profile's
   `AppData` or credential folder; a checkout below
   `.vanora\subagent-worktrees`, which holds only the worktrees Vanora makes
   for isolated subagents, is allowed) and lies in no workspace of the caller
   becomes a new grant: the published policy with every root and deny entry
   below the published workspace moved below the folder. Its id is
   `<profile>.<16 hex digits of the folder's SHA-256>`, so it is stable across
   restarts, and `ControlPlaneProtection` checks it like a published grant.
   A folder may contain workspaces of the caller, as when a project is opened
   after one of its subfolders. Its sessions can write theirs, so the new
   grant adds every `denyRead` and `denyWrite` entry of the contained
   workspaces that lies below the folder. Its grant still lets an outer
   session rename or delete folders inside it, an inner workspace's folder
   included; an object it puts at a denied path that way is moved away when
   its command ends (see [Denied files](#denied-files)).
   Commands in an inner folder keep running in the inner workspace, the
   innermost one.
3. **The application records it.** Under the catalog's write lock it decides
   again (another connection may have opened an overlapping folder), appends
   the folder to `state\workspaces.json` (written to a temporary file and
   renamed), and only then inserts the grant. A grant never exists without its
   record, so uninstall finds every folder that may hold a workspace grant.

Folders that are gone (their drive is present and they are not) lose their
record and their grant whenever a workspace is opened, and their record when
the service starts: their grants went with the folder, so the record only
grew, and a gone workspace would count against the bound of open workspaces
and keep a folder that contained it from opening. A folder on a missing drive
keeps both.

At start the service reads `workspaces.json` with the same trust checks as the
catalog and re-derives each recorded folder whose real path is unchanged and
which still passes the rules. A folder that is now refused stays recorded for
uninstall but gets no grant. An unreadable record counts as empty.

The opened workspace's grants are the same as the published one's: a
`AgentSandbox-<key>` group, its persistent write grant, the parent guard and
the `.git` deny, written by the first session. Because the account is a
permanent member of every workspace group, and reads are checked against
normal SIDs only, every session can read every workspace; writes still need
the session's own workspace SID as a restricting SID.

### Tools

The first argument of a command must be a registered tool: a command name mapped
to an absolute executable under a registered root. The installer registers
`powershell` and `cmd` from `C:\Windows\System32`, Git for Windows' `bash`, and
`node` and `git` when it finds them. The registry decides which program starts;
what that program runs afterwards is limited by the token and the permissions.

### MSVC's telemetry helper

`link.exe` and `cl.exe` report usage to `VCTIP.EXE`, which sits next to them,
over a pipe whose name is the same for every user of the machine. In the
sandbox the user's own helper owns that pipe and refuses the account, so the
tool starts a helper of its own, which cannot create the pipe and exits, and
the tool cannot note the failure in its registry either. Measured: each link
waits about 350 ms and each C compile about 650 ms. The provisioner therefore
writes a deny for the account's `FILE_GENERIC_READ` on every `VCTIP.EXE` of
the Visual Studio installations it finds, at install and at every upgrade,
and removes it at uninstall; the tools then fail to start the helper at once
and run as fast as outside.

The deny is an entry on the file, not a `denyRead` of the policy: a session
refuses to start when a `denyRead` object is hard-linked or a reparse point,
and a workaround for slow builds must not be able to stop the sandbox. It is
best effort, so a helper that a Visual Studio update replaced only leaves
sandboxed builds slow until the next upgrade.

### Capabilities

Each session gets four identities:

- **Workspace**: a standing local group `AgentSandbox-<key>`, where the key is
  derived from the workspace path. The account is a permanent member. The broker
  creates the group the first time it sees the workspace and caches its SID.
- **Session, temp and network**: random SIDs of the form
  `S-1-5-21-<random>-<random>-<random>-<random>`, in a domain that cannot be the
  account's. They are never groups. `CreateRestrictedToken` adds them directly as
  restricting SIDs, and the ACEs that need them name them directly.

Creating and deleting three local groups per session used to be the largest
serial cost of session creation; random SIDs remove it without changing what
the token can do.

## Building a session

`SessionProvisioner` runs these stages in order and hands the session to the
caller only after the last one:

```text
verify_host -> bind_capabilities -> create_temp -> apply_acl
            -> apply_firewall -> create_runtime -> runner_handshake
```

| Stage | What it does |
| --- | --- |
| `verify_host` | Checks that the account SID is known, the runner file is present and the firewall profiles are in a known state. The setup marker and the runner hash are checked only when the service starts. |
| `bind_capabilities` | Picks the session's SIDs and creates or looks up the workspace group. |
| `create_temp` | Creates the temp folder, then logs the account on for this session and grants the folder to the session. |
| `apply_acl` | Ensures the persistent workspace grants, applies `denyRead`, creates placeholders and applies `denyWrite`, and starts the read monitor. |
| `apply_firewall` | Installs the network plan, or counts one more user of an installed one. |
| `create_runtime` | Builds the restricted token (without the workspace capability for a read-only session), the window station and the desktop. |
| `runner_handshake` | Creates the runner pipe and Job object, starts the runner suspended, assigns it to the Job, resumes it, accepts its connection and checks its first frame: session id, process id, policy hash and runner image hash. |

Every stage writes what it is about to change to the recovery journal first. On
failure the completed stages are undone in reverse order; anything that cannot
be undone stays in the journal for the next start rather than being reported as
cleaned up.

## Identity

### One logon per session

Read access, reading another process's memory, terminating a process and
listing a window station are all checked against a token's normal SIDs only. If
every session used the broker's single logon of the account, every session would
have the same normal SIDs and could read each other's processes and temp
folders. So `create_temp` logs the account on again (`LogonUserW`, batch logon,
about 13 ms), checks that the token's user is the account, and derives the
session token from that logon. Everything that belongs to the session (its temp
folder, window station, desktop and the default DACL of its processes) is
granted to that logon's SID.

The token must be a primary token. Both the logon and the derivation check this,
and a failure keeps the session from starting instead of falling back to the
service's own identity. The password is decrypted only for the logon and zeroed
afterwards.

### The session token

```text
LogonUserW(batch)                            the session's own logon SID
  -> CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED)
  -> restricting SIDs: account, workspace, session, temp, network,
                       RESTRICTED (S-1-5-12), Everyone (S-1-1-0)
  -> default DACL: SYSTEM, logon SID and session SID full access,
                   OWNER RIGHTS read-control only
  -> CreateProcessAsUserW
```

Three entries in that list need an explanation.

**`Everyone` and `RESTRICTED`.** Windows grants several writes that nearly every
program needs only to `Everyone` or `RESTRICTED`. In session 0, only `Everyone`
may create objects in `\BaseNamedObjects`; the `KsecDD`, `CNG`, `Afd` and
`NamedPipe` devices give `Everyone` read-write and `RESTRICTED` read-only; MSYS2
creates shared objects that only `Everyone` may use. Without these two SIDs,
`user32`, .NET and Git Bash fail to start. Granting the same access to the
account object by object would mean rewriting system device permissions and
still would not cover what MSYS2 creates at run time. The cost is that anything
on the machine writable by `Everyone` is writable by the sandbox.

**The account SID.** Removing it from the restricting list stops Git Bash,
because MSYS2 creates its signal pipe with a descriptor that names only the
user. Keeping it means anything granted to the account is writable from every
session, which is why the account's profile and registry are made read-only, and
why every session-scoped grant names the session's logon SID instead of the
account.

**The default DACL.** Objects a command creates without an explicit descriptor,
including its processes and threads, get the token's default DACL. It grants
SYSTEM, the session's logon SID and the session SID, and gives `OWNER RIGHTS`
only read-control. The account owns every session's objects, so anything more
would let one session rewrite another's permissions.

Measured with two concurrent sessions, B against A: reading A's process memory,
writing it, terminating A's processes, enumerating A's window station, using its
clipboard and atoms, and listing or writing A's temp folder are all refused.

### Read-only sessions

A read-only session is a normal session whose token does not list the workspace
SID among its restricting SIDs. Nothing else differs.

Why that is enough: the write roots grant their writes to the workspace group
and to nobody else in the token (see [Grants that persist](#grants-that-persist)).
A write must pass the check against the restricting SIDs, and without the
workspace SID none of them is granted anything on the project. A read is
checked against the normal SIDs only, where the account's membership in the
workspace group still counts, so the project stays readable. The session's temp
folder is granted to the temp SID, which the token keeps, so `TEMP`, `HOME` and
`APPDATA` stay writable.

```text
writable session:   account, workspace, session, temp, network, RESTRICTED, Everyone
read-only session:  account,            session, temp, network, RESTRICTED, Everyone
```

Measured with real tokens (`tests/windows_workspace_grant.rs`): the read-only
token reads a workspace file and fails to create, append, make a folder, rename
or delete in the workspace, while writing its temp folder; the same token with
the workspace SID does all of those.

The session still applies the workspace grant, the parent guard, the `.git`
deny, `denyRead`, `denyWrite`, placeholders and quarantine, exactly as a
writable session does. The grant is needed to read a workspace under your
profile, where the account has no other access. The denies and placeholders
are needed because the remaining restricting SIDs can still write some things:

- **What `Everyone` or `RESTRICTED` may write.** A project folder that grants
  `Everyone` write access is writable in a read-only session too. Measured:
  with `Everyone: Modify` inherited from the parent, the read-only token
  creates a file in the workspace.
- **What the account owns.** Windows lets an object's owner read and rewrite
  its DACL without any ACE, and for a restricted token that right must hold for
  both SID lists. The account SID is in both (Git Bash needs it as a
  restricting SID), and the account owns every file a sandboxed command
  created. A read-only command can therefore grant itself write access to a
  file that an earlier writable session created, and then write it. Measured:
  `icacls <file> /grant Everyone:F` followed by an append succeeds on a file
  the account owns, and fails when the account SID is not a restricting SID.
  Files you created yourself are owned by you and are not affected.
- **Deleting through a folder.** `FILE_DELETE_CHILD` is checked against the
  normal SIDs only. A folder that grants it to a group the account is in
  (`Full control` for `Users` or `Authenticated Users`; `Modify` does not
  include it) lets any session delete that folder's entries. The workspace
  grant never includes it, and the workspace's parent carries a deny.

The token is the only place where the mode is decided: `create_runtime` calls
`session_restricting_sids`, and refuses a read-only session on a backend other
than the restricted token, because an AppContainer session writes through
grants to its package SID.

The mode cannot change within a session. The bridge keeps one connection per
mode, so switching releases the old session and creates a new one (see
[Session reuse](#session-reuse)).

### Display language

The account's profile starts from the machine's default profile, so Windows
tools in the sandbox spoke the system's display language even when the user
chose another: on a Chinese system set to English, `cmd` and PowerShell
answered in Chinese, in the system's legacy code page, which reads as garbage
to a UTF-8 client, while the same command outside the sandbox answered in
English. When a session is created, the broker copies the caller's
`HKEY_USERS\<caller>\Control Panel\Desktop\PreferredUILanguages` into the
account's hive (`windows_backend/ui_language.rs`). The value is checked to be
at most eight language tags of letters, digits and hyphens. It only picks the
language of messages; the account still cannot write its own hive. A caller
that chose no language leaves the account's as it is.

### Account profile

All sessions share the account, so a writable profile or registry would let one
session leave something another session executes: `HKCU\Software\Microsoft\Command
Processor\AutoRun` runs in every `cmd` started without `/d`. After loading the
profile, the broker calls `ensure_account_profile_guard`:

- the profile folder gets an inherited deny-write for the account;
- every key under `HKEY_USERS\<sid>` and `HKEY_USERS\<sid>_Classes` gets a deny
  for creating subkeys and links, setting values, deleting and changing
  permissions, inherited by new subkeys.

Writing the hive's root key alone is not enough: the keys under it carry
protected DACLs with their own grants, so they do not inherit from the root. The
walk enables the backup and restore privileges on its own thread only, opens
keys with `REG_OPTION_BACKUP_RESTORE | REG_OPTION_OPEN_LINK` (some keys grant
nothing even to SYSTEM, and link keys must not be followed), and writes only keys
that lack the deny.

The profile is still readable. Commands get a private home instead:
`HOME`, `USERPROFILE`, `APPDATA` and `LOCALAPPDATA` point into
`<session temp>\home`, so tools keep their configuration and caches there for
the session's lifetime. The broker creates these folders once, in `apply_acl`
before the session's first workload; spawns only set the variables, so a
junction a workload leaves in its temp never redirects a broker write.

### Environment

The command's environment is built from three sources:

1. **The host client** keeps only names on the policy's allowlist, adds the
   runtime `PATH`, and points npm, Cargo, Python and git state at the working
   directory, with network-dependent tools marked offline.
2. **The broker** overwrites `TEMP`, `TMP`, `HOME`, `USERPROFILE`, `APPDATA` and
   `LOCALAPPDATA`, and copies the machine variables Windows gives every process
   from its own environment: `SystemDrive`, `windir`, `ProgramData`,
   `ALLUSERSPROFILE`, `PUBLIC`, `ProgramFiles` and `CommonProgramFiles` with
   their `(x86)` and `W6432` variants, `OS`, `COMPUTERNAME`,
   `NUMBER_OF_PROCESSORS` and `PROCESSOR_*`. It sets `USERNAME` to the sandbox
   account's name. Callers cannot set these.
3. **The runner** rejects names that are not letters, digits, `_` or the
   parentheses of `ProgramFiles(x86)`, and values containing NUL or line breaks.

Without the machine variables, Windows code works with unexpanded paths: a
PowerShell `Start-Process` once created `%SystemDrive%\ProgramData\...` inside
the workspace.

## Files

### Grants that persist

Three entries are written once per workspace and kept, so a session normally
writes no permission at all on the workspace:

| Where | Entry |
| --- | --- |
| Workspace root | Allow for the workspace group: read, write and execute on the root itself, plus inherit-only read, write, execute and delete for everything below. No `FILE_DELETE_CHILD` anywhere, and no delete on the root. |
| Workspace's parent | Deny `FILE_DELETE_CHILD` for the account, written without propagation. |
| Folder of each exact `denyWrite` path in a write root (the workspace itself for `.env`) | The same deny, so neither the protected file nor its placeholder can be deleted or renamed through the folder. Uninstall removes it from each recorded workspace; one a custom policy put on a folder below a workspace stays, naming the deleted account. |
| `.git` | Inherited deny-write for the account (the same mask as `denyWrite`); a `.git` file gets the deny itself, and so does a git directory it points to inside the workspace. A `.git` that is a junction refuses the session. |

Each session checks them first and writes only what is missing.

The first two exist because of a token detail. A write-restricted token checks
`DELETE` and the write rights against both SID lists, but checks
`FILE_DELETE_CHILD` against the normal SIDs only. The account is a permanent
member of the workspace group, so that group is a normal SID in every session.
If the workspace grant included `FILE_DELETE_CHILD`, the sandbox could delete a
file that carries a deny-write through its parent folder; if the workspace's
parent granted `FILE_DELETE_CHILD` to any of the sandbox's normal SIDs (full
control for Authenticated Users does), the sandbox could delete or rename the
workspace itself.

The third exists because protecting only `.git\config` and `.git\hooks` is not
enough. `git add` must create `.git\index.lock`, and the same right lets the
sandbox create `.git\commondir`, which points your own git at a configuration
the sandbox wrote; that was demonstrated by running a planted `core.fsmonitor`
through the user's own `git status`. With `.git` read-only, sandboxed `status`,
`diff` and `log` work, and `add`, `commit` and anything else that writes `.git`
fail.

### Temp folders

Session temp folders live under `C:\ProgramData\Vanora\Sandbox\temp`, which
grants only SYSTEM and Administrators, so a session cannot list its siblings.
Each folder grants read, write, execute and delete to the session's temp SID (a
restricting SID) and its logon SID (a normal SID). Never the account SID, which
is in every session's token.

Execute matters: without traverse rights the sandbox cannot `cd` into its own
temp folder (Git Bash `cd /tmp`, `cmd`'s `cd /d %TEMP%`) or run a program it
unpacked there.

### Tool roots

Tool folders under the user's profile get an inherited read-and-execute entry
for the account. Folders between the profile and a tool root get
`FILE_READ_ATTRIBUTES | SYNCHRONIZE` without inheritance, written without
propagation. The account can see the profile folder itself only because it may
list `C:\Users`; without the attribute grant, path resolution fails on the first
folder below the profile, and Node, which resolves the full path of a script
before loading it, failed with `EPERM: lstat 'C:\Users\me\scoop'`. The grant
allows neither listing the folder nor reading anything in it. See
[README.md](README.md#letting-sandboxed-commands-use-your-tools) for the rules.

### Denied files

`denyRead` and `denyWrite` entries are turned into concrete paths by two
scanners. `denyRead` uses `read_isolation.rs`: glob expansion is bounded by
depth and entry count, symbolic links, junctions and hard-linked files are
refused, and the scan records the policy hash, the roots, the time and the path
set. `denyWrite` uses the glob index in `windows_backend/deny_write.rs`
(`DenyWriteIndex`, described below). It skips symbolic links and junctions
without an error; a hard-linked file is refused later, when its permissions are
captured before the deny is written.

Each path gets a deny ACE for the account SID. The `denyWrite` mask is
`FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER`. It is deliberately not
`FILE_GENERIC_WRITE`, which includes `SYNCHRONIZE` and `READ_CONTROL`: nearly
every open asks for `SYNCHRONIZE`, so denying it would make the file unreadable
too.

A deny needs an object to attach to. A path that does not exist when the session
starts, such as a `.env` that has not been created yet, would otherwise be open:
the sandbox could create it, and your tools would load it later.
`windows_backend/deny_write.rs` covers that case in three ways.

**Placeholders.** For a missing exact path inside a write root whose parent
exists, the broker creates an empty hidden file with a
`:vanora-sandbox-sentinel` stream and puts the deny on it. The sandbox cannot
create, overwrite, rename over or delete it: the deny covers `DELETE` on the
file, and the folder's delete guard (see [Grants that
persist](#grants-that-persist)) covers deleting it through the folder, which a
folder granting `Users` full control would otherwise allow. Placeholders exist only while a
command runs: the broker takes them when a command starts and releases them when
it ends (see [Session reuse](#session-reuse)). A placeholder that someone wrote
to keeps its content and only loses the marker and the hidden attribute. One left
by a crashed broker is recognized by its marker and removed by the next session.

**Glob index.** For each write root and set of patterns, the broker keeps the
current matches up to date with a `ReadDirectoryChangesW` watcher. The first use
scans the tree once (about 8 seconds for 700,000 entries); after that a check
only re-tests known matches and names that were added or moved. An overflowing
or lost watch falls back to a full scan. Junctions are neither matched nor
followed.

**Quarantine.** When a command's process tree has exited, matches that appeared
during that command (and exact paths whose parent was missing, so no placeholder
could be made) are moved to `state\quarantine\<session>\` and recorded in
`manifest.tsv` with their original path. Each move goes through a handle:
every folder on the way is pinned from the volume root without following
reparse points, and the object itself is opened without following one and
renamed into the quarantine, so a folder the command replaced with a junction
cannot redirect it to your files. A folder is only ever moved, never deleted;
a file is deleted (through its handle) only when there is no quarantine folder
on its volume, and anything else that cannot be moved is reported and left in
place. An object whose identity was taken when the command started is left
where it is. The test is "appeared during this command", not "owned by the sandbox",
because the sandbox can rename one of your files to a denied name. The broker
also takes the file identity of every denied object when a command starts, and
an object at a denied path with another identity when it ends counts as
appeared, although its path was in the set all along: a placeholder deleted
through a folder that allows it, or a denied file whose folder was renamed and
made again. The second is open to an outer workspace, whose grant lets it
rename the folder of a workspace inside it. Matches that appear while no
command runs are yours and are left alone.

### The shared ledger

The deny ACEs name the account SID, which every session shares, and sessions
with the same policy deny the same paths. If each session simply saved and
restored the DACL, the first session to finish would remove the deny another
session still relies on. The shared ledger counts users per
`(path, SID, rights)`, keeps the original DACL and the DACL the broker expects,
and restores the original only when the last user releases it. Temp grants use
the same ledger.

Every snapshot records the path, the volume serial number and the file index.
Before restoring, the broker reopens the object and refuses if the path now
leads to a different object, became a junction, or its DACL was changed by
someone else. A restore that would write the DACL it already has writes nothing,
so recovery never fails on an object the broker may no longer modify.

Deny entries usually sit on files you keep editing, and editors replace a file
by writing a new one and renaming it. The last release therefore restores the
original only when both the object and its DACL are exactly what the broker
left; otherwise it leaves the deny alone (at worst a deny for the sandbox account
remains) instead of overwriting your change. Because a session can be reused
after such a replacement, every command also re-checks the identity and DACL of
each denied object first (see [Session reuse](#session-reuse)).

## Processes

### Job objects

`SpawnedProcess` starts the runner from its fixed path, suspended, with only the
handles it needs (an explicit handle list), assigns it to its Job object, and
only then resumes it. It records the process id together with the creation time
so a reused process id is never mistaken for the original. Jobs are
kill-on-close and can limit processes, memory and CPU.

The runner creates each command in a Job of its own. With `tty=false` the
command gets three pipes; with `tty=true` it gets a ConPTY, which merges stderr
into stdout. A ConPTY failure never falls back to pipes.

### The runner

The runner talks to the broker over runner IPC version 1: a 4-byte length and
JSON, at most 1 MiB per frame. Its first frame is `SpawnReady` with sequence 0,
the session id, its process id, the runner image hash and the policy hash. After
that, both directions use strictly increasing sequence numbers.

For each command:

1. the broker sends `SpawnRequest`, and the runner re-checks the executable, the
   working directory, the arguments and the environment;
2. the runner starts the command and reports `SpawnStarted`;
3. stdout and stderr are forwarded through a bounded queue; the policy's
   `maxOutputBytes` is one budget for both streams, and exceeding it kills the
   Job and ends the command with a single error;
4. a watchdog enforces the command's timeout, which may not exceed the policy's
   `timeoutMs` (the broker rejects a larger value, and the runner uses the
   smaller of the two);
5. when the main process exits, the runner kills the Job and waits up to ten
   seconds for every process in it to exit; if that fails, the runner exits and
   the broker treats the session as broken;
6. `Exit` or `Error` is sent after stdin, the output streams and the ConPTY have
   closed.

The broker refuses a second command while one is running. A broken pipe, a
malformed event, a runner that exits without reporting, or a failed write ends
the session: the broker kills the runner's tree, records the state in the
journal and marks the session unusable.

### Command lines

Arguments are quoted by the C runtime rules every Windows program uses, with one
exception. `cmd.exe` does not understand `\"`; with `/s /c`, it removes the first
and last quote of the rest of its command line and runs what is between them as
written. Quoting a command for cmd by C runtime rules made
`node -e "process.exit(7)"` evaluate a string literal and exit 0, and broke
`start "" /b ...` badly enough that cmd waited forever on a nonexistent target.
When `/s` comes before `/c` or `/k`, the command after it is placed between one
pair of quotes without escaping, as Node and Python pass commands to cmd.

Arguments may contain line breaks, so here-documents and multi-line scripts work.
The tool name, the working directory, the profile and the pipe name may not.

## Network

Each network plan becomes persistent WFP filters that match the sandbox account
through an `ALE_USER_ID` condition, at the connect, accept and listen layers for
IPv4 and IPv6. The default plan blocks everything. Filters stay installed between
sessions, because they only constrain an account that is then running nothing.
Before each command the broker looks up the plan's sublayer and every filter by
key (under 1 ms). The full verification, which also finds unexpected filters in
the plan's sublayer or with its name prefix, runs when a plan is installed and
every five seconds in the health check.
[NETWORK_ISOLATION.md](NETWORK_ISOLATION.md) has the details.

## Desktop

Each session gets its own non-interactive window station with a private desktop,
granted to the session's logon SID and session SID only. WinSta0 is never
touched. [DESKTOP_SCOPE.md](DESKTOP_SCOPE.md) explains the rights and why
stations are not reused between sessions.

## Session reuse

Creating a session costs about 100 ms; starting a command in an existing one
costs about 20 ms. `sandbox-bridge.exe` therefore serves one Vanora process and
keeps its connection and session between commands.

**The bridge protocol.** Each input line is a request or `{"type":"cancel"}`.
The bridge answers a request with `{"type":"preparing"}` at once and sends
`{"type":"started"}` when the command runs; a request that fails or is
cancelled before then gets no `started`. Between the two the bridge connects
to the broker and creates the session, which waits for the workspace grant the
first time a workspace is used. A command's timeout counts from `started`, so a
host that keeps its own backstop must not count the wait; Vanora starts its
backstop at `started` and tells the agent and the user when a command has been
preparing for more than two seconds. Each request ends with a
`{"type":"done"}` line, after which the bridge accepts the next. A timeout is
reported as `{"type":"timeout"}`. When stdin closes, the
bridge finishes the current command, releases the session and exits. With
`--parent-pid <pid>`, the bridge also watches that process; when it exits, or
when writing stdout fails, the bridge cancels the command and exits. Without
this, a silent long command (a dev server) would outlive a Vanora process that
was killed, because a closed stdin means "finish the current command".

A cancel can arrive before the command exists: creating a session takes about
100 ms, and the first session of a workspace waits for the workspace grant,
which can take many seconds. The bridge is blocked in that call and cannot read
its input, so the host client asks it once more right before it would send
`Spawn` (`SandboxHost::run_unless`). A command cancelled by then is never
started; the bridge reports `exit` with code 1, as for a command cancelled while
running, and keeps the session for the next command. The question goes through
`HostTransport::spawn_unless`; the Windows transport keeps its default, which
asks before `Spawn`, and the Linux transport asks after building the sandbox,
its longest step. The Linux bridge uses the same check. Before this check the
bridge sent `Spawn` and then `Terminate`, so a cancelled command ran for a
moment. The wait itself is not interrupted: the broker finishes the session it
is creating.

`sandbox-bridge.exe --probe [--pipe <name>]` runs no command. It connects to
the broker and prints one line: `{"ok":true,"backend":"windows","features":["read-only"]}`
when the broker answers, listing the features that both the bridge and the
broker support, or `{"ok":false,"stage":"broker","reason":"..."}` with exit
code 1 when it does not. A host sends `read_only` only after the probe listed
`read-only`. A bridge from before the probe rejects the argument with exit code
2, which a host reads as "no features"; that bridge would ignore `read_only`
and run the command with a writable workspace.

**What is reused.** `SandboxHost` reuses a session only while the policy hash and
the network mode match, because both are fixed when the session is created. The
working directory, the environment (including git's `safe.directory` entries)
and the timeout travel with each command, so the first command's timeout does
not limit later ones. The bridge reconnects when the profile, the pipe, the
network mode or `read_only` changes, and the old session is released with the
old connection. `read_only` belongs to the connection, not to the session
lookup: every session a connection creates is read-only, or none is.
Vanora keeps one bridge per concurrent command and closes bridges after 30
seconds without a command.

**Checks before each command.** A reused session may have been idle while you
changed the files it protects, so before each command the broker:

1. takes back the session's placeholders and puts the deny on each former
   placeholder path, whether it is a placeholder again or a file you created in
   the meantime;
2. checks that the session is ready and no command is running in it, the
   profile guardian is healthy and the firewall filters are present;
3. checks that the denied path sets have not changed;
4. checks that each denied object is still the same object with the DACL the
   broker expects.

If a check fails, the command is refused before it starts. `SandboxHost` then
releases the session and tries once in a new session, which applies the current
state. The retry is safe because nothing ran.

**After each command.** When the broker reads a command's `Exit` or `Error`,
which the runner sends only after the process tree is gone, it quarantines new
matches and then releases the session's placeholders and their denies before
passing the event on. Only `denyWrite` references are released; `denyRead` is
untouched. The ledger and the placeholders are reference-counted, so another
session's running command keeps them in place.

Releasing placeholders between commands weakens nothing: between commands the
session has no process, and the next command starts only after the denies are
back. It fixes a real problem. Windows refuses to open an existing hidden file
with `CREATE_ALWAYS`, so while an idle session held a hidden `.env`, your Node,
Python and cmd could not create `.env`.

The cycle costs about 4 ms per command because the denies a reused session puts
back on its own placeholders stay out of the recovery journal
(`WindowsLease::placeholder_grants`); journaling them took three synchronous
journal writes, about 25 ms. The journal exists to restore a DACL after a
crash, and a placeholder's DACL needs no restoring: the placeholder is the
broker's own empty file, which the next session that denies its path adopts by
its marker and deletes, and no workload survives the broker to use a deny left
behind. Nothing stale can reach the journal either, which is what would let
recovery apply an old snapshot to a new file: a reacquired placeholder's grant
is never written to it, and releasing the session's first, journaled grants is
journaled as before. A file you created at a placeholder's path while the
session was idle is yours, so its deny is still journaled. Measured: killing
the broker during a command in a reused session leaves the placeholder; the
service starts with nothing to recover, and the session's next command adopts
it.

## Recovery

### State files

| File | Holds |
| --- | --- |
| `provisioning.json` | Service paths, account, control pipe, caller SID, firewall group, catalog path. |
| `setup.json` | Account names, firewall rule version, runner SHA-256. |
| `policies.json` | The policy catalog. |
| `recovery.json` | One lease per open session: everything it changed. |
| `service-state.json` | `starting`, `ready`, `degraded`, `stopping` or `stopped`, with a safe error summary. |
| Profile lease | Ownership of the loaded profile, shared with the guardian. |
| `capabilities.json` | Records written by older versions; read at start to clean them up. |

All are written to a temporary file, flushed and renamed into place, and read
through a check of owner, DACL, junctions, hard links and size.

A recovery lease records the session id, policy hash and state; the capability
SIDs; the temp folder; committed and pending DACL snapshots; shared grants with
their original and expected DACLs; the network plan; the window station and
desktop with their original descriptors; and the runner's process id, creation
time and pipe name.

The journal is written in groups. After start it lives in memory, because the
broker is its only writer. Changes are made under a short lock; flushing and the
rename happen outside it. A change that arrives during a write goes into the
next write, and every caller still waits until a write containing its change has
finished.

### After a crash

When the broker starts with leases in the journal, it:

1. reads and validates the journal;
2. finds each leftover runner by process id and creation time, terminates it
   and waits for it to exit;
3. rebuilds the shared ledger, and refuses to become ready if a lease references
   a shared grant it cannot rebuild;
4. removes leftover firewall filters;
5. restores window station and desktop descriptors;
6. deletes leftover temp folders;
7. becomes ready only when every lease was cleaned up, or deliberately kept for
   another attempt.

A lease whose cleanup failed stays in the journal with its first error.

## Health and errors

The service polls the application's health every 100 ms. Each poll checks the
profile guardian and the expected DACLs of the broker's own shared grants (deny
entries on your files are not watched, for the reason given in
[The shared ledger](#the-shared-ledger)); every five seconds it also verifies
every installed firewall plan completely. A changed grant terminates every
session; a failed firewall verification stops the service, which writes the
error to `service-state.json`. Either way the problem is caught within one
window rather than at the next command. The check
runs alongside control requests and is skipped only while start or stop holds
the application lock.

`SandboxError` carries the stage, the Windows API, an optional Win32 error code,
the session id, the policy hash and a safe message. Errors never contain
passwords, environment blocks, command arguments or other secrets.
`ServiceDiagnostics` writes failures to the state marker and a JSON-lines
diagnostics log.

## Performance

Measured with `echo hi` through a persistent bridge on the development machine:

| Clients | Median latency | Commands per second |
| --- | --- | --- |
| 1 | 64 ms | 11 |
| 5 | 80 ms | 43 |
| 10 | 92 ms | 72 |
| 20 | 128 ms | 95 |

Where one reused command's 65 ms went, measured before the changes below: about
16 ms for the spawn request (13.5 ms of it taking back placeholders, under 1 ms
for the firewall and deny checks), 6 ms for the runner to start the process,
16 ms for `cmd` to start and print (12 ms when run directly), and 25 ms from
output to the end event (waiting for the tree to exit, the runner's 10 ms
polling, releasing placeholders, the broker's 5 ms polling). Git Bash takes
about 80 ms and PowerShell about 390 ms, because PowerShell itself needs about
190 ms to start.

Three of those costs are gone. Taking back and releasing placeholders no
longer writes the journal (see [Session reuse](#session-reuse)): about 4 ms
instead of 25. The runner learns that a workload's process exited from a
thread waiting on the process handle, not from its 10 ms poll. And
`wait_event` peeks at the runner pipe every millisecond for 250 ms after the
session started a command or produced an event, and every 5 ms otherwise, so
a long, quiet command costs no more than before. Each event the client reads is one
round trip on the control pipe, so the broker also joins the output frames of
one stream that already wait in the runner pipe into one event, up to 192 KB
(the client takes any size): 2.4 MB of output arrives in about 20 events
instead of a few hundred. Output also travels in hex rather than as a JSON
array of numbers, which took about twice the room and most of the time to
read: always on the runner pipe, since the runner and the broker are always
the same build, and to a client that asks with `ReadEvent { hex_output }`.
A client asks only a broker that lists the `hex-output` feature, so an older
broker and an older client each keep the number arrays. With a release-built
client, 2.4 MB arrives in about 145 ms (170 ms with number arrays). Measured through Vanora: `echo` in Git
Bash takes 56 ms sandboxed against 63 ms for Vanora's own unsandboxed
executor, and `git status` 105 ms against 134 ms.

Decisions that came from measurements:

- **Random SIDs instead of local groups** for session capabilities: group
  creation and deletion were the largest serial cost of session creation.
- **Firewall filters kept while idle, and checked by key per command**: the full
  enumeration took 115 ms of a 157 ms command.
- **No pooling of window stations and desktops**: creating one takes well under
  a millisecond, and sharing one between sessions would share the clipboard and
  atoms.
- **One logon per session** (about 13 ms): the price of keeping sessions from
  reading each other's processes.

The full history of measurements is in [ROADMAP.md](ROADMAP.md).

## Code map

| Topic | Files |
| --- | --- |
| Bridge | [`src/bin/sandbox-bridge.rs`](src/bin/sandbox-bridge.rs) |
| Host client and the Windows adapter | [`../../core/src/host_client.rs`](../../core/src/host_client.rs), [`src/host_client.rs`](src/host_client.rs) |
| Command environment | [`../../core/src/environment.rs`](../../core/src/environment.rs) |
| Control protocol | [`src/control.rs`](src/control.rs) |
| Service host and SCM | [`src/service_host.rs`](src/service_host.rs), [`src/service_state.rs`](src/service_state.rs), [`src/service_diagnostics.rs`](src/service_diagnostics.rs) |
| Service application | [`src/windows_backend/service_application.rs`](src/windows_backend/service_application.rs) |
| Policy and catalog | [`src/policy.rs`](src/policy.rs), [`src/policy_catalog.rs`](src/policy_catalog.rs) |
| Workspaces opened at run time | [`src/workspace.rs`](src/workspace.rs), [`src/windows_backend/workspace_access.rs`](src/windows_backend/workspace_access.rs) |
| Session stages | [`src/coordinator.rs`](src/coordinator.rs), [`src/windows_backend/coordinator.rs`](src/windows_backend/coordinator.rs) |
| Account, logons, token, profile | [`src/windows_backend/account.rs`](src/windows_backend/account.rs), [`src/windows_backend/token.rs`](src/windows_backend/token.rs), [`src/windows_backend/profile.rs`](src/windows_backend/profile.rs) |
| Capabilities | [`src/windows_backend/local_group.rs`](src/windows_backend/local_group.rs) |
| Permissions and the shared ledger | [`src/windows_backend/acl.rs`](src/windows_backend/acl.rs) |
| Deny scanning, placeholders, quarantine | [`src/read_isolation.rs`](src/read_isolation.rs), [`src/windows_backend/deny_write.rs`](src/windows_backend/deny_write.rs) |
| Firewall | [`src/firewall.rs`](src/firewall.rs), [`src/windows_backend/wfp.rs`](src/windows_backend/wfp.rs) |
| Desktop, Job, processes, ConPTY | [`src/windows_backend/desktop.rs`](src/windows_backend/desktop.rs), [`src/windows_backend/job.rs`](src/windows_backend/job.rs), [`src/windows_backend/process.rs`](src/windows_backend/process.rs), [`src/windows_backend/pty.rs`](src/windows_backend/pty.rs) |
| Runner | [`src/ipc.rs`](src/ipc.rs), [`src/runner_runtime.rs`](src/runner_runtime.rs), [`src/bin/sandbox-runner.rs`](src/bin/sandbox-runner.rs) |
| Recovery | [`src/recovery.rs`](src/recovery.rs) |
| Installer | [`src/bin/sandbox-provisioner.rs`](src/bin/sandbox-provisioner.rs) |
| Phase timing | [`src/phase_timing.rs`](src/phase_timing.rs) |
