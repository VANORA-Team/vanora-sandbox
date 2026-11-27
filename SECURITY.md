# Security model

This document describes what the sandbox protects against, how each protection
is enforced on Windows and on Linux, and where the limits are. It is written
against the current code. Anything that is not enforced is listed under
[Known limits](#known-limits) rather than left out.

Both platforms use different mechanisms for the same default policy: a
writable project, write protection at `.git` and denied paths, the network
off, and nothing left running. On Windows, commands run as a separate,
locked-down account, and a privileged service owns every object that confines
them. On Linux, commands run in fresh unprivileged namespaces with your own
uid but without access to anything outside the view the sandbox builds for
them. There is no macOS backend yet; its crate refuses every operation.

## Threat model

The command is untrusted. The agent may have been talked into running something
harmful by a file or web page it read, or may simply make a mistake. The sandbox
has to keep the command inside the policy no matter what its text says.

A sandboxed command must not:

- act on your behalf: use your credentials, your token or your home folder, or
  signal your processes;
- write outside the project's allowed write roots and its own temp folder,
  or write through the protected `.git` and `denyWrite` paths (see
  [Known limits](#known-limits) for writable aliases on Linux);
- leave something that another session would execute (on Windows, in the
  sandbox account's own profile or registry);
- read your home folder or the other places the platform keeps from it (on
  Windows, anything your account can read but a standard local user cannot);
- reach the network or listen on a port;
- see or disturb another session's processes or temp folder (on Windows also
  its desktop, clipboard or window station);
- outlive its command, or keep running after the process that started it
  crashes;
- widen its own policy, name an arbitrary program as the first thing to start,
  or act on another caller's session.

Out of scope: administrators (root on Linux), SYSTEM, kernel and driver
vulnerabilities, firmware, physical access, and the Vanora process itself. The
sandbox confines what it starts; it does not defend the machine against someone
who already has administrator rights.

## What is enforced

### Windows

| Area | How |
| --- | --- |
| Identity | Commands run as the dedicated local account `VanoraSandboxRuntime`, never as you. Each session logs that account on separately, so each session has its own logon SID. |
| Token | A write-restricted token with every privilege removed except the traverse right Windows always keeps. A write must pass two checks, one against the token's normal identities and one against a short list of restricting identities that includes the session's own random SIDs. |
| Project writes | The account is a member of a per-workspace group that has a permanent allow on the project. A session's token lists only its own workspace's group among its restricting identities, so a session can write only its own project. The project's parent folder carries a deny that stops the sandbox from deleting or renaming the project itself. A workspace's group is deleted when its folder is gone (and, at service start, every group of a workspace the service no longer knows), and the broker refuses to add the account to more than 512 such groups, since Windows caps the groups in a logon token. |
| Workspaces | The installer publishes a policy for one folder. A command in another folder makes the broker open that folder as a workspace, with the published policy moved to it. The broker opens a folder only when the caller's own token may change the folder's permissions, so it grants nothing the caller could not grant itself; when the path is the folder's real path, with no junction or link on it; and when the folder is not a drive root, a system folder, the profiles folder, a whole profile, a profile's `AppData`, a folder that holds credentials or code you run (`.ssh`, `.aws`, `.vanora`, `.cargo`, `.rustup`, `.m2`, `.gradle`, `.nuget`, `scoop`, `.local\bin`, `go\bin`, PowerShell profile folders and others), a folder that contains one, the broker's own folders, or overlapping another workspace. Every ACL the broker writes is written through a handle to the checked folder, opened without following reparse points; a folder swapped for a junction meanwhile is detected and its old permissions restored. |
| Protected files | `.git` carries an inherited deny-write for the account, and so does the `.git` of every repository nested in the workspace that you own (found by a bounded walk that skips folders such as `node_modules` and `target`); a repository the sandbox cloned itself stays its own. The policy's `denyWrite` entries (by default the project's `.env`) carry a deny as well; a missing exact path is occupied by a placeholder while a command runs, and new files matching a denied pattern are quarantined when the command ends. A guarded object the sandbox account owns is first given to Administrators, since an owner could rewrite its permissions. Placeholders and quarantine moves work through handles to folders pinned from the volume root, never through a junction. |
| Read-only sessions | The token of a read-only session leaves the per-workspace group out of its restricting identities. The project's allow names only that group, so every write to the project fails the second check, while reads, which use the first check only, still pass. Only the session's temp folder is writable. The protections for `.git` and `denyWrite` stay in place. |
| Reads | Limited by the account's own Windows permissions. Your profile grants it nothing. The policy's `denyRead` entries get an explicit deny. |
| Account profile | The sandbox account's own profile folder and registry hive are read-only for every session, so one session cannot plant a startup script (for example `cmd`'s `AutoRun`) for another. Commands get a private home (`HOME`, `APPDATA`, `LOCALAPPDATA`) in the session's temp folder, which the broker creates once before the session's first command, so a junction a command leaves there cannot redirect a broker write in a later command. |
| Network | Persistent Windows Filtering Platform (WFP) filters block the account at connect, accept and listen, for IPv4 and IPv6. |
| Processes | Every command runs in a Job object. When its main process exits, the whole tree is killed before the end is reported. Kill-on-close means a crashed runner or broker takes its commands with it. The broker does not take the runner's word for an end: before it releases anything, it lists the session's Job and kills it whole if any process besides the runner is left. It also enforces each command's timeout itself, a few seconds after the runner should have. |
| Runner | The runner and its threads are open to SYSTEM alone, and so is everything it creates later (its token's default DACL). Each command starts with a copy of the runner's token whose default DACL grants the session's own SIDs, so a command can manage its own processes (Git Bash needs this) but cannot open the runner, read or write its memory, take its handles, or speak on its pipe. |
| Desktop | Each session gets its own non-interactive window station and desktop, so the clipboard, global atoms and windows are private to it. |
| Sessions | Session objects (processes, threads, temp folder, window station, desktop, the runner's pipe) are granted only to that session's own logon SID and its random SIDs. Another session can neither read nor change them. One caller may hold at most 32 sessions, so it cannot exhaust session 0's desktop heap for everyone. |
| Callers | The broker impersonates the client at the other end of the named pipe, reads its user SID and integrity level, and admits only the configured user at medium integrity or higher. Request bodies cannot claim an identity. |
| Policy | The administrator's catalog is the authority. A caller names a policy by id and hash and can only make it stricter. A workspace it opens gets the published policy with the folder in place of the published workspace, and nothing else changes. |
| Recovery | Every change is journalled before it is made. A restarted broker restores or removes what a crashed one left and does not accept work until that is done. |

### Linux

| Area | How |
| --- | --- |
| Identity | Commands run in a private user namespace that maps only your uid and gid. After `exec` the command holds no capability, runs under `no_new_privs`, and gets a new, empty session keyring, so it does not possess yours. |
| File system | Every command gets a fresh mount namespace: the whole host tree bound read-only with `nosuid` and `nodev`, a private `/tmp` and `$HOME` (the session's temp folder), a fresh `/proc` and a minimal `/dev`. The original tree is detached with `pivot_root`. |
| Project writes | The workspace and the policy's write roots are bound read-write. A write root may not contain your home folder, the sandbox's state folder or its policy file, also after resolving symbolic links. |
| Protected files | `.git` and the policy's `denyWrite` entries (by default the project's `.env`) are bound read-only at their protected paths, not at every alias. A missing exact path gets an empty placeholder, bound read-only while a command runs; new files matching a denied pattern are quarantined when the command ends. A protected path that is a symbolic link refuses the command. |
| Read-only sessions | The workspace is bound read-only and the policy's write roots are dropped. Nothing on the host is writable; only the session's private `/tmp` is. No placeholder is put in the workspace. |
| Reads | Your home folder, `$XDG_RUNTIME_DIR`, `/root`, `/run`, `/mnt` and `/media` are hidden behind empty read-only tmpfs mounts; read roots (tool folders) are bound back read-only. A read root may not contain your home folder, Vanora's configuration or a credential store such as `~/.ssh`, `~/.config` or `~/.cargo/credentials.toml`. `denyRead` entries are masked. |
| Mount safety | Every mount source and target is opened with `RESOLVE_NO_SYMLINKS` and mounted through its `/proc/self/fd` path, so a link a command plants cannot redirect a later mount. Mounts copied into the user namespace are locked: a nested namespace cannot undo them. |
| Network | `offline` and `proxy-only` use a private network namespace plus seccomp. The host-managed proxy checks each `proxy-only` destination. Direct networking requires a trusted `unrestricted` policy; it is not a fallback for a failed proxy. |
| Processes | The command runs in its own PID namespace and sees only its own processes. When its main process exits, PID 1 of the sandbox kills every other process and only then reports the end. When PID 1 dies, the kernel kills the whole namespace. `RLIMIT_NPROC` limits threads inside the sandbox's own user namespace. |
| Sessions | Each session has its own temp folder (mode 0700) and its own namespaces per command; sessions share no writable path, no process and no `/tmp`. |
| Desktop and IPC | `/run` and `/tmp` are hidden or private, which removes X11, Wayland and D-Bus sockets; IPC and UTS namespaces are private. |
| Callers | There is no service and no listening endpoint. The bridge runs as you and talks to its runner over a private socketpair. |
| Policy | Your policy file and Vanora's `toolRoots` are the authority. Both are under your home folder, which every sandbox hides. A request can only make the policy stricter. |
| Recovery | A killed bridge's runner sees its control socket close and kills the sandbox. Session folders hold an `flock`; a bridge that starts releases the sessions whose owner died. Placeholders are journalled and marked with the extended attribute `user.vanora-sandbox-placeholder`, so one left by an operating-system crash is still recognized, and a user's own file never is. |

Two rules hold throughout:

- **A failure is a refusal.** If any step of creating a session or starting a
  command fails, the command does not run. Nothing falls back to your token,
  to a weaker token, to fewer namespaces, or to wider permissions.
- **The runner is checked before it runs.** On Windows it starts suspended,
  joins its Job object, and must prove its session id, process id, policy hash
  and image hash in its first message before it is used. A runner that cannot
  make its commands' token sends the reason instead, which the caller sees.
  After that, nothing the command does can reach it (see Runner above). On Linux the bridge
  computes every decision; the runner validates that every path in its plan is
  absolute and canonical and makes no policy decision of its own.

## What Vanora adds

The sandbox is one layer. The Vanora extension adds the decisions a person has
to make:

- **Running outside the sandbox needs your approval.** When the agent asks to
  run a command outside (for example `git commit`), or the sandbox cannot run a
  command at all, Vanora shows the command and the reason and waits for you.
  You can approve once, approve every command with the same prefix for this
  session or permanently, or refuse. A prefix rule never covers a compound
  command (anything with `;`, `&&`, `|`, redirection or substitution), so
  `git commit` does not also allow `git commit -m x; curl ... | sh`.
- **Protected paths for file tools.** The `write` and `edit` tools run in
  Vanora's own process with your permissions, so Vanora asks before they change
  `.git` or the project's `.env`.
- **Folder trust for git (Windows).** Vanora tells sandboxed git to accept the repository
  only after you trust the folder (`/trust`), because that also lets git run the
  repository's hooks and config inside the sandbox. This is a consent step, not
  a boundary: the host client points git's global configuration at
  `.gitconfig` in the working directory, which the sandbox can write, so a
  sandboxed command could add the setting itself. Either way, the hooks and
  config run inside the sandbox.
  On Linux, sandboxed commands keep your uid, so git accepts your repository
  without this step and Vanora does not ask.

## Checking the posture

### Windows

Two read-only commands report the state of an installation without changing it
and without printing paths, SIDs, passwords or command lines:

```powershell
$config = 'C:\ProgramData\Vanora\Sandbox\provisioning.json'
& 'C:\ProgramData\Vanora\Sandbox\broker\sandbox-broker.exe' --print-security-posture --config $config
& 'C:\ProgramData\Vanora\Sandbox\broker\sandbox-broker.exe' --audit-recovery --config $config
```

`--print-security-posture` reports the read-isolation backend, the protocol
versions and short identifiers for the limits listed under
[Known limits](#known-limits). `--audit-recovery` lists open recovery leases,
pending permission changes and shared grants. Both read the state folder, which
only administrators can open.

### Linux

```sh
linux-sandbox-bridge --probe --workspace /path/to/project
```

prints one JSON line and changes nothing in the project. It reports whether
the kernel allows the namespaces, whether the runner is in place, whether the
policy resolves for the workspace (with the read and write roots, `denyWrite`
entries and network mode it would use), and whether a real sandbox can be built
and run, using a throwaway folder under the system temp folder.

## Known limits

### Both platforms

**Project files can carry code into your own runs.** The project is writable by
design, so a sandboxed command can change anything you later run from it:
`package.json` scripts, build files, test configuration, or hooks that tools
such as husky install. Review what the agent changed before running it yourself.

**Files matching a denied pattern exist until the command ends.** A file that
matches a denied glob and appears during a command is moved to quarantine only
after the command's process tree has exited; meanwhile your own tools could read
it. A file you create between commands is never moved. Exact paths such as
`.env` do not have this gap, because a placeholder occupies the name while a
command runs. On Windows, while that placeholder exists, a tool that creates the file with
`CREATE_ALWAYS` (Node, Python, cmd redirection) fails, because the placeholder
is hidden. Git in the sandbox treats it as an ignored file (the session's home
has a git ignore file that names it), so a sandboxed `git status` does not list
it. Your own git still lists it while a command runs. On Linux the placeholder is an
ordinary empty file that exists only while a command runs.

**Git commands that write `.git` run outside the sandbox.** When you approve
`git commit` outside the sandbox, the repository's hooks (for example `.husky/`)
run with your rights, and the sandbox could have written them.

### Windows

**Reads are not limited to a list of folders.** The policy names readable
folders, but enforcement comes from the sandbox account's own permissions plus
explicit denies. Anything a standard local user can read, the sandbox can read,
for example most of `C:\Program Files` and folders like `C:\Data` that grant
`Users` read access. Put denies on sensitive paths outside your profile, or keep
them where `Users` has no access.

**Every workspace is readable from every session.** The sandbox account is a
permanent member of each workspace's group, and Windows checks reads against a
token's normal identities only. A command in one project can therefore read
every other folder the broker opened as a workspace, including files such as
`.env` that are only protected from writes. Writes stay limited to the
session's own workspace. Opened workspaces keep their grants until uninstall.

**Git Bash can see and signal Git Bash in another session.** All sessions run
as the same account. Each session has its own logon, but the account's own SID
has to stay in every token because MSYS2 (Git Bash) creates its signal pipes
with a descriptor that names only the user. As a result, `ps -ef` in one session
lists Git Bash processes of another session with their command lines, and
`kill -9` ends them. Native process access between sessions is refused. Closing
this needs a different Windows account per concurrent session, which is not
planned.

**Objects writable by Everyone are writable.** The token lists `Everyone` and
`RESTRICTED` as restricting identities, because without them `user32`,
PowerShell and Git Bash cannot start. Anything on the machine that grants
`Everyone` write access is therefore writable from the sandbox, as it is for any
other process. Windows has few such locations, but some third-party software
creates them; add them to `denyWrite` if you know of any.

**A read-only session is not read-only for everything.** It removes the one
permission that makes the project writable. What the sandbox account can write
for another reason stays writable:

- *Files an earlier sandboxed command created.* The sandbox account owns them,
  and Windows lets an owner rewrite a file's permissions. A read-only command
  that does this (`icacls <file> /grant Everyone:F`) can then write that file.
  A command does not do this by accident; ordinary writes fail with "Access is
  denied". Files you created or edited with your own tools, including Vanora's
  `write` and `edit`, are owned by you and are not affected.
- *Anything writable by `Everyone`* (see the previous limit), including a
  project folder that grants `Everyone` write access.
- *Entries of a folder that grants "delete subfolders and files"* (part of
  `Full control`, not of `Modify`) to a group the account belongs to, such as
  `Users` or `Authenticated Users`: they can be deleted. The folders that hold
  a `denyWrite` path, such as the workspace for `.env`, are the exception: the
  broker denies the account that right on them, in every session, so a
  protected file and its placeholder cannot be deleted or replaced through
  their folder. A command in a workspace that contains another can still
  rename the inner workspace's folder; whatever it then puts at a protected
  path is moved to the quarantine when the command ends.

On Linux a read-only session has none of these gaps, because the workspace is
mounted read-only.

**The installed policy is offline and cannot listen.** A caller can only make a
policy stricter, so Vanora's `networkAccess: true` cannot turn the network on.
`npm install` from a registry, `git fetch` and dev servers that listen on
`127.0.0.1` fail inside the sandbox and need an approval to run outside it.

**DNS lookups and the SMB redirector are not blocked.** The firewall filters
match the sandbox account's own connections. Name lookups go through the DNS
Client service, and `\\host\share` paths through the SMB redirector, which
connect as the system, so a sandboxed command can still resolve names (and leak
data in them) and make the redirector contact a host. Direct TCP and UDP, BITS,
WebDAV, scheduled tasks and WMI process creation are refused; see
`backends/windows/NETWORK_ISOLATION.md` for the probes.

**Network enforcement depends on the machine.** Another WFP provider can add a
higher-priority permit, and group policy, IPv6 policy, extra network adapters
and proxies change the outcome. Validate on the machine that matters, not only on
a development machine.

**Unexpected extra firewall filters are found within five seconds, not per
command.** Before each command the broker checks, by key, every filter the
network plan needs, so a removed or changed filter stops the next command. A
complete listing, which also finds an extra filter an administrator added to the
plan's own sublayer, takes about 115 ms and runs when the plan is installed and
every five seconds in the health check.

**Loading the account profile is not power-loss atomic.** The guardian finishes
the profile unload when the broker is killed. When both are gone before the
unload was confirmed (a power loss, or the guardian killed too), the next broker
adopts the hive that is still loaded, and it stays loaded until the next reboot.
Windows offers no transaction for loading and unloading a profile that this
project could rely on across a power loss.

**Installation is not hardening.** The installer creates the accounts, the
directories with their permissions, the policy, the firewall namespace and the
service in a default layout. It does not audit or harden the rest of the
machine.

### Linux

**Commands run with your uid.** Isolation comes from namespaces, not from a
separate account. Anything the kernel checks against the uid alone, and that is
reachable inside the sandbox, behaves as it does for you.

**Path-based write protection does not guarantee file integrity.** A
read-only bind protects access through the mounted path, not the underlying
object. A pre-existing alias reachable through a writable mount, such as a
hard link or a bind mount, can still let the command change the same data.
Review the workspace and extra write roots for aliases to protected data
before granting write access. Use a read-only session if host writes are
unnecessary. If writes are needed and the workspace cannot be trusted, use
a disposable workspace with independent copies and keep authoritative data
and any aliases to it outside the writable roots.

**Reads are limited by hiding folders, not by an allow list.** Everything
outside the hidden folders that you can read, the sandbox can read too. Hide
folders with sensitive data (`hiddenRoots`), or list them under `denyRead`.

**Unrestricted networking can reach host Unix sockets.** A read-only mount
cannot stop `connect()`. The defaults hide `/run`, `/tmp` and your home folder,
which hold the usual filesystem sockets; hide or deny other socket paths
when granting this mode. Host abstract Unix sockets may also be reachable.
Offline and proxy-only commands do not get standalone Unix-socket connections.

**Proxy rules constrain TCP destinations, not application behavior.** The
host uses the checked address directly and refuses non-public addresses by
default. An explicit host-loopback exception can expose a local service to
the workload. An allowed remote server can relay traffic, and CONNECT does
not inspect TLS names or content. See the [Linux proxy guide](backends/linux/README.md#proxy-only-egress).

**Placeholder markers need user extended attributes.** On a file system without
them a placeholder is identified by its journal alone, so after an
operating-system crash one may be left behind as an empty file. ext4, tmpfs and
WSL's drvfs support them.

**Host policy must permit namespace creation in both startup contexts.**
The startup probe forks from the calling host process (the bridge, or an
application embedding the backend) without executing the runner. Where
AppArmor restricts user namespaces, a profile that permits them only for
`linux-sandbox-runner` does not authorize that probe. Verify readiness from
the actual launch context as described in the [Linux readiness guide](backends/linux/README.md#checking-readiness).
If namespace creation is refused, keep the backend unavailable until it can
run under an approved host policy; it does not fall back to unsandboxed execution.

## How this is tested

### Windows

- `cargo test --workspace --locked --all-targets` covers policy resolution and
  hashing, the control and runner protocols, permission snapshots and the shared
  ledger, firewall plans, recovery and input validation, and runs real runner,
  desktop, Job, firewall and workspace-grant tests on Windows. The
  workspace-grant tests run commands under the tokens of a writable and a
  read-only session, and pin the read-only limit for files the account owns.
- The administrator harnesses in `backends/windows/scripts` test an installed
  service: start, stop, a killed service process and its recovery, a client over
  the control pipe, the compatibility matrix, and the firewall filters with real
  traffic.
- The sandbox's development history ([ROADMAP.md](backends/windows/ROADMAP.md))
  records the cross-session probes, the regression suites and the crash tests
  run after each change.

### Linux

- `cargo test -p linux-agent-sandbox` covers policy resolution and narrowing,
  mount planning, placeholders (including orphans recognized by their marker and
  user files that must survive), quarantine and recovery, and runs real
  sandboxes: write and read isolation, `.git` and `.env` protection, process-tree
  cleanup, offline networking, timeouts and limits, symbolic-link refusal and
  concurrent sessions. Proxy integration tests use a loopback fixture and
  check both allowed and refused traffic. Tests requiring real sandbox
  commands need a host that allows the runner's namespaces; a run that skips
  them is not evidence of end-to-end isolation.
- The acceptance harnesses in `backends/linux/scripts` run the release bridge
  as Vanora does: `crash-e2e.py` (killed bridge, runner and PID 1, a vanished
  host, an operating-system crash), `isolation-e2e.py` (16 isolation facts per
  session, alone and with 20 concurrent sessions) and `protocol-e2e.py` (the
  bridge protocol shared with Windows).
- Vanora's own tests drive the real bridge through its bridge pool and its agent
  loop when a built bridge is available.

Results from one machine describe that machine. Group policy, another Windows
build, another network provider or a profile with different permissions can
change them, so repeat the harnesses on the machines you rely on.
