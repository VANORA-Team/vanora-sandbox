# Security model

This document describes what the sandbox protects against, how each protection
is enforced, and where the limits are. It is written against the current code.
Anything that is not enforced is listed under [Known limits](#known-limits)
rather than left out.

This document covers the Windows backend. The Linux backend enforces the same
policy with unprivileged namespaces instead of a separate account; its
mechanisms and limits are in [backends/linux/README.md](backends/linux/README.md).

## Threat model

The command is untrusted. The agent may have been talked into running something
harmful by a file or web page it read, or may simply make a mistake. The sandbox
has to keep the command inside the policy no matter what its text says.

A sandboxed command must not:

- act with your identity, your token or your user profile;
- write outside the project and its own temp folder, or change `.git` and the
  files the policy denies;
- leave something in the sandbox account's own profile or registry that another
  session would execute;
- read your user profile or anything else your account can read but a standard
  local user cannot;
- reach the network or listen on a port;
- see or disturb another session's processes, temp folder, desktop, clipboard or
  window station;
- outlive its command, escape its Job object, or keep running after a broker
  crash;
- widen its own policy, name an arbitrary program as the first thing to start,
  or act on another caller's session.

Out of scope: administrators, SYSTEM, kernel and driver vulnerabilities, firmware,
physical access, and the Vanora process itself. The sandbox confines what it
starts; it does not defend the machine against someone who already has
administrator rights.

## What is enforced

| Area | How |
| --- | --- |
| Identity | Commands run as the dedicated local account `VanoraSandboxRuntime`, never as you. Each session logs that account on separately, so each session has its own logon SID. |
| Token | A write-restricted token with every privilege removed except the traverse right Windows always keeps. A write must pass two checks, one against the token's normal identities and one against a short list of restricting identities that includes the session's own random SIDs. |
| Project writes | The account is a member of a per-workspace group that has a permanent allow on the project. The project's parent folder carries a deny that stops the sandbox from deleting or renaming the project itself. |
| Protected files | `.git` carries an inherited deny-write for the account. The policy's `denyWrite` entries (by default the project's `.env`) carry a deny as well; a missing exact path is occupied by a placeholder while a command runs, and new files matching a denied pattern are quarantined when the command ends. |
| Reads | Limited by the account's own Windows permissions. Your profile grants it nothing. The policy's `denyRead` entries get an explicit deny. |
| Account profile | The sandbox account's own profile folder and registry hive are read-only for every session, so one session cannot plant a startup script (for example `cmd`'s `AutoRun`) for another. |
| Network | Persistent Windows Filtering Platform (WFP) filters block the account at connect, accept and listen, for IPv4 and IPv6. |
| Processes | Every command runs in a Job object. When its main process exits, the whole tree is killed before the end is reported. Kill-on-close means a crashed runner or broker takes its commands with it. |
| Desktop | Each session gets its own non-interactive window station and desktop, so the clipboard, global atoms and windows are private to it. |
| Sessions | Session objects (processes, threads, temp folder, window station, desktop) are granted only to that session's own logon SID and its random SIDs. Another session can neither read nor change them. |
| Callers | The broker impersonates the client at the other end of the named pipe, reads its user SID and integrity level, and admits only the configured user at medium integrity or higher. Request bodies cannot claim an identity. |
| Policy | The administrator's catalog is the authority. A caller names a policy by id and hash and can only make it stricter. |
| Recovery | Every change is journalled before it is made. A restarted broker restores or removes what a crashed one left and does not accept work until that is done. |

Two rules hold throughout:

- **A failure is a refusal.** If any step of creating a session or starting a
  command fails, the command does not run. Nothing falls back to your token,
  to a weaker token, or to wider permissions.
- **The runner is checked before it runs.** It starts suspended, joins its Job
  object, and must prove its session id, process id, policy hash and image hash
  in its first message before it is used.

## What Vanora adds

The sandbox is one layer. The Vanora extension adds the decisions a person has
to make:

- **Running outside the sandbox needs your approval.** When the agent asks to
  run a command outside (for example `git commit`), or the sandbox cannot run a
  command at all, Vanora shows the command and the reason and waits for you. You can approve once, approve every
  command with the same prefix for this session or permanently, or refuse. A
  prefix rule never covers a compound command (anything with `;`, `&&`, `|`,
  redirection or substitution), so `git commit` does not also allow
  `git commit -m x; curl ... | sh`.
- **Protected paths for file tools.** The `write` and `edit` tools run in
  Vanora's own process with your permissions, so Vanora asks before they change
  `.git` or the project's `.env`.
- **Folder trust for git.** Vanora tells sandboxed git to accept the repository
  only after you trust the folder (`/trust`), because that also lets git run the
  repository's hooks and config inside the sandbox. This is a consent step, not
  a boundary: the host client points git's global configuration at
  `.gitconfig` in the working directory, which the sandbox can write, so a
  sandboxed command could add the setting itself. Either way, the hooks and
  config run inside the sandbox.

## Checking the posture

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

## Known limits

**Reads are not limited to a list of folders.** The policy names readable
folders, but enforcement comes from the sandbox account's own permissions plus
explicit denies. Anything a standard local user can read, the sandbox can read,
for example most of `C:\Program Files` and folders like `C:\Data` that grant
`Users` read access. Put denies on sensitive paths outside your profile, or keep
them where `Users` has no access.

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

**The installed policy is offline and cannot listen.** A caller can only make a
policy stricter, so Vanora's `networkAccess: true` cannot turn the network on.
`npm install` from a registry, `git fetch` and dev servers that listen on
`127.0.0.1` fail inside the sandbox and need an approval to run outside it.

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

**Project files can carry code into your own runs.** The project is writable by
design, so a sandboxed command can change anything you later run from it:
`package.json` scripts, build files, test configuration, or hooks that tools
such as husky install. Review what the agent changed before running it yourself.

**Files matching a denied pattern exist until the command ends.** A file that
matches a denied glob and appears during a command is moved to quarantine only
after the command's process tree has exited; meanwhile your own tools could read
it. A file you create between commands is never moved. Exact paths such as
`.env` do not have this gap, because a placeholder occupies the name while a
command runs. While that placeholder exists, a tool that creates the file with
`CREATE_ALWAYS` (Node, Python, cmd redirection) fails, because the placeholder
is hidden.

**Git commands that write `.git` run outside the sandbox.** When you approve
`git commit` outside the sandbox, the repository's hooks (for example `.husky/`)
run with your rights, and the sandbox could have written them.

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

## How this is tested

- `cargo test --workspace --locked --all-targets` covers policy resolution and
  hashing, the control and runner protocols, permission snapshots and the shared
  ledger, firewall plans, recovery and input validation, and runs real runner,
  desktop, Job, firewall and workspace-grant tests on Windows.
- The administrator harnesses in `backends/windows/scripts` test an installed
  service: start, stop, a killed service process and its recovery, a client over
  the control pipe, the compatibility matrix, and the firewall filters with real
  traffic.
- The sandbox's development history ([ROADMAP.md](backends/windows/ROADMAP.md))
  records the cross-session probes, the regression suites and the crash tests
  run after each change.

Results from one machine describe that machine. Group policy, another Windows
build, another network provider or a profile with different permissions can
change them, so repeat the harnesses on the machines you rely on.
