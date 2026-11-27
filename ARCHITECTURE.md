# How a command runs

This document follows one command from the moment Vanora decides to run it to the
moment its output comes back, on Windows and on Linux, and explains what happens
when something fails on the way. It describes design and data flow. The
mechanisms behind each step are in
[backends/windows/ARCHITECTURE.md](backends/windows/ARCHITECTURE.md) and
[backends/linux/README.md](backends/linux/README.md).

Both platforms share the same front half: the host client that composes the
command's environment and manages sessions. Vanora links it in its own process
through the `agent-sandbox` crate (`Sandbox` and `Command`), keeps a pool of
opened sandboxes, and runs no bridge. Hosts that cannot link Rust use a bridge
process instead, which wraps the same host client behind one JSON-lines
protocol; the walk-through below follows a bridge, and Vanora's in-process
path takes the same steps without the JSON line. The platforms differ behind
the host client.
On Windows, a privileged service builds each session from a separate account,
file permissions and firewall filters. On Linux, nothing is privileged: the
bridge plans each command's view of the file system and a runner builds it in
fresh unprivileged namespaces.

## The pieces

| Piece | Platform | Runs as | Job |
| --- | --- | --- | --- |
| Vanora | Both | You | Decides whether a command runs in the sandbox, keeps a pool of opened sandboxes (each with its session), asks you before anything runs outside. |
| Host client (`SandboxHost`) | Both | You, inside Vanora (or a bridge) | Validates the request, builds the command's environment, creates or reuses a session, enforces the timeout. |
| `sandbox-bridge.exe` | Windows | You | For other hosts: turns one JSON request line into broker calls and streams events back. Keeps its connection and session between commands. Vanora does not ship or run it. |
| `sandbox-broker.exe` | Windows | LocalSystem, as a Windows service | Owns every privileged object: the sandbox account's logons, file permissions, firewall filters, desktops, Job objects and the crash-recovery journal. |
| `sandbox-runner.exe` | Windows | The sandbox account | Lives for one session and starts that session's commands, one at a time. |
| `linux-sandbox-bridge` | Linux | You | Turns one JSON request line into a sandboxed command. Holds the session (policy, temp folder, placeholder journal) and plans each command's mounts. |
| `linux-sandbox-runner` | Linux | You, then inside new namespaces | Lives for one command: creates the namespaces, builds the read-only view as PID 1 of the sandbox, starts the command and kills everything it left. |
| Your command | Both | Windows: the sandbox account. Linux: your uid inside a user namespace, without capabilities | `bash -c`, `powershell -Command` or `cmd /d /s /c` with the agent's command text. |

On Windows the only privileged piece is the broker. Everything on your side of
the named pipe runs with your own rights and cannot grant itself anything: it
can only ask for a policy the administrator published, and the broker learns
who is asking from Windows, by impersonating the client at the other end of the
pipe, not by trusting anything in the request.

On Linux no piece is privileged. The boundary is the set of namespaces around
the command: everything the command can see was put there by a mount plan that
the bridge computed before the command existed, and the command holds no
capability to change it.

## The life of a command

### 1. Vanora picks a bridge

When the agent calls the `bash` tool (or `powershell`, on Windows), the sandbox
extension takes an idle bridge from its pool, or starts a new one when all are
busy. Parallel tool calls therefore run in parallel, each in its own session. A
bridge is started with `--parent-pid <vanora pid>` so that it ends if Vanora
dies.

The extension sends one line. On Windows:

```json
{"command":"npm test","cwd":"C:\\work\\project","shell":"bash","profile":"workspace",
 "pipe_name":"\\\\.\\pipe\\agent-sandbox-control","timeout_ms":120000,
 "network_access":false,"env":{},"git_safe_directories":["C:/work/project","C:/work/project/*"]}
```

On Linux the request names the workspace, the folder Vanora runs in, instead of
the service's pipe:

```json
{"command":"npm test","cwd":"/home/me/project","workspace":"/home/me/project","shell":"bash",
 "profile":"workspace","timeout_ms":120000,"network_access":false,"env":{},"git_safe_directories":[]}
```

`timeout_ms` is sent only when the tool call sets a timeout. In a read-only
session (`/sandbox mode read-only`) the request also carries `"read_only":true`.
`git_safe_directories` is filled only when you trusted the repository. It makes
sandboxed git accept a repository owned by another user without changing your
git configuration; on Windows that is always the case, because commands run as
another account. Vanora sends `bash` or `powershell` as the shell on Windows
(`cmd` only when the `VANORA_SANDBOX_SHELL` variable asks for it) and `bash` on
Linux.

### 2. The bridge prepares the request

The bridge turns the shell name into an argument list (`bash -c <command>`,
`powershell -NoProfile -NonInteractive -Command <command>`, or
`cmd /d /s /c <command>`). It keeps only a few environment variables from the
request and adds git's `safe.directory` settings:

- Windows: `PATH`, `PATHEXT`, `SYSTEMROOT`, `COMSPEC`, `TEMP`, `TMP`, `CI` and,
  when it points into a granted tool root, `RUSTUP_HOME`.
- Linux: `PATH`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TERM`, `TZ`, `CI` and
  `RUSTUP_HOME`. A shell given as a path counts only by its file name, which
  must be a registered tool; `powershell` maps to `pwsh` and `cmd` is refused.

The host client then validates the request and composes the environment the
command starts with. It sets `CI=1`, turns off git's terminal prompts and pager,
points npm, Cargo and Python state at folders inside the working directory, and
marks npm and Cargo offline when the network is off.

**On Windows** the request names no workspace: when the bridge connects, it
asks the broker for the workspace of the command's folder (`OpenWorkspace`).
The broker answers with the workspace that contains the folder: the one the
service was installed for, or one opened earlier. When none does, it opens a
new one: the root of the git repository the folder is in, as the bridge
proposes, or else the folder itself. Before it opens a folder, the broker
checks with the caller's own token that the caller may change the folder's
permissions, that the path has no junction or link on it, and that the folder
is not a drive root, a system folder, a whole profile, a profile's `AppData` or
credential folder, the service's own folders, or overlapping another workspace.
The new workspace's policy is the installed one with the folder in place of the
installed workspace, and the broker records the folder in
`state\workspaces.json` before any session uses it. The bridge keeps the
connection for later commands in the same workspace and opens a new one for a
command elsewhere.

### 3. The first command creates a session

If the bridge has no session yet, or the existing one was created for a
different policy, network mode or read-only setting, the host client creates a
new one.

**On Windows**, the host client asks the broker, which builds the session in a
fixed order and returns it only when every step has succeeded:

1. **Check the host**: the account is logged on, the runner file is present and
   the firewall profiles are in a known state. (The setup marker and the
   runner's SHA-256 are checked once, when the service starts.)
2. **Bind capabilities**: pick fresh random security identifiers (SIDs) for this
   session, its temp folder and its network plan.
3. **Create the temp folder** under `C:\ProgramData\Vanora\Sandbox\temp`, then
   **log on**: one Windows logon of the sandbox account, so the session has its
   own logon SID that no other session shares. The temp folder is granted to
   that logon.
4. **Apply file permissions**: make sure the workspace grant, the guard on its
   parent folder and the read-only guard on `.git` are in place (they are written
   once and kept), and put the policy's deny entries on `.env` and anything else
   it lists.
5. **Apply the network plan**: firewall filters that block the sandbox account.
   They are installed once and kept while idle.
6. **Create the runtime**: a restricted token from the session's logon, and a
   private window station and desktop. The token of a read-only session leaves
   out the one identity the project's write permission is granted to, so its
   commands can read the project but not change it.
7. **Start the runner**: create its pipe and Job object, start it suspended,
   resume it, and check its first message (session id, process id, policy hash,
   image hash).

Every step is written to a recovery journal before it changes anything, so a
broker that crashes half way can undo the work when it starts again. If any step
fails, the completed ones are undone in reverse order and the command does not
run. Nothing ever falls back to running as you.

**On Linux**, a session is cheap because nothing in it is privileged. The bridge:

1. **Resolves the policy** for the workspace from the user's policy file
   (`~/.config/vanora/sandbox/linux-policy.json`) and Vanora's `toolRoots`. It
   refuses a workspace or write root that contains your home folder or the
   sandbox's state, and a read root that would expose your home folder or a
   credential store. For a read-only session it drops every write root, so the
   workspace is later bound read-only.
2. **Resolves the roots** through their symbolic links, so every path in a later
   mount plan is canonical.
3. **Creates the session folder** under `~/.local/state/vanora/sandbox/sessions`
   (mode 0700), takes an `flock` on it, and creates the session's `tmp` with
   `tmp/home` inside. The folder gets its final name only once its lock is
   held, so recovery never takes a session that is still being created.

The namespaces themselves are created per command (step 5), so the session holds
no process. If any step fails, the command does not run.

### 4. Each command is checked before it starts

A session can sit idle between commands while you keep working.

**On Windows**, before every command the broker first puts back the
placeholders that stop the sandbox from creating a missing `.env` (step 6
explains why they are removed), and then checks that:

- the session is still ready and no command is running in it;
- the profile guardian and the firewall filters are still in place;
- the set of files matched by the policy's deny entries has not changed;
- each denied file is still the same file object with the same permissions (an
  editor that saves through a temporary file replaces the object, and the new one
  would not carry the deny).

If anything no longer matches, the broker refuses to start the command. The
host client then releases that session and tries once more in a fresh one, which
applies the current state. This is safe because a refused command never ran.

**On Linux**, nothing can go stale, because every command gets a new view built
from the current state. Before every command the bridge:

- resolves the roots and the working directory again, and refuses a working
  directory outside them;
- scans the deny entries: `.git`, exact `denyWrite` paths and, when the policy
  has any, `denyWrite` patterns across the write roots. A protected path that is
  a symbolic link refuses the command;
- puts a placeholder at every missing exact path, or adopts the one another
  session placed. A placeholder is an empty file created under a temporary
  name, recorded in the session's journal, marked with an extended attribute
  naming its session, and only then renamed into place. Leftover placeholders
  whose session died are removed here;
- computes the mount plan: hide the home folder, `/root`, `/run`, `/mnt` and
  `/media`; bind the write roots read-write and the read roots read-only; make
  `.git`, the deny matches and the placeholders read-only; mask `denyRead`.

### 5. The command starts

**On Windows**, the broker sends the runner a spawn request with the argument
list, the working directory, the environment and the timeout. The broker adds
the session's `TEMP`, `HOME`, `USERPROFILE` and `APPDATA`, which point into the
session's temp folder (it creates `home\AppData\Roaming` and `home\AppData\Local`
there if needed), and machine variables such as `ProgramData` and
`ProgramFiles`. The runner checks the request again, starts the process in a Job
object, and reports `SpawnStarted`.

**On Linux**, the bridge starts a runner for this command and sends it the
plan. The bridge adds `HOME=/tmp/home`, `TMPDIR`, `TEMP` and `TMP` (`/tmp`, the
session's temp folder inside the sandbox), `USER` and `LOGNAME`. The runner:

1. creates user, mount, PID, IPC, UTS and cgroup namespaces, and a network
   namespace unless the policy allows the network, mapping only your uid and gid;
2. forks init, PID 1 of the new PID namespace, which binds the whole host tree
   read-only (`nosuid`, `nodev`), binds the session's temp folder at `/tmp`,
   applies the plan with every source and target opened without following
   symbolic links, mounts a fresh `/proc` and a minimal `/dev`, and pivots into
   the new root;
3. sets `RLIMIT_NPROC`, `no_new_privs` and a new session keyring, then forks and
   executes the command and reports `started`.

Output is forwarded as it arrives:

```text
Windows runner -> broker:  SpawnStarted, Stdout, Stderr, ..., Exit
Linux runner   -> bridge:  started, then exited; output on stdout/stderr pipes
bridge -> Vanora:          {"type":"stdout","data":"..."} ... {"type":"exit","code":0} {"type":"done"}
```

Both bridges also answer each request with `{"type":"preparing"}` and send
`{"type":"started"}` when the command runs, and a command's timeout counts from
`started`. On Windows the session is created between the two, and the first
session of a workspace waits for the workspace grant, which can take minutes.
On Linux the sandbox is built between the two, which takes a few milliseconds,
or longer with a `denyWrite` pattern. A cancel that arrives in between keeps
the command from starting (`SandboxHost::run_unless`): the host client asks
right before the command would start, which on Linux is after the sandbox is
built.

The bridge waits up to 500 ms for each next event.

### 6. The command ends

When the command's main process exits, everything else it started (background
jobs, `start /b`, `nohup`, `setsid`, detached Node children) is killed before
the end is reported. On Windows the runner kills the Job object's process tree
and waits for it. On Linux init kills every other process in the PID namespace
and reaps it, then reports the exit status; when init exits, the kernel tears
down the namespace.

Before the end is passed on, two things happen:

- **Quarantine**: files matching a denied pattern (for example `*.pem`, if the
  policy lists one) that appeared during this command are moved to the
  quarantine folder: `state\quarantine\<session>` on Windows,
  `~/.local/state/vanora/sandbox/quarantine/<session>` on Linux, with a
  `manifest.tsv` recording where each came from.
- **Release placeholders**: the empty `.env` placeholder is released, so your
  own tools can create `.env` while the agent is idle (on Windows its deny is
  released with it). It is taken back before the next command. A placeholder
  another session still holds stays until that session's command ends.

The bridge writes `exit` and then `done`, and goes back to the pool.

### 7. The session ends

A bridge that receives no request for 30 seconds is closed. Closing it releases
the session.

- On Windows, the broker kills the runner's process tree, deletes the temp
  folder, revokes the session's permissions and closes the desktop. The
  workspace grant and the firewall filters stay, because they only affect the
  sandbox account, which runs nothing between sessions.
- On Linux, the bridge releases the session's placeholders and deletes the
  session folder with its temp folder. There is nothing else to revoke.

## What a session fixes and what each command brings

| Fixed when the session is created | Sent with every command |
| --- | --- |
| Policy (workspace, readable and writable roots, deny lists, limits) | Command text and shell |
| Network mode | Working directory |
| Whether the session is read-only | Environment, including git `safe.directory` |
| Temp folder and `home` | Timeout |
| Windows: logon and its SID; token, desktop, Job object, runner | Linux: a fresh set of namespaces and its mount plan |

Commands in one session share the temp folder and `home`, like commands in one
terminal. A command with a different network mode or read-only setting gets a
different session.
Different Vanora processes never share a session. On Linux, a change to the
policy file or to `toolRoots` changes the policy's hash, so the next command
gets a new session.

## When something goes wrong

| What happens | What the system does |
| --- | --- |
| You press Escape | Vanora sends `{"type":"cancel"}`. The command's tree is killed and the bridge reports `exit` with code 1; the session is reused for the next command. On Windows, a command cancelled while its session is still being created is not started at all. |
| The command exceeds the timeout the tool call set | The command is killed and the bridge reports `{"type":"timeout"}`. The session is reused. |
| The command runs longer than the policy allows (30 minutes) | The command is killed and the bridge reports an `error`. On Windows, a tool call that asks for a longer timeout is refused up front. |
| A denied file changed while the session was idle | Windows: the command is refused before it starts, and the host client retries once in a new session. Linux: nothing to do; each command's view is built from the current files. |
| Vanora is killed | The bridge sees its parent exit, cancels the command, releases the session and exits. |
| A bridge is killed | Windows: the broker sees the pipe close and releases every session that connection owned. Linux: the runner sees its control socket close and kills the sandbox; the next bridge to start removes the dead session's folder and placeholders. |
| The broker crashes (Windows) | The runners die with their Job objects. Windows restarts the service, which replays the recovery journal: it restores permissions, removes leftover filters and temp folders, and only then accepts new work. An idle bridge reconnects on its next command. |
| The runner or the sandbox's PID 1 is killed (Linux) | The namespace dies with every process in it. The bridge reports `error`, releases the placeholders and serves the next command in the same session. |
| The operating system crashes | Windows: the broker replays its journal at the next start. Linux: the next bridge start removes stale session folders; a placeholder whose journal was lost is recognized by its marker and removed by the next command that needs the path. |
| A step of session creation fails | Completed steps are undone and the error is returned. The command does not run. |

## Who may ask for what

On Windows the broker is a boundary between users:

- **Who**: only the Windows user the installation was provisioned for, at
  medium integrity or higher, can talk to the broker. The broker reads this from
  the client's token by impersonating it.
- **Which policy**: the caller names a policy from the administrator's catalog
  by id and hash. It can make the policy stricter (lower limits, narrower roots,
  offline), never looser.
- **Which folder**: a caller can open another folder as a workspace only when
  its own token may change the folder's permissions, so the broker grants the
  sandbox nothing the caller could not grant itself. The folder gets the
  published policy, moved to it; the caller chooses nothing else.
- **Which program**: the first argument must be a tool the installer
  registered: `bash`, `powershell`, `cmd`, `node` or `git`. The registry decides
  which program starts. What that program then runs is limited by the sandbox
  account's permissions and the policy, not by the registry.
- **Which session**: every request that names a session must come from the user
  who created it; another user cannot read, write to, stop or release it.
  Session ids are random, and a session is released automatically when the
  connection that created it closes.

On Linux there is no boundary between Vanora and the bridge: both run as you,
and the bridge holds its sessions in its own process, out of other users' reach.
The boundary is around the command:

- **Which policy**: your policy file and Vanora's `toolRoots` are the authority.
  Both live under your home folder, which every sandbox hides, so a command can
  neither read nor change them. A request can make the policy stricter (offline),
  never looser.
- **Which program**: the first argument must be a registered tool name (`bash`,
  `sh`, `dash`, `zsh`, `git`, `node`, `python3` from the system folders, or one
  the policy file adds). A path is never an authority.

## Protocols

All protocols are local. None of them opens a network port.

| Link | Platform | Format |
| --- | --- | --- |
| Vanora to bridge | Both | One JSON object per line. Requests carry `command`, `cwd`, `shell`, `profile`, `timeout_ms`, `network_access`, `env`, `git_safe_directories`, plus `pipe_name` on Windows and `workspace` on Linux; each bridge ignores the other's. `read_only` makes the session read-only; a host sends it only when the bridge's `--probe` lists the `read-only` feature, because an older bridge ignores the field. `{"type":"cancel"}` cancels, and the cancelled command reports `exit` with code 1. The bridge answers with `stdout`, `stderr`, `exit`, `error`, `timeout` and finally `done`; it may also send `cleanup` (a session release failed) and, with `SANDBOX_BRIDGE_TIMING=1`, `timing`. |
| Bridge to broker | Windows | Control protocol version 2: a 4-byte length followed by JSON, at most 1 MiB per frame. The connection starts with `Hello`, whose reply lists the broker's optional features (`read-only`); requests carry increasing sequence numbers and unique ids. |
| Broker to runner | Windows | Runner IPC version 1, with the same framing. The runner's first frame proves which process it is; both directions use strictly increasing sequences. |
| Bridge to runner | Linux | Runner protocol version 1 over a `SOCK_SEQPACKET` socketpair on descriptor 3: one JSON spec (at most 128 KiB) with the mount plan, program, environment and limits; the runner answers `started`, then `exited` or `error`. Output travels on the command's own stdout and stderr pipes. |

The control messages the Windows bridge uses are `Hello`, `OpenWorkspace`,
`ListPolicies`, `ListTools`, `ResolveTool`, `CreateSession`, `Spawn`,
`ReadEvent`, `WriteStdin`, `CloseStdin`, `Resize`, `Terminate`, `GetStatus` and
`ReleaseSession`. The ways
the two bridges differ for a client (stdin handling, shells, environment names)
are listed in the
[Linux backend guide](backends/linux/README.md#using-the-bridge).

## Crates

| Crate | Folder | Depends on | Job |
| --- | --- | --- | --- |
| `agent-sandbox-core` | `core/` | nothing in this workspace | The contract: `SandboxBackend`, `HostTransport`, the host client (`SandboxHost`, `RunOptions`, `WorkloadHandle`), policy, event and runtime types, and how a request's shell and git trust become a command line and environment (`command`), shared by the facade and both bridges. Internal. |
| `windows-agent-sandbox` | `backends/windows/` | core | The Windows broker, runner, provisioner and bridge, and `WindowsHostTransport`. |
| `linux-agent-sandbox` | `backends/linux/` | core | The Linux engine, runner and bridge, and `LinuxHostTransport`. |
| `macos-agent-sandbox` | `backends/macos/` | core | A placeholder that refuses every operation. |
| `agent-sandbox` | repository root | core, and the backend for the build target | The only public crate, the same on every platform: `Sandbox`, `SandboxConfig` and `Command`. It opens the backend's transport (the broker and `OpenWorkspace` on Windows, the in-process engine on Linux) and turns commands into the command lines the bridges build. `platform` and `contract` expose the backend and core for code that wants them. |

A backend never depends on `agent-sandbox`, so the facade can link it without
a cycle. The bridges are binaries of their backend crate and call
`SandboxHost::connect_with_transport` with their own transport.

## Where to go next

- [SECURITY.md](SECURITY.md) for the threat model and the known limits on each
  platform.
- [backends/windows/ARCHITECTURE.md](backends/windows/ARCHITECTURE.md) for the
  Windows mechanisms: tokens, permissions, placeholders, firewall, desktops and
  recovery.
- [backends/windows/README.md](backends/windows/README.md) to install, operate or
  test the Windows sandbox.
- [backends/linux/README.md](backends/linux/README.md) for the Linux mechanisms,
  the policy file, crash recovery, performance and tests.
