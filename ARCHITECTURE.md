# How a command runs

This document follows one command from the moment Vanora decides to run it to the
moment its output comes back, and explains what happens when something fails on
the way. It describes design and data flow; the Windows mechanisms behind each
step are in [backends/windows/ARCHITECTURE.md](backends/windows/ARCHITECTURE.md).

On Linux there is no broker: `linux-sandbox-bridge` speaks the same protocol
and builds each command's namespaces itself, without privileges. See
[backends/linux/README.md](backends/linux/README.md#how-a-command-runs).

## The pieces

| Piece | Runs as | Job |
| --- | --- | --- |
| Vanora sandbox extension | You | Decides whether a command runs in the sandbox, keeps a pool of bridges, asks you before anything runs outside. |
| `sandbox-bridge.exe` | You | Turns one JSON request line into broker calls and streams events back. Keeps its connection and session between commands. |
| Host client (`SandboxHost`) | You, inside the bridge | Validates the request, builds the command's environment, creates or reuses a session, enforces the timeout. |
| `sandbox-broker.exe` | LocalSystem, as a Windows service | Owns every privileged object: the sandbox account's logons, file permissions, firewall filters, desktops, Job objects and the crash-recovery journal. |
| `sandbox-runner.exe` | The sandbox account | Lives for one session and starts that session's commands, one at a time. |
| Your command | The sandbox account | `bash -c`, `powershell -Command` or `cmd /d /s /c` with the agent's command text. |

The only privileged piece is the broker. Everything on your side of the named
pipe runs with your own rights and cannot grant itself anything: it can only ask
for a policy the administrator published, and the broker learns who is asking
from Windows, by impersonating the client at the other end of the pipe, not by
trusting anything in the request.

## The life of a command

### 1. Vanora picks a bridge

When the agent calls the `bash` or `powershell` tool, the sandbox extension takes
an idle bridge from its pool, or starts a new one when all are busy. Parallel
tool calls therefore run in parallel, each in its own session. A bridge is
started with `--parent-pid <vanora pid>` so that it ends if Vanora dies.

The extension sends one line:

```json
{"command":"npm test","cwd":"C:\\work\\project","shell":"bash","profile":"workspace",
 "pipe_name":"\\\\.\\pipe\\agent-sandbox-control","timeout_ms":120000,
 "network_access":false,"env":{},"git_safe_directories":["C:/work/project","C:/work/project/*"]}
```

`timeout_ms` is sent only when the tool call sets a timeout.
`git_safe_directories` is filled only when you trusted the repository. It makes
sandboxed git accept a repository owned by another user (you) without changing
your git configuration. Vanora always sends `bash` or `powershell` as the shell;
`cmd` is used only when the `VANORA_SANDBOX_SHELL` variable asks for it.

### 2. The bridge prepares the request

The bridge turns the shell name into an argument list (`bash -c <command>`,
`powershell -NoProfile -NonInteractive -Command <command>`, or
`cmd /d /s /c <command>`). It keeps only a few environment variables from the
request (`PATH`, `PATHEXT`, `SYSTEMROOT`, `COMSPEC`, `TEMP`, `TMP`, `CI` and,
when it points into a granted tool root, `RUSTUP_HOME`) and adds git's
`safe.directory` settings.

The host client then validates the request and composes the environment the
command starts with. It sets `CI=1`, turns off git's terminal prompts and pager,
points npm, Cargo and Python state at folders inside the working directory, and
marks npm and Cargo offline when the network is off.

### 3. The first command creates a session

If the bridge has no session yet, or the existing one was created for a
different policy or network mode, the host client asks the broker for a new one.
The broker builds it in a fixed order and returns it only when every step has
succeeded:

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
   private window station and desktop.
7. **Start the runner**: create its pipe and Job object, start it suspended,
   resume it, and check its first message (session id, process id, policy hash,
   image hash).

Every step is written to a recovery journal before it changes anything, so a
broker that crashes half way can undo the work when it starts again. If any step
fails, the completed ones are undone in reverse order and the command does not
run. Nothing ever falls back to running as you.

### 4. Each command is checked before it starts

A session can sit idle between commands while you keep working, so before every
command the broker first puts back the placeholders that stop the sandbox from
creating a missing `.env` (step 6 explains why they are removed), and then
checks that:

- the session is still ready and no command is running in it;
- the profile guardian and the firewall filters are still in place;
- the set of files matched by the policy's deny entries has not changed;
- each denied file is still the same file object with the same permissions (an
  editor that saves through a temporary file replaces the object, and the new one
  would not carry the deny).

If anything no longer matches, the broker refuses to start the command. The
host client then releases that session and tries once more in a fresh one, which
applies the current state. This is safe because a refused command never ran.

### 5. The runner starts the command

The broker sends the runner a spawn request with the argument list, the working
directory, the environment and the timeout. The broker adds the session's
`TEMP`, `HOME`, `USERPROFILE` and `APPDATA`, which point into the session's temp
folder (it creates `home\AppData\Roaming` and `home\AppData\Local` there if
needed), and machine variables such as `ProgramData` and `ProgramFiles`.

The runner checks the request again, starts the process in a Job object, and
reports `SpawnStarted`. Output is forwarded as it arrives:

```text
runner -> broker:  SpawnStarted, Stdout, Stderr, ..., Exit
bridge -> Vanora:  {"type":"stdout","data":"..."} ... {"type":"exit","code":0} {"type":"done"}
```

The bridge asks the broker for the next event in a loop; each request waits up
to 500 ms for something to arrive.

### 6. The command ends

When the command's main process exits, the runner kills everything else the
command started (background jobs, `start /b`, `nohup`, detached Node children)
and waits for the whole process tree to exit. Only then does it report `Exit`.

Before the broker passes that `Exit` on, it does two things:

- **Quarantine**: files matching a denied pattern (for example `*.pem`, if the
  policy lists one) that appeared during this command are moved to
  `state\quarantine\<session>`.
- **Release placeholders**: the empty hidden `.env` placeholder and its deny are
  released, so your own tools can create `.env` while the agent is idle. They are
  taken back before the next command.

The bridge writes `exit` and then `done`, and goes back to the pool.

### 7. The session ends

A bridge that receives no request for 30 seconds is closed. Closing it releases
the session: the broker kills the runner's process tree, deletes the temp
folder, revokes the session's permissions and closes the desktop. The workspace
grant and the firewall filters stay, because they only affect the sandbox
account, which runs nothing between sessions.

## What a session fixes and what each command brings

| Fixed when the session is created | Sent with every command |
| --- | --- |
| Policy (workspace, readable and writable roots, deny lists, limits) | Command text and shell |
| Network mode | Working directory |
| Windows logon and its SID | Environment, including git `safe.directory` |
| Temp folder and `home` | Timeout |
| Desktop, Job object, runner | |

Commands in one session share the temp folder and `home`, like commands in one
terminal. A command with a different network mode gets a different session.
Different Vanora processes never share a session.

## When something goes wrong

| What happens | What the system does |
| --- | --- |
| You press Escape | Vanora sends `{"type":"cancel"}`. The broker kills the command's tree; the session is reused for the next command. |
| The command exceeds the timeout the tool call set | The runner kills it and the bridge reports `{"type":"timeout"}`. The session is reused. |
| The command runs longer than the policy allows (30 minutes) | The runner kills it and the bridge reports an `error`. A tool call that asks for a longer timeout is refused up front. |
| A denied file changed while the session was idle | The command is refused before it starts, and the host client retries once in a new session. |
| Vanora is killed | The bridge sees its parent exit, cancels the command, releases the session and exits. |
| A bridge is killed | The broker sees the pipe close and releases every session that connection owned. |
| The broker crashes | The runners die with their Job objects. Windows restarts the service, which replays the recovery journal: it restores permissions, removes leftover filters and temp folders, and only then accepts new work. An idle bridge reconnects on its next command. |
| A step of session creation fails | Completed steps are undone in reverse order and the error is returned. The command does not run. |

## Who may ask for what

- **Who**: only the Windows user the installation was provisioned for, at
  medium integrity or higher, can talk to the broker. The broker reads this from
  the client's token by impersonating it.
- **Which policy**: the caller names a policy from the administrator's catalog
  by id and hash. It can make the policy stricter (lower limits, narrower roots,
  offline), never looser.
- **Which program**: the first argument must be a tool the installer
  registered: `bash`, `powershell`, `cmd`, `node` or `git`. The registry decides
  which program starts. What that program then runs is limited by the sandbox
  account's permissions and the policy, not by the registry.
- **Which session**: every request that names a session must come from the user
  who created it; another user cannot read, write to, stop or release it.
  Session ids are random, and a session is released automatically when the
  connection that created it closes.

## Protocols

All three protocols are local. None of them opens a network port.

| Link | Format |
| --- | --- |
| Vanora to bridge | One JSON object per line. Requests carry `command`, `cwd`, `shell`, `profile`, `pipe_name`, `timeout_ms`, `network_access`, `env`, `git_safe_directories` (the Linux bridge also takes `workspace` and ignores `pipe_name`); `{"type":"cancel"}` cancels, and the cancelled command reports `exit` with code 1. The bridge answers with `stdout`, `stderr`, `exit`, `error`, `timeout` and finally `done`; it may also send `cleanup` (a session release failed) and, with `SANDBOX_BRIDGE_TIMING=1`, `timing`. |
| Bridge to broker | Control protocol version 2: a 4-byte length followed by JSON, at most 1 MiB per frame. The connection starts with `Hello`; requests carry increasing sequence numbers and unique ids. |
| Broker to runner | Runner IPC version 1, with the same framing. The runner's first frame proves which process it is; both directions use strictly increasing sequences. |

The control messages the bridge uses are `Hello`, `ListPolicies`, `ListTools`,
`ResolveTool`, `CreateSession`, `Spawn`, `ReadEvent`, `WriteStdin`,
`CloseStdin`, `Resize`, `Terminate`, `GetStatus` and `ReleaseSession`.

## Where to go next

- [SECURITY.md](SECURITY.md) for the threat model and the known limits.
- [backends/windows/ARCHITECTURE.md](backends/windows/ARCHITECTURE.md) for the
  Windows mechanisms: tokens, permissions, placeholders, firewall, desktops and
  recovery.
- [backends/windows/README.md](backends/windows/README.md) to install, operate or
  test the sandbox.
