# Microsoft MXC ProcessContainer on Windows

Cargo links the [Microsoft MXC Rust SDK](https://crates.io/crates/mxc-sdk/1.2.0)
into the host. Each command runs in a fresh Windows Process Security
Environment (PSEC). Ship the host executable and the
[Microsoft license](MXC-LICENSE.md). The host executable is read-only within
writable roots. Keep installed executables and their dependencies in a trusted
location outside writable workspaces. No separate MXC installation, service
or executable is required.

The backend checks MXC capabilities even on builds outside the
[MXC 1.2.0 support matrix](https://github.com/microsoft/mxc/blob/v1.2.0/docs/backends/process-container/os-version-support.md).
Before launch, the SDK must report native `base-container` support for the
requested policy, including denied paths and no ACL augmentation. A Windows
PowerShell probe in a disposable workspace verifies that ordinary writes
succeed, Git metadata stays readable, protected writes fail, and denied
files stay hidden. Required probe failures stop startup. No command retries on the host.

The host caches only successful disposable workloads in the current user's
local registry. Offline checks are specific to the protected project directory
name and whether writes under read-only grants need validation. Direct egress
has a separate check. A named mutex coordinates concurrent first use. Changing
the Windows build, revision, branch, architecture, sandbox version, MXC version
or probe revision invalidates the result. Missing or unreadable cache data
causes a fresh check. The host always checks the actual grants and SDK request.

## Embedding the terminal entry point

Piped commands run directly through `mxc_sdk::v1::spawn` and keep stdout
and stderr separate. ProcessContainer can inherit a console. For interactive
commands, the host starts a second instance of itself attached to a ConPTY
and sends the approved inputs over a private pipe. That instance invokes
the SDK with `SpawnStdio::Inherit`. The host owns the terminal, including
input, merged output and resize. The SDK confines the process tree to a job
and the host also places the terminal instance in a kill-on-close job.

Call `agent_sandbox::init()` at the start of `main`, before parsing arguments
or creating threads, as in the [Rust example](../../../README.md#embedding-as-a-rust-library).
Ordinary invocations register the terminal entry point and return immediately.
Hosts that omit this call expose only piped execution.

Windows loads libraries from the folder of a program before the system folders.
If the workspace or a writable root contains the host executable, a command
could place such a library beside it. Terminals then run a verified copy of the
executable from a private temporary folder. The copy finds only system
libraries, so a host that needs others from its own folder offers terminals
only when it lies outside writable roots.

## Policy and process lifetime

The host supplies the workspace, tool roots, additional roots and deny
rules. Each command gets private home, profile, temporary and cache paths.
They are removed when the command ends. After a crash or power loss the next
host that opens a sandbox removes the ones no longer in use.
The SDK receives an explicit filtered environment with default inheritance
disabled. Git receives exact repository names for the current invocation.

- Explicit read denials take priority over grants. `.git` and `.agent-sandbox`
  at every writable root are read-only, and so are the ones that the walk
  through the writable trees finds below. The directory of a submodule without
  a repository is read-only as a whole. Commands can create repositories in
  other directories, which the next command cannot write to.
- MXC refuses to create a denied name, but not to rename something to it.
  A missing name therefore gets an empty directory while a command runs, or an
  empty file if only the policy names it. Other programs can use such an entry
  as if it were missing. The last command that needs it removes it, but only if
  it is still empty. After a crash, the next host does.
- The host holds handles on protected entries, which keep a command from moving
  the directories above them. Windows then refuses this to other programs, too.
- Git metadata
  inside a writable directory stays read-only when a worktree or the top
  level of a read-only grant points to it. If the target of a Git pointer
  does not exist, the pointer stays read-only and commands cannot create the
  target. Git pointers cannot add read grants outside approved roots. The
  backend refuses ambiguous paths and junctions in writable trees. A
  hard-linked file is accepted when every link is found in a writable part
  of the sandbox.
- Other programs can change the tree during the walk. Deleted entries need
  no rule. If a new hard link or a missing folder prevents the launch, the
  backend looks again up to two times before it refuses the command.
- The walk takes longer the more files the writable trees contain, because
  each file is opened to count its hard links.
- Native Windows package
  ACLs can also expose platform resources. See Microsoft's
  [filesystem rules](https://github.com/microsoft/mxc/blob/v1.2.0/docs/backends/process-container/filesystem.md).
- Offline sessions deny egress, ingress and host loopback. Direct mode
  permits public internet egress while keeping host loopback and private
  ingress closed. MXC's [host proxy](https://github.com/microsoft/mxc/blob/v1.2.0/docs/backends/process-container/networking.md)
  requires private ingress, so proxy-only and domain grants fail closed.
- PowerShell can initialize Win32k. The policy isolates desktop objects,
  blocks clipboard access, input injection and system-control changes.

[Required MXC diagnostic events](https://github.com/microsoft/mxc/blob/v1.2.0/docs/telemetry.md)
can be collected on supported systems, even with optional telemetry disabled.
Offline mode governs the isolated command and its descendants.

## Native validation

Run `cargo test --locked` from the SDK root. The tests require
no staging or manual setup. On hosts with native ProcessContainer and denied
paths, the suite exercises both piped and terminal workloads. The ConPTY
test calls `agent_sandbox::init()` before launching the terminal workload.
On hosts missing either capability, tests verify that sandbox creation fails
with `BackendUnavailable`.
