# Vanora Sandbox

Vanora Sandbox is the part of the Vanora coding agent that runs the agent's
shell commands in a sandbox, on Windows and on Linux. Every `bash` (or, on
Windows, `powershell`) command the agent runs is confined to your project. The
command can build, test and edit your project. It cannot read your SSH keys,
rewrite your git history, reach the network, or leave a process running after
it ends, even when the agent has been talked into trying.

Both platforms enforce the same policy and speak the same protocol to Vanora,
with the mechanisms each operating system offers:

| Platform | How a command is confined | Setup |
| --- | --- | --- |
| Windows 10, 11, Server (x64) | A separate, locked-down Windows account; a service owns every privileged object (logons, file permissions, firewall filters, desktops, Job objects). | `/sandbox install`, one administrator prompt |
| Linux 5.12+ (x64; arm64 builds are packaged but untested), including WSL2 | Fresh unprivileged namespaces per command: a read-only view of the system, the project writable, your home folder hidden, and networking off by default. No service and no separate account. | `/sandbox install`, no administrator rights |
| macOS | Not implemented. The backend crate refuses every operation, so nothing runs unsandboxed by mistake. | |

The Vanora side, which decides when to use the sandbox and asks you before
anything runs outside it, lives in the Vanora repository under
`packages/coding-agent/src/extensions/sandbox`.

## What a sandboxed command can and cannot do

| The command tries to... | Result |
| --- | --- |
| Create, edit, rename or delete files in the project | Allowed |
| Run git commands that only read (`status`, `diff`, `log`, `blame`) | Allowed (on Windows, in folders you trusted) |
| Run git commands that write `.git` (`add`, `commit`, `checkout`) | Refused; the agent is told to request running them outside the sandbox, which asks you |
| Write the project's `.env` | Refused |
| Write anywhere outside the project, including your home folder | Refused |
| Read your home folder (`.ssh`, browser data, `.gitconfig`) | Refused |
| Read system folders, such as `C:\Windows` and `C:\Program Files`, or `/usr` and `/etc` | Allowed, read-only |
| Connect to the network, or listen on a local port | Refused by default. Linux can grant restricted outbound access through its host-managed proxy. |
| Leave a background process running | The process is killed when the command ends |
| See or touch another sandboxed session's processes or temp files | Refused (on Windows, with one exception for Git Bash, see [SECURITY.md](SECURITY.md)) |

Reads are not limited to a list of folders. On Windows they are limited by the
sandbox account's own permissions: anything a standard local user can read,
the sandbox can read too, and so are all your workspaces (see below). On Linux the sandbox hides your home folder, `/root`,
`/run`, `/mnt` and `/media`, and everything else you can read stays readable.
[SECURITY.md](SECURITY.md) explains exactly what is enforced on each platform
and where the limits are.

## How it fits together

Vanora starts one bridge per parallel command and talks to it with one JSON
line per command. The bridge is the same program on both platforms in what it
accepts and reports; behind it, the platforms differ.

On Windows, a service does the privileged work:

```text
Vanora: bash / powershell tool, or a ! command you type
   |   one JSON line per command
   v
sandbox-bridge.exe      kept running between commands; one per parallel command
   |   authenticated local named pipe (no network, no port)
   v
sandbox-broker.exe      Windows service running as LocalSystem; does all privileged work
   |   per session: Windows logon, temp folder, file permissions,
   |   firewall filters, private desktop, Job object
   v
sandbox-runner.exe      runs as the sandbox account, starts one command at a time
   |
   v
your command            bash -c ... or powershell -Command ...
```

On Linux, nothing is privileged:

```text
Vanora: bash tool, or a ! command you type
   |   one JSON line per command
   v
linux-sandbox-bridge    runs as you; kept running between commands; plans the mounts
   |   socketpair + stdio pipes, per command
   v
linux-sandbox-runner    runs as you; creates user, mount, PID, IPC, UTS, cgroup
   |                    and (offline) network namespaces
   v
init (PID 1)            builds the read-only view, starts the command, kills what is left
   |
   v
your command            bash -c ..., your uid, no capabilities, no_new_privs
```

The first command in a burst of agent activity creates a *session*: a private
temp folder and home, the policy and the network mode (on Windows also a
logon, permissions, firewall filters, a desktop and a runner). Later commands
reuse it, so a short command takes about 60 ms on Windows and about 5 ms on
Linux (with the default `denyWrite`; a pattern such as `*.pem` adds a walk of
the project, see the [Linux README](backends/linux/README.md#denywrite-patterns)). A session is closed after 30 seconds without a command.
[ARCHITECTURE.md](ARCHITECTURE.md) follows one command through all of this.

The writable folder of a command is its *workspace*. On Linux it is the folder
Vanora runs in, sent with every request. On Windows the bridge works it out
from the command's folder: the workspace that already contains the folder, or
else a new one, which is the root of the git repository the folder is in, or
the folder itself. The service opens a new workspace only for a folder whose
permissions you could change yourself, and never for a drive root, a system
folder, a whole profile or a profile's `AppData` and credential folders. The
first command in a new workspace waits while the sandbox is granted access to
every file in it. Workspaces stay until uninstall, and every session can read
all of them; [SECURITY.md](SECURITY.md#windows-2) has the details.

## Using it from Vanora

Vanora uses the sandbox automatically once it is installed. The status line
shows `Sandbox: workspace-write` when it is active.

| Command | Windows | Linux |
| --- | --- | --- |
| `/sandbox install` | Downloads the binaries when they are not on the machine, then installs the service. Asks for administrator rights once. Each project folder becomes a workspace the first time a command runs in it, without another prompt. | Downloads, builds or verifies the bridge and runner, then checks with `--probe` that a command can run. No administrator rights. |
| `/sandbox status` | Shows the configuration, the trust decision for the current repository and whether the service is running; when it is stopped, says whether it stopped after an error or was never started since boot. | Shows the configuration and re-runs the probe for the current folder, with the reason when commands cannot run. |
| `/sandbox mode` | Sets the mode of the current session: `workspace-write`, `read-only` or `full-access`. `read-only` needs a service that supports it: after updating Vanora, run `/sandbox upgrade` once. | Sets the mode of the current session: `workspace-write`, `read-only` or `full-access`. |
| `/sandbox approvals` | Chooses who answers this session's outside-sandbox requests: `user` or `auto-review`. | Same. |
| `/sandbox approve` | Lists commands auto-review denied and allows one, exactly as written, for one retry. | Same. |
| `/sandbox upgrade` | Replaces the service binaries in place, keeping accounts, policy and state. | Same as install. |
| `/sandbox reinstall` | Rebuilds the whole installation. Running commands are stopped; workspaces stay. | Same as install. |
| `/sandbox uninstall` | Removes the service, the sandbox accounts and their permissions, and deletes `sandbox.json`, including `toolRoots` and saved approvals, and a downloaded runtime. | Deletes `sandbox.json` and a downloaded runtime; there is no service or account. The quarantine is kept. |
| `/sandbox suggest` | Proposes tool folders under your profile (Scoop, Cargo, pnpm) that sandboxed commands need. | Proposes `PATH` folders under your home folder (`~/.cargo/bin`, `~/.nvm/versions/node/<v>`, `~/.local/bin`) and `~/.rustup` with Cargo. |
| `/sandbox sync` | Applies `toolRoots` after you edit `sandbox.json` by hand. | Checks `toolRoots`; they apply from the next command. |
| `/trust` | Trusts the repository so sandboxed git can use it. Vanora also asks once when you open an undecided repository. | Not needed: sandboxed commands keep your user id, so git accepts your repository. |

When `root` or `sourceRoot` in `sandbox.json` (or `VANORA_SANDBOX_SOURCE_ROOT`)
points at a checkout of this repository, install builds the binaries first;
otherwise it uses the binaries packaged with Vanora or, when there are none,
downloads the release archive that `downloadUrls` names. Start Vanora with
`--no-sandbox` to run commands with your own permissions instead.

Some commands are refused by design, such as `git commit`. Vanora tells the
agent to request running such a command outside the sandbox, with a reason;
Vanora then shows you the command and waits. Vanora also offers this when the
sandbox itself cannot run a command. A command that simply fails inside the
sandbox does not prompt you. You can allow a request once, allow every command
that starts the same way for this session, allow it permanently, or refuse. The
`write` and `edit` tools also ask before changing `.git` or the project's
`.env`.

Vanora keeps its settings in `~/.vanora/agent/sandbox.json`
(`%USERPROFILE%\.vanora\agent\sandbox.json` on Windows):

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Use the sandbox for shell commands. |
| `autoInstall` | `true` | When Vanora starts and the sandbox is not installed or its files are corrupted, offer to install or reinstall it. `Do not show again` in that prompt sets it to `false`. |
| `downloadUrls` | release archives | The archive `/sandbox install` downloads when the binaries are not on the machine, per platform: `{ "win32-x64": "https://...zip", "linux-x64": "https://...tar.gz" }`. An entry replaces the built-in URL (this repository's GitHub release) for that platform; `linux-arm64` has no built-in URL. |
| `mode` | `workspace-write` | The default for a session: `workspace-write`, `read-only` (commands can read the project but not change it; only their temp folder is writable) or `danger-full-access`, which turns the sandbox off. `/sandbox mode` changes it for one session. What a read-only session can still change on Windows is listed in [SECURITY.md](SECURITY.md#windows-2). |
| `approvalPolicy` | `on-request` | `never` refuses every outside-sandbox request without asking (saved prefixes included) and blocks `write`/`edit` on `.git` and `.env`. |
| `approvalsReviewer` | `user` | Who answers an outside-sandbox request while `approvalPolicy` is `on-request`: you, or `auto-review`, a reviewer model that approves routine requests and denies risky ones. `/sandbox approvals` changes it for one session. |
| `autoReviewPolicy` | built in | Replaces the policy text the automatic reviewer decides by. |
| `toolRoots` | `[]` | Folders under your home folder whose tools sandboxed commands may run, such as `C:\Users\me\scoop\apps\nodejs` or `~/.cargo/bin`. |
| `outsidePrefixes` | `[]` | Command prefixes you allowed permanently, such as `git commit`. |
| `networkAccess` | `false` | Legacy request for unrestricted networking; does not grant access by itself. |
| `network.mode` | unset | Current Vanora clients can request `offline`, `proxy-only` (Linux only), or `unrestricted` instead of using `networkAccess`. |

Tools installed under your home folder are invisible to the sandbox until you
list their folder in `toolRoots`. This is the most common reason a command
works outside the sandbox and fails inside it with "command not found" or
`EPERM`. Run `/sandbox suggest` once after installing. On Linux, a tool root
may not contain your home folder or a credential store: list `~/.cargo/bin`,
not `~/.cargo`, which holds `credentials.toml`.

On Linux, network grants, extra writable folders, `denyRead`/`denyWrite` and
limits are set in `~/.config/vanora/sandbox/linux-policy.json`. For controlled
egress, request `proxy-only` in Vanora and separately grant `proxy-only` with
an allowlist in that host policy. See the [Linux proxy guide](backends/linux/README.md#proxy-only-egress).

## Building and installing by hand

You need Rust 1.85 or newer.

### Windows

Windows 10, 11 or Server (x64), and administrator rights for the installation
step.

```powershell
cargo build --release --locked -p windows-agent-sandbox `
  --bin sandbox-bridge --bin sandbox-broker --bin sandbox-provisioner --bin sandbox-runner

# From an elevated prompt; every path must be absolute.
.\target\release\sandbox-provisioner.exe `
  --install-root C:\ProgramData\Vanora\Sandbox `
  --broker "$PWD\target\release\sandbox-broker.exe" `
  --runner "$PWD\target\release\sandbox-runner.exe" `
  --workspace C:\work\my-project
```

This is what `/sandbox install` runs. The
[Windows backend guide](backends/windows/README.md) covers what the installer
creates, upgrades, tool roots, diagnostics and troubleshooting.

### Linux

Linux 5.12 or newer with unprivileged user namespaces (on Ubuntu 24.04 and
newer, see the AppArmor note in the
[Linux backend guide](backends/linux/README.md#requirements)).

```sh
cargo build --release --locked -p linux-agent-sandbox \
  --bin linux-sandbox-bridge --bin linux-sandbox-runner

# Keep both binaries in one folder. This runs a real sandboxed command:
./target/release/linux-sandbox-bridge --probe --workspace ~/work/my-project
```

There is nothing to install beyond the two binaries; this is what
`/sandbox install` runs. The [Linux backend guide](backends/linux/README.md)
covers the policy file, the bridge, crash recovery, limits and tests.

## Using it as a library

Rust code depends on one crate:

```toml
[dependencies]
agent-sandbox = "0.2"
```

The same code runs on every platform:

```rust
use agent_sandbox::{Command, Sandbox, SandboxConfig, SandboxEvent};

let sandbox = Sandbox::open(SandboxConfig::new("/path/to/project"))?;

// Collect everything:
let output = sandbox.output(&Command::shell("cargo test"))?;

// Or stream events:
let mut run = sandbox.run(&Command::new(["git", "status"]).cwd("crates/app"))?;
for event in run.events() {
    if let SandboxEvent::Stdout { bytes, .. } = event? {
        print!("{}", String::from_utf8_lossy(&bytes));
    }
}
sandbox.close()?;
```

`agent-sandbox` links the backend for the build target (`windows-agent-sandbox`,
`linux-agent-sandbox`, or `macos-agent-sandbox`, which refuses everything) and
makes the platform decisions itself:

- `Sandbox::open` connects to the installed broker service and opens the folder
  as a workspace on Windows, and starts the in-process engine on Linux. A
  platform that cannot sandbox returns an error; nothing runs unsandboxed.
- `Command::shell` uses the platform's shell (PowerShell on Windows, bash
  elsewhere); `Command::new` runs a registered tool by name. Commands are
  offline unless `network` asks for more and the policy allows it.
- What a platform enforces is data: `Sandbox::capabilities`.
- A sandbox keeps its sessions between commands, one command at a time. A
  handle can be cloned to cancel from another thread. A cancelled, timed-out or
  dropped command is ended, and its end is read before its session runs the
  next command; a connection that broke while the sandbox was idle (a broker
  restart) is opened again once. A command is never sent twice: when the
  connection breaks after the broker may have received it, the command fails
  with `WorkloadStartFailed` instead, and the broker ends whatever started.
- `tests/windows_real_broker.rs` runs these cases against the installed
  Windows service:
  `cargo test -p agent-sandbox --test windows_real_broker -- --ignored --test-threads=1`
  (add `AGENT_SANDBOX_RESTART_BROKER=1` to include a service restart, which
  asks for administrator rights).
- Overrides named after a platform (`broker_pipe`, `sidecar_broker`, `runner`)
  are optional and ignored elsewhere, so portable code may set them.

Two modules are deliberately not portable: `agent_sandbox::platform` is the
selected backend crate, and `agent_sandbox::contract` is the contract the
backends implement, for a program that brings its own transport.

The crates depend in one direction:

```text
downstream code
      │
      v
agent-sandbox ───────────> backends/<target os>
      │                            │
      └────> agent-sandbox-core <──┘
```

`agent-sandbox-core` is internal: it holds what the facade and the backends
share (`SandboxBackend`, `HostTransport`, `SandboxHost`, `RunOptions`,
`WorkloadHandle`, policy and event types, and the shell and git handling of a
command request) and depends on no backend.

## Repository layout

```text
src/                         agent-sandbox, the public crate
  lib.rs                     Sandbox, SandboxConfig and Command; selects the backend
  host_client_ffi.rs         C ABI around an open Sandbox
core/src/                    agent-sandbox-core, the contract shared with the backends
  lib.rs                     the portable backend contract (SandboxBackend) and policy types
  host_client.rs             sessions, reuse, timeouts and events (SandboxHost)
  command.rs                 a request's shell command line and git configuration
  environment.rs             the environment a command starts with
  runtime.rs                 administrator-owned runtime profiles and launchers
backends/windows/
  src/bin/sandbox-bridge.rs  the process Vanora talks to
  src/bin/sandbox-broker.rs  the Windows service
  src/bin/sandbox-runner.rs  starts commands as the sandbox account
  src/bin/sandbox-provisioner.rs  install, upgrade, uninstall, tool roots
  src/windows_backend/       accounts, tokens, permissions, firewall, desktop, processes
  tests/                     Rust integration tests
  scripts/                   administrator acceptance harnesses
backends/linux/
  src/bin/linux-sandbox-bridge.rs  the process Vanora talks to (same protocol)
  src/bin/linux-sandbox-runner.rs  builds the namespaces and runs one command
  src/policy.rs, plan.rs     policy file and mount planning
  src/runner.rs, state.rs    namespaces and mounts; sessions, placeholders, recovery
  tests/                     end-to-end tests with real namespaces
  scripts/                   crash, isolation and protocol acceptance harnesses; benchmark
backends/macos/              placeholder that refuses every operation
```

## Documentation

| Document | Read it to learn |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | How a command travels from Vanora into the sandbox and back on each platform, and what happens when something fails. |
| [SECURITY.md](SECURITY.md) | What the sandbox protects against, what it enforces on each platform, and its known limits. |
| [Windows backend guide](backends/windows/README.md) | Installing, upgrading, tool roots, diagnostics, troubleshooting and tests on Windows. |
| [Windows internals](backends/windows/ARCHITECTURE.md) | The Windows mechanisms behind each guarantee, for people changing the code. |
| [Network isolation](backends/windows/NETWORK_ISOLATION.md) | The Windows firewall filters and how they are verified. |
| [Private desktop](backends/windows/DESKTOP_SCOPE.md) | Why each Windows session gets its own window station and desktop. |
| [Service lifecycle](backends/windows/SCM_LIFECYCLE.md) | Windows service start, stop, crash recovery and the profile guardian. |
| [Compatibility](backends/windows/COMPATIBILITY_MATRIX.md) | Which tools and workflows work in the Windows sandbox, and how that is tested. |
| [Development history](backends/windows/ROADMAP.md) | Phase-by-phase measurements and decisions of the Windows backend (in Chinese). |
| [Linux backend guide](backends/linux/README.md) | How the Linux sandbox works, requirements, the policy file, the bridge, crash recovery, limits, performance and tests. |

## License

GNU General Public License, version 3 or (at your option) any later version
(GPL-3.0-or-later). The full text is in [LICENSE](LICENSE).

This program is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE.
