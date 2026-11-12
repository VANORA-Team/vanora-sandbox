# Vanora Sandbox

Vanora Sandbox is the part of the Vanora coding agent that runs the agent's
shell commands on Windows. Every `bash` or `powershell` command the agent runs
executes under a separate, locked-down Windows account instead of your own. The command can build, test and edit your project. It
cannot read your SSH keys, rewrite your git history, reach the network, or leave
a process running after it ends, even when the agent has been talked into
trying.

This repository holds the Windows side: a service that does all the privileged
work, a small process that starts commands, the bridge Vanora talks to, and the
installer. It also holds a Linux backend, which enforces the same policy with
unprivileged Linux namespaces instead of a separate account and needs no
service or installation; see the [Linux backend guide](backends/linux/README.md)
for its mechanisms and limits. The Vanora side, which decides when to use the
sandbox and asks you before anything runs outside it, lives in the Vanora
repository under `packages/coding-agent/src/extensions/sandbox`.

## What a sandboxed command can and cannot do

| The command tries to... | Result |
| --- | --- |
| Create, edit, rename or delete files in the project | Allowed |
| Run git commands that only read (`status`, `diff`, `log`, `blame`) | Allowed, in folders you trusted |
| Run git commands that write `.git` (`add`, `commit`, `checkout`) | Refused; the agent is told to request running them outside the sandbox, which asks you |
| Write the project's `.env` | Refused |
| Write anywhere outside the project, including your user profile | Refused |
| Read your user profile (`.ssh`, browser data, `.gitconfig`) | Refused |
| Read folders every local user can read, such as `C:\Windows` or `C:\Program Files` | Allowed |
| Connect to the network, or listen on a local port | Refused |
| Leave a background process running | The process is killed when the command ends |
| See or touch another sandboxed session's processes, temp files or desktop | Refused (with one exception for Git Bash, see [SECURITY.md](SECURITY.md)) |

Reads are limited by the sandbox account's own Windows permissions, not by a
list of allowed folders. Anything a standard local user can read, the sandbox
can read too. [SECURITY.md](SECURITY.md) explains exactly what is enforced and
where the limits are.

## How it fits together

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

The first command in a burst of agent activity creates a *session*: a Windows
logon, a private temp folder, permissions and firewall filters, a desktop and a
runner. Later commands reuse it, so a short command takes about 60 ms instead of
300 ms. A session is closed after 30 seconds without a command.
[ARCHITECTURE.md](ARCHITECTURE.md) follows one command through all of this.

## Using it from Vanora

On Windows, Vanora uses the sandbox automatically once it is installed. The
status line shows `Sandbox: workspace-write` when it is active.

| Command | What it does |
| --- | --- |
| `/sandbox install` | Installs the service for the current folder as the workspace. Asks for administrator rights once. When `root` or `sourceRoot` in `sandbox.json` (or `VANORA_SANDBOX_SOURCE_ROOT`) points at a checkout of this repository, it builds the binaries first. |
| `/sandbox status` | Shows the configuration, the trust decision for the current repository and whether the service is running; when it is stopped, says whether it stopped after an error or was never started since boot. |
| `/sandbox upgrade` | Replaces the service binaries in place, keeping accounts, policy and state. |
| `/sandbox reinstall` | Rebuilds the whole installation, for example to move it to another workspace. Running commands are stopped. |
| `/sandbox uninstall` | Removes the service, the sandbox accounts and their permissions, and deletes `sandbox.json`, including `toolRoots` and saved approvals. |
| `/sandbox suggest` | Proposes tool folders under your profile (Scoop, Cargo, pnpm) that sandboxed commands need. |
| `/sandbox sync` | Applies `toolRoots` after you edit `sandbox.json` by hand. |
| `/trust` | Trusts the repository so sandboxed git can use it. Vanora also asks once when you open an undecided repository. |

Start Vanora with `--no-sandbox` to run commands with your own permissions
instead.

Some commands are refused by design, such as `git commit`. Vanora tells the
agent to request running such a command outside the sandbox, with a reason;
Vanora then shows you the command and waits. Vanora also offers this when the
sandbox itself cannot run a command. A command that simply fails inside the
sandbox does not prompt you. You can allow a request once, allow every command
that starts the same way for this session, allow it permanently, or refuse. The
`write` and `edit` tools also ask before changing `.git` or the project's
`.env`.

Vanora keeps its settings in `%USERPROFILE%\.vanora\agent\sandbox.json`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Use the sandbox for shell commands. |
| `mode` | `workspace-write` | `danger-full-access` turns the sandbox off. |
| `approvalPolicy` | `on-request` | `never` refuses every outside-sandbox request without asking (saved prefixes included) and blocks `write`/`edit` on `.git` and `.env`. |
| `toolRoots` | `[]` | Folders under your profile whose tools sandboxed commands may run, such as `C:\Users\me\scoop\apps\nodejs`. |
| `outsidePrefixes` | `[]` | Command prefixes you allowed permanently, such as `git commit`. |
| `networkAccess` | `false` | Requests network access, but the installed policy is offline, so this has no effect today. |

Tools installed under your profile are invisible to the sandbox account until
you list their folder in `toolRoots`. This is the most common reason a command
works outside the sandbox and fails inside it with "command not found" or
`EPERM`. Run `/sandbox suggest` once after installing.

## Building and installing by hand

You need Windows 10, 11 or Server (x64), Rust 1.85 or newer, and administrator
rights for the installation step.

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

## Repository layout

```text
src/                         shared types and the host client used by the bridge
  host_client.rs             sessions, reuse, timeouts and events (SandboxHost)
  environment.rs             the environment a command starts with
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
```

## Documentation

| Document | Read it to learn |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | How a command travels from Vanora to Windows and back, and what happens when something fails. |
| [SECURITY.md](SECURITY.md) | What the sandbox protects against, what it enforces, and its known limits. |
| [Windows backend guide](backends/windows/README.md) | Installing, upgrading, tool roots, diagnostics, troubleshooting and tests. |
| [Linux backend guide](backends/linux/README.md) | The namespace sandbox on Linux: requirements, policy file, bridge, limits and tests. |
| [Windows internals](backends/windows/ARCHITECTURE.md) | The mechanisms behind each guarantee, for people changing the code. |
| [Network isolation](backends/windows/NETWORK_ISOLATION.md) | The firewall filters and how they are verified. |
| [Private desktop](backends/windows/DESKTOP_SCOPE.md) | Why each session gets its own window station and desktop. |
| [Service lifecycle](backends/windows/SCM_LIFECYCLE.md) | Service start, stop, crash recovery and the profile guardian. |
| [Compatibility](backends/windows/COMPATIBILITY_MATRIX.md) | Which tools and workflows work in the sandbox, and how that is tested. |
| [Development history](backends/windows/ROADMAP.md) | Phase-by-phase measurements and decisions (in Chinese). |

## License

GNU General Public License, version 3 or (at your option) any later version
(GPL-3.0-or-later). The full text is in [LICENSE](LICENSE).

This program is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE.
