# Vanora Sandbox

**Vanora Sandbox** (`agent-sandbox`) is a cross-platform, fail-closed OS-level
command sandbox built in Rust. It confines shell commands and developer tools to
a project workspace so automated agents can build, test, and edit code without
accessing user credentials, modifying Git metadata or workspace configuration,
reaching unauthorized networks, or leaving stray background processes behind.

It powers the built-in OS sandbox in
[Vanora](https://github.com/VANORA-Team/vanora) and can also be embedded
directly as a Rust library, called through its C ABI, or driven from non-Rust
hosts via standalone JSON-lines bridge executables.

## Platform support

Every platform enforces the same fail-closed contract: if confinement cannot be
established, the command is refused rather than run unsandboxed.

| Platform | Isolation mechanism | Host setup |
| --- | --- | --- |
| **Windows** 10, 11, Server (`x86_64`) | Dedicated locked-down local account (`VanoraSandboxRuntime`) managed by a privileged broker service (`WindowsAgentSandboxBroker`) owning per-session logons, write-restricted tokens, NTFS ACLs, WFP firewall filters, private window stations/desktops, and Job objects. | One elevated provisioning step (`vanora sandbox install` or `sandbox-provisioner.exe`). |
| **Linux** 5.12+ (`x86_64`, `aarch64`, `loongarch64`, `riscv64`; including WSL2) | Fresh unprivileged namespaces per command (user, mount, PID, IPC, UTS, cgroup, and network), full user-namespace capability drop, `no_new_privs`, seccomp BPF syscall filtering, and optional host-managed HTTP proxy egress. | None. No root, setuid helper, or background daemon. |
| **macOS** | Not yet implemented. `macos-agent-sandbox` refuses every operation fail-closed. | — |

## What a sandboxed command can and cannot do

| Action | Default policy (`workspace-write`) |
| --- | --- |
| Create, edit, rename, or delete files inside the workspace | Allowed (`read-only` mode blocks workspace writes while keeping session temp writable) |
| Run read-only Git commands (`status`, `diff`, `log`, `blame`) | Allowed (on Windows, for repositories you own or trust) |
| Write to `.git` (including submodules and nested repositories) | Refused |
| Write to `<workspace>/.env` or `<workspace>/.vanora` | Refused (protected even when absent via command-scoped placeholders) |
| Write outside the workspace and session temporary directory | Refused |
| Read your home directory (`.ssh`, `.aws`, browser data, credentials) | Refused |
| Read standard system directories (`C:\Windows`, `C:\Program Files`, `/usr`, `/etc`) | Allowed, read-only |
| Connect to the network or listen on a port | Refused by default (`offline`). Linux supports host-managed `proxy-only` domain allowlisting; Windows supports administrator-published `proxy-only` / loopback port policies. |
| Leave background or detached processes running | Killed when the main process exits, is cancelled, or times out |
| Access another session's processes, temp directory, or desktop | Refused (with one documented Git Bash caveat on Windows; see [SECURITY.md](SECURITY.md#windows-limitations)) |

See [SECURITY.md](SECURITY.md) for the full threat model, exact enforcement
mechanisms, and known platform limitations.

## Architecture overview

Rust hosts (including Vanora) link the portable `agent-sandbox` crate
in-process. Non-Rust hosts can drive the same core engine through the
platform's JSON-lines bridge executable or link the C ABI.

**Windows** separates unprivileged callers from a privileged local service:

```text
Host application (in-process `agent-sandbox`, or `sandbox-bridge.exe`)
   |  authenticated local named pipe (Control Protocol v2, no network port)
   v
sandbox-broker.exe       LocalSystem Windows service; owns logons, ACLs,
   |                     WFP filters, private desktops, Job objects, journal
   v
sandbox-runner.exe       runs as VanoraSandboxRuntime; one per session
   |                     derives per-workload token & Job object
   v
Confined command         bash -c ... | powershell ... | cmd /d /s /c ...
```

**Linux** runs entirely without privilege:

```text
Host application (in-process `agent-sandbox`, or `linux-sandbox-bridge`)
   |  SOCK_SEQPACKET control socket (Runner Protocol v2) + stdio / PTY
   v
linux-sandbox-runner     unprivileged monitor; creates namespaces & proxy handoff
   |
   v
init (PID 1)             builds read-only mount tree via openat2 + pivot_root,
   |                     drops capabilities, installs seccomp, reaps all children
   v
Confined command         your uid in private userns, zero capabilities, no_new_privs
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the complete execution lifecycle,
workspace rules, crash recovery, and wire protocols.

## Embedding as a Rust library

Downstream Rust code depends only on the `agent-sandbox` facade crate (MSRV
Rust `1.85`, edition `2024`):

```toml
[dependencies]
agent-sandbox = "0.2"
```

The root API is portable across targets and selects the build target's backend
automatically:

```rust
use std::time::Duration;
use agent_sandbox::{Command, NetworkMode, Sandbox, SandboxConfig, SandboxEvent};

let config = SandboxConfig::new("/path/to/project");

// Verify runtime availability without opening or modifying a workspace:
let probe = Sandbox::probe(&config)?;
let config = config.read_only(probe.supports_read_only());

let sandbox = Sandbox::open(config)?;

// Collect full output (stdin is closed immediately unless `.stdin(...)` is set):
let output = sandbox.output(
    &Command::shell("cargo check")
        .network(NetworkMode::Offline)
        .timeout(Duration::from_secs(120)),
)?;
println!("exit code: {:?}", output.code);

// Or stream events incrementally:
let mut run = sandbox.run(&Command::new(["git", "status"]).cwd("crates/app"))?;
for event in run.events() {
    if let SandboxEvent::Stdout { bytes, .. } = event? {
        print!("{}", String::from_utf8_lossy(&bytes));
    }
}

sandbox.close()?;
```

Key library behaviors:

- **Fail-closed opening and probing**: `Sandbox::probe` checks runtime
  readiness without opening a workspace; `Sandbox::open` connects to the
  installed Windows broker service (and opens the folder as a workspace) or
  starts the in-process Linux engine. Unsupported or unready platforms return a
  `HostError` and never run commands unsandboxed.
- **Portable command builders**: `Command::shell` runs in the platform's
  `DEFAULT_SHELL` (`powershell` on Windows, `bash` elsewhere); `Command::shell_with`
  selects a registered shell; `Command::new` executes a registered tool without
  shell parsing. Commands default to `NetworkMode::Offline`.
- **Session reuse and concurrency**: A `Sandbox` retains one session per
  `NetworkMode` across commands (one active command per network mode at a time;
  open additional `Sandbox` instances for parallel commands in the same mode).
  `Sandbox::run_unless` supports cancellation before execution starts, and an
  idle connection broken by a Windows broker restart reconnects automatically
  once without ever dispatching a command twice.
- **Data-driven capabilities**: `Sandbox::capabilities` returns
  `BackendCapabilities` describing what the active backend enforces.
- **Platform overrides**: `SandboxConfig::broker_pipe`, `sidecar_broker`, and
  `runner` are optional and ignored on other operating systems, so portable code
  can configure them unconditionally.
- **Packaging helper executables**: Hosts that ship the sandbox helper binaries
  alongside their own executable can enable `windows-programs` (Windows) or
  `linux-programs` (Linux) to re-export the matching entry points under
  `agent_sandbox::programs` (`broker`, `provisioner`, `runner` on Windows;
  `runner` on Linux).
- **Advanced modules**: `agent_sandbox::platform` exposes the selected backend
  crate, and `agent_sandbox::contract` exposes `agent-sandbox-core` for hosts
  implementing custom transports.

### C ABI and non-Rust hosts

- **C ABI (`agent_sandbox::host_client_ffi`)**: Provides a panic-safe C ABI
  (v1.1) around a Rust-opened `Sandbox` (`HostHandle::from_sandbox`) using
  caller-owned buffers with no cross-ABI heap ownership:
  `agent_sandbox_host_abi_version`, `agent_sandbox_host_run_json`,
  `agent_sandbox_host_next_event`, `agent_sandbox_host_last_error`, and
  `agent_sandbox_host_free`.
- **JSON-lines bridges**: Non-Rust hosts can spawn `sandbox-bridge.exe`
  (Windows) or `linux-sandbox-bridge` (Linux), which wrap `SandboxHost` behind a
  shared JSON-lines protocol (see [ARCHITECTURE.md](ARCHITECTURE.md#protocols)
  and the [Linux bridge reference](backends/linux/README.md#using-the-bridge)).
- **Interface discovery**: Running `agent-sandbox --print-interface` prints a
  JSON description of the compiled crate's platform backend, protocol versions,
  and supported transports.

## Using with Vanora

Vanora integrates `agent-sandbox` in-process and packages the required native
helper executables next to the `vanora` binary (`sandbox-broker.exe`,
`sandbox-runner.exe`, and `sandbox-provisioner.exe` on Windows;
`linux-sandbox-runner` on Linux). Neither bridge executable is needed by Vanora.

Manage the host installation from the CLI (`vanora sandbox <subcommand>`) or
the TUI (`/sandbox <subcommand>`):

| Subcommand | Description |
| --- | --- |
| `status` *(default)* | Probes readiness and prints active settings, features, and (on Windows) service status, tool roots, and Git trust. |
| `install` | **Windows:** provisions the sandbox account and broker service (single UAC prompt), starts the service, and syncs tool roots. |
| `upgrade` | **Windows:** replaces staged broker and runner binaries in place while keeping the account, policy, and state. |
| `reinstall` | **Windows:** rebuilds the installation from scratch while preserving valid administrator policy customizations. |
| `uninstall` | **Windows:** revokes tool-root and workspace grants and removes the service, accounts, local groups, and install folder (`sandbox.json` is kept). |
| `suggest [--add]` | **Windows:** lists `PATH` folders under your user profile that sandboxed commands cannot access (`--add` / `/sandbox suggest add` appends and syncs them). |
| `sync` | **Windows:** applies `toolRoots` read/execute grants and revokes removed entries (no UAC). |
| `trust` | **Windows:** records the current Git repository in `gitTrustedFolders` so sandboxed Git trusts repositories not owned by your account. |

Session confinement mode (`workspace-write`, `read-only`, `danger-full-access`)
and approval policies (`on-request`, `untrusted`, `never`, `granular`) are
configured in Vanora via `/permissions` or CLI flags (`--sandbox-mode`,
`--approval-policy`, `--permission-preset`, `--auto-review`).

Vanora stores sandbox settings in `~/.vanora/sandbox.json` (falling back to
`$VANORA_AGENT_DIR/sandbox.json`, default `~/.vanora/agent/sandbox.json`, when
only the legacy file exists). On Linux, host-enforced policy options — including
`readRoots`, `writeRoots`, `hiddenRoots`, `denyRead`, `denyWrite`, and
`proxy-only` egress rules — live in `~/.config/vanora/sandbox/linux-policy.json`
(honoring `$XDG_CONFIG_HOME`).

## Installation and building from source

### Prebuilt releases

Official release archives are published on GitHub with `SHA256SUMS`:

- **Windows (`x86_64`)**: `agent-sandbox-<tag>-win32-x64.zip` containing
  `sandbox-broker.exe`, `sandbox-runner.exe`, `sandbox-provisioner.exe`,
  `sandbox-bridge.exe`, `LICENSE`, and `README.md`.
- **Linux (`x86_64`)**: `agent-sandbox-<tag>-linux-x64.tar.gz` containing
  statically linked musl binaries `linux-sandbox-runner` and
  `linux-sandbox-bridge`, `LICENSE`, and `README.md`.

### Building from source

Requires **Rust 1.85** or newer.

#### Windows

Windows 10, 11, or Server (`x86_64`); administrator rights are required for
provisioning.

```powershell
cargo build --release --locked -p windows-agent-sandbox `
  --bin sandbox-broker --bin sandbox-runner --bin sandbox-provisioner --bin sandbox-bridge
```

Copy the built binaries to a trusted directory outside every sandbox workspace
and writable root (never install directly from a checkout's `target\release`),
then provision from an elevated PowerShell prompt using absolute paths:

```powershell
C:\path\to\release\sandbox-provisioner.exe `
  --install-root C:\ProgramData\Vanora\Sandbox `
  --broker C:\path\to\release\sandbox-broker.exe `
  --runner C:\path\to\release\sandbox-runner.exe `
  --workspace C:\work\my-project
```

See the [Windows backend guide](backends/windows/README.md) for upgrades,
tool roots, diagnostics, and troubleshooting.

#### Linux

Linux 5.12 or newer with unprivileged user namespaces enabled (see
[Requirements](backends/linux/README.md#requirements) for AppArmor and
container guidance).

```sh
cargo build --release --locked -p linux-agent-sandbox \
  --bin linux-sandbox-runner --bin linux-sandbox-bridge
```

Install the binaries in a trusted directory outside the workspace and all
sandbox-writable roots, then verify readiness:

```sh
/path/to/release/linux-sandbox-bridge --probe --workspace /path/to/my-project
```

See the [Linux backend guide](backends/linux/README.md) for policy
configuration, `proxy-only` egress, and readiness checks.

## Workspace layout

```text
src/
  lib.rs                      Public `agent-sandbox` facade (`Sandbox`, `SandboxConfig`, `Command`, `programs`)
  host_client_ffi.rs          Panic-safe C ABI (v1.1) around an open `Sandbox`
  bin/agent-sandbox.rs        Contract discovery CLI (`--print-interface`)
core/src/                     Internal `agent-sandbox-core` crate (portable contract & `SandboxHost`)
  lib.rs                      `SandboxBackend`, `HostTransport`, policy, capability, and event types
  host_client.rs              Session reuse, cancellation, timeouts, and at-most-once execution
  command.rs                  Shell command-line construction and Git `safe.directory` configuration
  environment.rs              Allowlisted environment composition and secret filtering
  runtime.rs                  Hash-bound runtime profiles and launcher specifications
backends/windows/src/         `windows-agent-sandbox` crate
  entry/                      Broker, runner, and provisioner entry points
  bin/                        Executable wrappers and `sandbox-bridge`
  windows_backend/            Accounts, tokens, ACLs, WFP firewall, private desktop, Job objects, profile guardian
backends/linux/src/           `linux-agent-sandbox` crate
  backend.rs, policy.rs       In-process engine, readiness probe, and host policy validation
  plan.rs, state.rs           Mount planning, `.git`/`.vanora` protection, placeholders, and quarantine
  runner.rs, seccomp.rs       Unprivileged namespaces, capability drop, and seccomp BPF filters
  managed_proxy.rs            Host-managed HTTP proxy and DNS/IP egress enforcement
  bin/                        `linux-sandbox-bridge` and `linux-sandbox-runner`
backends/macos/src/           `macos-agent-sandbox` fail-closed placeholder
```

## Documentation

| Document | Contents |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | End-to-end command lifecycle, trust boundaries, crash recovery, wire protocols, and crate topology. |
| [SECURITY.md](SECURITY.md) | Threat model, per-platform enforcement guarantees, posture inspection, and known limitations. |
| [Linux backend guide](backends/linux/README.md) | System requirements, building, readiness verification, `linux-policy.json`, proxy-only egress, terminals, and bridge protocol. |
| [Windows backend guide](backends/windows/README.md) | Installation, upgrades, policy and workspace rules, tool roots, supported workflows, diagnostics, and troubleshooting. |
| [Windows internals](backends/windows/ARCHITECTURE.md) | Broker control plane, token isolation, ACL ledger, placeholders, quarantine, Job objects, and recovery internals. |
| [Windows network isolation](backends/windows/NETWORK_ISOLATION.md) | WFP ALE filter architecture, network modes, verification, and scope boundaries. |
| [Windows private desktop](backends/windows/DESKTOP_SCOPE.md) | Per-session non-interactive window station and desktop isolation. |
| [Windows service lifecycle](backends/windows/SCM_LIFECYCLE.md) | Windows service registration, startup/shutdown sequence, failure recovery, and the profile guardian. |

## License

Licensed under the GNU General Public License, version 3 or (at your option)
any later version (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full
license text.
