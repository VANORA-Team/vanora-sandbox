# Vanora Sandbox

`agent-sandbox` runs commands under a filesystem, process and network policy
selected by the trusted host. [Vanora](https://github.com/VANORA-Team/vanora)
uses the Rust library in process. A failed platform probe or a grant the
backend cannot enforce is an error. The library never retries a restricted
command on the bare host.

## Platform support

| Execution host | Isolation | Prerequisites |
| --- | --- | --- |
| Linux | Bubblewrap, PID namespaces and native seccomp BPF | System `/usr/bin/bwrap` with fd-based bind mounts, unprivileged user namespaces, supported Linux ABI, trusted PID 1 launcher |
| macOS | Seatbelt profile per workload | `/usr/bin/sandbox-exec` and a successful runtime probe |
| Windows | Microsoft MXC ProcessContainer | Compatible Windows 11 build and the linked Microsoft Rust SDK |

Use `Sandbox::probe` on the actual execution host. After opening an instance,
check `Sandbox::capabilities` and its limitations. Network modes are distinct.
Offline is the default. Managed proxy access needs its own capability and
explicit policy. Direct access must be trusted by the application and still
runs inside the filesystem sandbox. Windows domain grants remain unavailable.

See the [Linux guide](backends/linux/README.md), [macOS implementation](backends/macos/src/lib.rs),
[Windows guide](backends/windows/README.md), [architecture](ARCHITECTURE.md)
and [security model](SECURITY.md).

## Embedding as a Rust library

Use Rust edition 2024 and depend on `agent-sandbox`. Call `agent_sandbox::init()`
at the beginning of `main`, before argument parsing and thread creation.
The library handles platform-specific startup. A host can supply a read-only
SDK and an independent build directory for an offline command.

```rust
use agent_sandbox::{Command, HostError, ResourcePolicy, Sandbox, SandboxConfig};
use std::path::PathBuf;
use std::time::Duration;

fn build(workspace: PathBuf, sdk: PathBuf, output: PathBuf) -> Result<(), HostError> {
    let resources = ResourcePolicy {
        read_roots: vec![sdk],
        write_roots: vec![output],
        ..Default::default()
    };
    let config = SandboxConfig::new(workspace).resources(resources);
    Sandbox::probe(&config)?;
    let sandbox = Sandbox::open(config)?;
    let command = Command::shell("cargo check --offline --locked")
        .timeout(Duration::from_secs(120));
    let result = sandbox.output(&command)?;
    println!("exit code {:?}", result.code);
    sandbox.close()
}
```

Pass existing, normalized absolute paths. The host decides who can authorize
the requested resources and which environment names the profile accepts.
Resources apply to every command of that `Sandbox`. Create a separate
instance for a one-command grant and discard it on exit, cancellation or
failure. Never return it to an ordinary session pool.

- `SandboxConfig::read_only(true)` keeps the workspace readable and permits
  private scratch space. It rejects additional writable roots.
- `Command::shell` runs the platform shell. `Command::shell_with` selects a
  specific shell. `Command::new` takes a registered program name and arguments.
- `Sandbox::output` collects both streams and closes unused stdin. For
  interactive execution use `Sandbox::run` or `run_unless`, then the workload
  handle's `events`, `write_stdin`, `close_stdin`, `resize` and `cancel` methods.
  A terminal typically merges the two output streams.
- `agent_sandbox::contract` exposes the portable backend and host contracts.
  `agent_sandbox::platform` exposes the selected platform implementation.

## Distribution and migration

Vanora resolves application settings, including `toolRoots`, before opening
the SDK. Run `vanora sandbox status` or `/sandbox status` to check the host.
On Linux, the trusted policy still lives at
`$XDG_CONFIG_HOME/vanora/sandbox/linux-policy.json`, with `~/.config` as the
default configuration directory. See the [policy fields](backends/linux/README.md#configuration).

On Linux, build the standalone launcher and optional bridge with

```sh
cargo build --release --locked -p linux-agent-sandbox \
  --bin linux-sandbox-runner --bin linux-sandbox-bridge
```

Hosts that call `agent_sandbox::init()` embed the launcher. The Linux backend
stages a verified copy when the host runs from a writable checkout. Hosts
using the standalone launcher install it beside the host executable outside
all writable roots.

On macOS, the system supplies the launcher. On Windows, Cargo links the
Microsoft MXC Rust SDK directly into the host executable. For terminal support,
[register the ConPTY entry point](backends/windows/README.md#embedding-the-terminal-entry-point)
before parsing arguments. The current
release no longer uses the old Windows service, dedicated local accounts,
provisioner or persistent workspace grants. An upgrade does not remove these
objects. If you installed them, use the previous release's uninstall procedure
to clean them up.

## Other interfaces

A Rust host can expose an open sandbox through the
[caller-buffer C ABI](src/host_client_ffi.rs). The standalone
[Linux JSON-lines bridge](backends/linux/README.md#using-the-bridge) supports
streaming to a host that does not link Rust. `agent-sandbox --print-interface`
describes the compiled contract. It does not probe the running machine.

## License

[GNU General Public License, version 3 or later](LICENSE).
