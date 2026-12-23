# Agent Sandbox

`agent-sandbox` runs commands under a filesystem, process and network policy
selected by the trusted host. A failed platform probe or a grant the
backend cannot enforce is an error. The library never retries a restricted
command on the bare host.

## Platform support

| Execution host | Isolation | Prerequisites |
| --- | --- | --- |
| Linux | Bubblewrap, PID namespaces and native seccomp BPF | System `/usr/bin/bwrap` with fd-based bind mounts, unprivileged user namespaces and a supported Linux ABI |
| macOS | Seatbelt profile per workload | `/usr/bin/sandbox-exec` and a successful runtime probe |
| Windows | Microsoft MXC ProcessContainer | Native ProcessContainer with denied paths and a successful runtime probe |

Use `Sandbox::probe` on the actual execution host. After opening an instance,
check `Sandbox::capabilities` and its limitations. Network modes are distinct.
Offline is the default. Managed proxy access needs its own capability and
explicit policy. Direct access must be trusted by the application and still
runs inside the filesystem sandbox. Windows domain grants remain unavailable.

See the [Linux guide](src/backend/linux/README.md), [macOS guide](src/backend/macos/README.md),
[Windows guide](src/backend/windows/README.md), [architecture](ARCHITECTURE.md)
and [security model](SECURITY.md).

## Embedding as a Rust library

Use the Git release in your application's `Cargo.toml` and commit the lockfile.

```toml
[dependencies]
agent-sandbox = { git = "https://github.com/VANORA-Team/vanora-sandbox.git", tag = "v0.3.2", version = "=0.3.2" }
```

Call `agent_sandbox::init()`
at the beginning of `main`, before argument parsing and thread creation.
The library handles platform-specific startup and selects the backend for
the build target. This example grants read access to an SDK directory and
write access to a separate build directory for an offline command.

```rust
use agent_sandbox::{Command, HostError, ResourcePolicy, Sandbox, SandboxConfig};
use std::path::PathBuf;
use std::time::Duration;

fn main() -> Result<(), HostError> {
    agent_sandbox::init();
    let workspace = PathBuf::from("/path/to/project");
    let resources = ResourcePolicy {
        read_roots: vec![PathBuf::from("/path/to/sdk")],
        write_roots: vec![PathBuf::from("/path/to/output")],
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

- Ordinary `read_roots` and `write_roots` can nest. The most specific
  directory determines access, including the workspace itself. For example,
  granting read access to the parent of a writable workspace leaves siblings
  read-only and the workspace writable. Conflicting grants for the same
  directory are rejected. Tool roots, protected files, host restrictions and
  explicit denials still take priority.
- `SandboxConfig::read_only(true)` keeps the workspace readable and permits
  private scratch space. It rejects additional writable roots.
- `Command::shell` runs the platform shell. `Command::shell_with` selects a
  specific shell. `Command::new` takes a registered program name and arguments.
- `Sandbox::output` collects both streams and closes unused stdin. It ends a
  command that writes more than 64 MiB. For
  interactive execution use `Sandbox::run` or `run_unless`, then the workload
  handle's `events`, `write_stdin`, `close_stdin`, `resize` and `cancel` methods.
  A terminal typically merges the two output streams.

## Deployment

The default layout protects `.agent-sandbox` in writable roots. On Linux the
SDK reads `$XDG_CONFIG_HOME/agent-sandbox/linux-policy.json` and keeps state in
`$XDG_STATE_HOME/agent-sandbox`. The defaults for the XDG roots are `~/.config`
and `~/.local/state`. See the [policy fields](src/backend/linux/README.md#configuration).

Set `ResourcePolicy::layout` to `HostLayout::new(".editor", "editor/sandbox")?`
to protect your application's `.editor` directory and use `editor/sandbox`
under both XDG roots. Use the same layout for probing, opening and calling
`layout.policy_version()`. When upgrading an existing host, supply its previous
directory names to keep its policy, recovery journal and protections in use.

On Linux, Bubblewrap runs the host executable as PID 1 inside the sandbox.
If the executable is inside a writable root, the backend stages a verified
copy in private state. On macOS, the system supplies the launcher. On
Windows, Cargo links the Microsoft MXC Rust SDK into the host executable.
`agent_sandbox::init()` also registers the
[Windows terminal entry point](src/backend/windows/README.md#embedding-the-terminal-entry-point).

## Other interfaces

Run [`agent-sandbox --print-interface`](src/bin/agent-sandbox.rs) to see
the compiled contract. Use `Sandbox::probe` for runtime checks and
`Sandbox::run` or `Sandbox::output` to execute commands.

A Rust host can expose an open sandbox through the
[caller-buffer C ABI](src/host_client_ffi.rs). The [shared contract](src/contract/mod.rs)
and platform backends are private modules of the `agent-sandbox` crate.

## License

[GNU General Public License, version 3 or later](LICENSE).
