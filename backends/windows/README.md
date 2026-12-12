# Microsoft MXC ProcessContainer on Windows

Cargo links the [Microsoft MXC Rust SDK](https://crates.io/crates/mxc-sdk/1.2.0)
into the host. Each command runs in a fresh Windows Process Security
Environment (PSEC). Ship the host executable and the
[Microsoft license](MXC-LICENSE.md). Keep the executable outside writable
workspaces. No separate MXC installation, service or executable is required.
If an earlier release installed a service, use its original uninstaller.

The backend requires a Windows 11 x64 or ARM64 client listed in the
[MXC 1.2.0 support matrix](https://github.com/microsoft/mxc/blob/v1.2.0/docs/backends/process-container/os-version-support.md).
Before launch, the SDK must report native `base-container` support for the
requested policy, including denied paths and no ACL augmentation. A Windows
PowerShell probe in a disposable workspace verifies that ordinary writes
succeed, Git metadata stays readable, protected writes fail, and denied
files stay hidden. Probe failures stop startup. No command retries on the host.

## Embedding the terminal entry point

Piped commands run directly through `mxc_sdk::v1::spawn` and keep stdout
and stderr separate. ProcessContainer can inherit a console. For interactive
commands, the host starts a second instance of itself attached to a ConPTY
and sends the approved inputs over a private pipe. That instance invokes
the SDK with `SpawnStdio::Inherit`. The host owns the terminal, including
input, merged output and resize. The SDK confines the process tree to a job
and the host also places the terminal instance in a kill-on-close job.

Applications that offer terminal mode must call the following at the start
of `main`, before parsing arguments or starting other application code.
Ordinary invocations register the terminal entry point and return immediately.
Hosts that omit this call expose only piped execution.

```rust
#[cfg(windows)]
agent_sandbox::platform::run_mxc_pty_if_requested();
```

## Policy and process lifetime

The host supplies the workspace, tool roots, additional roots and deny
rules. Each command gets private home, profile, temporary and cache paths.
The SDK receives an explicit filtered environment with default inheritance
disabled. Git receives exact repository names for the current invocation.

- Read-only grants protect existing metadata. Explicit read denials take
  priority. The writable-tree walk protects `.git`, `.env`, and `.vanora`
  even if the entries are missing in an existing directory. Git pointers
  cannot add read grants outside approved roots. Ambiguous paths, junctions
  in writable trees, and hard-linked writable files are refused.
- MXC accepts exact paths. A directory created after launch has no generated
  rules for new nested names until the next launch. Native Windows package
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

Run `cargo test --locked --workspace` from the SDK root. The tests require
no staging or manual setup. On supported Windows clients, the suite runs
the actual SDK and exercises both piped and terminal workloads. The
`conpty` test target provides its own entry point to exercise terminal
startup. On Windows Server and unsupported Windows clients, tests verify
that sandbox creation fails with the specific OS compatibility error.
