# Microsoft MXC ProcessContainer on Windows

The Windows transport runs each command in a new native Process Security
Environment (PSEC). It requires Windows 11 x64 or ARM64 at one of the builds
in the [MXC 1.2.0 support matrix](https://github.com/microsoft/mxc/blob/v1.2.0/docs/backends/process-container/os-version-support.md).
A matching build alone is insufficient. The helper must report native
`base-container` and denied-path support, and a real Windows PowerShell
probe must read a protected repository, reject protected writes, and write
an ordinary file in a disposable workspace.

There is no service installation. Older service deployments must be removed
with their original uninstaller. This backend never changes host ACLs, installs
firewall rules, creates accounts or retries on the host.

## Packaging

Run the following in PowerShell from the SDK root. Change the target to
`aarch64-pc-windows-msvc` for ARM64.

```powershell
./backends/windows/scripts/stage-mxc.ps1 -Target x86_64-pc-windows-msvc -Destination target/release
```

The script downloads the [official release](https://github.com/microsoft/mxc/releases/tag/v1.2.0)
or accepts a local copy via `-Archive`. It checks the ZIP and selected executable
against [pinned SHA-256 digests](mxc.sha256), verifies the Microsoft Authenticode
signature and copies the [license](MXC-LICENSE.md). Keep the resulting
`mxc/wxc-exec.exe` next to the host executable in a trusted installation
outside writable workspaces. The runtime checks the hash again with write and
delete sharing disabled. It never searches PATH or downloads an executable.

The helper is a separate Microsoft binary with its own TLS implementation.
[Required MXC diagnostic events](https://github.com/microsoft/mxc/blob/v1.2.0/docs/telemetry.md)
can be collected on supported systems, even with optional telemetry disabled.
Offline mode governs the isolated command and its descendants.

## Policy and process lifetime

The host supplies the workspace, tool roots, additional roots, and deny rules.
Each launch uses the same locked request file for `--probe` and execution.
A sibling directory provides disposable HOME, profile, temporary and cache
paths. Commands inherit a filtered environment. Git receives exact repository
names for the current invocation only.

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
  A kill-on-close job contains the helper from creation. It covers nested jobs
  through cancellation, timeout and exit. Pipes keep stdout and stderr
  separate. ConPTY combines the streams and supports resizing and input.
  Preflight diagnostics come from a separate probe. During execution the
  helper also emits JSON diagnostics on stderr. Command output is untrusted
  and cannot itself trigger a retry or a policy change.

## Native validation

On a supported Windows 11 client, stage the signed native helper once from the
SDK root. Use `aarch64-pc-windows-msvc` on ARM64. An existing release archive
can be supplied with `-Archive` for offline preparation.

```powershell
./backends/windows/scripts/stage-mxc.ps1 -Target x86_64-pc-windows-msvc -Destination target
```

Run `cargo test --locked --workspace` as usual. The tests place the local
helper next to their executables. The production loader verifies its hash.
Tests do not download anything. A missing or invalid helper on a supported
host fails the tests. Windows Server and unsupported Windows client versions
must reject sandbox creation with the specific OS compatibility error.
