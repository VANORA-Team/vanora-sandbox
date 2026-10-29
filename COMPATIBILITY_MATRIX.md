# Windows workload compatibility matrix

The source of truth is `compatibility::compatibility_matrix()` in
[`src/compatibility.rs`](C:/Data/codes/Sandbox/src/compatibility.rs). The
matrix is a set of broker workload descriptors; it is not permission to run
an ambient command. A real result is only valid when the case is submitted
through a provisioned Windows coordinator and the observed stdout, exit code,
policy hash and session lifecycle are recorded.

| Case | Family | Smoke | Required observations |
| --- | --- | --- | --- |
| `cmd-basic` | cmd | `/d /s /c echo cmd-ok` | absolute executable, stdio EOF, exit 0 |
| `powershell-basic` | Windows PowerShell | `-NoLogo -NoProfile -NonInteractive` | no profile prompt, Unicode stdout, exit 0 |
| `python-basic` | Python | `-c ...` | interpreter available or explicit skip, isolated `PATH`, exit 0 |
| `node-basic` | Node | `-e ...` | interpreter available or explicit skip, stdout, exit 0 |
| `cng-bcrypt-provider` | CNG | P/Invoke `bcrypt.dll`, open/close SHA-256 provider | DLL load, CNG status 0, no persisted key |
| `dll-kernel32-init` | DLL initialization | P/Invoke `kernel32.dll` and call `GetCurrentProcessId` | native loader success, non-zero result |

Run the host prerequisite report with:

```powershell
.\scripts\windows-compatibility-preflight.ps1 `
  -BrokerBinary C:\path\to\sandbox-broker.exe
```

The report marks absent Python or Node installations as `skipped-missing-host-tool`.
That is a matrix result, not a pass. The actual workload cases must then be
run through `ProvisionedServiceApplication::create_session` plus its
broker-owned control methods, or through the eventual authenticated local RPC
adapter. The preflight script intentionally never starts these tools directly.

The SCM lifecycle test is separate because it requires an administrator and a
pre-provisioned account/DPAPI setup:

```powershell
.\scripts\windows-service-e2e.ps1 `
  -BrokerBinary C:\path\to\sandbox-broker.exe `
  -ConfigPath C:\ProgramData\WindowsAgentSandbox\provisioning.json `
  -ResetExisting
```

It verifies `starting -> ready`, a clean `stopping -> stopped` marker, and a
forced service-process restart that must reconcile stale state before returning
to `ready`. It does not create accounts, passwords, Firewall policy, or DPAPI
secrets; those remain an explicit provisioning step.

After the service is running with `control_pipe_name` and `control_user_sid`,
the authenticated multi-workload client can be run with:

```powershell
.\scripts\windows-control-e2e.ps1 `
  -ConfigPath C:\ProgramData\WindowsAgentSandbox\provisioning.json `
  -Workspace C:\path\to\provisioned\workspace
```

It performs Hello, CreateSession, two sequential cmd workloads, ReadEvent
polling until each Exit, and ReleaseSession through the broker pipe.
