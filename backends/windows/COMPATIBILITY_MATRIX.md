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

The provisioned compatibility gate runs the complete matrix through the
authenticated service pipe:

```powershell
.\scripts\windows-compatibility-e2e.ps1 `
  -ConfigPath C:\ProgramData\WindowsAgentSandbox\provisioning.json `
  -Workspace C:\path\to\provisioned\workspace `
  -BrokerBinary C:\ProgramData\WindowsAgentSandbox\sandbox-broker.exe `
  -ReportPath .\target\windows-compatibility-service.json
```

The isolated SCM harness stages Python and Node under administrator-owned
tooling roots and includes those roots in the catalog read grant. The latest
administrator run passed all six cases through the provisioned AppContainer
workload in both pipe and ConPTY modes: cmd, Windows PowerShell, Python, Node,
CNG `bcrypt.dll`, and the kernel32 DLL loader. Results are recorded as
`scope=provisioned-service-control-pipe` with `isolation_verified=true`; each
case includes a `tty` flag, and ConPTY output may contain terminal escape
sequences. A
missing host tool or an installed tool that cannot be staged is recorded as an
explicit skip rather than a compatibility pass.

After the service is running with `control_pipe_name` and `control_user_sid`,
the authenticated multi-workload client can be run with:

```powershell
.\scripts\windows-control-e2e.ps1 `
  -ConfigPath C:\ProgramData\WindowsAgentSandbox\provisioning.json `
  -Workspace C:\path\to\provisioned\workspace
```

It performs Hello, CreateSession, two sequential cmd workloads, ReadEvent
polling until each Exit, and ReleaseSession through the broker pipe.

## Runner transport runtime verification (2026-10-30)

Run `cargo test --locked --test windows_runner`. The integration harness starts
real `sandbox-runner` processes with the current test user's token and a random
PID-checked named pipe. It executes every available descriptor in both pipe and
ConPTY modes, checks the stdout marker and exit code, and writes
`target/windows-runner-compatibility-report.json`. Missing tools are explicit
skips. On the current host all six descriptors passed in both modes (12 results).
The report has `scope=current-user-runner-transport` and `isolation_verified=false`:
these results verify runtime/transport compatibility, not the provisioned
sandbox account, restricted-token access checks, Firewall or SCM startup.

The same suite exercises large dual-stream output, sequential workloads, stdin
EOF, cancellation during blocked input, timeout/output-budget terminal errors,
ConPTY input/resize/hangup, pipe disconnect and runner crash cleanup. ConPTY
combines stderr with stdout and includes terminal control sequences. Closing
ConPTY input is a hangup and may end the workload; applications requiring a
normal EOF should use pipe mode.

## Native private-desktop characterization

`cargo test --locked --test windows_desktop` runs USER32 window creation/destruction
(without showing the window), CNG and desktop recovery on an isolated noninteractive
station. The native AppContainer source is supported on the current host. The
legacy strict token reports `unsupported` with exit 0xC0000142. An unsupported
workload is not a compatibility pass even though its characterization test passes.

Per-case results are `target/windows-desktop-{grant,recovery,restricted,appcontainer}.json`.
The current non-elevated host uses fresh NETCREDENTIALS_ONLY logon IDs and the
explicit anonymous-station test API. This does not verify privileged named-station
creation or the service's dedicated account/session 0. The ignored child fixture
is actually invoked by the parent tests; it is not a skipped workload test.

## Native WFP network verification

`scripts/windows-wfp-e2e.ps1` requires administrator rights and runs persistent
metadata/stale reconciliation, 28 temporary-standard-account traffic observations,
and owned AppContainer outbound-exemption roundtrip. All passed on the current host.
These results do not upgrade the current-user six-tool matrix to provisioned
AppContainer/service compatibility. Scope and reports: NETWORK_ISOLATION.md.

## Provisioned SCM/session-0 observations

The isolated administrator service harness now runs real AppContainer cmd
workloads under a dedicated account before and after an automatic crash restart.
Expected stdout and exit 0 are checked. PowerShell is only a live crash fixture;
it is not a full compatibility pass. Profile guardians now pair unload after
two consecutive broker crashes; the full SCM harness and resource cleanup pass.
The earlier retained test profile/account has also been reclaimed. See SCM_LIFECYCLE.md.
