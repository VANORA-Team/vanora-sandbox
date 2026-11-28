# Windows service and profile guardian lifecycle

On Windows, the sandbox broker runs as the `LocalSystem` Windows service
`WindowsAgentSandboxBroker` (display name `"Vanora Agent Sandbox Broker"`).
This document details service registration, startup and shutdown transactions,
crash recovery, account verification, and the out-of-process profile guardian.

## Service registration and CLI modes

`sandbox-provisioner.exe` registers and configures the service via the broker's
service-host library. `sandbox-broker.exe` also exposes explicit management and
execution flags (direct invocation without a mode flag exits fail-closed with
code `78`):

- `--service` — run under the Windows Service Control Manager (SCM).
- `--install-service` / `--uninstall-service` — register or remove the service.
- `--sidecar --config <path> --control-pipe <pipe> --parent-pid <pid>` — run
  a parent-bound non-SCM broker instance for embedded sidecar configurations.
- `--service-name <name>` — override the service name (default
  `WindowsAgentSandboxBroker`; validated before calling SCM).
- `--config <path>` — path to `provisioning.json` (defaults to
  `SANDBOX_PROVISIONING_CONFIG`, then
  `C:\ProgramData\Vanora\Sandbox\provisioning.json`).
- `--print-security-posture`, `--audit-recovery`, `--audit-capabilities` —
  read-only administrative inspection commands.
- `--profile-guardian ...` — internal elevated helper mode launched by the
  broker (must be `argv[1]`).

### Start type, dependencies, and failure recovery

- **Start type**: `SERVICE_AUTO_START` (applied on install and `--upgrade`).
- **Dependencies**: Base Filtering Engine (`BFE`), Windows Defender Firewall
  (`MpsSvc`), and User Profile Service (`ProfSvc`), ensuring the kernel WFP
  stack, firewall profiles, and profile loader start before the broker.
- **Installed binary path**: `"<broker>" --service --service-name <name> --config "<config>"`.
- **Bounded crash recovery**: Configured with `fFailureActionsOnNonCrashFailures
  = 0` and a 24-hour reset period (`dwResetPeriod = 86400`):
  1. First crash: restart after **5 seconds**.
  2. Second crash: restart after **30 seconds**.
  3. Further crashes within the reset window: take **no action**.

  Intentional non-zero exits (such as a failed runner hash verification or
  corrupted state file) do not trigger restart loops. If configuring SCM
  failure actions fails during installation, the newly created service is
  deleted immediately.

## Startup and shutdown

### Starting

While `ProvisionedServiceApplication::start()` executes (see
[ARCHITECTURE.md](ARCHITECTURE.md#starting)), `PendingStatusPump` reports
`SERVICE_START_PENDING` to SCM with an incrementing checkpoint every **1
second** and a **30-second** wait hint. The pump thread is stopped and joined
before writing the final service state so a late heartbeat can never overwrite
`SERVICE_RUNNING` or `SERVICE_STOPPED`.

The service transitions to `SERVICE_RUNNING` only after every startup gate
passes: policy catalog and workspace validation, setup marker and runner
SHA-256 verification, sandbox account logon, profile guardian lease, host
checks, recovery journal replay, diagnostics initialization, and control pipe
creation. Connections on the control pipe are accepted only after SCM receives
`SERVICE_RUNNING`.

### Stopping

```text
Stop accepting control-pipe connections
  -> Drain and join all control-pipe worker threads
  -> For every active session: request runner termination (up to 5 s wait),
     then kill the Job object and wait for process exit
  -> Stop read-isolation monitors
  -> Release WFP plan references, shared ACL grants, temp folders, desktops, and capabilities
  -> Remove idle WFP plans no longer referenced
  -> Signal the profile guardian to unload the account hive and wait for confirmation
  -> Write "stopped" to state\service-state.json and report SERVICE_STOPPED
```

If any cleanup step fails during shutdown, unresolved entries remain in
`state\recovery.json` and diagnostics so the next startup reconciles them.

## Account logon and runner verification

- **DPAPI password handling**: `state\password.dpapi` is decrypted with
  machine-scope DPAPI and copied into a NUL-terminated UTF-16 buffer for
  `LogonUserW`. All decrypted buffers are zeroed immediately after use and are
  never logged. The broker performs one logon at startup and one dedicated
  batch logon per session (see
  [ARCHITECTURE.md](ARCHITECTURE.md#one-logon-per-session)).
- **Verified runner execution**: The runner executable is opened once, hashed
  against `setup.json`, and resolved via `GetFinalPathNameByHandleW` on that
  open handle so the exact verified file is what executes.
- **Standing local groups**: When creating or reusing a per-workspace
  `AgentSandbox-workspace-<key>` group, the broker checks its comment
  (`"windows-agent-sandbox capability"`) and refuses to adopt an unrelated
  pre-existing local group.

## The profile guardian

Loading another account's registry profile (`LoadUserProfileW`) requires
`SeBackupPrivilege` and `SeRestorePrivilege`, and every loaded hive must be
unloaded cleanly. If the broker held the profile handle directly, an abrupt
broker crash would leave the hive loaded without an owner. The **profile
guardian** decouples hive ownership from the broker process:

- Launched by the broker as `sandbox-broker.exe --profile-guardian ...` with
  `CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | CREATE_BREAKAWAY_FROM_JOB`
  so closing the broker's Job objects cannot kill it.
- Runs elevated (never restricted or AppContainer), inherits only an explicit
  handle list (`--token`, `--owner`, `--authorize`, `--ready`, `--release`,
  `--lock`), and never executes user workloads.
- Validates that the lease directory and its ancestors are owned by
  administrators, contain no reparse points, and grant no untrusted write
  access, then holds an exclusive lock on `.profile-lock`.

### Lease state machine

1. The **broker** writes `state\service-state.profile-lease.json` in state
   `Launching` with a random lease ID, account SID, and broker PID + creation
   time, then spawns the guardian.
2. The **broker** records the guardian's PID + creation time, advances the
   durable lease to `Authorized`, and signals the `--authorize` event.
3. The **guardian** verifies the durable `Authorized` lease (rejecting unknown
   fields or files exceeding 8 KiB), calls `LoadUserProfileW`, writes `Loaded`,
   and signals `--ready`. The broker becomes ready only after `Loaded` is
   confirmed.
4. On clean shutdown, after all sessions exit, the broker signals `--release`.
   The guardian transitions to `Unloading`, retries `UnloadUserProfile` every
   second until it succeeds, writes `Unloaded`, and exits.
5. If the broker crashes, its Job objects terminate active workloads and the
   `--owner` handle signals. The guardian unloads the profile, writes
   `Unloaded`, and exits.
6. A newly starting broker waits on `.profile-lock` until any prior guardian
   exits, inspects the prior lease (matching processes by PID and 100 ns
   creation time so recycled PIDs are never misidentified), and loads the
   profile again.
7. If both the previous broker and guardian are dead and unload was never
   confirmed (for example after a power loss), the new broker accepts the stale
   lease and adopts the still-loaded hive rather than blocking until reboot.

Both the 100 ms service health check and pre-command session checks verify the
guardian's health.

## Operational constraints

- **Startup cancellation**: SCM startup cannot be cancelled mid-transaction
  once `ProvisionedServiceApplication::start()` begins; configuration loading
  before `StartServiceCtrlDispatcher` runs outside the SCM heartbeat.
- **Power-loss atomicity**: Windows `userenv` provides no power-loss-atomic
  transaction for `LoadUserProfileW` / `UnloadUserProfile`; an adopted hive
  after a power loss remains loaded until the next reboot without granting
  additional rights.
