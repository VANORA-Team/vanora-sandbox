# Service lifecycle

The broker runs as the Windows service `WindowsAgentSandboxBroker` under
LocalSystem. This document covers how it is installed, how it starts and stops,
what happens when it crashes, and the profile guardian that keeps the sandbox
account's profile consistent through all of that.

## Installation and removal

The installer registers the service by calling the broker's service code as a
library. `sandbox-broker.exe` also accepts `--install-service`,
`--uninstall-service`, `--service` and `--service-name` for running these steps
by hand. `--config <path to provisioning.json>` defaults to
`SANDBOX_PROVISIONING_CONFIG`, then to
`C:\ProgramData\Vanora\Sandbox\provisioning.json`. The installed command line holds the service name and the absolute path
of `provisioning.json`, and the name is validated before any call to the service
manager. Installation creates a new service and refuses to replace an existing
one.

The service starts at boot. It depends on the Base Filtering Engine (`BFE`),
which holds its firewall filters, Windows Defender Firewall (`MpsSvc`), whose
profiles it checks, and the User Profile service (`ProfSvc`), which loads the
sandbox account's profile, so Windows starts those first. An upgrade applies the
same start type and dependencies to an existing service.

Crash recovery is bounded: one restart after 5 seconds, a second after 30
seconds, then none, with the count reset daily. There is no reboot action and no
command action. A service that stops itself with an error, for example because
the runner hash does not match, is not restarted, since restarting would fail the
same way. If configuring recovery fails, the installer deletes the service it
just created.

## Starting

The service manager expects a starting service to report progress. While the
broker runs its startup transaction (described in
[ARCHITECTURE.md](ARCHITECTURE.md#starting)), a heartbeat reports
`START_PENDING` with an increasing checkpoint every second and a 30-second wait
hint, and does the same with `STOP_PENDING` while stopping. The heartbeat is
stopped and joined before the final state is written, so a late heartbeat can
never overwrite Running or Stopped.

The service reports Running only when all of these succeeded: the setup marker
and runner hash, the account logon, the profile lease, the host and recovery
checks, the control pipe, the diagnostics log and the state file. The control
pipe starts accepting connections only after the service manager shows Running.

Startup cannot be cancelled while it runs, and reading the configuration before
the service dispatcher starts is not covered by the heartbeat.

## Stopping

```text
stop accepting connections
  -> stop the control listener and wait for its threads
  -> for every open session: ask the runner to terminate, wait up to 5 seconds,
     then kill the Job object and wait for its processes
  -> stop the read monitors
  -> release firewall users, permissions, temp folders, desktops and capabilities
  -> remove firewall plans no session uses
  -> unload the profile through the guardian
  -> write "stopped" and report SERVICE_STOPPED
```

If any step fails, the recovery journal and the diagnostics keep what is left;
nothing is dropped from the journal just because the service is stopping.

## The sandbox account

The password is read from the machine-scope DPAPI blob and passed to
`LogonUserW` as its own NUL-terminated UTF-16 copy. Both copies are zeroed after
use, and neither is ever printed. (A missing terminator once caused error 1326 in
the real service.) The broker logs on once at start, for its own work, and once
more for every session (see
[ARCHITECTURE.md](ARCHITECTURE.md#one-logon-per-session)).

The runner's path comes from `GetFinalPathNameByHandleW` on the file the broker
already hashed, so the path that is checked is the path that runs.

The broker creates the standing workspace group at the first session of a
workspace, only if it does not exist. An existing group is used only if its
description shows the broker created it, so an unrelated group with the same
name is never taken over.

## The profile guardian

Windows only lets a process load another account's profile with the backup and
restore privileges, and the loaded profile must be unloaded exactly once. If the
broker held the profile itself, a killed broker would leave it loaded with no
owner. The guardian solves this.

The guardian is the broker binary started with `--profile-guardian`. It runs
elevated, never as a restricted or sandboxed identity, and never runs a command.
It inherits only the handles it needs: the account token, the broker process, a
few events and an exclusive lease lock. It is not in any command's Job object,
so a dying broker cannot interrupt its unload.

1. Before loading, the guardian writes `<service-state>.profile-lease.json` with
   a random lease id, the account SID, both process ids and both creation times.
2. It loads the profile and holds the only handle to the hive. The broker
   reports ready only after the lease records `Loaded`.
3. On a normal stop, after every session is gone, the broker asks the guardian
   to unload. A failed unload is retried; the broker does not report a clean
   stop until it is done.
4. If the broker is killed, its Job objects close and the commands die. The
   guardian notices that the broker process is gone, unloads the profile, writes
   `Unloaded` and exits.
5. A new broker waits on the lease lock until the old guardian has finished,
   checks the old lease's final state, and only then loads the profile again.

If neither the broker nor the guardian is still running but the old lease never
recorded an unload (a power loss, or both processes killed), the new broker
accepts the lease, because nothing holds it any more. If the hive is still
loaded, it adopts it and logs that; the stale reference keeps the hive loaded
until the next reboot and grants nothing.

The lease folder and its parents must be owned by administrators, may not be
junctions, and may not let other users change them. Lease files are at most
8 KiB, unknown fields are rejected, and a reused process id is never mistaken
for the original process. Nothing is killed just because a record names its
process id.

The health check asks the guardian for its state, and every command checks the
profile's health before it starts.

## Testing the lifecycle

```powershell
# Elevated. Needs an installation whose account, password and policy exist.
.\scripts\windows-service-e2e.ps1 `
  -ConfigPath   C:\ProgramData\Vanora\Sandbox\provisioning.json `
  -BrokerBinary C:\ProgramData\Vanora\Sandbox\broker\sandbox-broker.exe `
  -ResetExisting -KeepInstalled
```

The script does not create accounts or secrets. It installs the service from
`-BrokerBinary` and checks:

- the state file goes from `starting` to `ready`;
- a clean stop writes the stopped marker;
- after the service process is killed, starting the service again reaches
  `ready`, which exercises the recovery replay and the profile lease handover.

It refuses an existing service unless `-ResetExisting` is given, and removes the
service it installed at the end unless `-KeepInstalled` is given. The restart
after the kill is a `Start-Service` from the script, so the service manager's
own restart actions are not tested. Use it on a test machine.

`windows-service-isolated-e2e.ps1` runs this script, then
`windows-control-e2e.ps1` and `windows-compatibility-e2e.ps1` against the same
installation, then `cargo test` (skip it with `-SkipRustTests`). It passes
`-KeepInstalled` to the first script, so the service stays installed for the
later steps and afterwards.

## Known gaps

- Startup cannot be cancelled from the service manager while it runs.
- Loading and unloading a profile is not atomic across a power loss; the next
  start adopts a hive that is still loaded, which stays loaded until reboot.
- No script tests a wrong runner hash, the service manager's restart actions,
  or a profile guardian killed together with the broker.
