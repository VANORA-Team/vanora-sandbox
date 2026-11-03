# Managed runtime administrator acceptance

The non-privileged acceptance checks completed on 2026-11-01 (Asia/Singapore):

- `cargo fmt --all -- --check`: passed.
- `cargo test --workspace --locked --all-targets`: passed (all non-ignored tests; administrator-only tests remain ignored by their existing contract).
- `cargo clippy --workspace --all-targets --offline -- -D warnings`: passed.
- `SandboxDemo` `cargo test --locked --all-targets`: passed (7 host-client tests, 2 binary tests; 2 live tests are intentionally ignored without a provisioned service).
- `SandboxDemo` clippy with `-D warnings`: passed.
- PowerShell parser for `SandboxDemo/scripts/provisioned-live-e2e.ps1`: passed.
- Compatibility preflight: passed for every available matrix entry. Redacted output is at `target/compatibility-preflight.json`.

The administrator live command was run through Windows Sudo/UAC as:

```text
SandboxDemo/scripts/provisioned-live-e2e.ps1 -Scope Provisioned -DemoOnly
```

`sudo.exe` was configured for forced new-window mode and produced a High Mandatory Level administrator process. The first administrator run reached the real service and live Demo path; the initial direct Node/npm launcher exposed a Node 26 AppContainer `lstat C:\` failure. The runtime now uses one common shell launcher for every registered command. The shell resolves a `.cmd` shim first and then native `.exe/.com/.bat` entries through the normal PATH/PATHEXT environment; npm has no special launcher, bootstrap, executable path, or authority. Subsequent runs verified that the Node smoke test passes and that every attempted run completed with `cleanup_ok: true` and no cleanup errors.

The remaining live limitation is a real runner transport disconnect after a long sequence of workloads in one reused service session. Evidence from the latest completed run is at `target/windows-service-evidence/43dc7bf1d18543c2b0f6724e5a2fce19/run.json`: the smoke test passed, the Git/Node scenario hit a transport error, and cleanup still passed. A later interrupted run left an orphan profile lease; it was repaired only after verifying the owner and guardian PIDs were gone and the Windows profile was unloaded, then the broker reconciled the journal and the script cleanup completed with `cleanup_ok: true` for id `08d684710a27441da28a046def244080`. No service, account, root, or recovery lease from that interrupted run remains.

The live helper now opens a fresh authenticated session per command to isolate that runner lifecycle issue; deterministic tests continue to cover session reuse and duplicate workload rejection. A final post-change administrator run was interrupted before its report finalized, so the transport issue remains recorded as a real blocker rather than claimed as a pass. The current runtime contains no Node `-e`/`Module._compile` npm workaround and no npm-specific launcher branch.
