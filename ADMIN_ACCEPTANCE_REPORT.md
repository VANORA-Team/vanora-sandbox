# Managed runtime administrator acceptance

The non-privileged acceptance checks completed on 2026-11-01 (Asia/Singapore):

- `cargo fmt --all -- --check`: passed.
- `cargo test --workspace --locked --all-targets`: passed (all non-ignored tests; administrator-only tests remain ignored by their existing contract).
- `cargo clippy --workspace --all-targets --offline -- -D warnings`: passed.
- `SandboxDemo` `cargo test --locked --all-targets`: passed (7 host-client tests, 2 binary tests; 2 live tests are intentionally ignored without a provisioned service).
- `SandboxDemo` clippy with `-D warnings`: passed.
- PowerShell parser for `SandboxDemo/scripts/provisioned-live-e2e.ps1`: passed.
- Compatibility preflight: passed for every available matrix entry. Redacted output is at `target/compatibility-preflight.json`.

The administrator live command was prepared as:

```text
SandboxDemo/scripts/provisioned-live-e2e.ps1 -Scope Provisioned -DemoOnly
```

The current Codex shell is not elevated (`WindowsPrincipal.IsInRole(Administrator)` returned `False`). The direct UAC launch attempt was rejected by the execution policy before a process was created, so no account, service, firewall rule, or persistent state was changed. Computer-use UI cannot be used as a fallback because its safety contract forbids automating terminal applications. Consequently, this run has no administrator live result and does not claim `cleanup_ok`; rerun the command from an elevated PowerShell session to produce the live evidence report.
