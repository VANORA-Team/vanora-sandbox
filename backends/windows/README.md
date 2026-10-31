# Windows Agent Sandbox backend

Windows backend 是 host client 背后的唯一特权 authority。`WindowsControlPipeTransport` 只连接 provisioning 指定的 authenticated named pipe；`WindowsHostTransport` 把高层 profile/tool/run/stdin/resize/terminate/release 映射到既有 `ControlFrame`/`ControlReplyFrame` 和 per-session runner IPC。SID、ACL、token、WFP、desktop、runner image hash 和 recovery journal 仍只在 service/broker/coordinator 内部可见。

`WindowsHostTransport::connect_service` 支持 SCM service 模式；`WindowsHostTransport::connect_sidecar` 启动 `sandbox-broker.exe --sidecar`，使用随机 private pipe、trusted config 和 parent PID。sidecar 默认不启动网络 listener，连接失败或 host close 会杀掉 sidecar 并保留 broker cleanup/recovery 语义。

Windows 原语、service readiness、authenticated peer 校验、runner sequence、ConPTY、WFP、AppContainer、private desktop 和 recovery 的详细说明仍位于本目录各专题文档。所有失败路径都 fail-closed；不会回退到当前用户 token，也不会把任意 PATH 或 workspace root 提升为 trusted authority。

常用验证：

```powershell
cargo test -p windows-agent-sandbox --all-targets
cargo test --workspace --locked --all-targets
cargo clippy --workspace --all-targets -- -D warnings
```

管理员 E2E 脚本会验证 service/sidecar 生命周期、工具兼容性（cmd、PowerShell、Python、Node、npm、Git、GCC、tar、7-Zip）、stdout/stderr/Exit、stdin、resize、timeout/cancel、断开清理、broker crash recovery、policy hash mismatch、unauthorized peer 和无 TCP listener。
