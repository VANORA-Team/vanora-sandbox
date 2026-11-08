# Windows Agent Sandbox backend

Windows backend 是 host-level client 背后的唯一特权 authority。`WindowsControlPipeTransport` 只连接 provisioning 指定的 authenticated named pipe；`WindowsHostTransport` 把高层 profile/tool/run/stdin/resize/terminate/release 映射到 `ControlFrame`/`ControlReplyFrame` 和 per-session runner IPC。SID、ACL、token、WFP、desktop、runner image hash 和 recovery journal 只在 service/broker/coordinator 内部可见。

`WindowsHostTransport::connect_service` 支持 SCM service 模式；`WindowsHostTransport::connect_sidecar` 启动 `sandbox-broker.exe --sidecar`，使用随机 private pipe、trusted config 和 parent PID。sidecar 默认不启动网络 listener，连接失败或 host close 会杀掉 sidecar，并保留 broker cleanup/recovery 语义。

## 文档索引

### 架构与控制面

- [`ARCHITECTURE.md`](ARCHITECTURE.md)：Windows service、policy catalog、coordinator、native provider、recovery 和 control pipe 的详细架构。
- [`../../ARCHITECTURE.md`](../../ARCHITECTURE.md)：整个 workspace 的 host client 主线、service/sidecar 和跨平台边界。
- [`../../HOST_LEVEL_CLIENT_IMPLEMENTATION_SPEC.md`](../../HOST_LEVEL_CLIENT_IMPLEMENTATION_SPEC.md)：host client API、tool registry、C ABI 和实现边界。

### 隔离实现专题

- [`APP_CONTAINER.md`](APP_CONTAINER.md)：普通 AppContainer、LPAC、read isolation、动态 deny 和 runtime staging。
- [`NETWORK_ISOLATION.md`](NETWORK_ISOLATION.md)：WFP ALE filters、offline/proxy-only、loopback 和网络恢复。
- [`DESKTOP_SCOPE.md`](DESKTOP_SCOPE.md)：private window station/desktop、participant DACL、GUI 和 ConPTY 范围。
- [`SCM_LIFECYCLE.md`](SCM_LIFECYCLE.md)：SCM 状态、专用账户、profile guardian、crash recovery 和 cleanup。

### 兼容性与路线

- [`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md)：broker workload 兼容性矩阵和 service-pipe/runner 验收范围。
- [`ROADMAP.md`](ROADMAP.md)：实现阶段历史、当前状态和后续验证项；当前能力以代码和根目录可用性报告为准。
- [`../../SANDBOX_AVAILABILITY_REPORT.md`](../../SANDBOX_AVAILABILITY_REPORT.md)：已验证能力、证据和不能宣称的安全边界。

## 运行入口

```powershell
# 构建和运行回归
cargo test -p windows-agent-sandbox --all-targets
cargo test --workspace --locked --all-targets
cargo clippy --workspace --all-targets -- -D warnings
```

管理员 E2E 脚本位于 [`scripts`](scripts)，覆盖 service/sidecar 生命周期、工具兼容性（cmd、PowerShell、Python、Node、npm、Git、GCC、tar、7-Zip）、stdout/stderr/Exit、stdin、resize、timeout/cancel、断开清理、broker crash recovery、policy hash mismatch、unauthorized peer 和无 TCP listener。

所有失败路径都 fail-closed；不会回退到当前用户 token，也不会把任意 PATH、workspace root 或 Agent 提供的 Windows 原语提升为 trusted authority。

Vanora 集成的日常更新通过 `/sandbox upgrade` 调用 `sandbox-provisioner --upgrade`。升级只替换 managed broker/runner、更新 setup marker 中的 runner hash，并在服务启动失败时回滚；账户、DPAPI、policy、capability 和 recovery 状态保持不变。完整重建仍使用 `/sandbox reinstall`。
