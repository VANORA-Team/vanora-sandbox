# Agent Sandbox

这是一个以 **host-level client** 为唯一本地执行入口的跨平台 Agent Sandbox。Agent 只提交 command、绝对 cwd、profile、TTY、stdin 和受控环境变量；Windows broker/service 负责 token、ACL、WFP、private desktop、runner、ConPTY、named-pipe peer identity 和 recovery。

本地执行路径不绑定 HTTP、gRPC、WebSocket 或 loopback TCP。客户端不会接触 SID、ACL、token、HANDLE、runner pipe 或 policy 文件路径。Linux 和 macOS backend 当前保持 fail-closed，占位实现不会退回当前用户执行。

## 快速开始

稳定的高层 API 位于 [`src/host_client.rs`](src/host_client.rs)。Windows 应通过 backend adapter 建立已经认证的本机 transport：

```rust
// root crate 提供 SandboxHost/RunOptions；Windows crate 提供 adapter。
let host = WindowsHostTransport::connect_service_host(
    "workspace",
    r"\\.\pipe\agent-sandbox-control",
)?;
let mut workload = host.run(
    &["git".into(), "status".into(), "--short".into()],
    RunOptions::new(r"C:\workspace"),
)?;
for event in workload.events() {
    println!("{event:?}");
}
workload.release()?;
host.close()?;
```

桌面 Agent 可以使用 sidecar 模式：host client 启动 `sandbox-broker.exe --sidecar`，broker 在随机 private pipe 上提供同一 control protocol，并绑定 parent PID。父进程退出、pipe 断开或 broker 出错时，sidecar 保持 fail-closed 并执行 broker cleanup/recovery。

`SandboxHost::run` 使用 argv 数组，不自动拼接 shell 字符串。profile 必须映射到管理员注册的 policy；工具必须来自 registered tool roots，Windows adapter 通过 authenticated control pipe 使用 broker 的 registered tool registry，Agent 可以提交命令名。环境变量是 override，未获 profile allowlist 授权的变量会被拒绝；`TEMP`、`TMP`、runtime `PATH` 和 workspace-scoped npm 配置由 client 统一设置。

跨语言场景使用 [`src/host_client_ffi.rs`](src/host_client_ffi.rs) 提供的 opaque C ABI：ABI/protocol version 协商、caller-owned buffer、polling `next_event` 和 panic-safe `host_free`。该 ABI 只包装 host client，不包装 Windows authority。

## 文档地图

### 入口与总体架构

- [项目架构](ARCHITECTURE.md)：host client、service/sidecar、control protocol、Windows broker、生命周期、安全边界和扩展规则。
- [Windows backend 入口](backends/windows/README.md)：Windows adapter、service/sidecar 连接方式和专题文档索引。
- [Windows 深度架构](backends/windows/ARCHITECTURE.md)：SCM、policy catalog、coordinator、native provider、recovery 和服务控制面细节。

### Host client 设计与接口

- [Host-level client 设计与实现边界](HOST_LEVEL_CLIENT_IMPLEMENTATION_SPEC.md)：当前 host API、transport、tool registry、environment、C ABI 和实现状态。
- [`src/host_client.rs`](src/host_client.rs)：Rust 高层 API 的实际实现。
- [`src/host_client_ffi.rs`](src/host_client_ffi.rs)：C ABI 的实际实现和 ownership 规则。

### Windows 隔离专题

- [AppContainer 与 LPAC](backends/windows/APP_CONTAINER.md)：package identity、read isolation、动态 deny、LPAC staging 和 provider 限制。
- [网络隔离](backends/windows/NETWORK_ISOLATION.md)：WFP ALE filters、offline/proxy-only、loopback 和恢复边界。
- [Private desktop](backends/windows/DESKTOP_SCOPE.md)：window station、desktop DACL、GUI/ConPTY 范围和 token 结果。
- [SCM 与 profile lifecycle](backends/windows/SCM_LIFECYCLE.md)：服务状态、专用账户、profile guardian、crash recovery 和 cleanup。

### 验收、兼容性与可用性

- [Windows compatibility matrix](backends/windows/COMPATIBILITY_MATRIX.md)：cmd、PowerShell、Python、Node、npm、Git、GCC、tar、7-Zip、CNG 和 DLL smoke case。
- [Windows 可用性报告](SANDBOX_AVAILABILITY_REPORT.md)：当前已验证能力、证据范围和不能宣称的安全边界。
- [Windows 实施路线与历史](backends/windows/ROADMAP.md)：实现阶段记录、当前状态和后续验证项；历史条目不替代当前代码和可用性报告。

### 背景资料

- [Codex Windows 沙箱对比](CODEX_WINDOWS_SANDBOX_COMPARISON.md)：外部实现与本项目边界的背景对比，不是本项目的权限规范。

## 项目结构

```text
src/
├── lib.rs                 # portable domain contract and capability model
├── host_client.rs         # SandboxHost and WorkloadHandle
├── host_client_ffi.rs     # opaque C ABI
└── bin/agent-sandbox.rs   # interface/version introspection
backends/windows/
├── src/host_client.rs     # WindowsHostTransport
├── src/control.rs         # ControlFrame v2
├── src/ipc.rs             # runner IPC v1
├── src/service_host.rs    # SCM and sidecar lifecycle
├── src/windows_backend/   # token/ACL/WFP/desktop/process/profile providers
├── src/bin/               # sandbox-broker and sandbox-runner
└── scripts/               # administrator provisioning and E2E harnesses
backends/linux/            # fail-closed placeholder
backends/macos/            # fail-closed placeholder
```

## 运行与验证

根 workspace 使用 Rust 2024、rustc 1.85。常用回归：

```powershell
cargo fmt --all -- --check
cargo test --workspace --locked --all-targets
cargo clippy --workspace --all-targets -- -D warnings
```

Windows service mode 需要管理员 provisioning：setup marker、runner hash、machine DPAPI credential、专用账户/profile、policy catalog、capability registry、WFP/Firewall 配置和 authenticated control pipe。sidecar mode 还需要 host 侧提供绝对 broker image 和 trusted config 路径。

Vanora 集成应优先使用 `/sandbox upgrade` 更新已安装的 broker、runner 和 bridge；该路径保留现有账户、DPAPI、policy、capability 与 recovery 状态，并在 runner hash 更新后重启服务。`/sandbox reinstall` 仍表示完整重新 provisioning，适合首次安装或需要重建 managed 状态的场景。

正式发布不应依赖开发机绝对路径。Vanora release builder 应从本仓库的固定提交构建 `sandbox-bridge.exe`、`sandbox-broker.exe`、`sandbox-runner.exe` 和 `sandbox-provisioner.exe`，连同 SHA-256/protocol manifest 放入 Vanora 的 `dist/sandbox/win32-x64`。开发机则通过 `VANORA_SANDBOX_SOURCE_ROOT` 指向本地 checkout；该环境变量的值不进入提交或发布包。

管理员脚本位于 [`backends/windows/scripts`](backends/windows/scripts)，覆盖 service/sidecar 生命周期、随机 private pipe、parent death、broker crash recovery、unauthorized peer、policy hash mismatch、registered tool roots、stdin/CloseStdin、ConPTY resize、timeout/cancel、工具兼容性和无 TCP listener 检查。

## 当前安全边界

Windows 当前整体安全声明仍为 `enforcement=partial`。普通 AppContainer 的平台读取授权、对象级 read confinement、MXC provider、LPAC 依赖闭包、profile provider 跨断电原子性和外部 NIC/GPO/provider 组合仍有明确限制。详见 [Windows 可用性报告](SANDBOX_AVAILABILITY_REPORT.md) 和 [项目架构](ARCHITECTURE.md)。

控制 pipe 和 runner pipe 都使用版本、长度上限、request/sequence/session 绑定；peer identity 来自 OS token；policy 使用 ID + hash；Job、ACL、WFP、desktop、profile 和 recovery 失败均保持 fail-closed。项目不把管理员、SYSTEM、内核漏洞、恶意驱动或完整 VM 隔离纳入第一版威胁模型。

## 版本与维护约定

- host client protocol：`1`
- C ABI：major `1`、minor `0`
- Windows control protocol：`2`
- runner IPC protocol：`1`

公共文档应描述当前代码和可验证证据。设计目标、历史阶段和未来路线必须明确标注，不能把 roadmap 或背景对比当作已实现能力。新增或移动文档时，请同时更新本 README 的文档地图，并使用从该文档位置出发的相对链接。

