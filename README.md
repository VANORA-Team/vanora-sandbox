# Agent Sandbox

这是跨平台 Agent Sandbox 的 frontend 仓库。frontend 只定义统一的 session、policy、spawn、event、stdin、terminate 和 release 接口；平台后端负责把这些接口映射到本机的 token、ACL、network、desktop、process、IPC 和 recovery 原语。

当前 Windows 实现位于 [backends/windows](backends/windows)。它保留 Windows Service、专用账户、AppContainer/Restricted Token、WFP、private desktop、named pipe、ConPTY、profile guardian 和真实 Windows 验收脚本。Windows 后端的实现说明和可用性报告位于 [backends/windows/README.md](backends/windows/README.md) 和 [SANDBOX_AVAILABILITY_REPORT.md](SANDBOX_AVAILABILITY_REPORT.md)。

根 frontend 的统一契约位于 [src/lib.rs](src/lib.rs)。backend 实现 `SandboxBackend`，frontend 通过 `AgentSandbox<B>` 管理 session ownership 和跨平台 workload 生命周期。frontend 不接收或暴露 SID、ACL mask、native handle、平台凭据或 provider 私有对象。Windows backend 已提供 `WindowsFrontendBackend` 和受信配置驱动的 `WindowsControlPipeTransport`，把注册 policy reference、spawn、event、stdin、terminate 和 release 映射到 authenticated service control pipe。

## 目录

```text
.
├── src/                 # 跨平台 frontend/API contract
├── backends/windows/    # Windows backend implementation and native tests
├── SANDBOX_AVAILABILITY_REPORT.md
└── 通用 Windows Agent 沙箱设计指南.md  # moved under backends/windows
```

查看 frontend contract：

```powershell
cargo run -- --print-interface
```

运行 frontend 和 Windows backend 的 Rust 回归：

```powershell
cargo test --workspace --locked --all-targets
```

Windows 专用管理员验收和实现文档见 [backends/windows/scripts](backends/windows/scripts)。MXC、完整对象级 read confinement、LPAC 全依赖闭包、跨断电 provider 原子性和外部 NIC/GPO/provider 组合仍由 Windows backend 的 fail-closed 边界明确标记。
