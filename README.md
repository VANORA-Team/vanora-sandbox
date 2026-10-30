# Agent Sandbox

这是跨平台 Agent Sandbox 的 frontend 仓库。frontend 只定义统一的 session、policy、spawn、event、stdin、terminate 和 release 接口；平台后端负责把这些接口映射到本机的 token、ACL、network、desktop、process、IPC 和 recovery 原语。

当前 Windows 实现位于 [backends/windows](backends/windows)。它保留 Windows Service、专用账户、AppContainer/Restricted Token、WFP、private desktop、named pipe、ConPTY、profile guardian 和真实 Windows 验收脚本。Windows 后端的实现说明和可用性报告位于 [backends/windows/README.md](backends/windows/README.md) 和 [SANDBOX_AVAILABILITY_REPORT.md](SANDBOX_AVAILABILITY_REPORT.md)。

根 frontend 的统一契约位于 [src/lib.rs](src/lib.rs)。backend 实现 `SandboxBackend`，frontend 通过 `AgentSandbox<B>` 管理 session ownership 和跨平台 workload 生命周期。frontend 不接收或暴露 SID、ACL mask、native handle、平台凭据或 provider 私有对象。Windows backend 已提供 `WindowsFrontendBackend` 和受信配置驱动的 `WindowsControlPipeTransport`，把注册 policy reference、spawn、event、stdin、terminate 和 release 映射到 authenticated service control pipe。

## 对外服务

根 crate 提供同一份 v1 contract 的 HTTP、WebSocket 和 gRPC 服务：

- HTTP/JSON：`GET /v1/capabilities` 以及 session、workload、event、stdin、terminate、release 路径；
- WebSocket：`GET /v1/stream`，消息使用带 `op` 的 JSON envelope；
- gRPC：`proto/agent_sandbox.proto` 中的 `agent.sandbox.v1.AgentSandbox` service。

所有入口都强制 `Authorization: Bearer <token>`，并共享同一个 `AgentSandbox<B>`；没有匿名模式，也没有把 native authority 暴露给网络调用方。Windows 对外启动器是 `sandbox-frontend-server`，它先通过受信 named pipe 连接 Windows Service，再提供两个监听地址：

```powershell
cargo run -p windows-agent-sandbox --bin sandbox-frontend-server -- \
  --pipe \\\.\pipe\agent-sandbox-control \
  --http 127.0.0.1:8790 --grpc 127.0.0.1:8791
```

在启动前通过受保护的进程环境注入 `AGENT_SANDBOX_BEARER_TOKEN`；启动器拒绝命令行 token，避免凭据出现在 Windows process command line 中。

跨语言 contract 和 client 位于 [sdk](sdk)，机器可读 HTTP 定义位于 [schema/agent-sandbox.openapi.json](schema/agent-sandbox.openapi.json)。`BackendCapabilities.security` 是跨平台 security model：每个 identity、filesystem、network、process、desktop、transport、recovery 和 runtime-dependency domain 都必须报告 assurance、mechanism 和 limitations。调用方必须把 `unavailable` 或 `fail-closed` 当作不可绕过的能力边界。

小型交互式客户端位于 [src/bin/sandbox-terminal.rs](src/bin/sandbox-terminal.rs)，它通过 WebSocket facade 启动 `cmd.exe` 或 PowerShell，按行转发输入并显示 stdout/stderr。已有 facade 配置时可以这样启动：

```powershell
$env:AGENT_SANDBOX_BEARER_TOKEN = '<facade-token>'
$env:AGENT_SANDBOX_POLICY_HASH = '<registered-policy-sha256>'
cargo run -p agent-sandbox --bin sandbox-terminal -- --shell cmd
```

## 目录

```text
.
├── src/                 # 跨平台 frontend/API contract
├── proto/               # 版本化 gRPC contract
├── schema/              # 版本化 HTTP/OpenAPI contract
├── sdk/                 # Python/TypeScript/Go clients
├── backends/windows/    # Windows backend implementation and native tests
├── backends/linux/      # fail-closed placeholder
├── backends/macos/      # fail-closed placeholder
├── SANDBOX_AVAILABILITY_REPORT.md
└── backends/windows/通用 Windows Agent 沙箱设计指南.md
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

要一键创建临时账户、注册 workspace policy、安装并启动 SCM service，随后对真实 authenticated named pipe 运行 HTTP/gRPC/WebSocket 长流程，可以在管理员 PowerShell 中执行：

```powershell
sudo.exe --new-window -D C:\Data\codes\Sandbox powershell.exe -NoLogo -NoProfile -File `
  C:\Data\codes\Sandbox\backends\windows\scripts\windows-frontend-facade-e2e.ps1
```

如果要在同一套临时账户和真实 Service 上手动试用终端，在脚本末尾加上
`-InteractiveTerminal`。脚本会把 `sandbox-terminal` 交给当前管理员窗口；退出
终端后才继续 service、账户和临时资源清理：

```powershell
New-Item -ItemType Directory -Force "$pwd\sandbox-output" | Out-Null
sudo.exe --new-window -D C:\Data\codes\Sandbox powershell.exe -NoLogo -NoProfile -File `
  C:\Data\codes\Sandbox\backends\windows\scripts\windows-frontend-facade-e2e.ps1 `
  -InteractiveTerminal
```

默认进入 `cmd.exe`；也可以用 `-TerminalShell powershell` 进入 Windows PowerShell。

能力验证夹具还支持显式 policy 选项。`-ReadRoot` 和 `-WriteRoot` 会加入管理员注册的 policy；终端的同名参数只能进一步缩小这些已注册 roots，不能扩大权限。`-NetworkMode Offline` 会强制断网；`ProxyOnly` 需要同时提供一个或多个 `-ProxyPort`：

```powershell
sudo.exe --new-window -D C:\Data\codes\Sandbox powershell.exe -NoLogo -NoProfile -File `
  C:\Data\codes\Sandbox\backends\windows\scripts\windows-frontend-facade-e2e.ps1 `
  -InteractiveTerminal `
  -NetworkMode Offline `
  -ReadRoot "$env:USERPROFILE\Documents" `
  -WriteRoot "$pwd\sandbox-output"
```

夹具会显式 stage Python 和完整 Node 安装目录（包括 `npm.cmd` 与 npm 模块），并把 staged runtime roots 放进 policy。交互终端可通过 `PATH` 选项使用它们；因此可以直接验证 `python`、`node` 和 `npm`。没有显式 `-ReadRoot` 时，policy 只授予 workspace 和必要 runtime roots，避免默认把整个用户 profile 暴露给 workload。

该夹具会生成 `target/windows-service-isolated-e2e.json` 和带时间/任务 ID 的 evidence 目录；成功时会清理服务、账户、profile、Firewall/WFP namespace、workspace ACL 和临时目录。清理失败会保留 manifest，之后可以用原脚本的 `-CleanupOnly -ManifestPath ...` 重试，不会遗忘资源。
