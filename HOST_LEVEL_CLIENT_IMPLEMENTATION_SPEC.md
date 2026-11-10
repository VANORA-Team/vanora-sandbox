# Host-level Sandbox Client 设计与实现边界

> 状态：主流程已落地，本文由原始实施任务规格更新为当前接口和验收边界。
> 更新时间：2026-10-31（Asia/Singapore）

这份文档最初用于指导 breaking redesign。当前实现已经删除 HTTP、gRPC、WebSocket 本地 facade，落地 `SandboxHost`、Windows service/sidecar transport、registered profile/tool 约束、runner 事件映射和 opaque C ABI。下面保留设计原则、协议约束和验收要求；具体实现状态以代码、[`ARCHITECTURE.md`](ARCHITECTURE.md) 和 [`SANDBOX_AVAILABILITY_REPORT.md`](SANDBOX_AVAILABILITY_REPORT.md) 为准。

## 当前接口形态

当前 Agent-facing API 形态为：

    host = SandboxHost::connect(profile = "workspace")
    workload = host.run(["npm", "test"], cwd, options)
    for event in workload.events():
        handle(event)
    workload.cancel(reason)
    host.close()

Agent 不需要知道 SID、ACL、token、WFP、private desktop、runner pipe、runner image hash、sandbox account、policy 文件路径、service 配置路径或 recovery journal。

## 不可违反的边界

必须保持以下进程边界：

    Agent
      -> host-level client
      -> authenticated local named pipe
      -> sandbox-broker.exe / Windows Service
      -> per-session runner pipe
      -> sandbox-runner.exe
      -> workload

client 可以是动态库，但只负责高层 API、profile/tool lookup、broker 启动或连接、authenticated IPC、事件解码和生命周期管理。client DLL 不得直接执行 token 创建、ACL mutation、WFP mutation、CreateProcessAsUserW、private desktop provisioning 或 recovery cleanup。这些操作必须继续由现有 Windows service、coordinator、runner 完成。

## 现有安全实现复用

优先复用：

- backends/windows/src/frontend_adapter.rs：Windows control-pipe adapter 中可复用的安全映射逻辑
- WindowsControlPipeTransport：authenticated control-pipe transport
- backends/windows/src/control.rs：bounded control frame
- backends/windows/src/ipc.rs：runner IPC
- backends/windows/src/runner_runtime.rs：runner runtime
- backends/windows/src/windows_backend/service_application.rs：provisioned service
- backends/windows/src/windows_backend/coordinator.rs：Windows coordinator

新 client 不得绕过 WindowsFrontendBackend 直接调用 Windows coordinator 私有 API。

## Host client API

新增 src/host_client.rs 或独立 crates/agent-sandbox-host-client crate。

当前稳定 API 由以下类型组成：

    SandboxHostConfig
      profile
      transport
      broker launch options

    RunOptions
      cwd
      tty
      network override
      environment overrides
      timeout

    SandboxHost
      connect
      capabilities
      run
      next_event
      write_stdin
      close_stdin
      resize
      terminate
      release
      close

    WorkloadHandle
      workload_id
      internal session reference

Agent-facing API 应只接收 command、cwd、profile、tty、stdin 和受控 environment override。内部才调用 CreateSession、Spawn、ReadEvent、WriteStdin、CloseStdin、Resize、Terminate、ReleaseSession。

提供一次性 convenience API：

    run_command(config, command, options) -> RunResult

无论成功、错误、panic、连接断开还是 timeout，必须执行 best-effort terminate/release，并保留原始错误与 cleanup 错误。

## 两种 IPC 模式

### Service 模式

Host client 连接受信 provisioning 配置中的 Windows named pipe，例如：

    \\.\pipe\agent-sandbox-control

要求：

- pipe name 来自 trusted provisioning，不接受 Agent 每次请求自定义；
- connect 后执行 Hello；
- 校验 protocol version；
- 每个请求有 request id；
- sequence 严格递增；
- reply sequence 不得重复或回退；
- frame size 继续使用现有上限；
- transport error fail-closed；
- service 根据 OS peer PID、SID、integrity 校验 caller；
- host client 不需要 bearer token；本地模式只使用 Windows authenticated named pipe。

### Sidecar 模式

桌面 Agent 可以启动 sandbox-broker.exe：

    Agent
      -> launch broker
      -> broker creates random private pipe
      -> HostClient connects

要求：

- broker 由 host client 启动；
- pipe 名称随机且不可预测；
- ACL 只允许当前 Agent/client identity 和 broker；
- 拒绝远程连接；
- broker 绑定 parent PID 或 Job；
- Agent 崩溃或 pipe 断开时 broker 终止该 host 的 workloads；
- cleanup 失败保留 recovery journal；
- sidecar 默认不得启动 HTTP、gRPC、WebSocket listener。

可以为 sidecar 增加：

    sandbox-broker.exe --sidecar --config <trusted-config> --control-pipe <random-pipe> --parent-pid <host-pid>

broker 在 pipe 上回复 ready、protocol_version、instance_id。control-pipe 参数只选择受保护的 IPC 端点，不扩大 policy authority。

## 内部控制协议

继续复用 ControlFrame 和 ControlReplyFrame，不要为 host client 新发明第二套 broker wire protocol。

内部消息包括：

    Hello
    ListPolicies
    CreateSession
    Spawn
    ReadEvent
    WriteStdin
    CloseStdin
    Resize
    Terminate
    GetStatus
    ReleaseSession

这些消息不能直接暴露给 Agent。host client 将它们封装成高层 API。

为了实现 Codex 风格的工具发现，可以新增内部消息：

    ListTools(profile)
    ResolveTool(profile, command_name)

返回只包含 tool_id、command_name、absolute executable、version、runtime_roots、policy_compatible。不得返回 SID、ACL、token 或 HANDLE。tool 只能来自管理员注册的 roots；Agent 不得注册新 root 或把任意 PATH 变成 trusted root。

Windows adapter 已通过 `ResolveTool` 将命令名解析为管理员注册 root 中的绝对 executable；任意 PATH 仍不能获得 authority。

## run 的内部流程

SandboxHost::run 必须按以下顺序：

1. connect 或 health-check transport；
2. 获取 capabilities；
3. 遇到 unavailable 或 fail-closed 的必需 security domain 时拒绝；
4. profile 映射到 registered policy reference；
5. 解析 command[0] 到 managed tool registry；
6. 校验 cwd；
7. 构造受限 environment；
8. 创建或复用 session；
9. 发送 Spawn；
10. spawn accepted 后才返回 WorkloadHandle；
11. 轮询 ReadEvent；
12. Started 时更新 process id；
13. 映射 runner event 为 SandboxEvent；
14. timeout/cancel 时发送 Terminate；
15. Exit/Failed 后释放或复用 session。

环境变量是 override，不是完整 host environment。host client 自动设置 session-private TEMP、TMP、required runtime PATH、SystemRoot、COMSPEC、PATHEXT，以及 npm 的 workspace-scoped cache/config/prefix。secret-bearing variables 只有 registered profile 明确允许时才可传入。

`CARGO_HOME`、`RUSTUP_HOME` 和 `CARGO_TARGET_DIR` 同样默认放在 cwd 下。唯一例外是 `RUSTUP_HOME`：host 显式传入的值会替代 workspace 默认值，让 `.cargo\bin` 下的 rustup proxy 找到管理员授权的 toolchain 目录（见 [Windows backend 用户目录工具根](backends/windows/README.md#用户目录工具根)）。该值不是 authority，能否读取仍由 OS ACL 决定。`CARGO_HOME` 不可覆盖，因为 cargo 会在其中写 registry cache 和锁文件。

## command 语义

command 是 argv 数组，不是 shell 字符串：

    ["git", "status", "--short"]

如果需要 shell，必须显式使用受控 shell executable 和参数。不得把任意字符串自动拼接成 shell command line。Windows quoting 继续由 process layer 统一处理。

## session 复用

- 同一 session 同时只能有一个 active workload；
- Exit/Failed 之前不得启动下一个 workload；
- policy hash/profile 不变时才允许复用；
- transport 断开后 session 标记为 unknown，不继续发送 workload；
- service restart 或 broker instance id 变化后重新创建 session；
- release 成功前不能忘记 cleanup 状态；
- Agent close 时释放所有 active workloads 和 sessions。

## 错误模型

新增 HostError，保留 stage、message、retryable、backend 和 cleanup_error。区分 authorization、configuration、broker unavailable、transport/protocol、policy denied、tool not found、dependency unreadable、workload start failed、timeout、terminated、cleanup failed、recovery required。

不要把 Windows native error 原样暴露给 Agent，继续使用现有 SandboxError 脱敏规则。只有明确 retryable 的 transport/backend error 才可重试；创建 session 失败不得回退到当前用户 token。

## C ABI

如果需要跨语言动态库，新增 agent-sandbox-host.dll，但它只包装 host client，不包装 Windows authority。

规则：

- 只暴露 opaque handle；
- 不跨 ABI 暴露 Rust String、Vec、trait、Result；
- buffer 由 caller 提供，或提供明确的 free function；
- Rust panic 不得穿过 ABI；
- 第一版使用 next_event(timeout_ms) polling，不使用跨语言 callback；
- 协商 ABI version 和 protocol version；
- DLL 使用绝对加载路径和受保护安装目录；
- 防止 workspace DLL hijacking；
- host_free 必须执行 best-effort cleanup。

## 已落地的 transport 决策

仓库没有部署和旧客户端兼容要求，因此不要实现 feature-gated legacy transport，也不要保留兼容 fallback。直接执行 breaking redesign：

1. 删除或重构 src/service.rs 中的 HTTP、WebSocket、gRPC listener 和 dispatch；
2. 删除 sandbox-frontend-server binary、HTTP facade tests 和不再使用的 HTTP/gRPC/WebSocket dependencies；
3. 删除或重写 schema/agent-sandbox.openapi.json、proto/agent_sandbox.proto 和旧 HTTP SDK，使它们不再被默认 workspace 构建；
4. 把 src/lib.rs 从“外部 transport contract”重构为 host client 与 backend 共享的内部/稳定 Rust API；
5. Windows 对外唯一执行入口是 host-level client 到 authenticated named pipe；
6. 不绑定 HTTP、gRPC、WebSocket 或 loopback TCP port；
7. 不设置 legacy-transports feature；
8. 文档、示例、测试和 SDK 全部改为 host client/named pipe；
9. 如未来确实需要远程 API，另建独立 remote facade，不得重新成为本地执行路径。

## 测试要求

Unit tests 必须覆盖：

- profile 到 registered policy 映射；
- tool lookup 只能返回 registered roots；
- arbitrary PATH 不能成为 authority；
- environment allowlist；
- session reuse；
- duplicate workload rejection；
- timeout/cancel；
- frame sequence/reply validation；
- sidecar parent-death；
- cleanup error preservation；
- C ABI buffer ownership；
- invalid command、relative cwd、NUL、newline；
- no fallback to current-user token。

Windows integration tests 必须覆盖：

1. Service mode host client 连接 authenticated named pipe；
2. Sidecar mode 启动 broker 并连接 random private pipe；
3. cmd、PowerShell、Python、Node、npm、Git、GCC、tar、7-Zip；
4. npm CLI 和 npm offline local install；
5. stdout、stderr、Exit；
6. stdin、CloseStdin、ConPTY resize；
7. timeout/cancel；
8. host/client 断开后的 runner/workload cleanup；
9. broker crash recovery；
10. policy hash mismatch；
11. unauthorized peer；
12. arbitrary tool root denied；
13. registered tool root 在新 session 中被发现；
14. default mode 没有 HTTP/gRPC/WebSocket listener；
15. local host client 不使用意外 TCP listener。

验收标准：

- Agent 可以用高层 run(command, cwd, profile) 调用工具；
- Agent 不接触 SID、ACL、token、WFP、runner pipe 或 policy file path；
- 本地执行不依赖 HTTP、gRPC、WebSocket；
- Service 和 Sidecar 两种模式都能工作；
- named-pipe peer identity 和 frame validation 保持启用；
- workload 仍在 broker/runner 进程外；
- registered tool root 中的新工具能被新 session 发现；
- 未授权 root、environment、cwd 和依赖缺失都 fail-closed；
- npm CLI 和 npm offline local install 通过；
- cargo test、clippy、fmt、PowerShell syntax 和管理员 E2E 通过；
- 仓库默认和唯一实现都不 bind HTTP/gRPC/WebSocket listener；
- 文档、SDK 和 CLI 示例全部改成 host client/named pipe 路径；
- OpenAPI、protobuf、HTTP SDK 和 sandbox-frontend-server 不再参与 workspace 默认构建。

## 当前实现核对

| 原实施项 | 当前状态 |
| --- | --- |
| 以 `SandboxHost` 作为高层入口 | 已实现于 [`src/host_client.rs`](src/host_client.rs)。 |
| Service mode + authenticated named pipe | 已实现；复用 `WindowsControlPipeTransport` 和 ControlFrame v2。 |
| Profile lookup、policy hash 和 constraints 收窄 | 已实现；service 返回 caller SID 可见的 policy descriptors。 |
| Registered tool registry | provisioning 配置、`ListTools/ResolveTool`、runtime roots、profile PATH 和 argv[0] 替换均已接入；Agent 只提交命令名。 |
| Sidecar + parent-death cleanup | 已实现；`sandbox-broker --sidecar` 使用随机 private pipe 和 parent PID。 |
| C ABI | 已实现；ABI version、opaque handle、caller buffer、polling event、panic-safe free。 |
| 旧网络 facade 删除 | 已完成；HTTP/gRPC/WebSocket、OpenAPI、protobuf、旧 SDK 和 frontend-server 不再进入 workspace 默认构建。 |
| host client/runner E2E | 已覆盖 service/sidecar、stdin、CloseStdin、resize、timeout/cancel、断开清理、crash recovery 和无 TCP listener；管理员专用项按环境明确记录。 |

后续工作集中在 broker tool registry 的完整发现接口、目标主机兼容性和 Windows 安全边界，而不是恢复旧的远程 transport。

不得通过放宽默认 read roots、把当前用户 profile 全部加入 ACL、禁用 AppContainer、绕过 WFP 或回退到当前用户 token 来让测试通过。

