# Agent Sandbox 项目架构

> 文档版本：v2
> 更新日期：2026-10-31（Asia/Singapore）
> 适用范围：当前 workspace 的 host-level client、Windows broker/backend、Linux/macOS fail-closed backend

## 1. 架构结论

当前项目的本地执行入口是 `SandboxHost`，不是 HTTP、gRPC 或 WebSocket 服务。Agent 提交高层的 command、绝对 cwd、profile、TTY、stdin 和受控环境变量；host client 将这些请求转换为经过认证的本机 control-pipe 操作；Windows broker 才拥有 token、ACL、WFP、private desktop、runner、ConPTY、profile 和 recovery authority。

当前执行链路如下：

```text
Agent / language binding
        |
        v
SandboxHost（高层生命周期、策略入口、事件 API）
        |
        v
HostTransport（版本、request-id、sequence、错误和清理）
        |
        +--> Windows Service：provisioning 固定的 authenticated named pipe
        |
        +--> Windows Sidecar：host 启动 broker，随机 private pipe，parent PID 绑定
        |
        v
sandbox-broker / Windows Service
        |
        v
ProvisionedServiceApplication
        |
        +--> policy catalog / profile / tool authorization
        +--> SessionProvisioner
        +--> WindowsCoordinatorBackend
        |
        +--> sandbox-runner（每个 session 的 runner pipe）
        |
        v
Workload process tree（token、ACL、WFP、Job、desktop、stdio/ConPTY 约束）
```

这次架构调整删除了本地网络 facade：OpenAPI、protobuf、HTTP SDK、`sandbox-frontend-server` 和旧 WebSocket terminal 不再参与 workspace 默认构建。未来如果需要远程 API，应单独建立 remote facade，不能重新成为本地执行路径。

## 2. 目标与信任边界

项目将稳定的 Agent API 和平台特权分离：

- **Agent-facing client** 只处理高层 profile、tool、run、event、stdin、resize、cancel 和 release。
- **本机 transport** 只负责连接经过 OS 认证的 named pipe、校验 frame 和映射错误。
- **Windows broker/service** 读取管理员 provisioning 和 policy catalog，负责 caller identity、session provisioning、native resource 和恢复。
- **runner** 在 broker 创建的受限 token、Job、desktop、pipe 和 runtime 下启动 workload。
- **workload** 不直接接触 broker 的 policy 文件、SID、ACL、token、HANDLE 或 recovery journal。

明确禁止的边界穿透包括：

- host client 不接收 bearer token、SID、ACL mask、token、HANDLE 或 policy 文件路径作为 Agent 输入；
- host client 不直接调用 `CreateProcessAsUserW`、ACL/WFP mutation、private desktop provisioning 或 recovery cleanup；
- command 始终是 argv 数组，不自动拼接 shell 字符串；
- transport 断开、协议错误、runner 异常和清理失败都保持 fail-closed，不回退到当前用户 token 或 TCP listener。

## 3. 仓库分层

| 层 | 位置 | 责任 |
| --- | --- | --- |
| Host client API | [`src/host_client.rs`](src/host_client.rs) | `SandboxHost`、`RunOptions`、`WorkloadHandle`、profile/tool lookup、session reuse、环境构造、超时、取消和 cleanup。 |
| C ABI | [`src/host_client_ffi.rs`](src/host_client_ffi.rs) | opaque handle、ABI/protocol version、caller-owned buffer、polling `next_event` 和 panic-safe free。 |
| Portable contract | [`src/lib.rs`](src/lib.rs) | `SandboxBackend`、`AgentSandbox`、policy/session/workload/event/capability/security/error 数据模型；作为 host client 与 backend 的内部稳定契约。 |
| Windows host adapter | [`backends/windows/src/host_client.rs`](backends/windows/src/host_client.rs) | 将高层 `HostTransport` 映射到 `ControlMessage`；支持 service 和 sidecar 两种连接方式。 |
| Windows control adapter | [`backends/windows/src/frontend_adapter.rs`](backends/windows/src/frontend_adapter.rs) | 低层 `WindowsControlPipeTransport`、ControlFrame request/reply 校验和 portable backend 映射。 |
| Control protocol | [`backends/windows/src/control.rs`](backends/windows/src/control.rs) | v2 ControlFrame、ControlReplyFrame、ListPolicies、session/workload 控制消息和 bounded decoder。 |
| Windows service lifecycle | `backends/windows/src/service_host.rs`、`service_state.rs`、`service_diagnostics.rs` | SCM 安装、启动、停止、health check、sidecar 生命周期、父进程检测和结构化诊断。 |
| Broker application | [`backends/windows/src/windows_backend/service_application.rs`](backends/windows/src/windows_backend/service_application.rs) | policy catalog、caller ownership、service-ready gate、control dispatch 和 session store。 |
| Session orchestration | [`backends/windows/src/coordinator.rs`](backends/windows/src/coordinator.rs)、`windows_backend/coordinator.rs` | provision 顺序、rollback、resource lease、runner 控制、health check 和 recovery。 |
| Native Windows enforcement | `backends/windows/src/windows_backend` | account/token/AppContainer、ACL、read isolation、WFP/Firewall、desktop、Job、process、ConPTY、named pipe、profile guardian。 |
| Runner | `backends/windows/src/runner_runtime.rs`、`ipc.rs`、`src/bin/sandbox-runner.rs` | 受限 token 下启动 workload，处理 stdout/stderr/stdin/resize/terminate/timeout 和事件序列。 |
| Other backends | [`backends/linux/src/lib.rs`](backends/linux/src/lib.rs)、[`backends/macos/src/lib.rs`](backends/macos/src/lib.rs) | 未实现时返回 unavailable/unsupported，绝不使用 ambient user。 |

## 4. Host-level client

### 4.1 公共入口

`src/host_client.rs` 是当前稳定的 Rust 使用入口：

```rust
let config = SandboxHostConfig::service(
    "workspace",
    r"\\.\pipe\agent-sandbox-control",
)?;
let host = SandboxHost::connect(config)?;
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

主要类型及职责：

| 类型 | 作用 |
| --- | --- |
| `SandboxHostConfig` | profile、transport mode 和 broker launch options；service pipe 名和 sidecar 路径必须通过配置校验。 |
| `TransportMode` | `Service { pipe_name }` 或 `Sidecar { broker_path, trusted_config }`。 |
| `RunOptions` | 绝对 cwd、TTY、network override、环境变量 override、timeout、可选初始 stdin。 |
| `RegisteredToolRegistry` | 管理员注册的 tool roots 和 `ToolDescriptor`；Agent 只能选择已注册工具。 |
| `ResolvedProfile` | profile 名、policy id/hash、环境 allowlist 和 runtime PATH。 |
| `HostTransport` | broker-facing 的 capabilities、profile/tool resolve、session/workload、stdin、resize、terminate、release、close 抽象。 |
| `SandboxHost` | host 生命周期、session map、active workload、超时和统一 cleanup。 |
| `WorkloadHandle` | `next_event`、`events`、stdin、CloseStdin、resize、cancel、release。 |
| `RunResult` | 一次性运行 API 收集的 workload ID 和事件列表。 |

`SandboxHost::connect` 本身不会创建不受信 transport；root crate 在没有平台 adapter 链接时直接返回 `BrokerUnavailable`。Windows adapter 使用 `connect_with_transport` 注入已经完成本机认证的 transport。

### 4.2 `run` 的实际流程

```mermaid
sequenceDiagram
    participant A as Agent
    participant H as SandboxHost
    participant T as HostTransport
    participant B as Broker
    participant R as Runner

    A->>H: run(argv, RunOptions)
    H->>H: 校验 argv、绝对 cwd、NUL/newline
    H->>T: resolve_profile(profile)
    H->>T: resolve_tool(profile, command[0])
    H->>H: 构造受限 environment
    H->>T: create_session(profile, options)
    T->>B: Hello / ListPolicies / CreateSession
    B-->>T: session_id + policy hash
    H->>T: spawn(session, registered tool, argv, cwd, env, tty)
    T->>B: Spawn
    B->>R: SpawnRequest
    R-->>B: SpawnStarted / stdout / stderr / Exit|Error
    B-->>T: ReadEvent reply
    T-->>H: SandboxEvent
    H-->>A: WorkloadHandle / events
```

具体规则：

1. 空 command、相对 cwd、NUL 或 newline 输入立即拒绝；
2. profile 必须映射到当前 caller 可见的 registered policy；
3. command[0] 必须解析为已注册工具。当前 Windows host adapter 在 broker tool registry 完成前暂时要求绝对 executable；它不会把任意 PATH 当作 authority；
4. 相同 policy hash 的 session 可以顺序复用，但一个 session 同时只能有一个 active workload；
5. 新 session 的 spawn、stdin 或 close-stdin 失败会立即执行 release，并把 cleanup error 附加到原始错误；
6. workload 事件收到 `Exited` 或 `Failed` 后标记 terminal，才允许复用 session；
7. timeout 到期时 host 发送 terminate，并返回 `HostErrorStage::Timeout`；
8. `SandboxHost::close` 会 terminate active workload、release 所有 session，再关闭 transport；任何 cleanup 错误都会保留。

### 4.3 环境构造

环境是 override 集合，不是当前 host 环境的完整复制。`build_environment` 会：

- 只接受 profile allowlist 中的环境变量，并统一为大写；
- 注入 profile 提供的 runtime `PATH`；
- 将 `TEMP`/`TMP` 指向 workspace 下的 session-private temp；
- 保留 `SystemRoot`、`COMSPEC`、`PATHEXT` 这类运行时键；
- 将 npm cache、user config 和 prefix 固定到 workspace 下的 `.npm-cache`、`.npmrc`、`.npm-prefix`；
- 不允许调用方通过 environment override 覆盖这些受控路径。

### 4.4 HostError

host client 使用自己的 `HostError`，区分 authorization、configuration、broker unavailable、transport、protocol、policy denied、tool not found、dependency unreadable、workload start failed、timeout、terminated、cleanup failed 和 recovery required。Windows native 细节先由 broker 的 `SandboxError` 脱敏，再映射到 `HostError`；只有明确可重试的 transport/backend failure 才允许重试。

## 5. 两种本机 transport

### 5.1 Service mode

service mode 连接管理员 provisioning 中的固定 named pipe，例如 `\\.\pipe\agent-sandbox-control`：

- pipe 名必须是 trusted configuration 提供的本地 pipe namespace，不由 Agent 每次请求指定；
- 连接后第一帧必须是 `Hello`；
- control protocol version、request ID、请求 sequence 和 reply sequence 都必须严格校验；
- peer 身份由 Windows service 读取 named-pipe client PID 的真实 token SID/integrity；
- host client 不使用 bearer token，也不绑定 TCP/loopback；
- transport 断开后 host 标记 channel 失效，不继续向未知 session 发送 workload。

### 5.2 Sidecar mode

sidecar 是桌面 Agent 的本机 broker 模式。`WindowsHostTransport::connect_sidecar`：

1. 验证 broker image 和 trusted config 为绝对路径；
2. 生成不可预测的 `agent-sandbox-sidecar-<UUID>` private pipe；
3. 启动 `sandbox-broker.exe --sidecar --config ... --control-pipe ... --parent-pid ...`；
4. broker 在 private pipe 上启动 `ProvisionedServiceApplication` 和 `ControlPipeServer`；
5. sidecar 循环检查 parent PID，父进程退出后停止 listener、终止 workload、释放 session 并执行 broker cleanup；
6. host close 或连接失败时尽力杀掉 sidecar，并保留 broker recovery journal 语义。

sidecar 默认不启动 HTTP、gRPC、WebSocket 或 loopback listener。control-pipe 参数只选择受保护的本机端点，不扩大 policy authority。

## 6. Windows host adapter 与 control protocol

### 6.1 Adapter 分层

`backends/windows/src/host_client.rs` 的 `WindowsHostTransport<T>` 实现 root crate 的 `HostTransport`：

- service 连接使用 `WindowsControlPipeTransport::connect`；
- sidecar 连接使用同一 `ControlFrame` transport，但额外持有 child process；
- profile resolve 发送 `ListPolicies`，按 policy id 建立 profile cache；
- create session 发送 policy reference、hash 和可收窄 constraints；
- spawn、ReadEvent、stdin、CloseStdin、resize、terminate、release 映射为 control messages；
- runner `IpcFrame` 的 `SpawnStarted`、stdout、stderr、Exit、Error 映射为 portable `SandboxEvent`；
- sidecar child 在 `close` 和 `into_inner` 时被回收。

低层 [`frontend_adapter.rs`](backends/windows/src/frontend_adapter.rs) 保留 `WindowsFrontendBackend<T>`，用于将现有 control pipe 映射到 `SandboxBackend`。它是 broker/backend 的兼容适配层，不是新的 Agent-facing API。

### 6.2 ControlFrame v2

control protocol 在 [`backends/windows/src/control.rs`](backends/windows/src/control.rs) 中定义为 v2，使用长度前缀 JSON：

```text
4 bytes little-endian payload length
ControlFrame / ControlReplyFrame JSON
```

请求含 `version`、`sequence`、`request_id` 和 `message`；响应含 `version`、响应 `sequence`、原始 `request_id` 和 `reply`。frame 上限复用 runner IPC 的 1 MiB 上限，decoder 支持分片读取并拒绝未知字段、错误版本、长度不一致和超限 frame。

消息包括：

| 消息 | 作用 |
| --- | --- |
| `Hello` | 建立连接并协商 control protocol version |
| `ListPolicies` | 返回当前真实 caller SID 可见的 policy descriptors |
| `CreateSession` | 以 policy reference/hash 和只能收紧的 constraints 创建 session |
| `Spawn` | 启动 workload |
| `ReadEvent` | 等待下一个 runner event，最多 500 ms；无事件时回复 `NoEvent` |
| `WriteStdin` / `CloseStdin` | 写入或关闭 stdin |
| `Resize` | 修改 ConPTY 尺寸 |
| `Terminate` | 终止当前 workload |
| `GetStatus` | 查询 session 状态 |
| `ReleaseSession` | 释放 session 资源 |

这些消息只存在于 host client、adapter 和 broker 之间；Agent API 不暴露 control frame。

### 6.3 Runner IPC

runner 使用独立的 IPC protocol v1。首帧必须是 `SpawnReady`，并匹配 session ID、runner PID、policy hash 和 runner image hash；后续 sequence 必须严格递增。

`IpcEventValidator` 还检查：

- 一个 session 不得并发启动多个 workload；
- stdout/stderr 合计不超过 policy output budget；
- terminal event 之后不得继续输出；
- runner 不能为错误 session 发送事件；
- runner 断开、异常退出、timeout 或 output overflow 时 workload Job 被终止并进入单一终态错误。

pipe 模式保留 stdout/stderr 两条流；ConPTY 模式由 Windows pseudoconsole 合并输出，并支持 resize。关闭 ConPTY 输入是 hangup 语义，需要普通 EOF 的程序应使用 pipe 模式。

## 7. Broker 与 Windows Service

### 7.1 进程角色

| 进程/组件 | 责任 |
| --- | --- |
| `sandbox-broker.exe --service` | 由 SCM 管理，读取 provisioning config，启动 `ProvisionedServiceApplication`，发布 readiness 并处理 stop/shutdown。 |
| `sandbox-broker.exe --sidecar` | 由 host client 启动，绑定 private pipe 和 parent PID，不启动网络 listener。 |
| `ProvisionedServiceApplication` | 加载 trusted policy catalog、创建专用账户/profile/coordinator、维护 caller-owned session store、dispatch control message。 |
| `WindowsCoordinatorBackend` | 按事务阶段创建和清理 token、capability、temp、ACL、Firewall、desktop、runner 和 recovery lease。 |
| `sandbox-runner.exe` | 在受限 token/AppContainer 下创建 workload，并维护 runner IPC。 |
| profile guardian | 独立持有 profile lease，broker crash 后继续完成配对 unload；不持有 workload Job。 |

### 7.2 Service startup gate

服务只有在以下状态全部满足后才进入 ready/running：

1. provisioning config、policy catalog、setup marker 和受保护文件通过 trusted-file 校验；
2. runner image 是绝对路径、普通非 symlink/reparse 文件，且 SHA-256 与 marker 一致；
3. machine DPAPI credential 可以解密，专用账户登录并固定真实 SID；
4. profile guardian、capability registry 和 WFP backend 建立；
5. coordinator 完成 stale lease、ACL、Firewall、AppContainer、profile 和 runner 恢复；
6. control listener 准备完成；
7. service heartbeat 停止并 join 后，SCM 才发布 Running/ready。

任一步失败都会阻止 workload 创建，写入结构化 failure/diagnostic，并尽力回滚。SCM crash recovery 有界：第一次 5 秒、第二次 30 秒重启，随后停止重试，不执行 reboot 或任意 command action。

### 7.3 ControlPipeServer 与 listener

Windows native control server 负责 broker-owned SDDL、message mode、overlapped I/O、bounded frame、取消/断开、client PID、真实 SID/integrity 读取和 allowlist 校验。listener 负责 Hello-first、请求 sequence、request ID 去重、peer identity 稳定性、dispatch 和 graceful stop。多个客户端由 pipe instance 池和每连接一个线程并发服务；连接创建的 session 在连接结束时由 broker 释放。细节见 [`backends/windows/ARCHITECTURE.md`](backends/windows/ARCHITECTURE.md) 4.4 节。

`ProvisionedServiceApplication::handle_control_message` 在 dispatch 前检查：

- peer identity 有效；
- session ID 存在且属于当前 peer SID；
- policy reference/hash 经过 catalog authorize；
- 所有 session/workload 操作只能作用于 broker-owned lease。

## 8. Policy、工具和 session provisioning

### 8.1 Policy authority

Windows Service 以管理员注册的 policy catalog 为 authority。host client 只获得 `ListPolicies` 返回的当前 caller 可见的 `policy_id + policy_hash`，再提交 reference；不直接提交可以扩大权限的 inline policy。

constraints 只能收紧已注册 grant：read/write roots 必须是允许 root 的子路径，max processes/output/timeout 只能降低，offline 和 disable local binding 只能增加限制，environment allowlist 只能缩小。hash 绑定 policy 内容，stale/mismatched reference 被拒绝。

### 8.2 Tool registry

host client 的 `RegisteredToolRegistry` 由管理员 provisioning 填充：每个工具有 tool ID、命令名、绝对 executable、可选版本、runtime roots 和 policy compatibility。`resolve` 只返回位于已注册 roots 且与 profile 兼容的工具。

Windows adapter 已通过 authenticated control protocol 暴露 `ListTools/ResolveTool`；Agent 只能选择 broker 返回的 registered tool，绝对 executable 只在 broker 内部使用。

### 8.3 SessionProvisioner 事务

`SessionProvisioner` 只有在全部阶段完成后才发布 `ProvisionedSession`：

```mermaid
flowchart TD
    A[verify setup / host] --> B[bind capability identities]
    B --> C[create private temp]
    C --> D[apply ACL + read/write isolation]
    D --> E[apply WFP/Firewall]
    E --> F[create runtime token/desktop/Job/pipe]
    F --> G[runner handshake]
    G --> H[session visible to host client]
    A -. failure .-> X[reverse cleanup + recovery journal]
    B -. failure .-> X
    C -. failure .-> X
    D -. failure .-> X
    E -. failure .-> X
    F -. failure .-> X
    G -. failure .-> X
```

lease 记录已完成的资源阶段。release 和失败回滚都按逆序撤销；持久 ACL、shared grant、Firewall、desktop、AppContainer、runner 和 profile 状态在 cleanup 未完成时保留 journal，而不是报告一个虚假的成功。

## 9. Windows 原生隔离层

深度设计见 [`backends/windows/ARCHITECTURE.md`](backends/windows/ARCHITECTURE.md)、[`APP_CONTAINER.md`](backends/windows/APP_CONTAINER.md) 和 [`NETWORK_ISOLATION.md`](backends/windows/NETWORK_ISOLATION.md)。当前职责划分如下：

| 组件 | 机制 |
| --- | --- |
| identity/token | 专用账户 `LogonUserW`、primary token gate、Restricted Token、AppContainer/LPAC package identity。 |
| filesystem | workspace/read/write roots、private temp、DACL snapshot、shared ACL ledger、deny-read/deny-write bounded materialization。 |
| read isolation | `snapshot-acl`、`app-container`，以及 provider 缺失时明确拒绝的 `mxc` 选择。动态 AppContainer deny materialization 有 monitor 和 pending ACL intent。 |
| network | account/session scoped WFP ALE filters、offline/proxy-only、显式 loopback ports、owned AppContainer loopback exemption；旧 Defender backend 仅承担兼容清理。 |
| process tree | Job Object、kill-on-close、max process/output/timeout、受控 stdio 和 handle list。 |
| desktop/TTY | private Window Station/Desktop、participant ACL、ConPTY、resize 和 TTY stream。 |
| IPC | runner named pipe、control named pipe、PID/SID/integrity 认证、长度上限和 sequence 校验。 |
| profile/recovery | 独立 guardian、profile lease、creation-time 绑定、启动 reconcile、service state 和 recovery journal。 |

## 10. 生命周期与错误处理

### 10.1 成功路径

```text
connect transport
  -> capabilities/version check
  -> resolve profile
  -> resolve registered tool
  -> validate command/cwd
  -> build restricted environment
  -> create or reuse session
  -> spawn runner workload
  -> read Started/stdout/stderr/Exit
  -> release or sequentially reuse session
  -> close transport
```

### 10.2 失败路径

- profile、tool、cwd、environment 或 protocol 错误在创建 workload 前返回；
- 新 session 的 spawn/stdin/close-stdin 失败会 release session；
- timeout/cancel 调用 broker terminate；
- runner pipe disconnect、sequence 错误、身份错配或异常退出会使 session channel 失效，终止 Job 并持久化 recovery；
- host close 会遍历所有 session，先 terminate active workload，再 release，最后关闭 transport；
- 原始错误和 cleanup 错误均保存在 `HostError.cleanup_error` 中。

### 10.3 崩溃恢复

`recovery.rs` 持久化 policy hash、capability binding、ACL snapshots/pending intents、shared grants、temp、Firewall、desktop、AppContainer、runner PID/creation time、pipe 和 lifecycle。启动恢复根据 process instance identity、object identity 和 expected DACL 判断资源归属；外部 ACL/WFP drift 或不完整 journal 会保持 fail-closed。

profile guardian 在 broker 被强杀时继续配对卸载用户 profile；sidecar 则由 parent PID 退出触发 stop drain。新的 broker 只有在旧 lease 和 guardian 进入可解释终态后才允许重新 ready。

## 11. C ABI 与跨语言调用

`src/host_client_ffi.rs` 只包装高层 host client，不暴露 Windows authority：

- `HostAbiVersion` 明确协商 ABI major/minor 和 host protocol version；
- `HostHandle` 是 opaque handle，内部持有 `SandboxHost` 和可选 `WorkloadHandle`；
- `agent_sandbox_host_run_json` 接收 UTF-8 JSON argv 和绝对 cwd，不进行 shell 拼接；
- `agent_sandbox_host_next_event` 使用 polling，事件 JSON 写入 caller-owned buffer；buffer 太小时先返回 required length；
- `agent_sandbox_host_free` 对 null 安全，并执行 best-effort terminate/release/close；
- 所有 extern 函数在 ABI 边界 `catch_unwind`，Rust panic 不穿过 C ABI；
- 不跨 ABI 暴露 Rust `String`、`Vec`、trait、`Result` 或 native handle。

## 12. 安全声明与当前限制

### 已实现的硬边界

- 本地执行不绑定 HTTP、gRPC、WebSocket 或 loopback TCP；
- service/sidecar 都使用 authenticated named pipe；
- control frame 和 runner frame 都有版本、长度上限、request/sequence/session 绑定；
- peer identity 使用 OS 真实 token，不信任请求体自报身份；
- policy reference 使用 ID + hash，constraints 只能收紧；
- tool roots、cwd、environment、runtime PATH 和 npm paths 都受 registered/trusted 配置约束；
- Job 默认收敛进程树，runner crash/pipe disconnect 不会继续让 workload 脱离 broker 控制；
- cleanup/recovery 失败不会被标记成成功，也不会回退到当前用户执行。

### 当前不能宣称的能力

当前 Windows 总体安全声明仍为 `enforcement=partial`，详见 [`SANDBOX_AVAILABILITY_REPORT.md`](SANDBOX_AVAILABILITY_REPORT.md)。已知限制包括：

- 普通 AppContainer 的平台默认读取授权可能超出 policy；
- 对象级 read confinement 仍需要 MXC 或文件系统 filter provider；
- MXC provider 未接入时选择 `mxc` 会 fail-closed，不回退到 snapshot ACL；
- LPAC 依赖必须由管理员显式 staging，未列出的 runtime 依赖保持拒绝；
- deny glob 是有界 materialization/snapshot，hard-link 仍是 path-based 限制；
- `LoadUserProfileW` provider 的跨物理断电原子性未声明；
- 外部 NIC、GPO、第三方 Firewall provider、IPv6 和代理组合仍需目标主机验证；
- 同一专用账户下的多个 session 有 capability/ACL/Job/desktop/pipe 隔离，但不应描述为互不信任的独立安全域；
- Linux/macOS backend 尚未实现，所有操作返回 unavailable/unsupported。

注意：低层 `WindowsFrontendBackend` 的 canonical capability projection 按当前实现声明 `partial`；`WindowsHostTransport` 为高层 host protocol version check 提供 Windows capability snapshot，但 broker 的实际安全姿态仍以 service `--print-security-posture` 和管理员 provisioning/e2e 证据为准。两者不是新的权限边界，也不应替代 broker posture。

## 13. 部署与运行

根 workspace 当前只有 serde、serde_json、uuid 等本地契约依赖；HTTP/gRPC/WebSocket runtime 依赖已删除。常用回归命令：

```powershell
cargo fmt --all -- --check
cargo test --workspace --locked --all-targets
cargo clippy --workspace --all-targets -- -D warnings
```

host client 的 service mode 需要管理员预先安装和启动 Windows Service，并提供：

- provisioning config；
- policy catalog；
- setup marker 和 runner SHA-256；
- machine DPAPI credential；
- 专用账户、profile、capability registry；
- WFP/Firewall 配置；
- control pipe 名、caller SID 和最低 integrity。

sidecar mode 需要 host 侧提供绝对 broker image 和 trusted config 路径；broker 进程由 host client 启动，不接受 Agent 动态扩展 authority。

根 `agent-sandbox --print-interface` 现在只输出 host protocol、支持的 transport 和 backend capability 摘要，不启动任何 listener。Windows broker 额外支持 `--print-security-posture`、`--audit-recovery`、`--install-service`、`--uninstall-service`、`--service` 和 `--sidecar` 角色。

## 14. 验证与证据

测试分为四层：

1. **root host client**：command/cwd 校验、environment allowlist、tool roots、session reuse、duplicate workload、timeout/cancel、cleanup error、C ABI buffer 和 no-fallback 行为；
2. **Windows protocol/portable**：ControlFrame v2、request/reply sequence、policy catalog、runner IPC、recovery journal；
3. **Windows native**：token、AppContainer、ACL、desktop、Job、pipe、ConPTY、profile、WFP 和 listener lifecycle；
4. **管理员 E2E**：service/sidecar、random private pipe、parent death、broker crash recovery、unauthorized peer、policy hash mismatch、registered tool roots、stdin/CloseStdin、resize、timeout/cancel 和无 TCP listener。

兼容性矩阵和 SCM 证据见：

- [`backends/windows/COMPATIBILITY_MATRIX.md`](backends/windows/COMPATIBILITY_MATRIX.md)
- [`backends/windows/SCM_LIFECYCLE.md`](backends/windows/SCM_LIFECYCLE.md)
- [`backends/windows/README.md`](backends/windows/README.md)
- [`SANDBOX_AVAILABILITY_REPORT.md`](SANDBOX_AVAILABILITY_REPORT.md)

## 15. 扩展规则

### 新增平台 backend

实现根 `SandboxBackend`，同时提供明确的 `BackendCapabilities` 和 `SecurityModel`。没有强证明的 domain 必须返回 `partial`、`unavailable` 或 `fail-closed`；不能为了让 host client 继续工作而使用 ambient user 或伪造 strong assurance。平台 adapter 应实现 `HostTransport`，而不是把平台细节加入 `SandboxHost`。

### 新增 host client 功能

优先扩展高层 `SandboxHost`/`WorkloadHandle` 和 `HostTransport`。新增的 broker 操作必须继续复用 ControlFrame v2，并在 broker 侧完成 caller/session ownership、policy hash 和 bounded input 校验；不应为 Agent 暴露 native authority。

### 新增 Windows provider

provider 必须接入 coordinator 的显式阶段、`ResourceLease`、recovery journal、health check 和逆序 cleanup。任何新 ACL、Firewall、profile 或 runtime mutation 都必须有 pending/recovery 记录和外部 drift 检查。

### 协议与 ABI 版本

- host client protocol 当前为 `1`；
- host C ABI 当前为 major `1`、minor `0`；
- Windows control protocol 当前为 `2`；
- runner IPC protocol 当前为 `1`。

新增字段优先 additive；改变 control frame 语义、host lifecycle 或 ABI ownership 时，应提升对应版本。旧的远程 API 不属于兼容目标，不应以隐式 fallback 重新引入。

## 16. 代码导航

- 主入口：[`src/host_client.rs`](src/host_client.rs)
- C ABI：[`src/host_client_ffi.rs`](src/host_client_ffi.rs)
- 可移植模型：[`src/lib.rs`](src/lib.rs)
- Windows host adapter：[`backends/windows/src/host_client.rs`](backends/windows/src/host_client.rs)
- ControlFrame：[`backends/windows/src/control.rs`](backends/windows/src/control.rs)
- Runner IPC：[`backends/windows/src/ipc.rs`](backends/windows/src/ipc.rs)
- Broker service：[`backends/windows/src/service_host.rs`](backends/windows/src/service_host.rs)
- Broker application：[`backends/windows/src/windows_backend/service_application.rs`](backends/windows/src/windows_backend/service_application.rs)
- Coordinator：[`backends/windows/src/coordinator.rs`](backends/windows/src/coordinator.rs)、[`backends/windows/src/windows_backend/coordinator.rs`](backends/windows/src/windows_backend/coordinator.rs)
- Native providers：[`backends/windows/src/windows_backend`](backends/windows/src/windows_backend)
- 实现规格：[`HOST_LEVEL_CLIENT_IMPLEMENTATION_SPEC.md`](HOST_LEVEL_CLIENT_IMPLEMENTATION_SPEC.md)
- Windows 深度架构：[`backends/windows/ARCHITECTURE.md`](backends/windows/ARCHITECTURE.md)
- 可用性边界：[`SANDBOX_AVAILABILITY_REPORT.md`](SANDBOX_AVAILABILITY_REPORT.md)

