# Agent Sandbox 架构文档

> 文档版本：v1（与当前仓库实现同步）  
> 更新日期：2026-10-31  
> 适用范围：仓库根目录的跨平台 frontend、Windows backend、对外 API 和 SDK

## 1. 定位与设计目标

Agent Sandbox 是一个跨平台 Agent workload 沙箱。仓库把“调用方能看到的 session/workload 控制契约”和“平台如何实现隔离”分成两层：

- **frontend** 规定稳定的 session、policy、spawn、event、stdin、terminate、release 和 capability 接口。
- **backend** 在受信边界内把这些接口映射到操作系统身份、文件系统、网络、进程、桌面、IPC 和恢复机制。

核心设计目标是：

1. 调用方只使用 UUID、策略引用、事件和 `SecurityModel`，不能提交 SID、ACL mask、native handle、密码或 provider 私有对象。
2. 每一次隔离能力都必须显式报告 assurance、mechanism 和 limitation；能力缺失时拒绝操作，不能静默退回 ambient user。
3. 对外 HTTP、WebSocket、gRPC 三种入口共享同一个 `AgentSandbox<B>`，避免协议之间出现不同的授权和生命周期语义。
4. Windows session 创建采用有序事务。任何中间阶段失败都回滚已创建资源，只有 runner handshake 成功后才把 session 暴露给上层。
5. broker 崩溃、服务重启和部分清理失败都能通过持久化 lease/journal 进入可审计、可重试的恢复路径。

当前实现重点是 Windows；Linux 和 macOS crate 可以链接，但在没有可证明的隔离实现前，所有能力均返回 unavailable 并拒绝执行。

## 2. 总体拓扑

```mermaid
flowchart LR
    A[Agent / SDK] -->|Bearer token| F[Windows frontend server\nHTTP + WebSocket + gRPC]
    F -->|authenticated named pipe\nControlFrame| S[Windows Service / sandbox-broker]
    S --> C[ProvisionedServiceApplication]
    C --> PC[AuthorizedPolicyCatalog]
    C --> SP[SessionProvisioner]
    SP --> WC[WindowsCoordinatorBackend]
    WC --> N[Windows native primitives]
    N --> T[Account / Token / AppContainer]
    N --> FS[ACL / read isolation / temp]
    N --> NW[WFP / Firewall / loopback]
    N --> P[Job / Process / ConPTY / Desktop]
    N --> I[Named pipe / runner IPC]
    I --> R[sandbox-runner]
    R --> W[Workload process tree]

    S --> J[(Recovery registry / service state)]
    S --> G[Profile guardian]
    F -.->|portable contract| L[AgentSandbox<B>]
```

部署有两个控制面：

- **外部控制面**：`sandbox-frontend-server` 对 Agent 暴露统一 v1 API。它只持有 bearer token 和一个已经认证的 Windows control-pipe transport。
- **受信控制面**：`sandbox-broker` 运行在 Windows Service/SCM 管理的受信进程中，负责 policy authority、身份、ACL、Firewall、runner 和 recovery。Agent 请求不能越过该层直接调用 Windows 原语。

在不需要真实 Windows Service 的单元测试或协议测试中，可以使用 `InMemoryBroker` 或注入 `WindowsControlTransport` 的 fake transport；这些实现同样不会在 ambient user 下执行命令。

## 3. 仓库分层

| 层 | 主要位置 | 责任 |
| --- | --- | --- |
| Portable domain / frontend | [`src/lib.rs`](src/lib.rs) | 定义 `SandboxBackend`、`AgentSandbox`、policy/session/workload/event/error/capability 数据模型，并维护 session ownership。 |
| Service adapters | [`src/service.rs`](src/service.rs) | 认证、HTTP/JSON 路由、WebSocket envelope、gRPC protobuf 映射；所有入口调用同一个 frontend coordinator。 |
| Versioned contracts | [`proto/agent_sandbox.proto`](proto/agent_sandbox.proto)、[`schema/agent-sandbox.openapi.json`](schema/agent-sandbox.openapi.json) | 对外协议的机器可读来源；Rust 构建时生成 gRPC server/client 类型。 |
| Cross-language SDK | [`sdk`](sdk) | Python、TypeScript、Go 的轻量 HTTP client；不暴露 Windows 私有字段。 |
| Windows portable broker layer | [`backends/windows/src/api.rs`](backends/windows/src/api.rs)、`policy.rs`、`ipc.rs`、`control.rs` | Windows broker 的策略快照、错误、IPC/control frame 和测试替身；这些模块本身尽量不直接执行特权 Windows API。 |
| Windows orchestration | [`backends/windows/src/coordinator.rs`](backends/windows/src/coordinator.rs)、`windows_backend/service_application.rs` | 把 policy catalog、session lease、资源顺序和 native provider 组合起来，提供 service-ready 后的 session/workload 操作。 |
| Windows enforcement | [`backends/windows/src/windows_backend`](backends/windows/src/windows_backend) | 账户/token、AppContainer、ACL、read isolation、WFP、private desktop、Job、进程、ConPTY、named pipe、profile guardian 等原语。 |
| Service lifecycle / recovery | `service_host.rs`、`service_state.rs`、`recovery.rs`、`capability_registry.rs` | SCM 状态、readiness gate、启动恢复、资源 lease、stale capability 回收和安全诊断。 |
| Binaries | `src/bin`、`backends/windows/src/bin` | interface introspection、交互终端、broker、runner、frontend facade。 |
| Other backends | [`backends/linux/src/lib.rs`](backends/linux/src/lib.rs)、[`backends/macos/src/lib.rs`](backends/macos/src/lib.rs) | 显式 unavailable/fail-closed 占位实现。 |

## 4. Portable frontend 设计

### 4.1 核心抽象

`src/lib.rs` 中的 `SandboxBackend` 是平台适配的最小接口：

```text
capabilities()
create_session(CreateSessionRequest) -> Session
spawn(SpawnRequest) -> Workload
poll_event(SessionId) -> SandboxEvent
write_stdin(SessionId, bytes)
terminate(SessionId, reason)
release_session(SessionId)
```

`AgentSandbox<B>` 持有 backend 和 `BTreeMap<SessionId, Session>`。它负责：

- 在成功创建 session 后登记 session ownership；
- 对 spawn、event、stdin、terminate、release 先检查 session 是否存在；
- release 成功后删除 frontend 中的 session 记录；
- 把 backend 的结构化错误原样向服务层传递。

策略授权、路径校验、Windows identity 和 ACL 操作不在这个薄 coordinator 中完成，而由受信 backend/broker 完成。这保证 frontend 不会成为绕过平台授权的第二个策略实现。

### 4.2 可移植安全模型

`BackendCapabilities.security` 由九个 domain 组成：`Identity`、`FilesystemWrite`、`FilesystemRead`、`Network`、`ProcessTree`、`InteractiveDesktop`、`ControlTransport`、`CrashRecovery` 和 `RuntimeDependencies`。每个 domain 返回：

- `assurance`：`strong`、`partial`、`unavailable` 或 `fail-closed`；
- `mechanism`：实现机制的摘要；
- `limitations`：调用方必须理解的边界。

调用方应把 `unavailable` 和 `fail-closed` 当成硬边界，而不是尝试降低安全要求继续运行。Windows 当前整体 enforcement 为 `partial`，原因包括普通 AppContainer 的平台读取授权、对象级 read confinement、MXC/provider 依赖和 profile provider 的跨断电原子性仍有明确限制。

### 4.3 Policy 与约束

公共 `Policy` 包含 workspace、read/write roots、deny read/write、network、process limits 和允许注入的环境变量。`SessionConstraints` 只允许收窄已登记策略：

- read/write roots 必须是 registered grant 的子路径；
- max processes、output bytes、timeout 只能降低；
- `offline` 和 `disable_local_binding` 只能增加限制；
- 环境变量只能从 allow list 中进一步筛选。

Windows Service 通常要求 `PolicySource::Registered { id, hash }`，不接受 Agent 直接提交可以扩张权限的 inline policy。policy hash 贯穿 session、runner handshake 和 recovery lease，作为授权版本的稳定身份。

## 5. 对外服务边界

### 5.1 认证与并发模型

`src/service.rs` 的 `serve` 同时绑定 HTTP 和 gRPC listener，并为 WebSocket 复用 HTTP listener。三种入口共享：

```text
Arc<Mutex<AgentSandbox<B>>>
```

每个请求先验证 `Authorization: Bearer <token>`；没有匿名模式。HTTP handler、WebSocket dispatcher 和 gRPC service 都只通过这个共享 coordinator 操作 session，因此 session ownership 和错误映射一致。

### 5.2 HTTP/JSON 与 WebSocket

HTTP v1 路由如下：

| 方法 | 路径 | 语义 |
| --- | --- | --- |
| GET | `/v1/capabilities` | 查询 backend capability/security model |
| POST | `/v1/sessions` | 创建 session |
| POST | `/v1/sessions/{id}/workloads` | 启动 workload |
| GET | `/v1/sessions/{id}/events` | 轮询一个事件；没有事件时返回 `NoEvent` |
| POST | `/v1/sessions/{id}/stdin` | 写入 stdin bytes |
| POST | `/v1/sessions/{id}/terminate` | 终止 session workload |
| DELETE | `/v1/sessions/{id}` | 释放 session 及其资源 |
| GET | `/v1/stream` | 升级到 WebSocket |

WebSocket 使用带 `op` 和 `request` 的 JSON envelope，操作名与上表一一对应：`capabilities`、`create_session`、`spawn`、`poll_event`、`write_stdin`、`terminate`、`release_session`。响应统一为 `{ ok, result, error }`。

### 5.3 gRPC

`proto/agent_sandbox.proto` 定义 `agent.sandbox.v1.AgentSandbox` service，方法与 HTTP 对齐。`build.rs` 使用 vendored `protoc` 和 `tonic-prost-build` 生成 Rust 类型；协议源文件变化会触发重新生成，从构建阶段阻止未记录的协议漂移。

### 5.4 错误语义

`SandboxError` 至少带有 stage、message、backend 和 retryable。HTTP 映射规则为：授权失败 401/403、未知 session 404、未实现 501，其余结构化输入和 backend 错误为 400。gRPC 将 stage 映射到对应 `Status`，不会把 SID、密码、native handle 或 ACL mask 写入公共错误。

## 6. Windows backend 分层

### 6.1 Broker API 与策略解析

`backends/windows/src/api.rs` 保留 Windows broker 的内部 session/workload API 和 `InMemoryBroker` 测试实现。`policy.rs` 将可变输入解析为不可变 `PolicySnapshot`，执行 Windows 路径规范化、设备路径/reparse/越界路径检查并计算 SHA-256 policy hash。

`policy_catalog.rs` 是管理员策略 authority：

1. 通过受保护文件读取 catalog；
2. 校验 schema、ID、允许的 caller SID、路径数量和 control-plane protection；
3. 将 policy 解析成 hash 固定的 grant；
4. 根据 control-pipe peer SID 授权 policy reference；
5. 应用 session constraints，只生成比原 grant 更窄的有效 policy。

`setup.rs`/`provisioning.rs` 加载版本化 setup marker，并把 marker 中记录的 runner SHA-256 与真实 runner image 绑定。runner 只能来自绝对路径、普通非 symlink/reparse 文件，且 hash 不匹配时拒绝启动。

### 6.2 SessionProvisioner 的事务顺序

`coordinator.rs` 规定唯一的 session provisioning 顺序：

```mermaid
flowchart TD
    A[Verify host setup] --> B[Bind capability identities]
    B --> C[Create private temp]
    C --> D[Apply ACL and read/write isolation]
    D --> E[Apply Firewall/WFP plan]
    E --> F[Create runtime token / desktop / Job / pipe]
    F --> G[Runner handshake]
    G --> H[Expose ProvisionedSession]
    A -. failure .-> X[Reverse cleanup + retain recovery lease]
    B -. failure .-> X
    C -. failure .-> X
    D -. failure .-> X
    E -. failure .-> X
    F -. failure .-> X
    G -. failure .-> X
```

`ResourceLease` 记录每一个已完成阶段。失败时只清理已经获得的资源；清理错误与原始错误合并返回。成功的 `ProvisionedSession` 同时持有公共 `Session` 和内部 lease，release 时按逆序撤销。

### 6.3 Native enforcement providers

`windows_backend` 下的 provider 按职责拆分：

| Provider | 主要职责 |
| --- | --- |
| `account.rs` / `token.rs` / `app_container.rs` | 专用账户登录、primary token 检查、Restricted Token、AppContainer/LPAC identity 和 package SID。 |
| `acl.rs` / `read_isolation.rs` | workspace/read/write ACL、deny-read/deny-write materialization、DACL snapshot、对象身份核对和 drift 检测。 |
| `wfp.rs` / `firewall.rs` / `loopback.rs` | Offline、ProxyOnly、local binding 和按账户/会话匹配的 WFP/Firewall 规则。 |
| `job.rs` / `process.rs` | Job Object 的 kill-on-close、进程数/资源限制、受控 handle list、显式 stdio 和进程树生命周期。 |
| `desktop.rs` / `pty.rs` | private desktop、window station ACL、ConPTY、resize 和 TTY stream。 |
| `pipe.rs` / `control.rs` | runner IPC、control pipe、message mode、超时、frame size、peer PID/SID/integrity 校验。 |
| `profile.rs` / `impersonation.rs` | 账户 profile lease、guardian、加载/卸载配对和 token context 恢复。 |
| `trusted_file.rs` / `secret.rs` | 受保护 authority 文件读取、machine DPAPI secret 和内存清零。 |

这些 provider 只接受 broker 已验证的值；不把 Agent 请求中的账户名、SID、ACL mask、可执行文件路径或密码当作 authority。

## 7. Windows 服务与 control pipe

### 7.1 进程角色

| 进程 | 角色 |
| --- | --- |
| `sandbox-frontend-server` | 读取受保护的 bearer token，通过 `WindowsControlPipeTransport` 连接服务，然后提供公共 HTTP/WS/gRPC facade。拒绝命令行 token。 |
| `sandbox-broker` | SCM service authority。加载 provisioning config、DPAPI 密码、policy catalog 和 setup marker，执行 coordinator、control pipe dispatch 和 recovery。 |
| `sandbox-runner` | 运行在 broker 创建的受限 token/AppContainer 下，接收首个 `SpawnRequest`，启动 workload 并把 stdout/stderr/Exit/Error 回送给 broker。 |
| `sandbox-terminal` | 仅用于交互式试用的 WebSocket client，负责创建 session、发送输入、轮询事件、处理 EOF/terminate/release。 |

### 7.2 ControlFrame

受信 control plane 使用版本化、request-id、sequence、session-id 绑定的长度前缀 JSON frame。`control.rs` 提供 `ControlFrame`、`ControlFrameDecoder`、`ControlMessage` 和 `ControlReplyFrame`；单帧上限为 1 MiB，支持 named pipe 分片读取。

服务端先通过 named pipe 取得真实 client PID，再读取 token user SID 和 integrity RID，与 provisioning 配置中的 allowlist 比较。请求体内自报的身份不会被信任。认证失败、sequence 回退、request-id 不匹配和非预期 session 都直接返回 IPC 错误。

### 7.3 Runner IPC

`ipc.rs` 定义 runner frame：包含 protocol version、monotonic sequence、session ID 和 `IpcMessage`。首帧必须是 `SpawnReady`，并匹配预期 PID、policy hash 和 runner image hash。`IpcEventValidator` 继续校验：

- session ID 与 sequence 单调递增；
- 同一 session 不得并发 Spawn；
- workload 必须经过 Started/Exit 或 Error 终态；
- stdout 与 stderr 共享 max output bytes；
- 终态后不得再出现输出事件。

runner runtime 支持 pipe 和 ConPTY 两种模式。TTY 失败不会静默降级为普通 pipe；ConPTY 会把 stderr 合并到 stdout，关闭输入表示 hangup。超时、输出预算超限、pipe 断开和 runner crash 都会终止 workload Job，并只发送一个终态错误。

## 8. 关键生命周期

### 8.1 创建 session

```mermaid
sequenceDiagram
    participant A as Agent
    participant F as Frontend facade
    participant B as Broker service
    participant C as Catalog/Coordinator
    participant W as Windows providers

    A->>F: POST CreateSession(agent_id, policy_ref, constraints)
    F->>B: Hello / CreateSession over authenticated pipe
    B->>C: validate peer + authorize policy_ref
    C->>W: verify setup, bind capability, temp, ACL, Firewall, runtime
    W-->>C: runner handshake success
    C-->>B: ProvisionedSession + policy hash
    B-->>F: Session
    F-->>A: Session + SecurityModel
```

任一阶段失败都不返回可用 session；cleanup 失败会保留 recovery lease，服务保持 degraded/fail-closed。

### 8.2 Spawn 与事件

1. frontend 先检查 session ownership；Windows service 再检查 session lease 和 policy hash。
2. coordinator 重新校验 cwd、argv、environment、TTY 和动态 deny snapshot。
3. broker 向 runner 发送 `SpawnRequest`；runner 在受限 token、Job 和可选 ConPTY 下创建 workload。
4. runner 发送 `SpawnStarted`，随后发送 stdout/stderr，最后发送 Exit 或 Error。
5. broker 校验 frame 后映射为 portable `SandboxEvent`；客户端通过 HTTP poll、WebSocket op 或 gRPC `PollEvent` 消费。

同一 runner session 可以顺序运行多个 workload；前一个 workload 必须完成终态后才能开始下一个。

### 8.3 Terminate / release

- `terminate` 先请求 workload graceful stop，超时后关闭 Job tree；随后关闭 pipe/ConPTY 和 monitors。
- `release_session` 撤销 runner/runtime、desktop、Firewall、ACL、temp、capability binding，并最终删除 recovery lease。
- 服务停止时枚举 active sessions，执行 grace terminate，再 shutdown coordinator；清理的第一处错误会使 service state 保持 degraded。

### 8.4 崩溃恢复

`recovery.rs` 持久化每个 session 的 policy hash、capability bindings、temp、ACL snapshots、pending ACL、shared grants、Firewall plan、desktop、AppContainer、runner PID/creation time 和 pipe 信息。写入采用 temp file + flush + atomic replace。

启动流程是：

1. service host 报告 `starting`，建立 heartbeat；
2. trusted-file gate 读取 setup、policy catalog、capability registry 和 recovery registry；
3. 按 PID creation time、object identity、DACL expected state 和 lease lifecycle 识别 stale 资源；
4. guardian 配对卸载账户 profile，Job 终止孤儿 workload，恢复 ACL/Firewall/capability；
5. 只有 recovery 完整且健康检查通过后才发布 `ready`；否则进入 `degraded`，拒绝创建 session。

profile guardian 是独立进程，持有目标 profile 的原生引用，不持有 workload Job。broker 被强杀时 guardian 继续完成 unload，避免 profile refcount 泄漏；新的 broker 会等待旧 guardian 和 lease 终态。

## 9. 安全边界与已知限制

### 9.1 已落实的边界

- public API 统一要求 bearer token；
- frontend 不暴露 SID、ACL mask、native handle、密码和 provider-private object；
- Windows control pipe 以真实 peer PID/token 认证，且 pipe 名来自 trusted provisioning config；
- registered policy 通过 ID + hash 绑定，constraints 只能收窄；
- runner image 必须绝对路径、非 symlink/reparse、SHA-256 匹配；
- 路径默认拒绝设备 namespace、越界 `..`、受保护 control-plane 目录和不受控 reparse；
- Job 默认 `KILL_ON_JOB_CLOSE`，runner crash/pipe disconnect 不会留下脱离 broker 的 workload；
- ACL mutation 先写入 pending snapshot，恢复前核对 volume serial/file index 和 expected DACL，发现外部 drift 则拒绝覆盖；
- 失败不会切换到当前登录用户继续执行。

### 9.2 当前明确的限制

调用方应从 capability/security response 读取限制，而不要假设“Windows backend = 完整隔离”。当前已知限制包括：

- Windows backend 的整体 enforcement 为 `partial`；
- 普通 AppContainer 的平台读取 grant 仍可能需要更强 provider；
- 对象级 read confinement、MXC provider 和 LPAC runtime 闭包不是默认可用能力；
- deny glob 是 bounded materialization/snapshot，hard-link 语义保持 path-based 边界；
- profile provider 的跨断电原子性、完整 refcount 和外部 NIC/GPO/provider 组合未被整体声明为强保证；
- Linux/macOS 尚未实现沙箱 backend，返回 unavailable；
- 交互式 ConPTY 的 stderr 合并和 hangup 语义与 pipe 模式不同。

## 10. 配置、部署与运行

根 workspace 使用 Rust 2024、rustc 1.85，成员包括 root frontend、Windows backend、Linux placeholder 和 macOS placeholder。常用检查：

```powershell
cargo test --workspace --locked --all-targets
cargo run -- --print-interface
```

Windows facade 启动后，HTTP/gRPC listener 只绑定配置地址；bearer token 从受保护的 `AGENT_SANDBOX_BEARER_TOKEN` 环境注入，不能放在命令行。典型形态：

```powershell
cargo run -p windows-agent-sandbox --bin sandbox-frontend-server -- `
  --pipe \\\.\pipe\agent-sandbox-control `
  --http 127.0.0.1:8790 `
  --grpc 127.0.0.1:8791
```

真正的 Windows deployment 还需要管理员 provisioning：专用账户、machine DPAPI credential、setup marker、policy catalog、runner hash、Firewall/WFP 状态、control-pipe allowlist 和受保护状态目录。SCM service 只在 setup、account、profile、host/recovery、endpoint、日志和 marker 都通过后进入 ready。

## 11. 观测、测试与证据

测试按层次组织：

- root crate：frontend ownership、HTTP auth/error mapping、gRPC conversion；
- Windows portable modules：policy normalization、catalog authorization、control/runner frame、recovery journal；
- Windows native tests：account/token、ACL、desktop、Job、pipe、ConPTY、WFP、profile guardian；
- integration/e2e scripts：SCM lifecycle、authenticated control pipe、frontend facade、兼容性矩阵、恢复和资源清理。

兼容性矩阵在 [`backends/windows/COMPATIBILITY_MATRIX.md`](backends/windows/COMPATIBILITY_MATRIX.md) 中维护；服务生命周期和 guardian 约束见 [`backends/windows/SCM_LIFECYCLE.md`](backends/windows/SCM_LIFECYCLE.md)。管理员验收脚本会把结构化结果写入 `target/`，失败清理保留 manifest，以便 `-CleanupOnly` 重试。

诊断输出只包含 stage、API、状态和摘要，不应包含密码、完整 command line、temp path、共享路径或其他 authority secret。`--print-security-posture` 和 recovery audit 面向管理员提供 capability/recovery 摘要，不替代真实 workload 隔离验证。

## 12. 扩展方式

### 新增平台 backend

1. 实现根 `SandboxBackend`，先完整返回 capability/security model；
2. 对每个不具备强保证的 domain 返回 `partial`、`unavailable` 或 `fail-closed`，不要伪装成 strong；
3. 将 policy authority、身份、资源生命周期和 recovery 放在 backend 的受信边界内；
4. 复用 `AgentSandbox` 和 `src/service.rs`，不要为每个平台复制公共 API；
5. 增加对应的 integration evidence，证明 session、workload、terminate、release 和 crash cleanup 的实际行为。

### 扩展公共协议

新增字段优先采用向后兼容的 additive 方式，保持 `agent.sandbox.v1` 的现有操作语义。删除或改变操作需要新 API version，同时更新 OpenAPI、protobuf、SDK 和 `--print-interface` 输出。

### 扩展 Windows provider

新的 native provider 必须接入 `SessionProvisioner` 的明确阶段、`ResourceLease` 和 recovery journal；必须有失败回滚、trusted input 校验、health check 和可审计的 capability limitation。provider 不应直接从 Agent 请求读取 authority 字段。

## 13. 代码导航

- 根契约：[`src/lib.rs`](src/lib.rs)
- HTTP/WS/gRPC：[`src/service.rs`](src/service.rs)
- gRPC schema：[`proto/agent_sandbox.proto`](proto/agent_sandbox.proto)
- HTTP schema：[`schema/agent-sandbox.openapi.json`](schema/agent-sandbox.openapi.json)
- Windows backend 入口：[`backends/windows/src/lib.rs`](backends/windows/src/lib.rs)
- Windows coordinator：[`backends/windows/src/coordinator.rs`](backends/windows/src/coordinator.rs)
- Windows service application：[`backends/windows/src/windows_backend/service_application.rs`](backends/windows/src/windows_backend/service_application.rs)
- Windows frontend adapter：[`backends/windows/src/frontend_adapter.rs`](backends/windows/src/frontend_adapter.rs)
- Control protocol：[`backends/windows/src/control.rs`](backends/windows/src/control.rs)
- Runner IPC/runtime：[`backends/windows/src/ipc.rs`](backends/windows/src/ipc.rs)、[`backends/windows/src/runner_runtime.rs`](backends/windows/src/runner_runtime.rs)
- Windows 原生实现：[`backends/windows/src/windows_backend`](backends/windows/src/windows_backend)
- Windows 设计说明：[`backends/windows/ARCHITECTURE.md`](backends/windows/ARCHITECTURE.md)
- 可用性边界：[`SANDBOX_AVAILABILITY_REPORT.md`](SANDBOX_AVAILABILITY_REPORT.md)

