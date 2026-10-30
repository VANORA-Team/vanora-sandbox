# Windows Agent Sandbox 架构文档

> 文档版本：0.1（基于仓库当前代码）  
> 生成日期：2026-10-29  
> 项目版本：`0.1.0`  
> 适用目录：`C:\Data\codes\Sandbox`

## 1. 文档目的与结论

本项目是一个面向 Windows 的 Agent workload 隔离执行沙箱。它不是普通的命令执行器，而是把一次 workload 执行拆成以下几层约束：

- 用不可变的 `PolicySnapshot` 表示一次会话的安全边界，并用 SHA-256 `policy_hash` 标识策略身份；
- 用专用 sandbox 账户、Windows Restricted Token、Capability SID、本地组、ACL、Firewall 规则、Private Desktop 和 Job Object 组成运行时隔离；
- 用 broker-owned runner 作为受限 token 下的长期子进程，通过随机命名管道接受控制并回传输出；
- 用一次性资源租约、原始 ACL 快照、Firewall 计划、回收日志和启动 reconcile 实现失败回滚与崩溃恢复；
- 所有 setup、策略、IPC、Windows API、进程和资源清理失败都返回结构化错误，并在无法证明隔离成立时拒绝 workload。

代码已经形成了完整的 Windows Service 生命周期和 Windows 原语串联骨架，但当前仓库仍有一个很重要的产品边界：`Broker` 是库层面的控制面抽象，当前真正的 Windows Service 进程还没有把它暴露成 Agent 可调用的 RPC/HTTP/named-pipe 控制端点。因此，本文将“已实现的执行与隔离内核”和“尚需接入的外部控制面”分开描述。

## 2. 系统范围与边界

### 2.1 系统负责的事情

系统负责在 Windows 主机上完成以下工作：

1. 读取并验证版本化 provisioning 配置、setup marker 和 runner 镜像；
2. 启动 Windows Service，并在 host 检查和恢复完成后才进入 `Ready`；
3. 为每个 session 解析策略，分配 capability 身份和独立临时目录；
4. 对 workspace、temp、deny-read 和 deny-write 对象应用、回读和回滚 ACL；
5. 为 sandbox 账户创建 account-scoped Firewall 规则；
6. 从 broker 持有的账户 token 派生 Restricted Token；
7. 创建 Private Desktop、Job Object、stdio 或 ConPTY 所需的 Windows 进程资源；
8. 启动固定路径、固定 hash 的 `sandbox-runner.exe`，完成 session/PID/policy/image hash 握手；
9. 通过 IPC 转发 Spawn、stdin、stdout、stderr、resize、terminate 和 Exit；
10. 在 service stop、pipe 断开、进程异常或主机重启后回收残留资源。

### 2.2 系统不负责的事情

当前版本不包含：

- Agent 到 Windows Service 的最终 RPC 协议、鉴权和多租户入口；
- 账户创建、密码轮换、目录预创建和生产环境 ACL provisioning 的安装器；
- 将 `Broker` trait 的所有操作映射到 service endpoint 的统一实现；
- 完整低盒对象级读取隔离。deny-read 仍然是有边界的路径快照加 ACL/轮询监控；
- AppContainer 模式已创建并回读真实低盒 token；普通 AppContainer 平台授权、deny glob 快照及 service 端到端验收仍是边界；MXC provider 尚未实现；
- provisioned service 身份下的 TTY/ConPTY 兼容性验收。runner workload 已支持独立创建 ConPTY，当前用户 token 下的输入、resize、退出排空和复用测试已通过；
- `preserve_descendants=true` 的真正 breakaway 语义。默认 Job Object 仍使用 `KILL_ON_JOB_CLOSE`，该请求会在策略中保留但不会绕过默认收敛行为。

## 3. 总体架构

### 3.1 运行时组件

```mermaid
flowchart LR
    A[Agent / 上层控制客户端] -->|Broker API 或未来 RPC adapter| B[Broker 控制面]
    SCM[Windows SCM] --> S[sandbox-broker --service]
    S --> H[ServiceHost / ServiceApplication]
    H --> C[SessionProvisioner]
    B --> C
    C --> W[WindowsCoordinatorBackend]

    W --> T[AccountToken + RestrictedToken]
    W --> G[LocalGroupCapabilityProvisioner]
    W --> ACL[ACL / deny-read materializer]
    W --> FW[WfpBackend / persistent ALE filters]
    W --> D[Private Desktop]
    W --> J[JobObject + Process]
    W --> P[NamedPipeServer]

    P <-->|IpcFrame JSON| R[sandbox-runner.exe]
    R --> L[受限 workload child]
    J --> L

    W --> RR[(recovery.json)]
    G --> CR[(capabilities.json)]
    H --> SS[(service-state.json)]
    H --> SM[(setup marker + runner hash)]
    H --> DPAPI[(DPAPI machine credential blob)]
```

### 3.2 分层关系

| 层 | 主要代码 | 作用 | 依赖方向 |
| --- | --- | --- | --- |
| 控制面 API | `src/api.rs`、`src/control.rs` | 定义 Broker、Session、SpawnRequest、版本化 control frame 和 peer identity 约束 | 依赖 policy/capability/error |
| 策略与身份 | `src/policy.rs`、`src/capability.rs` | 规范化输入、计算 hash、生成 capability key 和 temp | 不依赖 Windows backend |
| provisioning 状态 | `src/setup.rs`、`src/provisioning.rs`、`src/service_config.rs`、`src/service_state.rs` | 验证安装状态、runner 镜像、服务 readiness 和原子持久化 | 平台中立，Windows 服务调用 |
| 事务协调器 | `src/coordinator.rs` | 固定资源申请顺序、租约状态和失败清理 | 依赖抽象 `CoordinatorBackend` |
| Windows coordinator | `src/windows_backend/coordinator.rs` | 将抽象阶段连接到真实 Windows 资源和 runner | 依赖所有 Windows 原语 |
| Windows 原语 | `src/windows_backend/*.rs` | Token、ACL、Job、进程、Desktop、Pipe、Firewall、组、秘密和 control peer token 认证 | 只接受 broker 生成的输入 |
| Runner 协议 | `src/ipc.rs`、`src/runner_runtime.rs`、`src/bin/sandbox-runner.rs` | 进程间协议、握手、子进程启动和输出转发 | 依赖 API/error/Windows pipe |
| 服务宿主 | `src/service_host.rs`、`src/bin/sandbox-broker.rs` | SCM 安装、启动、停止、状态上报和 CLI 入口 | 依赖 service application |
| 恢复与登记 | `src/recovery.rs`、`src/capability_registry.rs` | 原子资源日志、stale lease/group reconcile | 依赖 capability/ACL/firewall |

### 3.3 平台条件

- crate 名称：`windows-agent-sandbox`；库名：`agent_sandbox`；edition：Rust 2024；最低 Rust：1.85；
- `windows_backend`、`service_host`、`recovery` 在 `cfg(windows)` 下启用；非 Windows 构建可以运行协议和策略测试，但 broker/runner CLI 会以退出码 `78` fail-closed；
- Windows 依赖 `windows-sys` 和 `windows` 两套绑定：前者主要用于低层 Win32，后者用于 Windows Firewall COM API；
- 通用依赖包括 `serde`/`serde_json`、`sha2` 和 `uuid`。

## 4. 关键模块说明

### 4.1 控制面 API：`src/api.rs`

`Broker` trait 定义了控制面最小操作集：

```text
create_session(policy, agent_id) -> Session
spawn(SpawnRequest) -> SpawnResponse
terminate(session_id, reason)
get_status(session_id) -> Session
release_session(session_id)
```

`Session` 向调用方返回：

- `session_id`：UUID；
- `policy_hash`：该 session 固化的策略身份；
- `backend`：当前只有 `windows-elevated`；
- `enforcement`：`full` 或 `partial`；
- `limitations`：例如 deny glob 是启动快照、hard link 是路径级限制；
- `capabilities`：broker 生成的 key 集合，不直接暴露 Windows SID；
- `temp_path`：可选的 session 私有临时目录。

`InMemoryBroker` 是协议和测试实现，负责策略解析、session 记录和 temp 生命周期，但故意不执行 workload。即使 `setup_ready=true`，它的 `spawn` 也返回 `ProcessCreate` 错误，不能回退到当前用户 token。

当前生产入口 `ProvisionedServiceApplication` 持有的是 `SessionProvisioner<WindowsCoordinatorBackend>`，并暴露 broker-owned 的 create/release/Spawn、事件、stdin、resize、terminate 包装方法。`ControlPeerAuthenticator`、`ControlPipeServer` 和 service host dispatch 已把它们接到可选的 authenticated named-pipe endpoint；仍需在真实 provisioned host 上验证 client/session/event lifetime 和多客户端并发语义。

### 4.2 策略解析：`src/policy.rs`

策略输入由以下字段组成：

- `workspace`；
- `readRoots`、`writeRoots`；
- `denyRead`、`denyWrite`；
- `network.mode`（`offline` 或 `proxy-only`）、`proxyPorts`、`allowLocalBinding`；
- `process.tty`、`preserveDescendants`、`maxProcesses`、`maxOutputBytes`、`timeoutMs`；
- `environment.allow`。

`Policy::resolve()` 会：

1. 将 Windows 路径统一为绝对、规范化、大小写不敏感的 canonical lexical 形式；
2. 拒绝相对路径、设备路径、`\\?\`、`\\.\`、`GLOBALROOT` 语义、NUL 和越界 `..`；
3. 排序去重 roots/deny 列表，规范化环境变量名为大写，排序 proxy ports；
4. 验证 workspace 被 read/write roots 覆盖；
5. 拒绝 denyRead/denyWrite 删除 workspace 或允许 root 的矛盾配置；
6. 验证端口非零且唯一，proxy-only 至少有一个 proxy port；
7. 验证环境变量名格式、`maxProcesses > 0`；
8. 对规范化后的 JSON 计算 SHA-256，产生不可变 `PolicySnapshot`。

`PolicySnapshot` 是 session 的策略真相源。后续的 `cwd`、环境变量、TTY、deny-read 快照和 runner handshake 都必须与这份快照关联，错误中会携带 `policy_hash`。

### 4.3 provisioning 与 runner 镜像

`SetupMarker` 是“安装已完成”的版本化断言，不是权限本身。它包含：

- schema/runtime 版本；
- offline/online 账户名；
- Firewall 规则版本；
- proxy 端口和本地绑定选项；
- 已安装 runner 的 SHA-256。

`SetupSnapshot::load` 解析并重新校验 marker；`write_atomic` 会再次 resolve、写入临时文件、`sync_all`，然后使用原子替换。未知 JSON 字段、错误 schema、账户名控制字符、重复端口、非 SHA-256 hash 都会拒绝。

`RunnerImage::verify` 要求 runner 是绝对路径、普通非 symlink 文件，Windows 下还拒绝 reparse point；它会读取完整文件，计算 SHA-256 和字节数，并 canonicalize 路径。`ProvisioningState::load` 将 marker hash 与实际 runner 文件 hash 绑定。

`ProvisioningConfig` 是 service 启动时读取的无密码配置，字段为：

```json
{
  "schema_version": 1,
  "runtime_version": "0.1.0",
  "marker_path": "C:\\ProgramData\\WindowsAgentSandbox\\setup.json",
  "runner_path": "C:\\ProgramData\\WindowsAgentSandbox\\sandbox-runner.exe",
  "protected_password_path": "C:\\ProgramData\\WindowsAgentSandbox\\password.dpapi",
  "account_name": "SandboxOffline",
  "account_domain": null,
  "temp_root": "C:\\ProgramData\\WindowsAgentSandbox\\temp",
  "recovery_registry": "C:\\ProgramData\\WindowsAgentSandbox\\recovery.json",
  "capability_registry": "C:\\ProgramData\\WindowsAgentSandbox\\capabilities.json",
  "service_state": "C:\\ProgramData\\WindowsAgentSandbox\\service-state.json",
  "firewall_group": "WindowsAgentSandbox",
  "control_pipe_name": "\\\\.\\pipe\\WindowsAgentSandboxBroker",
  "control_user_sid": "S-1-5-21-...",
  "control_min_integrity_level": 8192
}
```

所有路径必须是绝对路径。control pipe name 和 allowlisted client SID 必须成对配置；缺少它们时 service 不监听控制端点。密码通过 DPAPI machine scope 保存，service 读取后进入会清零的 `SecretBytes`/`AccountPassword`，不进入配置文件和 service state。

### 4.4 事务协调器：`src/coordinator.rs`

`SessionProvisioner` 是与 Windows API 解耦的事务编排器，固定如下顺序：

```text
verify_host
  -> bind_capabilities
  -> create_temp
  -> apply_acl
  -> build/apply/verify FirewallPlan
  -> create_runtime
  -> runner_handshake
  -> expose Session
```

每一步成功后更新 `ResourceLease`。任何一步失败都会调用 backend cleanup，并把清理失败摘要追加到主错误。只有 runner handshake 成功后才返回 `ProvisionedSession`，因此“资源已创建但 session 已对外可见”不是合法状态。

释放阶段反向回收：runner/pipe → Firewall → ACL snapshots → temp → desktop participant → capability bindings → recovery record。

### 4.5 Windows coordinator：`src/windows_backend/coordinator.rs`

`WindowsCoordinatorBackend` 管理每个 session 的 `WindowsLease`。租约包括：

- capability bindings；
- `SessionTemp`；
- ACL snapshots；
- Firewall plan；
- Restricted Token；
- Private Desktop；
- Named Pipe Server；
- runner `SpawnedProcess`、PID、pipe name；
- policy/hash、deny-read materialization 和 monitor；
- `AtomicU64` 控制序列号；
- `IpcEventValidator`；
- recovery lifecycle。

它在 `startup()` 中先执行 host verify，再执行 capability/recovery reconcile；两者都成功才把 `startup_ready` 置为 true。未 ready 时 `bind_capabilities` 直接拒绝新 session。

`verify_host()` 当前检查：

- account token 已取得真实 SID；
- setup 中的 runner 文件存在；
- Windows Firewall Domain/Private/Public profile 均启用；
- 保存经过验证的 provisioning state。

### 4.6 Capability、账户和本地组

`CapabilitySet` 由四类 key 组成：

- `workspace_key`：由 canonical workspace 稳定计算；
- `session_key`、`temp_key`、`network_key`：每个 session 随机生成。

`LocalGroupCapabilityProvisioner` 将 key 映射为 `AgentSandbox-*` 本地组，读取真实 group SID，把 sandbox account 加入这些组，再返回只对 broker 可见的 `CapabilityBindings`。workspace group 是 standing grant；session/temp/network group 可按本次 lease 的 created 状态回收。

创建组和加入成员是事务：中途失败会删除本次新建的组，已有组不会被误删。`capabilities.json` 记录 session、keys、bindings、workspace group 和临时组，用于 service 重启后的 stale group reconcile。

### 4.7 Token、Job 和进程

身份链路如下：

```text
DPAPI credential
  -> LogonUserW(LOGON32_LOGON_BATCH)
  -> AccountToken + token user SID
  -> CreateRestrictedToken(
       DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED,
       account/workspace/session/temp/network restricting SIDs
     )
  -> CreateProcessAsUserW
```

`RestrictedToken` 还会更新 token default DACL，使 broker 生成的 SID 能访问所需资源。`RestrictedToken::from_account_token` 只接受 broker 持有的 `AccountToken`，不接受 Agent 传来的裸 handle 或任意账户身份。

`JobObject` 默认设置 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，可附加 active process、进程内存、Job 内存和 CPU 时间限制。`ProcessSpec` 通过 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 只继承显式的三路 stdio；进程先以 suspended 状态创建，加入 Job 后才 Resume，防止 workload 在未纳入 Job 时运行。

非 TTY 模式使用 stdin/stdout/stderr 三路 pipe；TTY 模式使用 `ConPty` 和 pseudoconsole attribute。失败不会降级为普通 pipe。

### 4.8 ACL 和读取隔离

`apply_writable_root()`：

- 拒绝盘符根和 UNC share 根；
- 拒绝 reparse-point 目录；
- 捕获 root 与 parent 的原始 DACL；
- 给 workspace/temp capability SID 授予受限写权限；
- 在 parent 上拒绝 Everyone 的 `FILE_DELETE_CHILD`；
- 每一步回读并在失败时逆序恢复原 descriptor。

deny-read 流程为：

1. `materialize_deny_read()` 对 glob 做有 `max_depth`/`max_entries` 边界的展开；
2. 拒绝 symlink、reparse point 和 Windows hard-linked object；
3. 对 concrete path 捕获原始 DACL，给 account SID 写入 Deny Read ACE；
4. 将 materialization 和 snapshots 写入 session lease/recovery journal；
5. 每次 Spawn 前重新 materialize 并与初始 concrete path 集合比较；
6. `ReadIsolationMonitor` 默认每秒扫描，发生对象变化或扫描错误时把 session 标记为 changed，后续 Spawn 拒绝；
7. release 时逆序恢复 snapshots。

这是一种 bounded snapshot 方案，不能保证对未来新建对象、复杂 hard link/junction 关系或所有对象级访问提供完整隔离。AppContainer 模式的后台 monitor 只检测变化，下一次 Spawn 在 coordinator 线程中应用新 deny-read ACL 并先更新 recovery journal；journal-before-Spawn 已实现，ACL-before-journal 的 crash window 仍存在，且普通低盒仍保留平台授权，文档中的 limitation 必须随 session 返回给上层。

### 4.9 Firewall

`FirewallPlan::from_policy()` 生成 version 2 canonical WFP intent，hash 包含账户 SID、网络模式、排序去重后的端口和 local binding。旧 Defender 规则只能用于迁移清理，不能重新激活；其 broad block 会压过 loopback allow，混合地址族及 ANY+端口属性也不能表达原计划。

`WfpBackend` 在 ALE AUTH_CONNECT、RECV_ACCEPT、LISTEN 的 v4/v6 层各设置按用户 SID 匹配的 fallback block；同一 sublayer 中更高 filter weight 的 TCP permit 仅匹配指定 loopback 地址和端口。客户端匹配 remote port，监听/接收匹配 local port；绑定权限必须显式开启。所有对象持久化，关闭 engine 或 broker 崩溃不会撤掉 deny。

BFE 分配的高优先级 sublayer weight 与计划绑定后写入 providerData，并在事务提交前及后续 verify 中严格回读；filter verifier 检查完整 owned set、SID descriptor、条件、动作及 behavioral flags，只容许系统自动加入的 INDEXED bit。permit 不清除 action-write right，不能绕过其他 provider 的拒绝。

网络意图先写 journal，runner 先 suspended 创建、记录 PID/creation time，随后 Resume 和握手。release 在 Job/root 静止后才撤销过滤；失败保留 lease 与网络限制。`reconcile_stale` 仅清理自身 provider/旧 Defender group 的非活动 prefix，保留其他 namespace 和活动计划，失败阻止 readiness。AppContainer 出站 exemption 按唯一 package SID 合并、回读、撤销；inbound authorization 未配置时拒绝 local binding。详见 [NETWORK_ISOLATION.md](NETWORK_ISOLATION.md)。

### 4.10 Private Desktop

`PrivateDesktop` 创建 broker 选定的 `winsta0\\AgentSandbox-<session-id>` desktop，保存 participant DACL 原始 descriptor，并给 account SID 与 session SID 加 Allow ACE。回收或 recovery 时恢复原 DACL，再关闭 desktop handle。

`ProcessSpec.desktop` 只接受 broker 选择的 `window-station\\desktop` 形式，防止 Agent 注入任意 desktop 名称。

### 4.11 Named Pipe 与 IPC

协议位于 `src/ipc.rs`，线格式为：

```text
4 bytes little-endian payload length
JSON(IpcFrame)
```

`IpcFrame` 字段：`version`、`sequence`、`session_id`、`message`。当前协议版本为 `1`，单帧上限为 `1 MiB`。`FrameDecoder` 支持 partial read 和一次输入多个 frame。

消息类型包括：

| 消息 | 方向 | 作用 |
| --- | --- | --- |
| `SpawnReady` | runner → broker | 首帧握手，包含 PID、image hash、policy hash |
| `SpawnRequest` | broker → runner | 启动 workload |
| `Stdout` / `Stderr` | runner → broker | workload 输出 |
| `Stdin` / `CloseStdin` | broker → runner | 输入控制 |
| `Resize` | broker → runner | ConPTY 尺寸变化 |
| `Terminate` | broker → runner | 终止 workload |
| `Exit` | runner → broker | workload 退出码 |
| `Error` | 双向 | 结构化失败 |

Windows named pipe 侧使用随机名、`FILE_FLAG_FIRST_PIPE_INSTANCE`、message mode、overlapped I/O、连接/读写超时和 SDDL allow-list。服务在 accept 后读取 client PID，必须与刚创建的 runner PID 匹配。

握手不使用普通序列：首帧 `sequence=0`，要求 session id、PID、runner image hash 和 policy hash 全部一致。后续 runner event 必须严格递增；broker 端 `IpcEventValidator` 还会检查 session id、每个 workload 的 active/终态、stdout+stderr 预算和重复/重放。跨顺序 workload 保留全局 sequence、重置单 workload 预算；前一个 workload 未发送 Exit/Error 时再次 Spawn 会被拒绝。

### 4.12 Runner runtime

`sandbox-runner.exe` 不能直接作为普通命令执行：缺少 `--pipe`、`--session`、`--policy-hash` 或 `--image-hash` 时退出码为 `78`。正常启动后：

1. 连接 broker 创建的 named pipe；
2. 发送 `SpawnReady`；
3. 顺序处理多个 `SpawnRequest`，但同一时间只允许一个 active child；
4. 对 executable、cwd、argv、环境变量做第二次校验；
5. 使用受限 runner token 启动 workload；
6. 由独立线程读取 stdout/stderr；
7. stdout/stderr 经有界队列进入单一事件循环，`SpawnStarted` 先于任何输出；
8. 超出 `maxOutputBytes` 或 `timeoutMs` 时终止 workload Job，清理期间丢弃后续输出；
9. 等待进程退出、输出 EOF、ConPTY 关闭和输入线程关闭后，只发送一个终态 `Exit` 或 `Error`，session 可继续接受下一个 Spawn。

runner 自身是“受限执行代理”，不是第二个策略引擎。broker coordinator 仍会在发送 Spawn 前重新验证 policy、cwd、deny-read 快照、环境变量和 TTY。

## 5. 关键时序

### 5.1 Service 启动与 readiness

```mermaid
sequenceDiagram
    participant SCM as Windows SCM
    participant B as sandbox-broker
    participant App as ProvisionedServiceApplication
    participant C as WindowsCoordinatorBackend
    participant FS as setup/config/registries
    participant Win as Windows APIs

    SCM->>B: StartService / --service
    B->>FS: Load ProvisioningConfig
    B->>App: start()
    App->>FS: Load SetupSnapshot + runner image
    App->>FS: Read DPAPI protected credential
    App->>Win: LogonUserW(LOGON32_LOGON_BATCH)
    App->>Win: Build local-group capability provider
    App->>Win: Create NetFwBackend
    App->>C: startup(setup, active_sessions)
    C->>Win: Verify account SID, runner file, firewall profiles
    C->>FS: Reconcile stale capability/resource leases
    C->>FS: Write service-state=starting/ready
    C-->>App: startup ready
    App-->>SCM: SERVICE_RUNNING
```

若任一阶段失败，service state 写入 `degraded`，SCM 不进入 running，broker 不接受 workload。

### 5.2 创建 session

```mermaid
sequenceDiagram
    participant A as Agent/API adapter
    participant P as SessionProvisioner
    participant C as WindowsCoordinatorBackend
    participant G as Capability provider
    participant R as Runner/pipe

    A->>P: create session(policy)
    P->>P: Policy::resolve -> PolicySnapshot/hash
    P->>C: verify_host
    P->>G: bind capabilities
    P->>C: create private temp + ACL
    P->>C: apply ACL + deny-read materialization/monitor
    P->>C: build/apply/verify FirewallPlan
    P->>C: create RestrictedToken + PrivateDesktop
    P->>C: create pipe + runner Job/process
    C->>R: launch with session/policy/image hash
    R->>C: SpawnReady(seq=0)
    C->>C: validate PID/session/policy/image hash
    C-->>P: runner handshake success
    P-->>A: expose Session

    Note over P,C: 任一步失败 -> cleanup(ResourceLease) -> 不暴露 Session
```

### 5.3 Spawn、输出和退出

```mermaid
sequenceDiagram
    participant A as Agent/API adapter
    participant C as Coordinator
    participant R as sandbox-runner
    participant W as workload

    A->>C: SpawnRequest
    C->>C: check policy/cwd/env/TTY/deny-read
    C->>R: SpawnRequest(seq=n)
    R->>R: second validation + env_clear
    R->>W: Create child
    W-->>R: stdout/stderr
    R-->>C: Stdout/Stderr(seq++)
    C->>C: IpcEventValidator.accept
    A->>C: Stdin / Resize / Terminate
    C->>R: control frame
    R->>W: stdin/kill/resize
    W-->>R: exit
    R-->>C: Exit or Error
    C-->>A: event/status
```

## 6. 资源生命周期与恢复

### 6.1 Session 资源清单

| 资源 | 创建阶段 | 持有者 | 释放方式 | 崩溃后恢复 |
| --- | --- | --- | --- | --- |
| Capability local groups | bind | capability provider | revoke，临时组按 created 标志删除 | `capabilities.json` stale reconcile |
| Session temp | create_temp | `SessionTemp`/lease | `remove_dir_all` | recovery journal 删除 |
| Workspace/temp ACL | apply_acl/create_temp | ACL snapshots | 逆序 restore | recovery journal 恢复 descriptor |
| Firewall rules | apply_firewall | `FirewallPlan` | remove by stable names | recovery journal remove |
| Restricted Token | create_runtime | Windows lease | handle Drop | 进程/句柄关闭 |
| Private Desktop | create_runtime | Windows lease | restore DACL + close | descriptor recovery |
| Named Pipe | handshake | Windows lease | handle Drop/disconnect | runner/pipe stale record |
| Runner Job/process | handshake | `SpawnedProcess` | graceful terminate，超时 Job kill | recovery runner PID terminate |
| Read monitor | apply_acl | Windows lease | Drop + join worker | session lease 清理 |

### 6.2 原子持久化

以下状态文件都使用 schema version、`deny_unknown_fields` 或显式 validate、临时文件、flush/sync 和原子 replace：

- `setup.json`：安装 marker；
- `service-state.json`：`starting`、`ready`、`degraded`、`stopping`、`stopped`；
- `capabilities.json`：capability group lease；
- `recovery.json`：完整资源 lease。

`RecoveryLease` 记录 policy hash、bindings、temp path、ACL snapshots、Firewall plan、desktop descriptor、runner PID、pipe name、创建时间和 lifecycle（`provisioning`、`ready`、`terminating`、`exited`）。启动恢复顺序会先终止仍存活的 stale runner，再清理 Firewall、ACL、temp、desktop 和 capability，失败项保留在 journal 中等待重试。

### 6.3 Pipe 断开处理

`read_event()` 读取 pipe 失败时会检查 runner 是否仍在运行；如果仍在运行，立即终止其 Job，标记 lease 为 `exited`，持久化 recovery，再把 IPC 错误返回。这样可以避免 runner 脱离 broker 后继续在后台运行。

## 7. 安全模型与不变量

### 7.1 信任边界

```text
Agent / API client        不可信输入，不持有 Windows authority
        |
        v
Broker / Service           受保护的控制面，唯一创建 token、ACL、Firewall、Job 的主体
        |
        v
Restricted Runner          已受限 token 下的协议代理，只能使用 broker 已分配的资源
        |
        v
Workload child             最低权限执行目标，受 Job、ACL、Firewall、Desktop、stdio 约束
```

### 7.2 关键不变量

1. **不使用 ambient user fallback**：Windows backend、InMemoryBroker 和 CLI 在 setup/backend 不可用时都拒绝执行；
2. **策略不可变**：session 保存完整 `PolicySnapshot`，后续操作按 hash 关联；
3. **SID 来源单一**：account SID 来自 `LogonUserW` token user；capability SID 来自 broker 创建/读取的 local group；Agent 不能直接提交 SID 作为 authority；
4. **runner 身份绑定**：PID、session id、policy hash、image hash 和 protocol version 必须同时匹配；
5. **进程先入 Job 后运行**：创建 suspended，加入 Job 后 Resume；
6. **显式句柄继承**：只传递三路 stdio 或 ConPTY 端点；
7. **网络默认拒绝**：account-scoped outbound/inbound block 是计划的基础规则，loopback 是显式例外；
8. **ACL 失败可回滚**：写入前保存 descriptor，验证失败逆序恢复；
9. **资源未完全准备不暴露 session**：handshake 是 provision 的提交点；
10. **错误不泄露秘密**：`SandboxError` 不包含密码、完整环境块或命令参数；service state 只写 stage/API/message 摘要；
11. **持久状态可恢复**：所有跨重启资源都应有 registry/journal 记录，release 成功后才移除记录。

### 7.3 输入验证层次

同一输入可能经过多层检查：

- policy resolve：绝对路径、root 覆盖、网络、进程和环境策略；
- coordinator：session policy 下的 cwd、denyRead、环境变量、TTY 和 deny-read snapshot；
- runner runtime：绝对 executable/cwd、NUL、环境名称和值、单 active child；
- Windows primitive：SID、desktop、reparse point、ACL root、句柄和 API 返回值；
- broker event validator：session、sequence、终态和累计输出预算。

这种重复验证是有意设计：runner 或 IPC 任一层出现实现错误时，broker 仍有第二道边界。

## 8. 服务部署与运维

### 8.1 构建产物

```text
sandbox-broker.exe   Windows Service/SCM 入口
sandbox-runner.exe   受限 runner 入口
agent_sandbox        库：policy、API、coordinator、IPC、Windows backend
```

### 8.2 服务命令

```powershell
# 安装服务，config 路径必须是绝对路径
sandbox-broker.exe --install-service --config C:\ProgramData\WindowsAgentSandbox\provisioning.json

# SCM 启动的实际服务入口
sandbox-broker.exe --service --config C:\ProgramData\WindowsAgentSandbox\provisioning.json

# 删除服务
sandbox-broker.exe --uninstall-service
```

安装命令使用当前 executable 的绝对路径和显式 config 参数调用 `CreateServiceW`；安装本身不会绕过 readiness gate。

### 8.3 目录和权限建议

生产 provisioning 应先创建并锁定专用 sandbox 父目录，再配置 workspace/temp ACL。不要直接把盘符根、UNC share 根或含有 reparse chain 的目录交给 ACL 阶段。建议将以下文件放在只有 service 管理员和受保护 service account 可写的目录：

```text
setup.json
sandbox-runner.exe
password.dpapi
provisioning.json
capabilities.json
recovery.json
service-state.json
temp\\<session-id>\\
```

`provisioning.json` 不保存明文密码；DPAPI machine blob 的读取权限必须由安装阶段锁定。

### 8.4 就绪与故障观察

`service-state.json` 是首要 readiness 观测点：

- `starting`：正在验证 setup 或执行恢复；
- `ready`：host verify 和 recovery reconcile 均成功，可以接受 session；
- `degraded`：启动或运行中发生不可恢复/待重试错误；
- `stopping`：正在优雅终止活动 session。

`SandboxError` 统一包含 `stage`、`api`、可选 Win32 code、session id、policy hash、backend 和安全摘要，适合写入结构化日志。

## 9. 当前实现评估

### 9.1 已具备的强项

- 策略规范化和 hash 身份稳定，能避免同义输入产生不同 session 边界；
- coordinator 的资源顺序和 cleanup 事务清晰，已有故障注入测试；
- Windows token、Job、stdio、ACL snapshot、Firewall verify、Desktop DACL、named pipe handshake 均有明确的 fail-closed 检查；
- runner image 有固定路径和 SHA-256 绑定，不依赖 `PATH`；
- service startup gate、SCM stop drain、pipe disconnect kill 和 recovery registry 已形成闭环；
- `compatibility::compatibility_matrix()` 固化 PowerShell/cmd/Python/Node/CNG/DLL smoke 描述；管理员脚本只验证真实 SCM 生命周期和宿主依赖，不把 ambient 执行当作沙箱结果；
- registry 和 marker 采用原子写入，降低半写文件被误判为已完成状态的风险；
- 代码默认不把 capability SID 直接暴露给 Agent，降低权限身份混用风险。

### 9.2 当前最重要的缺口

1. **外部控制面仍需真实验收**：authenticated named-pipe endpoint、OS token 鉴权、Hello/sequence/replay gating 和 service dispatch 已落地；仍需在真实 host 验证客户端并发、事件订阅、取消幂等和断开恢复。
2. **读取隔离尚未完整验收**：AppContainer 分支已创建真实普通低盒并回读验证；LPAC 直接进程访问检查通过，LPAC runner child 创建仍报 Access Denied。仍需消除 deny glob 竞态和 ACL/journal crash window，并完成隔离身份兼容矩阵和重启恢复。
3. **TTY 仍需隔离身份验收**：runner 内部已贯通 ConPTY，当前用户下通过真实输入、resize、关闭、超时及顺序复用测试；仍需验证专用账户、private desktop 和未来低盒 token 下的行为。
4. **`preserveDescendants` 语义未实现**：当前 Job 默认 kill-on-close，产品应明确是删除该选项、实现安全的受控 breakaway，还是把它固定声明为不支持。
5. **安装/修复流程仍在 service 外部**：账户创建、密码轮换、local group standing grant、workspace 父目录 ACL 和 firewall drift 修复需要一个受保护 provisioning 工具或安装器。
6. **端到端 Windows 验证不足**：仓库现在提供管理员 SCM install/start/stop/crash-restart 脚本和兼容性矩阵预检；仍需要在真实 provisioned host 运行它，并记录真实 Firewall profile、非英文用户名、Unicode argv、PowerShell/cmd/Python/Node、长路径、GUI 初始化和多 workload 结果。
7. **并发策略需要显式化**：当前 `WindowsLease` 以 mutex 保护，runner 同一 session 只允许一个 active child；未来 RPC 层必须定义 session 级操作串行化、event backpressure、客户端断开和取消幂等。

## 10. 推荐的后续演进顺序

### P0：闭合产品控制面

- 新增 service 内部的 `Broker` 实现或 adapter；
- 选择受保护的客户端传输（建议继续使用 broker-owned named pipe 或本机 RPC，而不是开放监听端口）；
- 为 CreateSession/Spawn/Terminate/Release 加请求 id、调用方身份、超时、取消和事件流；
- 将 `SpawnResponse` 与现有 `send_spawn/read_event` 事件模型统一，避免库 API 和 Windows backend 两套语义。

### P1：完成策略执行一致性

- 为 denyWrite 的 concrete materialization、Deny ACE、snapshot、revalidate 增加真实管理员端到端矩阵；
- 在 provisioned service 下复验已贯通的 TTY/ConPTY、resize、stderr 合并和客户端事件语义；
- 为 `preserveDescendants` 给出明确的支持/拒绝结果；
- 将 policy limitations 从静态字符串升级为结构化 capability/limitation 枚举。

### P2：生产运维与验证

- 提供 provisioning/repair CLI：账户、DPAPI credential、目录、组、Firewall 和 service config 的幂等管理；
- 增加真实 Windows 集成测试和故障注入：SCM stop、断电、进程 kill、ACL 写入中断、Firewall COM 失败、pipe 超时、runner 替换；
- 增加权限审计和启动 drift 报告，特别是 account SID、local groups、service directory DACL、Firewall group 和 runner file identity；
- 为 recovery journal 增加保留时间、失败告警和人工修复工具。

## 11. 验证记录

在当前工作区执行：

```powershell
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

结果：

- `cargo test --locked`：75 个单元测试及 33 个真实 Windows 集成测试通过（2026-10-30）；
- `cargo clippy --all-targets --all-features -- -D warnings`：通过；
- 测试覆盖策略解析、路径边界、IPC frame、runner hash、setup marker、ACL 辅助逻辑、capability registry、recovery registry、Windows 原语输入校验和 coordinator rollback；
- 上述测试不证明 SCM、Firewall、专用账户 ACL、Private Desktop、隔离身份下 ConPTY 或跨重启恢复在目标生产主机上可用，后者需要 Windows 集成测试和受控 provisioning 环境。

## 12. 代码索引

| 主题 | 文件 |
| --- | --- |
| 公共 API、session、InMemory broker | [`src/api.rs`](src/api.rs) |
| 策略解析、路径和 hash | [`src/policy.rs`](src/policy.rs) |
| 事务协调器 | [`src/coordinator.rs`](src/coordinator.rs) |
| IPC frame、握手、事件验证 | [`src/ipc.rs`](src/ipc.rs) |
| runner image 验证 | [`src/runner.rs`](src/runner.rs) |
| runner workload loop | [`src/runner_runtime.rs`](src/runner_runtime.rs) |
| provisioning marker/config/state | [`src/setup.rs`](src/setup.rs)、[`src/provisioning.rs`](src/provisioning.rs)、[`src/service_config.rs`](src/service_config.rs)、[`src/service_state.rs`](src/service_state.rs) |
| Windows coordinator | [`src/windows_backend/coordinator.rs`](src/windows_backend/coordinator.rs) |
| token/account/secret | [`src/windows_backend/account.rs`](src/windows_backend/account.rs)、[`src/windows_backend/token.rs`](src/windows_backend/token.rs)、[`src/windows_backend/secret.rs`](src/windows_backend/secret.rs) |
| ACL/读取隔离 | [`src/windows_backend/acl.rs`](src/windows_backend/acl.rs)、[`src/read_isolation.rs`](src/read_isolation.rs) |
| Firewall | [`src/firewall.rs`](src/firewall.rs)、[`src/windows_backend/wfp.rs`](src/windows_backend/wfp.rs)、[`src/windows_backend/firewall.rs`](src/windows_backend/firewall.rs) |
| Capability/local groups | [`src/capability.rs`](src/capability.rs)、[`src/windows_backend/local_group.rs`](src/windows_backend/local_group.rs) |
| Job/process/ConPTY | [`src/windows_backend/job.rs`](src/windows_backend/job.rs)、[`src/windows_backend/process.rs`](src/windows_backend/process.rs)、[`src/windows_backend/pty.rs`](src/windows_backend/pty.rs) |
| Desktop/named pipe | [`src/windows_backend/desktop.rs`](src/windows_backend/desktop.rs)、[`src/windows_backend/pipe.rs`](src/windows_backend/pipe.rs) |
| Recovery | [`src/recovery.rs`](src/recovery.rs)、[`src/capability_registry.rs`](src/capability_registry.rs) |
| Windows Service/CLI | [`src/service_host.rs`](src/service_host.rs)、[`src/windows_backend/service_application.rs`](src/windows_backend/service_application.rs)、[`src/bin/sandbox-broker.rs`](src/bin/sandbox-broker.rs)、[`src/bin/sandbox-runner.rs`](src/bin/sandbox-runner.rs) |


### 控制事件轮询语义

service `ReadEvent` 调用 `poll_event`，使用 PeekNamedPipe 只读取已到达的完整消息。
无事件返回 `no_event`，不触发 timeout，也不持锁等待下一条事件；客户端负责延迟重试。
断连、runner 已退出或非法事件会终止 runtime 并持久化 recovery。
库的阻塞 `read_event` 保留原来的超时语义，不用于 service 控制请求。

### Service 持久诊断与单一状态发布

`service_diagnostics.rs` 提供 JSONL 生命周期事件，写入后 fsync，4 MiB 轮转并保留一份
备份。bootstrap 在加载配置前记录到 config 父目录，成功解析后由 configured service_state
指定运行期位置。只保存结构化失败元数据，不保存完整错误消息和敏感输入。
同一 broker 进程的 marker/log instance ID 保持一致。

Service host 负责 Starting/Ready/Stopping/Stopped/Degraded marker；宿主内 coordinator
关闭自己的 marker writer，避免提前覆盖 Ready 或创建不同 instance ID。启动事务在
application.start、endpoint prepare、日志及 marker 持久化完成后才允许 SCM Running。
任一步失败都会调用 stop 并记录失败，Ready 写入失败不再留下未清理 application。
standalone coordinator 的 startup_ready 也移到 ready marker 成功之后。

当前真实启动测试只覆盖配置读取失败与非 SCM 进程的 dispatcher 1063；完整 SCM 和
服务 session 0 行为仍需管理员验收。listener shutdown/join、长 startup checkpoint 和
Event Log 仍是待办。

### Control listener ownership

ServiceControlListener 在启动事务内创建暂停线程；SCM Running 后才激活，ready 失败时
Drop 可直接取消并 join 暂停线程。正常停止先 request_stop 阻止新请求并取消内核 I/O，
之后 join 再清理 application。NamedPipeServer 不会在取消后重新入队 I/O；每个调用者
负责等待自己的 OVERLAPPED completion，owner 保持句柄直到线程退出。

已经准入的同步业务 callback 仍需完成后才能 join；本阶段消除了管道 30 秒等待，尚未
为整个 provisioning 引入可取消上下文。7 项真实 Windows listener/pipe 测试通过，管理员
SCM、长启动 checkpoint 和跨重启资源恢复仍需各自验收。

### Reconcile 的进程身份与网络边界

startup 先从 recovery journal 读取 stale lease，再核对 PID + creation FILETIME 并等待
记录的 runner 退出，随后才回收 capability/Firewall/ACL。打开/查询/等待失败均拒绝
继续 cleanup。PID 复用表示旧实例已不存在，不终止新实例；旧记录缺创建时间而 PID
仍存活时拒绝自动处理。该策略依赖 provisioning 对 recovery journal 的保护。

Firewall Automation 集合使用 IEnumVARIANT，支持对象 VARIANT、及时 VariantClear，
检查 HRESULT 后再处理 fetched 数量。只读 inventory 已在当前宿主枚举 574 条规则；
这证明枚举路径可用，不证明管理员 rule apply/remove 和网络策略已正确生效。

RecoveryProgress 在批次结束时保存成功清理的删除结果与失败 lease，再将首个失败返回
startup，避免“已保存重试状态”被当成恢复成功。跨启动 capability 的撤销确认使用
LookupAccountSidW 的 ERROR_NONE_MAPPED，仍可解析或查询失败都会拒绝完成清理。

### Per-session station ownership

PrivateDesktop owns a noninteractive station plus desktop; setup uses a protected
owner/System DACL and applies participant grants only to these session objects.
Station selection and all library process creation share a process-context mutex;
the previous station and thread desktop are restored, and failed restoration
poisons future launches. This assumes a dedicated service process without external
threads independently changing its UI context. Saved station descriptors join the
recovery journal; only owned named-station bindings may be restored.

AppContainer launches use a privilege-filtered AppContainerToken source with no
legacy restricting SID list. Its API requires a package identity; source user and
lowbox identity are verified before Resume. Traditional strict launches retain
their original SID restriction policy. Current native GUI characterization marks
strict as unsupported and AppContainer as supported; neither supplies administrator
SCM/session-0 evidence. Detailed results and limitations are in DESKTOP_SCOPE.md.

### SCM 与账户 profile 的实测进展

服务名称现从 install command line 传递到 dispatcher；安装配置受限的 crash restart，
非 crash 的启动失败 Stopped 不重启。Pending reporter 每秒更新 checkpoint，进入
Running/Stopped 前先停止并 join。管理员已观察到 35 秒启动的 checkpoints 1..35。

账户凭据使用独立 NUL-terminated 副本传给 LogonUserW，并遮蔽 secret Debug。账户
user profile 在 service 中加载；AppContainer profile 与 native process creation 在
对应账户 context 操作，再还原 broker 身份并验证真实低盒 token。runner canonical
path 从已哈希 file handle 获取，仅对内核返回的合法 prefix 转换，保持 Agent 输入限制。

专用账户/session 0 的顺序 cmd、带活动 workload 强杀后的自动 restart/reconcile、
恢复后继续执行及正常停止已有原生证据。profile 引用现由独立 guardian 持有，加载前
持久绑定进程实例，正常 release 或 broker process 退出后配对 unload；独占锁覆盖
broker/guardian 生命周期，未确认卸载时拒绝新 load。两轮强杀及全部测试资源清理通过。
详见 SCM_LIFECYCLE.md，完整工具矩阵、GUI、网络和 guardian 被强杀的恢复仍有独立边界。
