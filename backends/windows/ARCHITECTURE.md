# Windows Agent Sandbox 架构文档

> 文档版本：0.3（按当前 host-level client 架构重新评估）
> 评估日期：2026-10-31（Asia/Singapore）
> 当前分支：`main`
> 项目版本：`0.1.0`
> 适用目录：`C:\Data\codes\Sandbox`

## 1. 结论和范围

本项目已经从早期的控制面协议和 Windows 原语骨架，推进为一个以 host-level client 为本地唯一入口、可运行在 Windows Service 或 parent-bound sidecar 中的隔离执行系统。当前代码包含：

- 管理员签署的策略目录和按调用方 SID 授权的策略引用；
- Windows SCM 服务安装、启动、停止、崩溃恢复和 readiness 状态；
- 认证的本机 named pipe 控制面，支持 session、spawn、事件、stdin、resize、terminate 和 release；
- 专用 sandbox 账户、profile guardian、capability local groups、Restricted Token 或 AppContainer token；
- 持久 WFP ALE 网络过滤器，旧 Defender 规则仅作为迁移/清理兼容层；
- Snapshot ACL、AppContainer 和预留的 MXC 三种读取隔离后端；
- writable root、deny-read、deny-write 的 bounded materialization、ACL 快照、共享 ACL 引用计数和崩溃恢复；
- Private Window Station/Desktop、Job Object、三路 stdio、ConPTY 和受限 runner；
- runner IPC 与 service control IPC 两套有版本、长度上限、sequence、request-id 和身份校验的协议；
- recovery journal、capability registry、profile lease、service diagnostics 和 Windows 集成验收脚本。
- `SandboxHost` 到 authenticated named pipe 的 service/sidecar adapter、registered profile/tool 解析和高层 workload 生命周期。

HTTP、gRPC、WebSocket、OpenAPI、protobuf、旧网络 SDK 和 `sandbox-frontend-server` 已经从本地执行路径删除；本文件只描述 Windows 特权 backend，host-level client 的跨平台入口见根目录 [`../../ARCHITECTURE.md`](../../ARCHITECTURE.md)。

当前默认 `enforcement` 仍是 `partial`。代码已经实现了很多“失败即拒绝”的边界，但严格读取隔离、LPAC/MXC、共享账户互不信任隔离和完整生产环境验证仍然是明确限制。本文按当前源代码和仓库中的验收说明描述实现状态，不把设计目标当成已验证事实。

`--print-security-posture` 将这些限制输出为结构化状态：MXC 在无 provider 时为
`required-and-unavailable-fail-closed`，LPAC 只有显式 staging roots 才能启用；对象级
read confinement 仍要求 MXC/过滤器 provider，`LoadUserProfileW` 的 provider 事务不宣称
跨断电原子性，NIC/GPO/provider 组合仍要求目标主机验收。

## 2. 总体架构

```mermaid
flowchart LR
    SCM[Windows SCM] --> H[sandbox-broker.exe / ServiceHost]
    H --> A[ProvisionedServiceApplication]
    A --> CAT[AuthorizedPolicyCatalog]
    A --> CP[Authenticated ControlPipeServer]
    A --> SP[SessionProvisioner]
    CP --> SP
    SP --> C[WindowsCoordinatorBackend]

    C --> ACCT[AccountToken + Profile Guardian]
    C --> CAP[LocalGroupCapabilityProvisioner]
    C --> ACL[ACL + Shared Ledger + Read Isolation]
    C --> NET[WfpBackend / legacy NetFw cleanup]
    C --> DESK[Private Window Station/Desktop]
    C --> PROC[Restricted/AppContainer Process + Job]
    C --> PIPE[Runner Named Pipe]

    PIPE <-->|IpcFrame v1| R[sandbox-runner.exe]
    R --> W[Workload child]
    PROC --> W

    A --> CFG[(provisioning.json)]
    A --> MARK[(setup marker + runner hash)]
    A --> POL[(policy catalog)]
    C --> REC[(recovery.json)]
    CAP --> CREC[(capabilities.json)]
    H --> STATE[(service-state.json + diagnostics log)]
    ACCT --> PROF[(profile lease / guardian)]
```

### 2.1 信任边界

```text
控制管道客户端
  └─ 只提供 policy reference、约束和 workload 参数
     不提供路径、SID、token、ACL mask 或网络规则

Windows Service / Broker
  └─ 读取管理员 provisioning 和 policy catalog
  └─ 通过 OS token 读取真实 caller SID/integrity
  └─ 创建 capability、ACL、WFP、desktop、Job 和 runner

sandbox-runner
  └─ 在已验证 token、desktop、Job 和 pipe 下运行
  └─ 只处理一个 active workload，串行复用 session

workload
  └─ 被 Job、token、ACL、WFP、desktop、stdio/ConPTY 和 timeout 约束
```

控制管道不信任 JSON 中声明的用户身份。service 通过 named pipe client PID 获取 live process token，读取真实 user SID 和 integrity RID，再进行 allowlist 比较。

## 3. 代码分层

| 层 | 主要模块 | 当前职责 |
| --- | --- | --- |
| 控制面模型 | `src/control.rs`、`src/api.rs` | control frame、request/reply、Broker API、Session 和 workload 操作 |
| 策略授权 | `src/policy.rs`、`src/policy_catalog.rs` | canonical policy、hash、管理员 grant、caller SID 授权和只能收紧的约束 |
| Service 生命周期 | `src/service_host.rs`、`src/service_state.rs`、`src/service_diagnostics.rs` | SCM dispatcher、pending heartbeat、启动事务、健康检查、stop drain、诊断日志 |
| 事务协调 | `src/coordinator.rs` | 资源申请顺序、`ResourceLease`、rollback、统一 workload 控制接口 |
| Windows coordinator | `src/windows_backend/coordinator.rs` | 把抽象阶段接入 token、profile、ACL、WFP、AppContainer、desktop、runner 和 recovery |
| Windows 身份和进程 | `account.rs`、`token.rs`、`profile.rs`、`process.rs`、`job.rs`、`pty.rs` | 专用账户、profile lease、Restricted/AppContainer token、Job、stdio、ConPTY |
| Windows 资源隔离 | `acl.rs`、`read_isolation.rs`、`app_container.rs`、`desktop.rs`、`local_group.rs` | ACL、读取隔离、package identity、private station/desktop、capability group |
| 网络隔离 | `firewall.rs`、`wfp.rs`、`windows_backend/firewall.rs` | canonical WFP intent、ALE filters、legacy Defender 清理 |
| Runner 协议 | `ipc.rs`、`runner_runtime.rs`、`sandbox-runner.rs` | runner handshake、workload event、输出、stdin、timeout、ConPTY |
| 持久恢复 | `setup.rs`、`provisioning.rs`、`recovery.rs`、`capability_registry.rs` | setup marker、runner hash、资源 journal、共享 ACL 和 stale capability |
| 验收工具 | `scripts/*.ps1`、`tests/*.rs`、`COMPATIBILITY_MATRIX.md`、`NETWORK_ISOLATION.md`、`SCM_LIFECYCLE.md` | 管理员集成验收、兼容性和证据保存 |

## 4. Service 启动与控制面

### 4.1 ProvisioningConfig

`ProvisioningConfig` schema version 已升级到 `2`。所有持久文件路径必须是绝对路径，并且配置文件本身在 Windows 上通过 trusted-file 检查读取。核心字段如下：

```text
runtime_version
marker_path
runner_path
protected_password_path
account_name / account_domain
temp_root
recovery_registry
capability_registry
service_state
firewall_group
policy_catalog_path
control_pipe_name? / control_user_sid?
control_min_integrity_level
read_isolation_backend        # snapshot-acl | app-container | mxc
read_isolation_interval_ms
```

控制管道名称和允许的用户 SID 必须同时存在或同时缺失。名称必须位于 `\\.\pipe\` namespace；没有配置控制管道时，service 仍可以启动，但不会打开外部控制端点。

### 4.2 启动事务

`ProvisionedServiceApplication::start()` 的顺序是：

1. 读取并解析管理员 policy catalog；
2. 计算 control-plane protected roots，拒绝 policy workspace/read/write roots 覆盖 service 状态、配置、broker/runner image 和 catalog 所在目录；
3. 读取 trusted setup marker、runner image 和 DPAPI machine credential；
4. 校验 runner 的 canonical path、普通文件属性、reparse 状态和 SHA-256；
5. 用 `LogonUserW(LOGON32_LOGON_BATCH)` 获取专用账户 token 并固定真实用户 SID；
6. 通过 profile guardian 建立受保护的 user profile lease；
7. 创建 local-group capability provider 和持久 WFP backend；
8. 构造 `WindowsCoordinatorBackend`，执行 `startup()`；
9. 启动恢复：终止 stale runner、恢复共享 ACL、清理 stale profile/AppContainer/capability/network 资源；
10. 创建 `SessionProvisioner` 和 `AuthorizedPolicyCatalog`，准备 control listener；
11. Service Host 将 pending heartbeat 停止并加入，再发布 `SERVICE_RUNNING` 和 `service_ready`；
12. 只有 service 已经 Running 后才 activate control listener。

任何一步失败都会执行 application stop，写入 `degraded` 和结构化 failure event，并阻止 service 进入 Running。控制 endpoint 的准备失败同样会回滚已经完成的 application start。

### 4.3 SCM lifecycle

`service_host.rs` 现在包括：

- service name 校验和 `--service-name` 支持；
- 安装时验证绝对 binary/config path 和 trusted file，并配置有限的 crash recovery：5 秒、30 秒各重启一次，随后停止重试；
- `START_PENDING`/`STOP_PENDING` 心跳线程，每秒递增 checkpoint；心跳在状态切换前显式 join，避免旧线程覆盖 Running/Stopped；
- STOP/SHUTDOWN handler；
- stop 时先停止 listener，再 grace terminate 所有 session，之后回收 coordinator、profile 和 persistent resources；
- `health_check()` 轮询 profile guardian；它与 control dispatch 并发运行，只在 start/stop 持有 application 写锁时跳过；
- 失败时保留启动失败、清理失败、SCM 状态失败等多个诊断事件。

### 4.4 认证控制管道

控制管道由 `ControlPipeServer` 和 `ServiceControlListener` 组成，同时服务多个客户端（最多 `MAX_CONTROL_CONNECTIONS` = 64 条连接；超出的客户端在 `WaitNamedPipeW` 中等待）。transport 层负责：

- 固定的 `\\.\pipe\...` 名称，由一个 pipe instance 池持有：第一个 instance 以 `FILE_FLAG_FIRST_PIPE_INSTANCE` 创建；连接结束后 instance 断开并放回池中复用，直到 broker 停止才关闭，因此名称在 broker 运行期间始终归 broker 所有，其他进程无法抢注；
- broker-owned SDDL：SYSTEM 和 broker 自身 SID 拥有完全访问（含创建 instance）；caller SID 只得到读、写数据和写属性（`0x0012018B`），不含 `FILE_APPEND_DATA`（即 `FILE_CREATE_PIPE_INSTANCE`），客户端不能给同名管道添加自己的 server instance 来截获其他客户端；客户端也只请求 `GENERIC_READ | FILE_WRITE_DATA`；
- message mode、overlapped I/O、1 MiB frame 上限、取消和断开处理；读请求不设超时，连接只在客户端关闭句柄（包括进程退出）或 broker 停止时结束；
- 从 named pipe 获取 client PID；
- 根据 live token 读取 user SID 和 integrity level；
- 只允许 provisioning 配置的 caller SID 和最低 integrity。

listener 层负责：

- accept 线程接受连接，每条连接在自己的线程上处理，一个慢请求或长轮询只占用它自己的连接；
- 每条连接先要求 `Hello`；
- client request sequence 严格递增；
- `request_id` 在最近 1024 个请求内不能重复；sequence 已经拒绝重放，窗口只发现客户端复用 id，长时间运行的连接不会因请求数量被断开；
- 同一连接中 peer SID/integrity 不能变化；
- dispatch 错误封装为 `ControlReply::Error`，传输错误则断开连接；
- 连接创建的 session 归该连接所有：连接因任何原因结束（客户端崩溃、被杀、断开或 broker 停止）时，未释放的 session 由 broker 释放，runner 进程树先被终止再回收 ACL、网络规则和 capability；
- service stop 时先取消所有 I/O，释放各连接的 session，再等待所有连接线程和 accept 线程退出。

application 以读写锁持有：control dispatch 在读锁下并发执行，start/stop 在 listener 停止后取写锁。coordinator 的锁划分如下：lease map 只在查找、插入、删除时持有；每个 session 有自己的锁，runner 启动、终止和 cleanup 只阻塞该 session；共享主机状态各有短锁：recovery journal、账户级 WFP filter 引用计数、ACL ledger、capability registry 文件和 window station 选择。持有这些短锁的代码不获取 session 锁。

共享状态的开销按以下方式压缩，durability 和安全检查不变：

- **recovery journal 采用 group commit。** coordinator 在启动恢复之后把 registry 保留在内存中（broker 是唯一写入者），锁只保护内存修改；文件写入（数据 flush 和 write-through rename）在锁外进行。写入进行中到达的修改由下一次写入一起落盘，每个调用者仍然等到包含自己修改的写入完成才返回；写入失败时，该次写入所含修改的调用者得到错误，修改留在内存中由下一次写入重试。
- **WFP filter 在空闲时保留。** filter 只限制 sandbox 账户，而账户在 session 之间不运行任何进程，所以最后一个 session 结束后 plan 保持安装，下一个同 plan 的 session 无需 WFP 事务。需要不同 plan 的 session 先移除空闲 plan；service 停止时移除空闲 plan；崩溃后启动恢复移除所有残留 filter。
- **每次 Spawn 的 filter 校验可以共享。** 每个 Spawn 仍然依赖一次在其请求到达之后才开始的校验；并发的 Spawn 复用同一次校验，一批并发 Spawn 最多两次 WFP 枚举。
- **read-isolation monitor 停止时立即唤醒**，释放 session 不再等待剩余的轮询间隔（原先平均 0.5 秒）。

## 5. 控制协议与策略授权

### 5.1 ControlFrame v2

`src/control.rs` 定义了控制面协议版本 `2`：

```text
4 bytes little-endian payload length
JSON(ControlFrame)
```

请求帧字段：

- `version`；
- `sequence`；
- `request_id`；
- `message`。

响应帧字段：

- `version`；
- `sequence`；
- `request_id`；
- `reply`。

消息包括：

| 消息 | 作用 |
| --- | --- |
| `Hello` | 建立控制连接，带 non-nil client nonce |
| `ListPolicies` | 列出当前 caller SID 可见的 policy grant |
| `CreateSession` | 使用 policy reference 和可选收紧约束创建 session |
| `Spawn` | 启动 workload |
| `WriteStdin` / `CloseStdin` | 写入或关闭 workload stdin |
| `Resize` | 调整 ConPTY 尺寸 |
| `Terminate` | 终止当前 workload |
| `GetStatus` | 获取 session 状态 |
| `ReadEvent` | 等待下一个 runner event，最多 500 ms；无事件时回复 `NoEvent`，客户端可立即再次请求而不空转 |
| `ReleaseSession` | 释放 session 资源 |

### 5.2 Policy Catalog

`PolicyCatalog` 是管理员维护的 authority 文件。客户端不直接提交完整 `Policy`，只提交：

```text
PolicyReference { id, hash }
SessionConstraints { max_processes?, max_output_bytes?, timeout_ms?, offline?, disable_local_binding?, environment_allow? }
```

每个 grant 包含：

- policy id；
- 允许调用方 SID 列表；
- 完整 policy。

catalog resolve 阶段会：

- 限制 catalog 数量、principal 数量和 path 数量；
- 解析并 hash policy；
- 拒绝 `preserve_descendants=true`；
- 拒绝带 glob 的 allow roots；
- 拒绝 workspace/read/write root 与 control-plane protected paths 重叠；
- 拒绝重复 ID、重复 principal 和非法 SID。

调用方只能引用自己被允许的 grant，并且 hash 必须匹配。`SessionConstraints` 只能降低 `maxProcesses`、`maxOutputBytes`、`timeoutMs`，收窄 environment，切换到 offline 或关闭 local binding，不能增加权限或扩大路径。

### 5.3 Session ownership

Service session store 保存 `owner_sid` 和 `ProvisionedSession`。所有带 session id 的控制请求都必须由创建该 session 的 caller SID 发起；不同 caller 不能读取状态、发送输入、终止或 release 该 session。

## 6. PolicySnapshot 和 session provisioning

### 6.1 PolicySnapshot

`Policy::resolve()` 负责：

- Windows 路径 canonical lexical normalization；
- 拒绝相对路径、设备 namespace、`GLOBALROOT`、越界 `..`、保留 DOS device name、尾随点/空格和非法冒号；
- read/write roots、denyRead、denyWrite 排序去重；
- workspace 必须被 readRoots 与 writeRoots 覆盖；
- denyRead/denyWrite 不能删除 workspace 或完整 allow root；
- proxy port 非零、去重且有上限；
- `timeoutMs`、`maxOutputBytes`、`maxProcesses` 非零；
- environment name 格式和重复校验；
- 规范化 JSON 的 SHA-256 `policy_hash`。

Session 保存完整 `PolicySnapshot`。后续 cwd、环境变量、TTY、deny-read/deny-write materialization、网络计划和 runner handshake 都绑定这份 hash。

### 6.2 Capability

`CapabilitySet` 包含：

- `workspace_key`：由 canonical workspace 稳定计算；
- `session_key`、`temp_key`、`network_key`：随机生成。

`LocalGroupCapabilityProvisioner` 将这些 key 映射为 `AgentSandbox-*` local group，读取真实 group SID，把专用账户加入组，并把 `CapabilityBindings` 保留在 broker 侧。workspace group 是 standing grant，session/temp/network group 按本次 lease 的 created 状态回收。

创建 group、读取 SID、加入成员和写 registry 是一组事务；部分失败会删除本次新创建的组。`capabilities.json` 用于启动时 stale group reconcile。

### 6.3 固定 provisioning 顺序

`SessionProvisioner` 的提交顺序仍然是：

```text
verify_host
  -> bind_capabilities
  -> create_temp
  -> apply_acl
  -> apply_firewall
  -> create_runtime
  -> runner_handshake
  -> expose Session
```

具体 Windows 实现中，ACL 阶段还会准备 deny-read/deny-write materialization、shared ACL grants 和 pending write-ahead snapshots；runtime 阶段会选择 Restricted Token 或 AppContainer token、建立 desktop；runner handshake 前 runner 仍保持 suspended。

只有 runner 已经 Resume、pipe client PID 匹配、首帧 handshake 验证通过后，lease 才进入 `Ready`，session 才返回给 control client。

## 7. 读取/写入隔离

### 7.1 三种读取后端

`ProvisioningConfig.read_isolation_backend` 选择：

| 后端 | 当前行为 | 主要限制 |
| --- | --- | --- |
| `snapshot-acl` | 默认；对 concrete deny paths 写 account SID Deny ACE，并轮询变化 | read roots 本身不是严格 object-level confinement；glob 是 snapshot；hard link/reparse 受限 |
| `app-container` | 创建 per-session AppContainer profile，配置 package SID ACL，使用低盒 runner，并在 Spawn 前刷新 deny materialization | Windows platform read grants 可能超出 policy；普通 AppContainer 仍是 partial；LPAC 需要显式 staged runtime/read roots，未自动放宽 ambient grants |
| `mxc` | 保留 provider 接口 | provider 未安装/验证时明确拒绝启动 |

`Session` 的 `limitations` 会根据后端追加：

- `read-roots-not-confined`；
- `app-container-platform-read-grants`；
- `mxc-provider-required`；
- `world-writable-objects-writable`；
- `shared-account-is-not-mutual-isolation`。

### 7.2 Bounded materialization

`read_isolation.rs` 的统一 scanner 同时处理 denyRead 和 denyWrite：

- glob 展开有 `max_depth` 和 `max_entries` 上限；
- 拒绝 symlink、reparse point 和 hard-linked object；
- 记录 policy hash、scan roots、扫描时间和 concrete path 集合；
- deny-read 与 deny-write 都在 Spawn 前重新 materialize，集合变化时拒绝本次执行；
- Snapshot ACL backend 通过后台 `ReadIsolationMonitor` 每秒重扫，异常或变化会 fail-closed；
- AppContainer backend 在 foreground refresh 后重新建立 baseline，并能重启动态 monitor，避免一次目录变化后永久停止监控；
- 动态新增对象的 ACL mutation 先写入 recovery pending intent，成功后才并入正式 lease。

### 7.3 ACL 与共享账本

`AclSnapshot` 已绑定：

- path；
- volume serial number；
- file index；
- 原始 descriptor。

恢复或 release 前会重新读取对象身份，并拒绝：

- path 被替换成另一个对象；
- path 变成 reparse point；
- object identity 不匹配；
- 需要恢复的 legacy snapshot 没有 identity；
- external administrator/GPO 修改了期望 DACL。

writable root 和父目录 delete guard 不进入 ledger，而是持久、先检查的 ACE：

- writable root：workspace capability 组的两条显式允许 ACE，一条只作用于根本身（`READ | WRITE | EXECUTE`），一条 inherit-only（`READ | WRITE | EXECUTE | DELETE`）。根本身没有 `DELETE`，所有层级都没有 `FILE_DELETE_CHILD`。
- 父目录：runtime 账户 SID 的非继承 `FILE_DELETE_CHILD` deny ACE，用不传播的 `SetFileSecurityW` 写入。
- git 元数据：write root 下的 `.git` 目录（及 `.git` 文件指向、且位于 write root 内的 git 目录）得到 runtime 账户 SID 的可继承 deny-write ACE（与 denyWrite 同一掩码），`.git` 文件本身得到非继承 deny。沙箱内 git 仍可 `status`、`diff`、`log`；`add`、`commit` 等写 `.git` 的命令失败，由前端经用户批准在沙箱外运行。不能只保护 `config` 和 `hooks`：`add` 需要在 `.git` 顶层创建 `index.lock`，NTFS 上同一权限也允许创建 `commondir`，它把用户自己的 git 重定向到沙箱控制的 config。实测沙箱写入 `commondir` 后，用户的 `git status` 执行了沙箱设置的 `core.fsmonitor`。`.git` 是 reparse point 时拒绝 session。
- session 创建时三者都已存在就不写 ACL。缺失或形状不符时，在进程内锁下一次写入（workspace 只传播一次）并回读验证。session release 和 recovery 不恢复它们；provisioner 在卸载或更换 workspace 时撤销。

这样每条命令不再把继承 ACE 重新传播到 workspace 和父目录的整个子树。不授予 `FILE_DELETE_CHILD` 并保留父目录 guard 的原因：write-restricted token 检查 `DELETE` 和写权限时普通 SID 与 restricting SID 两遍都要通过，但 `FILE_DELETE_CHILD` 只检查普通 SID。runtime 账户是 workspace 组的常驻成员，workspace 组 SID 因此也是普通 SID。workspace 授权若含 `FILE_DELETE_CHILD`，沙箱可以删除带 deny-write 的子项；父目录上普通 SID（如 Authenticated Users 的完全控制）若含 `FILE_DELETE_CHILD`，沙箱可以删除或重命名 workspace 根。[`tests/windows_workspace_grant.rs`](tests/windows_workspace_grant.rs) 用真实 restricted token 覆盖这两种情况和跨 workspace 隔离。

temp、AppContainer read/write grant，以及 SnapshotAcl 下的 denyRead/denyWrite ACE 使用 shared ACL ledger：

```text
(path, capability/SID, permission) -> owner/refcount + original baseline + expected DACL
```

多个 session 共享同一 root 时，释放一个 session 只减少 owner/refcount；最后一个 owner 才恢复 baseline。恢复时先从 journal rehydrate ledger；active lease 仍引用共享 grant 但 ledger 无法完整重建时，service 不进入 Ready。

如果 ACL restore 失败，相关 temp path、grant、deny 和 recovery lease 会保留，避免删除一个已经被替换为 junction/reparse 的路径。

### 7.4 denyWrite

`denyWrite` 已经接入实际执行：

1. 不存在的精确路径先建占位文件（见下文），再 materialize concrete paths；glob 只在 write roots 下展开，由 `DenyWriteIndex` 回答；
2. 先把当前 DACL 写入 recovery journal（write-ahead），再通过 shared ACL ledger 写 account SID 的 deny ACE。掩码是 `FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER`，不用 `FILE_GENERIC_WRITE`：后者含 `SYNCHRONIZE` 和 `READ_CONTROL`，几乎每次打开都请求 `SYNCHRONIZE`，拒绝它会让沙箱连读都读不了；
3. 每次 Spawn 检测 concrete path 集合漂移；
4. release/recovery 时由 ledger 计数，最后一个 session 才恢复。

deny ACE 需要对象存在，所以 session 开始时不存在的路径原本不受保护：沙箱可以新建一个被拒绝的 `.env`，之后被用户的工具加载。`windows_backend/deny_write.rs` 补上这个缺口：

- **精确路径的占位文件**：父目录存在、路径在 write root 内但对象不存在时，broker 在 session 开始前建一个空的隐藏文件（带 `:vanora-sandbox-sentinel` 流作标记），它随后像普通 deny 路径一样拿到 deny ACE，沙箱无法新建、覆盖、改名覆盖或删除它。占位文件按 session 计数共享，最后一个 session 结束且 deny ACE 释放后删除；有人写入过内容则保留内容，只去掉标记和隐藏属性。broker 崩溃留下的占位文件由下一个 session 按标记认领后删除。文件名按小写创建（policy 路径是大写）。
- **glob 索引**：每个 (write root, glob 集合) 保留匹配集合，由 `ReadDirectoryChangesW` 目录监视器维护。首次使用全量扫描一次（实测 vanora workspace 705k 项约 8 s）；之后每个 session 只复查已知匹配是否还在、扫描新增或移入的名字（实测每条命令 0.56–1.0 s，无 glob 时 0.55 s）。缓冲区溢出或监视结束时回到全量扫描。reparse point 既不匹配也不跟随。
- **隔离区**：进程树结束后，session 期间新出现的匹配（glob 匹配，以及父目录不存在、无法建占位的精确路径）移到 `state\quarantine\<session>\`，并在 `manifest.tsv` 记录原路径；无法移动时删除。按“session 期间新出现”判断，不按 owner：沙箱可以把用户拥有的文件改名到被拒绝的名字上。失败只写日志，不阻止其他资源释放。

同一 policy 的并发 session 拒绝相同的路径，而 deny ACE 只针对共享的 sandbox 账户 SID。若每个 session 各自快照、各自恢复，先结束的 session 会恢复原始 DACL，去掉另一个仍在运行的 session 依赖的 deny。ledger 计数避免这一点。

deny 条目落在用户持续编辑的文件上（编辑器经临时文件保存会替换对象），所以与 broker 自有 grant 不同：health check 不监视它们的 drift；最后一次释放只在对象和 DACL 仍与 broker 写入后完全一致时恢复 baseline，否则保持原样，最多留下针对 sandbox 账户自身的 deny，而不会覆盖用户自己的修改或让 lease 卡在 recovery。下一个 session 发现文件被替换时，会为新对象重新取 baseline 并重新写 deny。denyRead 走同一路径。

## 8. Windows 身份、profile 和进程

### 8.1 账户和 profile guardian

service 使用单独 sandbox 账户，不使用 ambient user fallback。账户密码来自 DPAPI machine scope，`AccountPassword` 和 `SecretBytes` 在析构时清零，Debug 输出不打印秘密。

`AccountToken` 记录真实 user SID，并建立由独立 profile guardian 持有的 user profile lease。guardian：

- 使用独立、非 workload 的受保护身份；
- 持有目标 profile hive handle；
- 用 lease id、账户 SID、broker/guardian PID 和 creation FILETIME 绑定 ownership；
- broker 正常 stop 时配对 unload；
- broker 被强杀时继续完成 unload；
- 新 broker 启动时等待旧 guardian 退出并核对 lease 终态；
- 旧 lease 未记录 unload 确认（例如关机时 guardian 被终止）但 owner 和 guardian 都已退出时，只在 `HKEY_USERS\<sid>` 仍加载时拒绝；hive 已卸载说明 unload 实际完成，lease 按已卸载处理；
- guardian 健康丢失、profile lease 不可解释或 DACL drift 时阻止 readiness。

### 8.2 Restricted Token 和 AppContainer Token

Snapshot ACL 模式使用：

```text
AccountToken
  -> CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED)
  -> account/workspace/session/temp/network/RESTRICTED(S-1-5-12)/Everyone(S-1-1-0) restricting SIDs
  -> token default DACL
  -> CreateProcessAsUserW
```

write-restricted token 的写检查要求普通 SID 和 restricting SID 两遍都通过。Windows 把一些几乎所有程序都需要的写权限只授予 `Everyone`（或 `RESTRICTED`），所以没有它们时 `user32`、.NET、MSYS2 等无法启动。例如 session 0 的 `\BaseNamedObjects` 只允许 `Everyone` 创建对象，`KsecDD`、`CNG`、`Afd`、`NamedPipe` 等设备给 `Everyone` 读写、给 `RESTRICTED` 只读，MSYS2 自己创建的共享目录对象只授予 `Everyone`。因此：

- `RESTRICTED` 和 `Everyone` 都加入 restricting SID（与 Codex 的 Windows sandbox 相同）。这是必要条件，不是可选放宽：按对象逐个给账户 SID 授予 `Everyone` 级访问需要修改系统设备 DACL，且仍无法覆盖 MSYS2 运行时创建的对象。
- 代价（`world-writable-objects-writable` limitation）：沙箱可以写入任何已授予 `Everyone` 写权限的文件、注册表项和内核对象，与同一台机器上的普通进程相同。Windows 默认安装中这类位置很少；第三方软件可能添加。policy 的 `denyWrite` 可以覆盖已知的此类路径。
- 未改变的部分：用户 profile、项目目录、系统目录等不授予 `Everyone` 写权限的位置仍然只读或不可见；`.env` 等 deny 条目仍有效；其他 session 的 workspace、session 和 temp SID 不在本 token 中。
- window station participant 加入 `WINSTA_EXITWINDOWS`（见 8.3）。
- session temp 目录授予 temp SID（restricting）和 broker 登录会话的 logon SID（只是普通 SID）。不能用账户 SID：它也是 restricting SID，会让一个 session 写入另一个 session 的 temp。

专用账户通过 `LogonUserW(LOGON32_LOGON_BATCH)` 得到的句柄在进入 session
provisioning 前读取 `TokenType` 并必须等于 `TokenPrimary`。Restricted Token 和
AppContainer source 的派生入口都会再次执行这个检查；检查失败时 session 不会进入
runtime，也不会回退到当前服务身份。

AppContainer 模式使用不带 legacy restricting SID 的 privilege-reduced source token，再通过 `SECURITY_CAPABILITIES` 创建 package identity。子进程 Resume 前回读：

- source user SID；
- AppContainer/package SID；
- TokenIsAppContainer；
- low-box/less-privileged 属性。

身份不匹配时不 Resume，也不会重试 ambient token、Everyone 或未授权的 legacy SID。

### 8.3 Window Station/Desktop

每个 service session 创建独立、非交互的 Window Station 和 private Desktop，不修改 WinSta0，不调用 SwitchDesktop。station 和 desktop 都保存原始 DACL，并在 recovery/release 时恢复。

Desktop participant ACL 只授予必要的窗口、菜单、消息、clipboard/global atom 权限，不授予 screen-read、desktop switching、DELETE、WRITE_DAC 或 WRITE_OWNER。window station participant 另含 `WINSTA_EXITWINDOWS`：没有它 `user32` 初始化以 `STATUS_DLL_INIT_FAILED` 失败（已用 restricted token 在 private station 上验证）；它只作用于该 session 自己的非交互 station，且 sandbox token 没有关机特权。AppContainer package SID 需要时额外加入 participant ACL。

### 8.4 Job、stdio 和 ConPTY

`SpawnedProcess`：

- 使用固定 runner image path，不通过 PATH 查找；
- 创建 suspended；
- 通过显式 handle list 只继承需要的 stdio/ConPTY endpoint；
- 加入 Job 后才 Resume；
- Job 默认 `KILL_ON_JOB_CLOSE`，并支持 max processes、memory 和 CPU 限制；
- 保存 PID 和 process creation FILETIME，避免 PID reuse 误杀。

`tty=false` 使用三路 pipe；`tty=true` 使用 ConPTY，stderr 与 pseudoconsole 输出合并。ConPTY 创建、resize 或关闭失败不会降级为普通 pipe。

## 9. 网络隔离

### 9.1 Canonical FirewallPlan v2

`FirewallPlan` version 2 只保存 canonical network intent，不再用重叠 Defender block/allow 规则表达代理例外。prefix hash 覆盖：

```text
plan version + account SID + network mode + loopback ports + allow_local_binding
```

每个计划生成 IPv4/IPv6、Connect/Receive/Listen 的 ALE filter intent：

- 默认 block；
- ProxyOnly 的 loopback connect 允许指定 remote port；
- allowLocalBinding 的 loopback receive/listen 允许指定 local port；
- 没有显式端口时没有隐式全端口或 wildcard allowance；
- UDP 没有隐式例外；
- receive/listen 两端限定 loopback；
- wildcard listen 不被允许。

### 9.2 WfpBackend

`WfpBackend` 使用持久 Windows Filtering Platform provider、sublayer 和 filters：

- provider namespace 按 configured firewall group 确定；
- provider、sublayer、filter key 稳定生成；
- sublayer 由 BFE 分配实际 weight 后，事务内写入 durable providerData；
- 低于 `0xe000` 的 priority band 会拒绝启动；
- filter match 绑定 `ALE_USER_ID` 的 account SID security descriptor；
- 覆盖 AUTH_CONNECT、RECV_ACCEPT、LISTEN 的 IPv4/IPv6 六类 ALE 层；
- verify 覆盖 provider、layer、sublayer、SID、action、weight、条件和 flags；
- WFP 使用 non-dynamic engine，broker crash 不会在 Job descendants 退出前自动撤销 deny。

同一账户同一计划可以共享 prefix；同一账户的冲突网络计划并发时拒绝。coordinator 对每个 prefix 计数使用者；最后一个引用消失后 prefix 保持安装（只限制空闲的 sandbox 账户），直到另一个 plan 需要应用或 service 停止时才删除。startup 会按 provider namespace 枚举并清理 stale filters/sublayers，保留 active prefix 和其他 provider 的对象。

`NetFwBackend` 保留 profile 检查、旧 Defender group/name 枚举和 legacy cleanup，不再作为新网络 enforcement 的主路径。

### 9.3 网络恢复边界

coordinator 在创建 WFP 对象前写入 network intent journal。release 前要确认 Job active process 已经归零、root 和 descendants 已退出；如果 terminate/quiesce barrier 失败，denies、grants、Job handle 和 journal 会保留，不能提前撤销网络限制。

AppContainer proxy-only 还需要 package SID 的 loopback exemption。该 exemption 有 ownership journal，只撤销本 service 自己添加的 SID；`allow_local_binding=true` 在 AppContainer inbound authorization 未配置时显式拒绝。

## 10. Runner IPC

### 10.1 IpcFrame v1

Runner channel 使用 `src/ipc.rs` 的 protocol version `1`：

```text
4 bytes little-endian payload length
JSON(IpcFrame)
```

单帧上限为 1 MiB。`IpcFrame` 包含 `version`、`sequence`、`session_id` 和 `message`。

首帧是 `SpawnReady`，必须：

- `sequence=0`；
- session id 匹配；
- PID 等于刚创建的 runner PID；
- image hash 等于 setup/runner verification hash；
- policy hash 等于 session snapshot hash。

后续 broker→runner control sequence 和 runner→broker event sequence 都必须严格递增。broker 端 `IpcEventValidator` 检查 session、sequence、active workload、终态和输出预算。

### 10.2 Runner workload loop

一个 runner session 可以顺序处理多个 workload：

1. broker 发 `SpawnRequest`；
2. runner 做第二次 executable/cwd/argv/environment 校验；
3. workload 以 `ProcessSpec` 创建，支持 pipe 或 ConPTY；
4. runner 先发送 `SpawnStarted(process_id)`；
5. bounded queue 转发 stdout/stderr；
6. `maxOutputBytes` 是 workload 级共享预算，超限时 kill Job、排空输出，并只发送一个终态 Error；
7. watchdog 按 `timeoutMs` 终止 workload；
8. root 退出后主动收敛 Job tree，不允许 detached descendants 继续运行；
9. 等待 stdin、输出流和 ConPTY 完成后发送 `Exit` 或 `Error`；
10. workload terminal 后 validator reset workload budget，但 session sequence 保持单调。

同一 session 中并发 Spawn 会在准备资源前被拒绝。pipe 断开、malformed event、runner 无事件退出或 control write 失败都会终止 runner Job、关闭失效 transport、写回 recovery，并阻止继续使用该 lease。

## 11. Recovery 和持久状态

### 11.1 持久文件

| 文件 | 作用 |
| --- | --- |
| setup marker | schema/runtime/account/firewall/runner hash 的安装声明 |
| provisioning config | service 路径、后端选择、control pipe 和 catalog 路径 |
| policy catalog | 管理员 policy grants 和 caller SID |
| service-state | starting/ready/degraded/stopping/stopped 和安全错误摘要 |
| capabilities registry | local-group SID、ownership 和 stale capability |
| recovery registry | session 资源、ACL、WFP、desktop、profile、runner 和 lifecycle |
| profile lease | guardian 与账户 profile 的所有权和恢复状态 |
| diagnostics log | structured service events 和 failure summaries |

这些文件使用 schema validation、unknown-field rejection、临时文件、flush/sync 和 atomic replace。

### 11.2 RecoveryLease

当前 `RecoveryLease` 可记录：

- session id、policy hash、lifecycle；
- capability bindings；
- temp path；
- committed ACL snapshots；
- pending ACL snapshots（mutation 前的 write-ahead intent）；
- shared ACL paths、key、baseline 和 expected DACL；
- canonical/legacy Firewall plan；
- desktop、window station 名称和原始 descriptor；
- AppContainer profile 名称、pending profile 名称、package SID；
- loopback exemption ownership；
- runner PID、process creation FILETIME、pipe name。

### 11.3 Startup reconcile

启动恢复的原则是“先收敛进程和 ownership，再恢复路径和网络”：

1. 读取并验证 recovery registry；
2. 对 stale runner 使用 PID + creation FILETIME 核对，终止后等待退出；
3. 恢复/重建 shared ACL ledger；
4. 发现 active lease 的 shared grant 无法 rehydrate 时 fail-closed；
5. 清理 stale WFP filters、legacy Defender rules 和 loopback exemption；
6. 恢复 desktop/station descriptor；
7. 删除 stale AppContainer profile、temp、capability group；
8. 只有完整清理或明确保留待重试状态后，才允许 service Ready。

恢复失败的 lease 不会被从 journal 删除。`RecoveryProgress` 只移除成功完成的 lease，其余记录和首个失败错误会保留。

## 12. Service stop、健康和错误模型

### 12.1 Stop 顺序

```text
停止接受新控制连接
  -> cancel/join control listener
  -> 枚举 active sessions
  -> 发送 runner Terminate
  -> 等待 grace period
  -> 超时终止 Job tree 并等待 handles
  -> 停止 read monitors / AppContainer
  -> 释放 loopback/WFP/ACL/temp/desktop/capability
  -> unload profile guardian
  -> 写 stopped marker
  -> SERVICE_STOPPED
```

任一步失败都保留 recovery lease 和诊断，不能因为 service 要停止就删除尚未确认的 deny/grant。

### 12.2 Structured error

`SandboxError` 携带：

- `stage`；
- `api`；
- 可选 Win32 code；
- session id；
- policy hash；
- backend；
- 安全摘要 message。

错误不会写入密码、完整环境块、命令参数或秘密。`ServiceDiagnostics` 会将错误转换成不泄露敏感内容的 `FailureSummary`，并将 state marker 与 JSONL diagnostics log 一起更新。

## 13. 当前实现状态

### 13.1 已经落地

- 认证控制 pipe 和 control protocol v2；
- caller SID/integrity、Hello、request-id replay、session owner 校验；
- policy catalog、hash reference、只能收紧的 constraints 和 control-plane protection；
- WFP 持久 filter、完整 verify、stale reconcile 和 shared account plan；
- AppContainer profile、package SID ACL、低盒 runner 和 loopback ownership；
- deny-read 与 deny-write materialization；
- shared ACL refcount、baseline/expected DACL、对象 identity 和 external drift 检测；
- profile guardian、服务健康检查、两次 crash recovery 配置；
- ConPTY、workload scoped output/timeout、SpawnStarted、poll event 和 bounded queue；
- 并行 session、顺序 workload、broker crash recovery、service stop drain 的测试和脚本入口；
- PowerShell/cmd/Python/Node/CNG/DLL/ConPTY 兼容性矩阵描述和管理员验收脚本。

### 13.2 仍然是明确限制

1. **默认严格读取隔离未完成**：Snapshot ACL 不把所有 read roots 变成 object-level confinement；deny glob 和动态对象仍然是 bounded snapshot 语义。
2. **AppContainer 仍是 partial**：平台默认 read grants 可能超过 policy；最小 staged LPAC child 已验证，但 `cmd.exe` 等系统依赖必须显式 stage；MXC provider 未安装时只能拒绝。
3. **同一专用账户不是互不信任隔离**：同账户的多个 session 共享账户身份，capability/ACL/Job 可以隔离资源，但不能把同一账户下的主体当成相互不信任的安全域。
4. **Everyone 可写的位置对沙箱可写**：Restricted Token 把 `Everyone` 列为 restricting SID，以便 `user32`、PowerShell 和 Git Bash 启动；授予 `Everyone` 写权限的文件、注册表项和对象对沙箱可写，需要用 `denyWrite` 覆盖。
5. **网络仍受主机策略影响**：企业 GPO、其他 provider 的 hard permit、IPv6 host policy、外部 NIC 和低盒代理流量组合必须在目标主机单独验收。
6. **provisioning 不是安装器**：账户创建、密码轮换、profile/目录初始 ACL、WFP BFE 环境、catalog 发布和管理员权限仍需要受保护的部署流程。
7. **跨进程并发和外部修改仍需运行态策略**：control client 断开、长时间未消费 ReadEvent、外部管理员同时修改 ACL/WFP/loopback 列表时，需要监控和告警配套。
8. **新出现的 glob 匹配在命令结束前存在**：它们在进程树结束后才被移到隔离区，期间用户自己的工具（IDE、带 watch 的 dev server）可能读到；同一时间由用户新建的匹配也会被移走。精确路径用占位文件阻止创建，没有这个窗口。
9. **写 `.git` 的 git 命令需要在沙箱外运行**：沙箱外批准执行的 `git commit` 会运行位于工作区内、沙箱可写的 hook（例如 husky 的 `.husky/`）。

## 14. 验证和证据

### 14.1 Rust 回归

```powershell
cargo test --locked
cargo clippy --all-targets --all-features -- -D warnings
```

这些命令覆盖 policy、catalog、control frame、runner IPC、ACL identity、shared ledger、WFP intent、recovery、service transaction 和 Windows 原语输入校验。

### 14.2 Windows 管理员验收入口

```powershell
# SCM、专用账户、profile guardian、认证 control pipe、并行 session、crash recovery
.\scripts\windows-service-isolated-e2e.ps1

# SCM lifecycle 和状态 marker
.\scripts\windows-service-e2e.ps1

# WFP metadata、stale reconcile 和 traffic matrix
.\scripts\windows-wfp-e2e.ps1

# PowerShell/cmd/Python/Node/CNG/DLL/ConPTY compatibility
.\scripts\windows-compatibility-e2e.ps1
```

脚本要求预先完成账户、DPAPI、setup marker、runner hash、local group、WFP/Firewall 和 policy catalog provisioning。真实管理员证据保存在 `target/` 下的 JSON/JSONL 文件，不应把这些报告等同于所有生产主机都已达到 full isolation。

### 14.3 证据解读

仓库当前文档记录了：

- 真实 SYSTEM service/session 0 的启动、停止、强杀和恢复；
- 认证 control pipe 下的并行 session 和顺序 workload；
- WFP metadata/traffic 观察和宿主 IPv6 policy skip；
- AppContainer、ConPTY、PowerShell、cmd、Python、Node、CNG、DLL 初始化 smoke；
- shared ACL/recovery drift 的单元和 Windows 集成测试。

这些证据仍需结合目标 Windows 版本、企业 GPO、实际用户 profile、外部网络 provider 和部署目录权限重新验收。

## 15. 后续演进优先级

### P0：部署闭环

- 提供幂等 provisioning/repair 工具，管理账户、profile、DPAPI、catalog、目录 ACL、capability groups 和 WFP namespace；
- 将 control pipe client SDK、请求超时、取消、事件背压和幂等语义固化；
- 对 `service-state`、diagnostics、recovery failure 和 guardian health 增加告警出口。

### P1：隔离强度

- 完成 LPAC child runner 或明确废弃该后端；
- 评估 MXC provider 并在目标 Windows 版本上完成 capability/性能/恢复验收；
- 明确同账户多 session 的信任模型，必要时为不互信主体分配独立账户；
- 对 read roots、deny glob、hard link/junction、future object creation 做 object-level 或更强 sandbox backend。

### P2：生产兼容性

- 完善 session 0 GUI、Unicode/长路径、PowerShell profile、Python/Node native module、CNG/DLL、IPv6/GPO/外部 NIC 和代理流量组合测试；
- 为 WFP、ACL、loopback exemption、profile lease 和 shared ledger 增加 drift health check；
- 增加 recovery journal 的人工审计、迁移和安全删除工具。

## 16. 代码和文档索引

| 主题 | 文件 |
| --- | --- |
| 公共 Broker/session API | [`src/api.rs`](src/api.rs) |
| 策略解析和 hash | [`src/policy.rs`](src/policy.rs) |
| 管理员策略目录 | [`src/policy_catalog.rs`](src/policy_catalog.rs) |
| 控制面协议 v2 | [`src/control.rs`](src/control.rs) |
| Service Host/SCM | [`src/service_host.rs`](src/service_host.rs) |
| Service diagnostics/state | [`src/service_diagnostics.rs`](src/service_diagnostics.rs)、[`src/service_state.rs`](src/service_state.rs) |
| 事务协调器 | [`src/coordinator.rs`](src/coordinator.rs) |
| Windows coordinator | [`src/windows_backend/coordinator.rs`](src/windows_backend/coordinator.rs) |
| 账户/token/profile | [`src/windows_backend/account.rs`](src/windows_backend/account.rs)、[`src/windows_backend/token.rs`](src/windows_backend/token.rs)、[`src/windows_backend/profile.rs`](src/windows_backend/profile.rs) |
| AppContainer/读取隔离 | [`src/windows_backend/app_container.rs`](src/windows_backend/app_container.rs)、[`src/windows_backend/read_isolation.rs`](src/windows_backend/read_isolation.rs)、[`src/read_isolation.rs`](src/read_isolation.rs) |
| ACL/shared ledger | [`src/windows_backend/acl.rs`](src/windows_backend/acl.rs) |
| WFP/network | [`src/firewall.rs`](src/firewall.rs)、[`src/windows_backend/wfp.rs`](src/windows_backend/wfp.rs)、[`NETWORK_ISOLATION.md`](NETWORK_ISOLATION.md) |
| Desktop/Job/process/ConPTY | [`src/windows_backend/desktop.rs`](src/windows_backend/desktop.rs)、[`src/windows_backend/job.rs`](src/windows_backend/job.rs)、[`src/windows_backend/process.rs`](src/windows_backend/process.rs)、[`src/windows_backend/pty.rs`](src/windows_backend/pty.rs) |
| Runner IPC/runtime | [`src/ipc.rs`](src/ipc.rs)、[`src/runner_runtime.rs`](src/runner_runtime.rs)、[`src/bin/sandbox-runner.rs`](src/bin/sandbox-runner.rs) |
| Recovery/capability registry | [`src/recovery.rs`](src/recovery.rs)、[`src/capability_registry.rs`](src/capability_registry.rs) |
| Service application | [`src/windows_backend/service_application.rs`](src/windows_backend/service_application.rs) |
| Compatibility matrix | [`src/compatibility.rs`](src/compatibility.rs)、[`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md) |
| Deployment/lifecycle notes | [`SCM_LIFECYCLE.md`](SCM_LIFECYCLE.md)、[`APP_CONTAINER.md`](APP_CONTAINER.md)、[`DESKTOP_SCOPE.md`](DESKTOP_SCOPE.md)、[`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md) |
| Windows acceptance scripts | [`scripts/windows-service-isolated-e2e.ps1`](scripts/windows-service-isolated-e2e.ps1)、[`scripts/windows-wfp-e2e.ps1`](scripts/windows-wfp-e2e.ps1)、[`scripts/windows-compatibility-e2e.ps1`](scripts/windows-compatibility-e2e.ps1) |
