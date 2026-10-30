# Windows Agent Sandbox backend

This directory is the Windows platform backend of the cross-platform frontend
at [`../../src/lib.rs`](../../src/lib.rs). The backend keeps its native broker
protocol and service implementation while the root crate defines the portable
session/workload contract. `frontend_adapter.rs` provides the typed mapping and
`WindowsControlPipeTransport` connects it to the authenticated service pipe;
the native Windows service remains the authority for policy, token, ACL and
process creation.

The `sandbox-frontend-server` binary is the external facade for this backend.
It authenticates to the native service through the trusted control pipe and
then serves the root frontend contract on HTTP/JSON, WebSocket and gRPC
listeners. The bearer token is read only from `AGENT_SANDBOX_BEARER_TOKEN`;
command-line credentials are rejected. See the workspace [SDK and protocol
artifacts](../../sdk/README.md).

The reproducible administrator fixture is
`scripts/windows-frontend-facade-e2e.ps1`. It builds the binaries, creates
owned temporary accounts and policy state, installs the SCM service, runs the
HTTP/gRPC/WebSocket long flow, then runs the existing recovery and compatibility
matrix before cleaning every owned resource. A failed cleanup retains the
manifest for `windows-service-isolated-e2e.ps1 -CleanupOnly`.

The administrator SCM fixture now runs `windows_frontend_adapter.rs` for the
AppContainer backend. The evidence is kept at the workspace target as
`windows-frontend-adapter-e2e.json`. A separate `snapshot-acl` run records the
Restricted Token compatibility boundary; on the current host it fails closed at
`CreateProcessW` with Win32 267 and cleans all owned resources.

这是《通用 Windows Agent 沙箱设计指南》第一阶段的 Rust 骨架，先实现与
Windows API 无关的控制面协议：

- `Policy::resolve()` 将策略规范化为不可变 `PolicySnapshot`，并计算 SHA-256
  `policy_hash`；
- 所有路径必须是绝对 Windows 路径，设备路径、`GLOBALROOT` 和越界 `..` 会被拒绝；
- session 保存完整的 `PolicySnapshot`，spawn 在进入 runner 前校验 cwd、denyRead、环境变量、TTY 和 NUL；
- `Broker` 暴露 `CreateSession`、`Spawn`、`Terminate`、`GetStatus`、`ReleaseSession`；
- `IpcFrame`/`FrameDecoder` 提供带协议版本、session id、sequence 和 1 MiB 上限的长度前缀协议，支持 named pipe 分片读取；
- `SandboxError` 固定携带 stage、API、可选 Win32 错误、session、policy hash 和 backend；
- `InMemoryBroker` 和两个命令行入口都 fail-closed，未安装 Windows 后端时不会用当前用户重试。

`setup.rs` 定义了版本化 `SetupMarker`/`SetupSnapshot`，包含 offline/online 账户、
Firewall 规则版本、proxy 端口、local binding 选项和 runner SHA-256。marker 会在加载和
原子写入前重新校验，防止半写文件、未知字段或 hash 与内容不一致的状态被当成已完成 setup。

`provisioning.rs` 会在创建 session 前同时加载 marker 和 runner 镜像，拒绝相对路径、
symlink/reparse point、非普通文件以及 SHA-256 不匹配的 runner。marker 本身不能替代
实际账户、ACL 和 Firewall 的状态验证。

## 第二阶段 Windows 原语

在 `cfg(windows)` 下，[src/windows_backend](<C:/Data/codes/Sandbox/src/windows_backend>) 提供：

- `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED)`，并把 broker 生成的 restricting SID 加入 token default DACL；
- `JobObject`，默认 `KILL_ON_JOB_CLOSE`，可选最大进程数、进程内存、Job 内存和 CPU 时间限制；
- `SpawnedProcess`，使用 `CreateProcessAsUserW`、受控的 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`、三路显式 stdio 和挂接 Job 后再恢复主线程；
- `apply_writable_root`，拒绝路径组件中的 reparse point，给 capability SID 授予有限写入权限，并在安全的父目录拒绝 Everyone 的 `FILE_DELETE_CHILD`。
- `NamedPipeServer`，使用合法的 `\\.\pipe\agent-sandbox-*` 随机 pipe 名、首实例检查、仅允许 broker 指定 SID 的 SDDL、message mode、overlapped 连接超时和 runner client PID 校验。
- `SandboxAccount::logon_batch` 只从 broker 控制的账户和临时密码 buffer 创建 batch token；`SecretBytes` 提供清零析构，DPAPI machine scope 封装位于 `secret.rs`。
- `capability.rs` 为 workspace 生成 canonical path 稳定 key，为 session/temp/network 生成独立随机 key，并为每个 session 创建只属于该 session 的 `TEMP`/`TMP` 目录。
- `firewall.rs` 将 offline/proxy-only 网络边界解析为 account-scoped `FirewallPlan`，要求规则带稳定 prefix、sandbox SID、loopback 例外和显式 block 规则；同一账户的多个 session 可以共享规则前缀，启动时按 broker rule group 枚举并回收 stale 规则。
- Windows 网络 enforcement 使用 `WfpBackend` 的持久、按账户 SID 匹配的 ALE filters；`NetFwBackend` 保留 profile 检查、规则枚举和旧规则清理。新计划不会使用 Defender 重叠 block/allow 规则表达代理例外。详见 [NETWORK_ISOLATION.md](NETWORK_ISOLATION.md)。
- `PrivateDesktop` 生成 broker 控制的 desktop handle，`ProcessSpec.desktop` 可把经过校验的 `winsta0\\desktop` 写入 `STARTUPINFOW.lpDesktop`；desktop DACL participant 配置仍必须由 provisioning 完成。
- `InMemoryBroker` 创建 session 时分配 capability set，并可按配置创建独立 temp 目录；`ReleaseSession` 会回收 temp，创建失败不会留下 session 记录。
- `coordinator.rs` 提供 `SessionProvisioner` 事务骨架，固定 `verify_host → temp → ACL → Firewall → runtime → runner handshake` 顺序；失败时调用 cleanup，只有 handshake 成功后才返回 `ProvisionedSession`。
- Windows ACL backend 提供 `AclSnapshot`/`AclTransaction`：修改 writable root 和父目录前捕获原始 security descriptor，应用或验证失败时按逆序恢复；事务未 commit 时 Drop 也会尝试回滚。
- 新 ACL snapshot 绑定 volume serial/file index，恢复前核对对象 identity；旧 recovery snapshot
  仍可读取用于诊断，但 service startup 遇到没有 object identity 的 legacy ACL lease 会
  fail-closed，必须先由管理员完成受控 reconcile/migration。
- AppContainer deny-read monitor 在 foreground refresh 后重新建立 baseline 并继续后台
  轮询，避免第一次目录变化后 monitor 永久退出。
- AppContainer root grants 使用 shared ACL ledger 按 owner/SID/permission refcount；多个
  session 共享同一 workspace/read root 时，释放一个 session 不会移除其他 session 的
  package grant，最后一个 owner 才恢复原始 DACL。
- 普通 SnapshotAcl writable root、父目录 delete guard 和 session temp 也使用同一 refcount
  ledger，并把 shared baseline 纳入 recovery journal；多 session release 不会互相撤销
  workspace/temp ACL。
- recovery lease 还记录 shared ACL paths；启动恢复发现 active lease 仍引用 shared grant
  但 ledger 尚未 rehydrate 时会 fail-closed，不会带着无法释放的 grant 进入 Ready。
- recovery lease 同时保存 shared grant path/key 和 baseline snapshot；startup 会在 object
  identity 校验后重建进程内 ledger，只有 rehydration 完整时才继续 active lease recovery。
- shared ledger 还保存 mutation 后的 expected DACL；最后一个 owner release 前发现外部
  ACL drift 时会 fail-closed 并保留 recovery，不覆盖未知管理员/GPO 变更。
- deny-read/deny-write snapshot 也绑定 mutation 后的 expected DACL；普通非 shared ACL
  restore 检测外部 drift 后同样拒绝覆盖。
- coordinator health check 会主动检查 shared ledger 的 expected DACL；运行期间发生
  外部 ACL drift 时服务健康状态失败并保持 fail-closed。
- coordinator health check 每 5 秒节流验证 active WFP plans，使 rule/profile drift 在
  运行期被发现，而不是等到下一个 Spawn。
- `ConPty`/`ConPtyStreams` 提供 Windows pseudoconsole RAII 和 resize；`ProcessSpec.tty=true` 走 `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`，失败时不会降级成普通 pipe，stderr 与 pseudoconsole 合并到 stdout。
- `NamedPipeServer::runner_handshake` 读取有超时的 overlapped IPC frame，要求首帧 session id、runner PID、policy hash 和 image hash 全部匹配后才接受 runner；`write_frame` 同样受 frame 上限和 I/O timeout 约束。
- `RestrictedToken::from_account_token` 只能从 broker 持有的、启动时验证为 `TokenPrimary` 的 `AccountToken` 派生 primary restricted token；派生入口再次检查 token 类型，隔离了裸 HANDLE 和 Agent 请求。AppContainer source 复用同一 primary-token gate。
- `AccountToken` 在 `LogonUserW` 成功后读取并固定 token user SID；`AccountPassword` 只保留临时 UTF-16 buffer 并在析构时清零，后续 named pipe SDDL/Firewall/Restricted Token 使用同一身份来源。
- Windows backend 新增 `WindowsCoordinatorBackend`：按 coordinator 顺序管理 account token、capability binding、temp/ACL snapshots、Firewall、Restricted Token、Private Desktop、runner process 和 pipe handshake；pipe/runtime 失败会撤销 desktop participant，release 会逆序清理资源。
- `LocalGroupCapabilityProvisioner` 使用 NetAPI 创建/复用 `AgentSandbox-*` 本地组，读取真实 group SID，把 account 加入组，并在 session revoke 时删除 session/temp/network 组；workspace group 作为 standing grant 保留。Desktop participant ACL 未配置时 provider 会 fail-closed。
- `PrivateDesktop::grant_participants` 现在捕获原始 desktop security descriptor，给 account/session SID 加 Allow ACE，并在 revoke/drop 时恢复原 DACL；local-group provider 已使用此实现，不再把 desktop ACL 留作静默缺口。
- local-group binding 采用创建事务：任一 group/SID/member 操作失败会删除本次新建的 group，避免留下半绑定 capability；workspace standing group 只有完整 binding 成功后才保留。
- capability lease 记录各 session/temp/network group 是否由当前 binding 创建，revoke 只删除本次创建的临时组，避免恢复流程误删已存在的 group。
- `runner_runtime.rs` 让受限 runner 接收首个 `SpawnRequest`，使用当前 restricted token 启动 workload，清理环境并固定 cwd，转发 stdout/stderr/Exit，支持 Stdin、CloseStdin 和 Terminate；没有合法控制帧或所需 TTY 资源创建失败时返回 Error。
- runner runtime 在 spawn 失败前先通过 IPC 发送 `Error`，并二次拒绝相对 executable/cwd、非法环境变量、NUL/换行值，避免只关闭 pipe 造成 broker 无法诊断。
- 同一 runner session 现在可顺序处理多个 `SpawnRequest`：前一个 workload 必须先发送 Exit，随后才接受下一个；并发 Spawn 会返回 Error，避免 child/stdio 状态串线。
- `WindowsCoordinatorBackend` 暴露 `send_spawn/read_event/write_stdin/close_stdin/resize/terminate`，再次按 session policy 校验 cwd、denyRead、环境变量和 TTY，并维护 broker-to-runner 单调 sequence。
- `SessionProvisioner` 现在通过 `CoordinatorBackend` 暴露同一组 workload 控制操作，未来 RPC adapter 可以复用事务租约而不直接依赖 Windows backend 私有类型。
- `ProvisionedServiceApplication` 暴露 broker-owned 的 create/release/spawn/event/stdin/resize/terminate 包装方法；它们只能在 service readiness 成功后使用，SID、token、Firewall 和 capability binding 仍由 coordinator 生成。
- `control.rs` 固化未来本机 RPC/named-pipe 控制面的 version/request-id/sequence/session 绑定、1 MiB frame 上限、分片解码和 peer PID/SID/integrity 基础校验；当前模块不自行打开 transport 或执行 workload，避免出现未鉴权端点。
- Windows `ControlPeerAuthenticator` 会根据 named-pipe client PID 读取真实 process token 的 user SID 和 integrity RID，并与 broker allowlist 比较；它不信任请求体里的身份字段，认证失败直接返回 IPC 错误。
- `ControlPipeServer` 复用同一套 named-pipe SDDL、overlapped message I/O、固定合法 namespace 和 bounded `ControlFrame`/`ControlReplyFrame`，但只负责 transport/peer auth，业务 dispatch 仍由 service adapter 控制。
- `WindowsCoordinatorBackend::startup` 是 service readiness gate：先验证 host setup，再执行 capability/resource recovery；只有两步都成功才允许 `bind_capabilities`，失败期间 coordinator 保持 fail-closed。
- startup gate 可写版本化 `ServiceState` marker：`starting`、`ready`、`degraded`、`stopping`、`stopped`；错误只记录 stage/API/message 摘要，便于 service manager 观察 ready/stop 状态而不泄露密码、环境或命令参数。
- `sandbox-broker --service` 现在进入真实 SCM dispatcher、注册 STOP/SHUTDOWN handler、更新 service status 和 marker；当前内置 application 在 provisioning 未安装时主动进入 degraded/stop，保持拒绝 workload。
- `sandbox-broker --install-service --config <path>`/`--uninstall-service` 使用 SCM `CreateServiceW`/`DeleteService` 管理服务；service command line 固定为绝对 executable + 显式 provisioning config，安装不会绕过 startup readiness gate。
- `sandbox-broker --print-compatibility-matrix` 输出版本化的 PowerShell、cmd、Python、Node、CNG 和 DLL 初始化 smoke 描述；`scripts/windows-compatibility-preflight.ps1` 只解析宿主依赖，不绕过 broker 执行命令。
- `scripts/windows-service-e2e.ps1` 是显式管理员验收入口：验证 SCM install/start/ready、clean stop/stopped、强制服务进程重启和 recovery 后重新 ready；它要求预先完成账户、DPAPI、marker、runner、组和 Firewall provisioning。
- service application 现在从 `SANDBOX_PROVISIONING_CONFIG`（默认 ProgramData provisioning.json）加载无密码配置，读取 DPAPI machine credential blob，创建 `AccountToken`、local-group provider、Firewall backend 和 `WindowsCoordinatorBackend`，成功执行 `startup()` 后才进入 Ready。
- provisioning config 可选开启 authenticated control pipe：`control_pipe_name` 与 `control_user_sid` 必须同时提供；service 启动后才创建固定 namespace pipe，按真实 client PID token 校验 SID/integrity，再 dispatch CreateSession/Spawn/ReadEvent/stdin/resize/terminate/status/release。未配置时不打开控制端点，旧部署保持兼容。
- coordinator startup 会验证 Windows Firewall Domain/Private/Public profiles 都已启用；profile disabled 或 COM 查询失败会写 degraded 并拒绝新 session。
- service stop 会枚举 coordinator active sessions，先执行 grace terminate（超时 kill Job tree），再 shutdown coordinator；第一个终止/清理错误会返回并写入 degraded 状态。
- `read_event` 遇到 named-pipe disconnect/ReadFile 错误时，会立即终止仍存活的 runner、关闭失效的 pipe handle、标记 session exited 并持久化 recovery；写控制帧失败走同一 fail-closed 路径，避免 runner 脱离 broker 控制。
- `read_event` 现在拒绝错 session、重复 sequence 和回退 sequence；handshake 使用 seq=0，后续 runner event 必须严格递增，pipe 本身保留 frame 上限和背压。
- `IpcEventValidator` 作为 broker 第二道防线，按 session/sequence、每个 workload 的 active/terminal 状态和 stdout+stderr 预算校验 runner event；跨顺序 workload 保留全局 sequence、重置单 workload 预算，并拒绝前一 workload 未退出时的并发 Spawn。
- runner 在每个 workload 成功创建后发送 `SpawnStarted(process_id)` event；control-pipe client 可在 ReadEvent 中获得真实 workload PID，再消费 stdout/stderr/Exit，而不需要伪造 SpawnResponse。
- `ProcessPolicy.maxOutputBytes`（默认 64 MiB）会随 runner 参数传递；stdout/stderr 共享输出预算，超限时 runner 终止 workload Job，排空并丢弃超限后的输出，清理完成后只发送一个终态 Error。
- `ProcessPolicy.timeoutMs`（默认 30 分钟）会启动 runner 控制循环检查；超时终止 workload Job、排空输出并释放 ConPTY 后只发送一个终态 Error，session 可继续顺序执行。
- coordinator 启动 runner 时把 `process.maxProcesses` 映射到 Job Object 的 active-process limit；Job 默认仍为 `KILL_ON_JOB_CLOSE`，不会因空 `JobLimits` 绕过策略。
- `read_isolation.rs` 提供 bounded deny-read materialization：glob 展开受 maxDepth/maxEntries 限制，拒绝 symlink/reparse object，并记录 policy hash、scan roots、时间和 concrete deny paths；它明确保持 snapshot/hard-link 限制。
- `WindowsCoordinatorBackend.apply_acl` 现在把 materialized deny-read paths 接入 account-SID Deny Read ACE，并把原始 DACL 加入同一 lease；任一路径失败会回滚已应用对象，release 恢复 ACL。
- `Policy.denyWrite` 现在也会 bounded materialize concrete paths，应用 account-SID Deny Write/Delete ACE、保存 DACL snapshot，并在每次 Spawn 前检测路径集合漂移；失败或 session release 会逆序恢复原始 DACL。
- `read_isolation_backend` 明确选择 `snapshot-acl`、`app-container` 或 `mxc`。AppContainer 分支现在创建真实 profile，通过 SECURITY_CAPABILITIES 创建低盒 runner，并在恢复线程前回读 TokenIsAppContainer、package SID 和有效访问属性；子进程保持相同身份。read roots、write roots、runner image、private temp、desktop 和 pipe 都绑定 package SID。动态 deny-read 在 Spawn 前刷新；新增对象的 DACL 会先写入 recovery pending intent，成功后才并入正式 journal。普通 AppContainer 的平台读取授权与 deny glob 快照仍使 enforcement 保持 partial。MXC provider 未安装时明确拒绝启动。详见 [APP_CONTAINER.md](APP_CONTAINER.md)。
- LPAC 产品配置使用 `app_container_less_privileged=true` 与显式 `lpac_runtime_roots`；没有 staged runtime root 时配置校验失败，运行时也再次检查。`scripts/stage-lpac-runtime.ps1` 只复制管理员 manifest 列出的依赖并逐项核对 SHA-256，避免用 ambient `ALL APPLICATION PACKAGES` 或整棵 System32 目录换兼容性。
- Windows materialization 还读取 `BY_HANDLE_FILE_INFORMATION.nNumberOfLinks`，遇到 hard-linked object 直接拒绝进入 deny-read snapshot，避免把 path-based deny 误报成 object-level read confinement。
- 每次 `send_spawn` 前会重新运行 bounded deny-read materialization，并和 session 初始 concrete path 集合比较；deny snapshot 变化时拒绝执行并要求重建 session，给动态目录变化提供启动 watcher 前的 fail-closed 检查。
- Windows session ACL 阶段会启动 `ReadIsolationMonitor` 每秒重跑 bounded materialization；扫描异常或 concrete deny 集合变化会标记 session，后续 Spawn 立即拒绝，monitor 在 lease release 时停止。
- `capability_registry.rs` 持久化 session key/SID/group ownership registry，使用 atomic replace；启动可列出不在 active session 集合中的 stale lease，供 NetAPI group reconcile 删除。
- `LocalGroupCapabilityProvisioner` 支持 `with_registry(...)` 和 `reconcile(active_sessions)`：绑定成功后持久化 workspace/temporary groups，启动恢复会删除 stale 临时组、更新 registry，workspace standing group 保留。
- `recovery.rs` 持久化完整 resource journal（policy hash、bindings、ACL snapshots、Firewall plan、temp path、desktop name）；Windows coordinator 在 ACL/Firewall/runtime 阶段 atomic upsert，release 成功才 remove，`reconcile_recovery` 对 stale lease 做清理，失败记录保留重试。
- recovery lease 还记录 runner PID/pipe name；启动 reconcile 会先打开并终止仍存活的 stale runner（等待确认退出），再处理 Firewall/ACL/temp/capability，避免 crash 后后台 descendant 继续运行。
- coordinator startup reconcile 在确认记录的 stale runner 已退出后调用 `CapabilityProvisioner::reconcile_stale`；若 local-group provider 已删除 stale 临时组，resource journal 不会再次误调用内存 lease revoke，避免 restart recovery 因“lease 不存在”失败。
- `WindowsCoordinatorBackend::terminate_with_grace` 先发 Terminate control frame，等待 runner 退出；grace 超时后调用 runner Job Object terminate，保证进程树最终收敛。
- recovery lease 现在还保存原始 Private Desktop descriptor；startup 可打开残留 desktop、恢复 participant DACL 后关闭 handle，desktop 不存在时视为已清理，恢复失败则保留 journal 重试。
- terminate-with-grace 会先把 recovery lifecycle 写成 `terminating`，优雅退出或 Job 强杀后写成 `exited`；service restart 可识别正在关闭的 session 并继续清理。
- recovery registry 现在包含 lifecycle 状态；`reconcile_recovery` 会先调用 capability provider 的 stale hook，再处理 resource lease，避免进程重启后重复 revoke 造成假失败。
- `CapabilityBindings` 将 workspace/session/temp/network key 映射为 broker-only SID 集合；coordinator 在 temp、ACL、runtime、handshake 前先完成绑定，SID 不会出现在 Agent 的 `Session` 返回值中。
- `NamedPipeClient` 和 `sandbox-runner` 入口完成真实 runner 侧 handshake：没有 pipe、session、policy hash 或 image hash 参数时退出码为 78；连接后首帧为 `SpawnReady`，随后等待 broker 关闭 pipe。

ACL 写入会拒绝直接修改盘符根或 UNC share 根。生产 provisioning 应先创建并锁定专用的 sandbox 父目录，再给 workspace/temp 应用 ACL。

## 当前边界

SCM service、账户登录、named-pipe runner、Firewall、Private Desktop、ConPTY、ACL
回滚和 recovery journal 已接入 Windows coordinator。严格读取隔离仍分为两个层次：默认
ACL backend 对 deny glob 做 bounded materialization，并在每次 Spawn 前和后台轮询中
fail-closed；AppContainer/MXC backend 需要显式启用并在目标 Windows 版本上完成真实 token
和兼容性验收。`PolicySnapshot` 会保留这些 enforcement limitations，任何 setup、ACL、
token、Job、stdio、Firewall 或 runner 验证失败都会拒绝启动 workload。

## 验证

```powershell
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

### Runner 生命周期实测

`cargo test --locked --test windows_runner` 会运行真实 runner 与随机 named pipe，覆盖
顺序 workload、stdout/stderr 排空、stdin EOF、阻塞 stdin 时取消、超时、输出限额、
broker 断连和 runner 崩溃后 Job 清理，以及 ConPTY 输入/resize/关闭/复用。
runner 由单个控制循环串行发送事件：`SpawnStarted` 先于输出，清理完成后发送
唯一的 `Exit` 或 `Error`；失败 workload 后可继续 Spawn。输入和输出采用有界队列。
子进程使用 runner 当前受限身份的 `CreateProcessW`，不会重新登录或回退身份。

TTY 的 stdout/stderr 合并为包含终端转义序列的 stdout；`CloseStdin` 关闭真实输入
句柄，在 ConPTY 下表示终端 hangup，可能结束进程，不能当作普通 pipe 的 EOF。
正常退出时先关闭 pseudoconsole 并继续排空输出，再关闭输入，避免截断终端输出。

该测试使用当前测试用户身份，不证明专用账户、ACL、Firewall 或 SCM 的隔离。
六类兼容性用例的 pipe/TTY 实测报告写入
`target/windows-runner-compatibility-report.json`，其中明确标记 `isolation_verified=false`。

### 控制端点空闲事件轮询

控制协议 `ReadEvent` 现在使用 `poll_event`：有完整 runner 消息时返回 `event`，
空闲且 runner 存活时立即返回 `no_event`。空闲读取不会启动 30 秒阻塞 read、终止
runner 或改变 workload 状态；传输错误、runner 意外退出和非法事件仍会 fail-closed。
客户端收到 `no_event` 后应等待再请求，避免空转并消耗每连接 4096 个 request-id
预算。底层库的 `read_event` 仍是有超时的阻塞接口，服务 RPC 使用非阻塞分支。

AppContainer/LPAC 实测位于 `tests/windows_appcontainer.rs`：区分两种真实 token、
Restricted Token → CreateProcessAsUserW → AppContainer、普通低盒 runner 与 child 身份、
启动后新建文件的读/写访问，以及 profile 所有权冲突。service 在每次 Spawn 时强制注入
broker-owned private `TEMP`/`TMP`。当前 Rust/Windows 全量回归为 100 passed、1 ignored。

LPAC child creation 已进一步拆分验证：broker 将最小 staged child 放入显式 package
read root 时，`CreateProcessW` 可以成功创建并保持相同 package identity；复制的
`cmd.exe` 仍会因其 System32 runtime dependency chain 依赖 ambient `ALL APPLICATION
PACKAGES` 而返回 Access Denied。service 默认使用普通 AppContainer，以保留 cmd、
PowerShell、Python、Node 和 CNG/DLL 的兼容性；LPAC 部署必须显式 stage runtime
dependencies 和 read roots，不能自动放宽到 ambient grants。

Control listener 的原生测试还会核对 dispatch 收到的 peer SID、PID 和 integrity。身份
来自每条 pipe message 的有效 impersonation token，并在 broker 恢复自己的线程 token
后再进入 dispatch；不会用客户端 PID 的 primary token 代替 pipe 身份。

管理员可用只读 recovery audit 查看状态摘要，不会执行清理或输出路径、密码、命令行：

```powershell
.\target\debug\sandbox-broker.exe --audit-recovery --config C:\ProgramData\WindowsAgentSandbox\provisioning.json
```

输出包含 lease/lifecycle、runner identity、pending ACL/profile、shared grant 和 legacy
snapshot 数量，适合 startup failure 或人工 migration 前留存证据。
Windows service startup 和该 audit 命令会通过 trusted-file gate 读取 recovery registry，
检查受信 owner/DACL、reparse、hard-link 和大小；普通 registry loader 只用于平台中立
测试与迁移工具。

也可以输出不含路径/SID/密码/policy 内容的安全姿态摘要：

```powershell
.\target\debug\sandbox-broker.exe --print-security-posture --config C:\ProgramData\WindowsAgentSandbox\provisioning.json
```

摘要包含 control/runner protocol version、读取后端、control pipe 是否配置、兼容矩阵
数量和当前 limitations；`enforcement=partial` 会明确保留。摘要还把 MXC provider、LPAC
staged roots、object-level read confinement、profile provider 跨断电原子性和外部
NIC/GPO/provider 组合输出为结构化边界状态；`provider-required` 与
`target-host-required` 始终表示 fail-closed/未完成，不表示已通过。
capabilities.json 的 local-group reconcile 读取也经过同一 trusted-file gate，避免篡改
的 lease/group ownership 记录驱动错误的 stale group 删除。
setup marker 的 Windows service 读取也经过 trusted-file gate；普通 setup loader 仅用于
平台中立测试，service authority 同时依赖 trusted object、schema 和 runner hash。

### Service 启动诊断

broker 在读取配置前向显式绝对 config 路径的父目录写入 `bootstrap-state.json` 和
`bootstrap-state.events.jsonl`。配置缺失、JSON 无效或 application 构造失败会记录
`bootstrap_failed`，然后拒绝启动。配置有效后，`service_state` 对应的 marker 和同目录
`<stem>.events.jsonl` 是服务生命周期的记录。每个日志最多 4 MiB，保留一份轮转备份。日志中的状态转移事件先于 marker commit；readiness 以当前 marker 和 SCM status 为准，不能只凭一条 ready 事件判断。

事件和 marker 共享每进程稳定的 instance ID，记录 PID、时间、阶段、API、Win32 code、
session/policy/backend 元数据；不持久化原始 error message、命令参数、密码或环境块。
Service host 统一发布 marker，coordinator 在这个宿主中不再覆盖同一文件。只有
application 与 control endpoint 准备成功、日志与 ready marker 都持久化后才进入 Running。
启动或 ready 持久化失败会先调用 application.stop；日志与 marker 的失败分别尝试另一
sink，错误会显式报告。SCM status 更新错误也会记录。

`tests/windows_service_bootstrap.rs` 运行真实 broker 进程，验证配置缺失、敏感 JSON
解析值不落日志，以及未连接 SCM 时的 1063 诊断；不会安装服务或修改账户/Firewall。
当前 72 个单元测试和 18 个 Windows 集成测试通过。管理员 install/start/stop/crash
验收、Event Log 接入、长启动 checkpoint heartbeat 与 provisioning 主动取消仍待完成。

### Control listener 停止与句柄回收

服务在启动事务中创建 paused listener thread，Ready 持久化并发布 SCM Running 后才
activate，提前连接的客户端不会触发业务 dispatch。停止信号到达后立即关闭请求准入、
取消 pipe I/O，随后 join listener，再清理 application 并发布 Stopped。
NamedPipeServer 的永久取消同时覆盖 pending accept/read/write 及取消前后入队竞态；
OVERLAPPED 完成前不释放事件或缓冲区。listener 异常退出会触发 service shutdown。

`tests/windows_listener.rs` 的 7 项真实 Windows 测试覆盖暂停/accept/idle read/写背压、
未授权客户端、in-flight dispatch、重复 stop 和同名 pipe 重新绑定。已经准入的 callback
仍需执行结束后才能 join；provisioning 的主动取消与管理员 SCM 整体验收仍待补齐。

### Firewall 枚举与恢复顺序

真实只读测试证实 INetFwRules::_NewEnum 不支持 IEnumUnknown（0x80004002）。现已使用
IEnumVARIANT，处理 VT_DISPATCH/VT_UNKNOWN 并释放每个 VARIANT；枚举失败不会被当作
集合结束。只读 inventory 和 stale reconcile 共用该路径，仅选择 configured group 中
带 AgentSandbox- 前缀的规则。当前宿主成功枚举 574 条规则，测试未修改 Firewall。

recovery 在删除 capability/group、Firewall rule 或恢复 ACL 前，先等待记录的 runner
退出。新 journal 记录 PID + GetProcessTimes 的 creation FILETIME；PID 被复用时不会
终止新进程，实际终止始终使用同一个已校验 handle。进程打开/查询失败会拒绝 startup。
旧 journal 的存活 PID 缺少 creation time 时也会拒绝自动清理，要求管理员核实；该 PID 不存在或打开的对象已退出时仍可回收。真实管理员规则删除、生效性和完整进程树/网络恢复验收仍未完成。

部分资源 cleanup 失败时，现在持久化剩余 lease 并向 startup 返回错误，阻止 Ready。
此前已回收的 capability 不依赖 registry 缺席来猜测：通过 Windows LookupAccountSidW
确认记录 SID 已不存在，避免重复恢复或丢失 catalog 后误报完成。当前全量回归为
75 个单元测试与 28 个 Windows 集成测试；管理员资源变更验收仍待完成。

### 私有 window station 与低盒 GUI

PrivateDesktop 已改为每 session 独立非交互 station + desktop，避免修改共享 WinSta0
或共享 service station 的 ACL。服务使用管理员具名 CREATE_ONLY 路径，恢复时按完整
station/desktop 名称打开并恢复原始 DACL 及其保护位。详见 [DESKTOP_SCOPE.md](DESKTOP_SCOPE.md)。
AppContainer 现在使用只能执行强制低盒 launch 的独立 token 来源，且不加传统自定义
restricting SIDs。内核身份在 Resume 前核对。其 USER32/CNG 私有桌面测试通过，传统
strict token GUI 在本机仍为 unsupported（0xC0000142），不会自动加入 Everyone 重试。

### 持久 WFP 与实际流量验收

管理员运行 `scripts/windows-wfp-e2e.ps1`：验证持久对象回读、多策略共存、stale reconcile
和 namespace 保留，再用一个临时普通账户执行真实 IPv4/IPv6 TCP、UDP 和监听测试。
当前宿主 IPv4 观察通过，账户、进程、filters、sublayers 和测试目录清理成功；宿主用户
对照连接正常。该主机的临时普通账户 IPv6 loopback 基线受主机策略拒绝，测试明确记录
`skipped-host-policy`，不将 IPv6 当作通过；IPv4 enforcement 仍由真实连接、接收端和
监听结果验证。UDP 同时检查接收端，避免把 WSASend 的异步成功误判为放行。

网络意图先写 recovery journal，runner 在记录 PID/creation time 后才 Resume；释放
网络限制前必须确认 Job 已静止。AppContainer outbound loopback exemption 的原生
增删/保留其他条目测试通过，inbound binding 仍显式拒绝。完整 SCM/专用账户低盒链路、
外部网络和全部低盒工具矩阵尚未验收。详细证据范围见 [NETWORK_ISOLATION.md](NETWORK_ISOLATION.md)。

### 真实 SCM 与专用账户阶段

已加入自定义 service name、受限自动 crash restart、pending checkpoint heartbeat，
并修复真实部署发现的密码终止符、runner 内核路径、message-mode frame 写入和本地组
复用问题。专用账户 profile 与 AppContainer profile/launch context 现绑定到正确身份。

管理员实测已覆盖长启动、失败 marker、低盒 cmd 多 workload、cmd/PowerShell/Python/Node/
CNG/DLL service-pipe 与 ConPTY 双模式兼容矩阵、连续两轮带 workload 强杀后的自动恢复及正常停止。独立
profile guardian 持有并配对卸载引用，整组及 profile/账户/目录清理通过，上阶段遗留也已
回收。ConPTY 已由 service-pipe 双模式矩阵覆盖；MXC provider、LPAC runtime dependency
staging 和完整对象级读取隔离仍需继续实现。详见
[SCM_LIFECYCLE.md](SCM_LIFECYCLE.md)。

SCM 夹具还会并行启动两个独立 control clients，验证两个 session 可同时拥有各自的
capability/temp/desktop/pipe，并在各自 release 后继续完成后续 recovery 与兼容性矩阵。
