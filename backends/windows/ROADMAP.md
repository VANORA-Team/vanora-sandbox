# Windows Agent Sandbox 实施路线与历史

> 文档性质：实现阶段记录和后续验证清单，不是当前 API 或安全能力的唯一来源。
> 更新时间：2026-10-31（Asia/Singapore）

本文保留 Windows backend 的阶段性演进记录，并把后续工作与当前 host-level client 架构对齐。当前代码和可验证能力以根目录 [`../../ARCHITECTURE.md`](../../ARCHITECTURE.md)、[`../../SANDBOX_AVAILABILITY_REPORT.md`](../../SANDBOX_AVAILABILITY_REPORT.md) 以及本目录专题文档为准；历史条目中的测试数量、暂存路径和“待实现”描述不应被当作当前状态。

## 当前快照（2026-10-31）

- host-level `SandboxHost` 已成为本地唯一高层入口；Windows 支持 provisioning service pipe 和 parent-bound sidecar 两种 transport。
- ControlFrame v2、runner IPC v1、registered policy reference、session ownership、stdin/CloseStdin、ConPTY resize、timeout/cancel 和 cleanup/recovery 已接入。
- Windows 原生隔离覆盖专用账户、AppContainer/Restricted Token、ACL、WFP、private desktop、Job、runner 和 profile guardian；整体安全声明仍为 `partial`。
- broker tool registry 的完整发现接口、MXC provider、LPAC 依赖闭包、对象级读取隔离和目标主机网络组合仍是后续工作。
- 当前验收入口和证据以 [`../../README.md`](../../README.md)、[`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md)、[`SCM_LIFECYCLE.md`](SCM_LIFECYCLE.md) 和 [`../../SANDBOX_AVAILABILITY_REPORT.md`](../../SANDBOX_AVAILABILITY_REPORT.md) 为准。

## 已记录阶段

### 2026-10-30 动态 ACL 写前日志阶段（历史记录）

- AppContainer deny-read 动态刷新在新增 concrete object 前先捕获原始 DACL，写入
  `pending_acl_snapshots` recovery intent，并在 intent 持久化成功后才执行 ACL mutation。
- 刷新成功后才清除 intent；broker 在此窗口崩溃时，启动恢复先回滚 pending snapshots，
  再恢复正式 lease snapshots，避免新增 deny 对象或继承 ACE 残留。
- `RecoveryRegistry` 兼容旧记录，pending intent 也被视为有效资源状态；新增 round-trip
  测试覆盖 schema 默认值和仅有 pending ACL 状态的 lease。
- 动态 ACL mutation 在 coordinator 内串行化，避免两个 Spawn 同时改变同一 session 的
  DACL。该阶段仍不把普通 AppContainer 宣称为完整 object-level read confinement。
- session provisioning 的 temp、writable root、deny-read 与 deny-write 也复用同一
  `pending_acl_snapshots` intent：恢复记录先绑定 policy hash，再执行 SetNamedSecurityInfo，
  成功后转入正式 snapshots。AppContainer profile 创建本身仍有 provider-level 资源窗口，
  因此仍保持 partial enforcement 声明。
- AppContainer profile 创建现在先记录受控 `pending_app_container_name`，并将 profile
  初始化涉及的 read/write/deny/runtime/temp 对象快照写入同一 intent；启动或当前进程
  cleanup 会删除半创建 profile、恢复 pending DACL，再继续正式 lease cleanup。profile
  provider 自身的内核原子性仍依赖 Windows API，不能宣称跨断电事务。
- `AclSnapshot` 现在同时记录 volume serial/file index；restore 前重新打开对象并核对
  identity，发现路径替换、reparse 或普通文件 hard-link 后拒绝恢复。新增原生测试验证
  删除并替换同一路径时 snapshot restore fail-closed。
- ACL snapshot capture/restore 现在同时检查完整 ancestor chain，任何父目录 junction/
  reparse 都会拒绝，避免对象 identity 正确但路径解析边界已被替换。
- cleanup/reconcile 在 ACL restore、identity 或 reparse 检查失败时不再删除 temp path；
  temp 和 recovery lease 会保留，避免把被替换的目录/junction 当作 session temp 清理。
- recovery registry 仍可解析旧 snapshot JSON 以便诊断，但 Windows coordinator startup
  会发现缺少 object identity 的 legacy ACL snapshot 后 fail-closed，要求管理员完成
  受控 reconcile/migration；不会把当前同路径对象误认为旧对象。
- AppContainer 动态 deny monitor 在 foreground refresh 成功后会停止旧 worker、以当前
  concrete set 建立新 baseline 并重新轮询；首次变化不会让后续 Spawn 永久失去后台
  检测。新增测试覆盖“新增 deny object → changed → refresh/restart → 新 baseline”。
- AppContainer read/write/runtime root grant 使用进程内 shared ACL ledger，按 path、owner、
  SID 和 permission 计数；同一路径的一个 session release 不会恢复掉另一个 session
  的 package grant，只有最后一个 owner 释放时才恢复 baseline。deny object 继续使用
  pending snapshot/recovery 路径。
- SnapshotAcl/普通 writable root 也复用 shared ACL ledger：workspace root、父目录
  `FILE_DELETE_CHILD` guard 和每 session temp root 按 owner/SID/permission 计数；Recovery
  journal 保存 shared baseline，正常 release 只释放本 session grant，避免第二个 session
  仍在使用时被恢复掉 ACL。
- Recovery lease 记录 shared ACL paths；如果 startup 发现 active lease 仍引用 shared
  grant，但当前进程尚未完成 ledger rehydration，则直接 fail-closed，不尝试 Ready 或
  静默跳过 restore。路径绑定要求绝对、无 NUL，并保留原有 object identity 检查。
- Recovery lease 现在还保存每个 shared grant 的 path/key；startup 会用 persisted baseline
  snapshot 校验并 rehydrate 进程内 ledger，随后才允许 active shared lease 继续。baseline
  不存在、identity 不同或 grant key 不合法时仍 fail-closed。
- shared ledger rehydration 会立即重新打开当前对象并检查 identity/reparse chain，不等到
  active lease release 才发现路径已被替换；对象变化时 startup 直接保持 fail-closed。
- rehydrate 还要求 snapshot/expected snapshot 的 normalized path 与 grant path 完全一致，
  避免 recovery record 把别的对象 baseline 绑定到当前 grant。
- shared grant record 还保存 mutation 后的 expected DACL；最后一个 owner release 前
  会检测外部 ACL drift，发现管理员/GPO/其他组件改写时保留 grant 和 recovery，不覆盖
  未知外部变更。
- shared grant apply 在 expected DACL 捕获失败时会回滚到 mutation 前的 expected
  descriptor，避免 ledger 已持有其他 owner 时留下未验证的新 grant。
- 新增真实 ACL writer drift 测试：持有 shared grant 时由另一个 ACL writer 改写同一
  对象，最后 owner release 明确拒绝覆盖外部 DACL。
- deny-read/deny-write snapshot 现在也记录 mutation 后的 expected DACL；非 shared
  restore 在外部 ACL drift 时拒绝覆盖，并保留 recovery intent。
- coordinator health check 现在主动遍历 shared ledger expected DACL；运行期间发现
  外部 ACL drift 会让 service 健康检查失败并保持 fail-closed，而不是等到 session release。
- coordinator health check 还按 5 秒节流验证 active WFP plans；外部 rule/profile drift
  会在下一个健康窗口失败，不依赖下一次 Spawn 才发现。
- 新增只读 `sandbox-broker --audit-recovery --config` 运维入口，输出 lease/lifecycle、
  pending ACL/profile、shared grant、runner identity 和 legacy snapshot 摘要，不执行
  清理、不打印路径/密码/命令，供 startup failure 与人工 migration 审计。
- 新增 `--print-security-posture --config` 只读摘要，报告 protocol/backend/control pipe/
  compatibility 数量和 partial limitations，不输出路径、SID、密码或 policy 内容。
- service startup 与 recovery audit 均通过 trusted-file reader 读取 `recovery.json`，
  同时检查 owner/DACL、reparse、hard-link 和 size；普通 `RecoveryRegistry::load` 仅供
  平台中立测试/迁移使用。
- coordinator 的 recovery upsert/remove 写事务也使用 `load_trusted`，避免 startup 读取
  受保护但运行期 journal 更新绕过同一 authority gate。
- capability registry 的 startup/reconcile 读取也复用 trusted-file gate，避免篡改的
  local-group lease 记录驱动 stale group 删除或 ownership 判断。
- setup marker 的 Windows service 读取现在也走 trusted-file gate；普通平台中立 loader
  保留给测试，service authority 不再只依赖 JSON/schema/hash。
- profile guardian lease record 的生产读取也经过 trusted-file gate；unit tests 保留
  platform-neutral loader，guardian/lock/reconcile/release 不接受可篡改的 lease 状态文件。
- ledger rehydration 还增加了 baseline mismatch 单元覆盖：相同对象/key 可恢复，不同
  object identity 的 baseline 会拒绝，避免 recovery JSON 被路径相似对象污染。
- 管理员 SCM 夹具新增两个独立 authenticated control clients 的并行 session 观察：各自
  创建 capability/temp/desktop/pipe、执行 sequential workloads、release 后服务继续
  完成 ConPTY 矩阵和 crash recovery。此证据覆盖 multi-session 资源归属，而非只有
  单 session sequential reuse。
- 并行 active session crash recovery 也已加入：两个 lease/workload 同时强杀后共同恢复，
  再执行第二次单 session crash；夹具总重启次数保持在 SCM 两次自动 recovery 上限内，
  避免把第三次预期外重启误报为 coordinator failure。
- LPAC child creation 已完成最小 staged-image 兼容性验证：显式 package read root 下的
  Rust child 能由 LPAC runner 创建并保持 package identity。复制 `cmd.exe` 的失败收敛为
  System32 runtime dependency chain 缺少 ambient `ALL APPLICATION PACKAGES` 读取；不
  自动放宽 ACL，LPAC 产品部署必须先 stage 依赖并注册 read roots。普通 AppContainer
  继续作为 service 默认后端，保障现有工具矩阵兼容。
- LPAC runtime staging 已增加产品化配置边界：`app_container_less_privileged` 只能和
  AppContainer backend 一起启用，并强制要求受保护的 `lpac_runtime_roots`；管理员脚本
  按显式 manifest 原子复制文件、校验 SHA-256 并生成 staging manifest。真实系统 DLL/
  工具依赖闭包仍需目标部署者列入 manifest，未列出的依赖会保持 Access Denied。
- Control listener 增加原生回调证据：dispatch 收到的 peer SID/integrity 来自每条 pipe
  message 的有效 impersonation token，listener 测试核对 SID、PID 和 integrity；服务不
  以 PID primary token 替代有效 pipe 身份。
- `ControlPeerAuthenticator` 还增加了真实 Windows token 单元校验：接受传入 token 的
  SID/integrity，拒绝高于该 token 的 minimum integrity，避免测试只覆盖字符串校验而
  漏掉 OS token 查询边界。

| Commit | 阶段 | 已落地能力 |
| --- | --- | --- |
| `4742410` | 1A | Policy schema、规范化、policy hash、session API、IPC frame、structured error、fail-closed in-memory broker |
| `c8df160` | 2A | Restricted Token、token default DACL、Job Object、受控句柄继承、显式 stdio、ACL 原语 |
| `7e90f46` | 3A | 版本化 setup marker、SHA-256、原子写入和加载 |
| `c6b4b14` / `b9235c9` | 3B | 随机 named pipe、SID SDDL、首实例、overlapped timeout、runner PID 校验 |
| `5ddcc43` | 3C | provisioning marker 与 runner 镜像实际 hash 绑定 |
| `0750a03` | 3D | sandbox account batch logon、DPAPI machine scope、secret 清零 |
| `cf25214` / `54fec17` | 3E | workspace/session/temp/network capability、session temp 生命周期 |
| `9b834f7` / `1727a4c` / `96d1a70` | 3F | account-scoped FirewallPlan、规则形状验证、Windows `INetFwPolicy2` backend |
| `313adb5` | 3G | Private Desktop wrapper、显式 `STARTUPINFOW.lpDesktop` 绑定 |
| 已记录阶段 | 4A | `SessionProvisioner` fail-closed transaction、阶段顺序、故障注入和 cleanup 回滚契约 |
| 已记录阶段 | 4B | `AclSnapshot`/`AclTransaction` 原始 security descriptor 捕获、回滚和未提交自动恢复 |
| 已记录阶段 | 4C | ConPTY RAII、resize、pseudoconsole process attribute，TTY 失败不降级 |
| 已记录阶段 | 4D | runner 首帧 handshake、session/PID/policy/image hash 校验和有超时 overlapped pipe I/O |
| 已记录阶段 | 4E | broker-owned `AccountToken` 到 `RestrictedToken` 的安全派生边界 |
| 已记录阶段 | 4F | coordinator capability binding：key 与 broker SID 分离，绑定先于 temp/ACL/runtime |
| 已记录阶段 | 4G | runner named-pipe client、参数 fail-closed、真实 `SpawnReady` 发送和 broker-close 等待 |
| 已记录阶段 | 4H | `LogonUserW` token user SID 提取、清零 UTF-16 密码对象、统一 broker account identity |
| 已记录阶段 | 5A | `WindowsCoordinatorBackend` 初版：account/token、temp、ACL、Firewall、desktop、runner/process、pipe lease 串联 |
| 已记录阶段 | 5B | NetAPI local-group capability provider：真实 group SID、account membership、session/temp/network revoke 和 workspace standing grant |
| 已记录阶段 | 5C | capability group binding rollback：部分创建/成员加入失败时删除本次新建 group |
| 已记录阶段 | 5D | capability lease created-state：revoke 只删除本次创建的 session/temp/network group |
| 已记录阶段 | 5E | Private Desktop security descriptor capture、participant Allow ACE、revoke/drop DACL restore |
| 已记录阶段 | 5F | runner workload loop：SpawnRequest、受限子进程、stdio/exit/stdin/terminate IPC 转发 |
| 已记录阶段 | 5G | runner 二次输入校验、spawn Error frame、绝对 executable/cwd 和环境块约束 |
| 已记录阶段 | 5N | runner session 多次顺序 Spawn、单 active child、Exit 后复用 session |
| `93a123d` | 5O | broker event validator 跨顺序 workload 状态机：每次 Spawn begin、全局 sequence 保留、单 workload 输出预算和并发 Spawn 拒绝 |
| `41729e5` | 5H | coordinator workload control API：spawn/event/stdin/resize/terminate、policy revalidation 和 sequence |
| `e61bd31` | 5P | ProvisionedServiceApplication broker-owned create/release/control adapter，接入外部 RPC 前保持 service readiness 和 SID 边界 |
| `b4d9e66` | 5Q | Versioned control frame、peer PID/SID/integrity validation、bounded decoder；transport 仍需接入 OS token authenticated named pipe |
| `a6bafcb` | 5R | Windows ControlPeerAuthenticator 从 named-pipe client PID 读取真实 user SID/integrity，并与 broker allowlist 比较 |
| `e3b3ea3` | 5S | 修正 runner named pipe 名称为 `\\.\pipe\agent-sandbox-*` Windows namespace，并加入格式测试 |
| `168c374` | 5T | ControlPipeServer 复用 SDDL/overlapped transport、ControlReplyFrame 和 OS peer authenticator；业务 dispatch 仍待 service host 接入 |
| `7fb93cc` | 5U | service host 可选 control pipe lifecycle、replay/sequence/Hello gating、session map dispatch 和未授权连接继续监听 |
| `d58c45e` | 5V | control pipe accept timeout/单次坏连接 backoff，避免空闲或未授权连接导致 listener 退出 |
| `4f8b3a5` | 5W | ControlMessage::ReadEvent 轮询 runner stdout/stderr/Exit/Error，闭合 Spawn 后事件回传路径 |
| `pending` | 5Z | runner SpawnStarted(process_id) event，control client 可获得真实 workload PID |
| `pending` | 9B | authenticated PowerShell control-pipe client：Hello/CreateSession、双顺序 cmd workload、ReadEvent/Exit、ReleaseSession |
| `8b35fad` | 5X | 每个 control connection 的 request-id replay 集合上限 4096，超限后发送错误并关闭连接 |
| `3c95cef` | 5Y | control endpoint 创建/配置失败时先停止 coordinator，再持久化 degraded marker，避免 ready 资源残留 |
| `ee575f0` | 5AA | control pipe 配置在 provisioning 阶段拒绝空 leaf、通配符、控制字符、过长 namespace |
| 已记录阶段 | 5I | runner event session/sequence validation，handshake seq=0 与后续事件单调递增 |
| 已记录阶段 | 5M | broker-side `IpcEventValidator`：终态、sequence、session 和累计输出预算二次校验 |
| 已记录阶段 | 5J | maxOutputBytes policy、stdout/stderr 共享预算、超限 Error 和 workload kill |
| 已记录阶段 | 5K | timeoutMs policy、runner watchdog、超时 Error + workload kill + Exit |
| 已记录阶段 | 5L | coordinator 将 maxProcesses 落到 runner Job Object，保持 kill-on-close 默认 |
| 已记录阶段 | 6A | bounded deny-read materialization、glob 展开、symlink/reparse 拒绝和扫描 metadata |
| 已记录阶段 | 6B | concrete deny-read ACL、account SID Deny Read ACE、snapshot/rollback 和 coordinator lease 接入 |
| 已记录阶段 | 6E | deny-read object identity：Windows file ID/number-of-links 检查，hard link fail-closed |
| 已记录阶段 | 6M | 每次 Spawn 前 deny-read snapshot revalidation，检测新增/删除 concrete paths 后拒绝执行 |
| 已记录阶段 | 6N | read isolation polling monitor：周期扫描、变化/错误 fail-closed、lease release 停止 worker |
| 已记录阶段 | 7A | Windows coordinator startup readiness gate：host verify + recovery reconcile 成功后开放 session |
| 已记录阶段 | 7B | service-state marker、startup/degraded/stopping 状态和安全错误摘要 |
| 已记录阶段 | 7C | SCM dispatcher、service status pending/running/stopping/stopped、STOP/SHUTDOWN 控制处理 |
| 已记录阶段 | 7D | provisioning config、DPAPI credential blob、service application 构造真实 coordinator 并调用 startup gate |
| 已记录阶段 | 7E | SCM stop active-session enumeration、grace terminate、Job tree fallback 和错误汇总 |
| 已记录阶段 | 7F | pipe disconnect fail-closed：runner running probe、Job terminate、exited lifecycle 和 recovery persist |
| 已记录阶段 | 7G | Windows Firewall host profile readiness gate（Domain/Private/Public enabled） |
| 已记录阶段 | 7H | SCM install/uninstall CLI、绝对 binary/config command line 和服务部署入口 |
| 已记录阶段 | 6C | capability registry atomic persistence、stale session listing 和 group reconcile 输入 |
| 已记录阶段 | 6D | LocalGroup provider registry 接入、启动 stale temporary group reconcile、workspace standing 保留 |
| 已记录阶段 | 6F | 完整 resource recovery journal、ACL/Firewall/temp stale reconcile、失败保留重试 |
| 已记录阶段 | 6G | recovery runner PID tracking、stale process termination 和退出等待 |
| 已记录阶段 | 6H | coordinator 与 capability registry reconcile 合并，避免 restart 后重复 revoke 误失败 |
| 已记录阶段 | 6I | Private Desktop descriptor recovery、stale desktop DACL restore 和 handle cleanup |
| 已记录阶段 | 6J | terminate grace period、runner running probe、超时 Job tree terminate |
| 已记录阶段 | 6K | recovery lease lifecycle（provisioning/ready/terminating/exited）和 terminate 状态持久化 |
| 已记录阶段 | 6L | recovery startup capability hook 与 resource journal 协同，避免重复 revoke |
| `2e57ade` | 7I | account-scoped Firewall 共享、按 broker rule group 枚举 stale 规则并在启动时回收；profile 查询失败继续 fail-closed |
| `2e57ade` | 7J | pipe EOF/broken-pipe/写失败统一 fail-closed，关闭失效句柄、终止 runner 并保留 PID journal 供重启回收 |
| `6bd9874` | 8A | 显式 read-isolation backend 选择；AppContainer-derived restricting SID、read-root inheritance、动态 deny-read ACL monitor 和 crash recovery journal；MXC 缺失时 fail-closed |
| `cb16894` | 7K | SCM 正常停止后写入 `stopped` marker，失败保持 `degraded` 并保留安全错误摘要 |
| `bd1f6f1` | 9A | Rust 兼容性 smoke matrix（PowerShell/cmd/Python/Node/CNG/DLL）与管理员 SCM install/start/stop/crash-restart 验收脚本 |
| `10f644c` | 7I | Firewall COM 删除错误分类：规则不存在可幂等，权限/传输错误保留到 recovery |

## 后续验证清单：Windows Service 与严格读取后端

现有受保护的 service coordinator 已把下列步骤串成单个 fail-closed 事务，下一步要在真实管理员主机逐项验收并补齐严格读取后端：

1. 读取并验证 setup marker 和 runner hash；
2. 检查 offline/online 账户、SID、服务目录 DACL 和 Firewall profile；
3. 为 session 分配 capability SID、private temp、desktop 和 named pipe；
4. 对所有 writable roots 应用 ACL，并回读验证每个 ACE；
5. 按 policy 创建并验证 account-scoped Firewall rules；
6. 使用专用账户 primary token 派生 Restricted Token；
7. 创建 Job Object、stdio/ConPTY、desktop 和 runner；
8. runner 通过 named pipe 完成 PID、image hash、protocol version 和 session id 握手；
9. 任一步失败时终止已启动进程、删除临时资源、回收 firewall/ACL 变更并拒绝 workload。

## 必须补齐的安全 gate

- **ACL reconcile**：记录原始 DACL，应用失败时可回滚；启动时能够修复残留 ACE；拒绝 volume root/share root 和 reparse chain；
- **ConPTY**：`tty=true` 必须创建并验证 pseudoconsole，失败不能退回普通 stdio；`tty=false` 才使用三路 pipe；
- **Firewall 实际验证**：检查 profile、生效状态、规则 owner/SID、方向、动作和 proxy loopback 端口；组策略覆盖或 API 失败时拒绝 session；
- **Runner 防替换**：使用 canonical image path、文件身份/签名或 hash，不能从 `PATH` 查找替代 runner；
- **Named pipe 完整协议**：限制 frame length、sequence、session id、取消幂等和启动失败/命令失败错误类型；
- **生命周期**：Job 默认 kill-on-close、禁止 breakaway、超时/取消杀进程树，ReleaseSession 撤销 temp/desktop/firewall/ACL grant；
- **兼容性验证**：PowerShell、cmd、Python、Node、CNG、DLL 初始化、Unicode argv、长路径、非英文用户名和普通 GUI 初始化；
- **严格读取隔离**：read roots、deny-read materialization、hard link/junction/reparse object check、watcher 或 AppContainer/MXC backend。

## 当前声明

当前仓库已经把主要原语组成 Windows Service coordinator，并提供真实 SCM dispatcher/install 命令。
管理员 Windows 主机上的安装、启动、停止、崩溃恢复、多 session、ConPTY 和兼容矩阵已有
报告；AppContainer/MXC 读取后端仍保持 partial，MXC provider 和 LPAC runtime staging
尚未作为默认后端启用。

## Runner 生命周期阶段（2026-10-30）

- 修复三路 pipe 方向、STARTUPINFOEX 大小、HPCON attribute 值及空环境块双 NUL。
- runner 子进程统一使用当前 token 的 CreateProcessW，在 suspended 状态挂接独立
  kill-on-close Job 后恢复；Job assignment 失败会终止尚未挂接的进程。
- 单一事件写入循环、有界 I/O 队列、非阻塞进程退出检查；取消/超时不再被 Child::wait
  持锁阻塞。正常/失败终态均在输出排空及 ConPTY/input 清理后发送。
- NamedPipeClient 改为双向 overlapped I/O；取消和超时等待 completion 后才释放缓冲区。
  server pipe 拒绝远程连接。
- 真实 Windows runner 集成测试覆盖多 workload、EOF、大输出、取消、超时、限额、
  断连、runner crash，以及 ConPTY 输入/resize/关闭/顺序复用。
- cmd、PowerShell、Python、Node、CNG、DLL 初始化的 pipe/TTY 共 12 项在当前
  用户 token 下通过；这不能替代 provisioned service 下的隔离兼容性验收。

仍待完成：管理员 SCM/Firewall/recovery 验收、真实 AppContainer 低盒或 MXC token、
动态 read confinement、service control 并发与断连资源归属、完整隔离兼容性矩阵。
当前宿主 token 未提升，默认 provisioning.json 不存在，因此不宣称管理员验收已通过。

## 非破坏性事件轮询阶段（2026-10-30）

- 为 runner pipe 增加 PeekNamedPipe 完整消息探测，空闲时不创建/取消 pending read。
- `poll_event` 贯通 backend、provisioner、service adapter；控制 `ReadEvent` 返回
  `event` 或 `no_event`，PowerShell E2E client 遇到空结果会延迟重试。
- malformed event 与 transport failure 均立即使 session runtime fail-closed。
- 真实 Windows 测试证明连续空轮询立即返回且 workload 仍存活，随后可以取消并接收
  Exit、复用 session；runner crash 的 poll 返回断连错误。
- 该阶段消除了空闲 ReadEvent 长时间持有 service/lease 锁的问题；其他阻塞操作、
  多客户端并发、连接归属/断连清理和 listener stop/join 仍待完善。

## 真实 AppContainer token 阶段（2026-10-30）

- 增加 AppContainerProfile RAII：实际 CreateAppContainerProfile、拒绝接管已有 profile、
  使用 FreeSid 释放 userenv SID，正常 cleanup 可幂等删除。
- ProcessSpec 增加 broker-owned AppContainerProcessSpec，创建 suspended 低盒进程，
  回读 TokenIsAppContainer/package SID，并以实际 AccessCheck 区分 AC/LPAC 后才 Resume。
- 普通 AppContainer 已接入 coordinator 的 runner、pipe、desktop、read/write roots、
  image 和 session temp；低盒 child 保持同 package/访问属性。profile SID 不再被当成
  WRITE_RESTRICTED 中能限制读取的替代方案。
- 低完整性管道标签解决真实低盒 handshake；环境基础值来自选定 token 的 userenv，
  不继承服务完整环境。broker 在 Spawn 前注入 private TEMP/TMP。
- 动态 deny 更新先持久化再写 Spawn；并发 Spawn 在 ACL 更新前拒绝。仍缺少
  ACL mutation 前的 journal intent，不能宣称 crash-atomic ACL transaction。
- 默认 coordinator enforcement 调整为 partial，并返回 backend 读取限制。
- 5 项真实新测试通过，合计 64 个单元测试 + 15 个 Windows 集成测试；包含动态新增
  文件的原生访问拒绝、显式写授权、Restricted Token 的低盒启动和 child 身份保持。
- LPAC direct process 已验证；显式 package read root 下的最小 staged child 可由 LPAC
  runner 创建并保持 package identity。复制 `cmd.exe` 的失败来自 System32 runtime
  dependency chain 缺少 ambient `ALL APPLICATION PACKAGES` 读取，不自动降级或放宽。
  服务 backend 明确选择普通 AppContainer，LPAC 部署必须先 stage 依赖和 read roots。

管理员 SCM/Firewall/recovery、ACL journal/rollback、普通 AC 低盒六类 workload 矩阵和
动态 deny 主要路径已完成；后续仍需 LPAC runtime dependency staging、跨断电 profile
provider 原子性和 MXC provider。

## Service 失败诊断阶段（2026-10-30）

- 新增持久 JSONL startup/lifecycle 事件、4 MiB 单备份轮转、fsync、稳定 instance ID；
  marker 补齐 Win32/session/policy/backend 信息，并去掉原始错误消息。
- 配置加载前即可记录 bootstrap marker/log；坏 JSON 中的值不会出现在诊断或 stderr。
- Host 成为 service marker 唯一发布者；application + endpoint 准备与 ready 持久化组成
  一个事务，任何阶段失败都调用 stop，cleanup 失败与原始错误分别保留。
- 不再静默忽略 SCM status/终态 marker 失败；日志/marker 一侧失败仍尝试另一侧。
- Standalone coordinator 仅在 ready marker 成功后设置 startup_ready。
- 新增 8 个故障注入/文件持久化测试与 3 个真实 broker 启动失败测试；全量 72 单元 +
  18 Windows 集成测试及 clippy/fmt 通过。此证据不替代管理员 SCM 生命周期验收。
- 尚待：长启动 SCM checkpoint、服务 stop 时 listener cancel/join、Windows Event Log、
  管理员 provisioning/SCM/Firewall/recovery 全链路，以及其余读取隔离/兼容性缺口。

## Service listener 回收阶段（2026-10-30）

- NamedPipeServer 增加永久 cancel flag + CancelIoEx，关闭入队竞态并在 I/O 完成后释放
  OVERLAPPED；ControlPipeServer 区分停止、短暂连接失败和 listener 致命错误。
- listener owner 持有 server/thread，启动事务内先 prepare，SCM Running 后才 activate；
  stop 请求先 cancel，再 join，最终释放 pipe handle。异常退出会唤醒 service shutdown。
- application cleanup 在 listener join 之后，停止/错误 marker 写入失败也不跳过回收。
- 7 项真实新测试覆盖 accept/read/write cancel、暂停准入、拒绝客户端、in-flight callback、
  stop 幂等及同名 pipe 复用；这些不替代管理员 SCM 和长 provisioning 取消验收。

## Firewall Automation 枚举与 recovery 身份阶段（2026-10-30）

- 真实只读枚举复现 IEnumUnknown QI 返回 0x80004002；改用 IEnumVARIANT 后，本机
  574 条规则枚举成功。新增 read-only inventory，和 stale cleanup 复用 selector。
- 修复 fetched=0 会掩盖 HRESULT 失败的问题，VARIANT 在所有退出路径释放。
- 将 stale runner quiesce 移到 capability/Firewall/ACL 清理前；失败会保留资源与 journal。
- 新 journal 绑定 PID + creation FILETIME，恢复沿用同一 process handle 终止与等待；
  不误杀复用 PID。旧记录能读取，存活但缺身份绑定时 fail-closed，避免按裸 PID 杀进程。
- 新增只读 Firewall COM 测试、2 项真实 process recovery 测试、旧 schema/坏绑定测试。
  管理员 Firewall 变更、SCM crash-restart 和跨进程树网络边界仍待完整验收。

- RecoveryProgress 对部分失败保留 journal 并返回 Err，避免残留 ACL/资源被误报 Ready；
  Desktop open/close 错误也进入结果。重复启动通过 SID 不再映射的 OS 证据确认旧 group
  已撤销，不把缺失 registry 文件当作完成。全量 75 单元 + 28 Windows 集成测试通过。
- 后续实际验证优先项：PrivateDesktop 所需 handle access 与 service 当前 window station；
  Firewall detached rule 的 SID SDDL/协议端口表达，再做管理员真实网络与恢复测试。

## Private station/desktop 与 AppContainer GUI 阶段（2026-10-30）

- 原生复现 CreateDesktop handle 缺 READ_CONTROL/WRITE_DAC 导致 GetSecurityInfo=5。
- 每 session 持有私有非交互 station 与 desktop；不借用共享 WinSta0 ACL。具名 station
  使用 CREATE_ONLY，要求管理员；服务不回退匿名 station。显式匿名 API 仅供非提升
  logon 场景，已有对象一律拒绝。process/thread UI context 在锁内选择并恢复。
- 用户/限制 SID/package 同时获得 station/desktop participant 权限，不获得管理权限；
  DACL 保护位恢复，撤销失败保留 snapshot。journal 增加 station binding 与原始 SD。
- 所有库内 process creation 与 station selection 序列化；子进程继承禁用错误弹窗的
  error mode，调用者 error mode 随后恢复。输入 desktop 从不被 broker 切换。
- AppContainerToken 与传统 RestrictedToken 分型；必须以真实低盒身份启动前者，
  source User SID 与 legacy restricting SID 也在 Resume 前核对。
- AppContainer GUI/hidden-window/CNG 原生实测成功；传统 strict USER32 初始化仍
  0xC0000142，明确记录 unsupported。未加入 Everyone，不提供自动权限降级。
- 强化低盒 world-RWX 目录隔离、缺 package launch 拒绝，以及 UI 恢复检查。非提升
  测试通过 fresh NETCREDENTIALS_ONLY logon ID 创建匿名非交互 station；具名管理员
  station、专用账户/session 0、完整六类低盒矩阵仍需验收。

## 持久 WFP 与临时账户真实流量阶段（2026-10-30）

- 原生复现旧 Defender 表达问题，改为 canonical version 2 intent + 六层持久 ALE
  filters；旧 COM adapter 仅检查 profile、枚举和迁移清理。
- 修复零 layerKey 枚举错误；null template 跨层枚举后按 provider 选择。BFE 的
  INDEXED bit 允许自动加入，其他 behavioral flags 必须与计划一致。
- sublayer 实际分配权重在事务内持久绑定，后续严格回读；多账户计划共存、重新打开、
  active/其他 namespace 保留及 stale 清理已通过管理员原生验收。
- network intent 先 journal；runner suspended/Job/PID+creation time 记录先于 Resume。
  cleanup 等待 Job/root 静止，失败保留 lease 与限制。新增 root 先退出、descendant
  仍运行的原生测试，修复计数归零早于 handle signaled 和 pipe error 提前丢 Job 的竞态。
- 管理员脚本以临时普通账户完成 28 项 IPv4/IPv6 本地 TCP/UDP/监听/撤销/宿主对照
  观察；UDP 检查实际接收，所有测试对象清理成功。AppContainer outbound exemption
  原生增删与其他条目保留通过；inbound binding 仍拒绝。
- 本阶段全量回归 79 单元 + 38 Windows 集成测试通过，clippy/fmt 通过；两个默认
  ignored 的管理员 traffic/exemption 测试已由管理员脚本显式执行并通过。desktop
  child fixture 仍由父测试调用。管理员报告保存在 target/windows-wfp-elevated/。
- 尚待：SCM/专用账户/session 0 全链路，AppContainer 代理流量和完整矩阵，legacy
  Defender 实际删除，外部网络/GPO，动态 deny 与 ACL WAL/refcount，以及 MXC。
  本阶段不改变整体 partial enforcement 声明。详见 NETWORK_ISOLATION.md。

## SCM 生命周期与专用账户原生阶段（2026-10-30）

- service name 从 install 传递到 dispatcher/uninstall；配置受限的 5s/30s crash restart，
  非 crash 的失败 Stopped 不重启。Pending checkpoint 每秒递增，阶段结束先 join reporter。
- 修复 LogonUserW 密码缺 NUL、secret Debug 泄漏风险、已验证 runner 的 verbatim path
  与 ACL 不兼容、PowerShell message framing，以及 standing group 的 1379/1378 复用。
- 加载专用账户 profile；AppContainer profile 和 native create 使用正确账户 context，
  后续 broker 身份还原与实际低盒身份检查保持强制，未启用 ambient fallback。
- 管理员五项功能观察通过：35s startup heartbeat、失败 marker 无重启循环、专用账户
  session 0 的双 cmd、活动 workload 下强杀/自动恢复/旧资源回收、恢复后执行和停止。
- 整组验收仍失败：强杀后的 loaded user hive 不能完全清理。一个 owned 临时账户及
  受保护状态保留，需可靠 profile lease owner/guardian；未强制卸载共享系统状态。
- 82 单元 + 38 Windows 集成测试、clippy/fmt 通过。完整低盒矩阵、网络组合、ACL
  WAL/refcount、动态 deny、MXC 仍继续推进。证据边界见 SCM_LIFECYCLE.md。

## Profile guardian 与完整 SCM 清理阶段（2026-10-30）

- profile 加载引用由受保护独立进程持有，明确 HANDLE_LIST 传递账户 token、真实
  broker process 和私有 events；不继承 workload Job。加载前持久绑定 lease ID/SID/
  PID+creation time，Loaded commit 后才 ready，broker 异常退出后继续配对 unload。
- 独占 file lock 同时由 broker/guardian 持有；拒绝可写/可替换的目录 namespace，
  限制 record 读取和未知字段，拒绝复用 PID 与未绑定授权。未确认 unload 阻止新 load。
- 正常 release 有 bounded join，guardian 不放弃尚未卸载的引用。运行期 health 和每次
  Spawn 检查 guardian，health 不阻塞 admitted dispatch。错误继续保留在结构化记录中。
- 管理员整组六项观察通过：35s heartbeat、失败 marker、低盒 cmd、多轮活动 workload
  强杀/自动恢复、正常停止，以及全部 profile/账户/WFP/目录清理。两次 guardian exit 0。
- 上阶段一次性遗留 profile 经严格 owner/SID/无服务/无进程核对，正常 SDK 补偿卸载
  后完成回收；生产路径继续使用 guardian 原始句柄，补偿不作为共享账户自动恢复。
- 未确认进程树退出的 teardown 保留 grants/journal，profile lease 不在 Drop 时提前
  release，guardian 持有引用直到 broker owner 退出；正常路径继续显式配对卸载。
- 全量 88 单元 + 39 Windows 集成测试及 clippy/fmt 通过。继续完整低盒矩阵、代理流量、
  策略授权边界、ACL WAL/refcount、动态 deny 和 MXC；整体目标尚未完成。
