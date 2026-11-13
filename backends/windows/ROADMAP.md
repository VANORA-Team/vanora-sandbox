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

### 2026-11-14 只读 session（`read_only`）

- 机制：只读 session 的 write-restricted token 不把 workspace SID 列入 restricting SIDs，
  其余不变（ARCHITECTURE "Read-only sessions"）。write root 的写权限只授予 workspace
  组，所以第二次检查对项目内的所有写都失败；读只看 normal SIDs，仍然通过；temp SID 保留，
  session 的 temp 仍可写。
- 传递路径：bridge 请求 `read_only` → `ConnectionKey`（模式变化即换连接和 session）→
  `SessionConstraints.read_only` → 目录 `authorize` 把 `Policy.readOnly` 置真（只能收紧）→
  `create_runtime` 调 `session_restricting_sids`。`readOnly` 为假时不进规范 JSON，旧策略
  哈希不变。
- 版本兼容：
  - broker 在 `Hello` 回复里列出 `features`（现在只有 `read-only`）。
  - 新 bridge 对旧 broker：不带 `read_only` 的请求不含该字段，照常工作；带的请求在 host
    client 就被拒绝并提示升级，不会创建 session，也不会退回可写。
  - `sandbox-bridge.exe --probe [--pipe <name>]` 输出 bridge 与 broker 都支持的 features，
    不创建 session。旧 bridge 把 `--probe` 当用法错误（退出码 2），宿主据此视为无 feature。
- 真实 token 实测（`tests/windows_workspace_grant.rs`，非提升）：
  - 只读 token：能读 workspace 文件；创建、追加、建目录、重命名、删除全部失败；temp 可写。
  - 同一 token 加上 workspace SID：以上写操作全部成功。
- 实测确认的限制（未在本阶段修复，已写入 SECURITY "Known limits"）：
  - 账户拥有的文件：属主改 DACL 的隐含权利对两组 SID 都成立（账户 SID 因 Git Bash 必须是
    restricting SID），只读 session 可以 `icacls <file> /grant Everyone:F` 后写入。去掉账户
    SID 后该操作失败，证实了来源。用户自己的文件不受影响。
  - 向 `Everyone` 授写权限的项目目录：只读 token 能在其中建文件。
- Codex 的做法（openai/codex `codex-rs/windows-sandbox-rs`，读源码，未运行）：
  - 机制相同：只读 token 带专用的 read-only capability SID，不带 write root 的 capability
    SID；write root 的写权限只授予后者。
  - `Everyone` 可写目录：提交 `3f92ad4190`（2025-11）扫描出这类目录后，给 read-only
    capability SID 加可继承的 deny-write ACE；提交 `549455f3ec`（2026-09）把这套扫描和 deny
    作为未使用代码删除。现在的文档只说会提示这类目录并建议用户去掉 `Everyone` 的写权限。
  - 账户拥有的文件：只在 token 的默认 DACL 里用 `OWNER RIGHTS: READ_CONTROL`（本仓库同样），
    对 write root 里的文件没有处理；elevated 后端的 token 同样把沙箱用户 SID 列为
    restricting SID。
  - 结论：本阶段的实现与 Codex 现状一致。
- 试验过、未采用的加固（需要先决定是否接受在用户目录上多两条持久 ACE）：在 workspace 根
  加可继承的 `OWNER RIGHTS: allow READ_CONTROL|WRITE_DAC` 和针对只读标记 SID 的
  deny-write，只读 token 把标记 SID 列入 restricting SIDs。实测：上述两种写入都被拒绝；
  可写 session 仍能改自己文件的 DACL；用户自己改权限不受影响。只加 deny 不加
  `OWNER RIGHTS` 无效（属主隐含权利先于 DACL 求值）。它挡不住可写 session 事先放好的、
  带显式 DACL 的文件。
- 上述加固的开销实测（本机，`%TEMP%` 下生成的目录树，release 构建，非提升；临时基准代码
  未保留）：
  - 一次性传播：每个文件或目录约 0.15 ms，线性。2 万文件 3.6 s，10 万文件 15.9 s；与现有
    workspace 授权的首次写入相同（2.8 s / 14.8 s）。传播耗时取决于条目数而不是 ACE 数：
    授权单独写 4.51 s，授权和加固合成一次写 4.51 s（3 万文件）。重复写入会再传播一次
    （10 万文件 16.7 s），所以必须先检查再写。
  - 每个 session：多读一次根目录 DACL，约 16 µs；token 多一个 restricting SID，创建耗时无
    可测差异（10–13 µs）。每条命令：不增加任何工作。
  - 文件访问（两棵相同的树交替测 41 轮，每次打开约 16–18 µs）：用户读 −0.9%，只读 token 读
    −2.5%，可写 token 追加打开 +0.4%，都在四分位波动（约 ±3%）之内，即无可测差异。新建文件
    同样无可测差异。
  - 未测：真实服务（SYSTEM、session 0）、机械盘、网络盘、其他杀毒软件、备份或同步工具对
    ACL 变更的反应。
- workspace 授权首次写入能否加速（同一台机器，2 万文件，临时原型未保留）：
  - 时间去向（串行逐项）：列目录 0.9 µs，打开和关闭 20 µs，读描述符 1 µs，用
    `CreatePrivateObjectSecurityEx` 推导新描述符 7 µs，写入约 117 µs，合计约 147 µs，与
    `SetNamedSecurityInfoW` 的 147 µs 相同。写入占约 80%。
  - 自写的逐目录遍历（每项由 Windows 推导描述符，只写该对象）：1 个线程 2.95 s，与现状
    2.98 s 相同；2/4/8/16 个线程 3.20/3.61/3.51/3.96 s，更慢。结果与 API 完全一致：含
    `CREATOR OWNER`、显式 allow/deny、受保护目录和文件的 18 项逐项比对 SDDL 相同。
  - 写入慢不是安全描述符特有的：对每个文件翻转 archive 属性同样是 135 µs/文件，8 线程
    174 µs/文件。即瓶颈是该卷的元数据写入，且是串行的。本机系统盘是经桥接的 SSD
    （`HIKSEMI HS-HUB-MDC1`，总线报告为 SAS），Defender 实时保护开启；写缓存状态非提升
    读不到。换存储或缓存设置会成比例改变耗时，未测。
  - 结论：并行或自写遍历无收益。可做的只有：所有可继承条目合成一次写入（现状已是一次；
    `.git` 的 deny 另传播一次但只覆盖 `.git`，本机 148 和 206 项）；把这次写入挪到 Vanora
    启动或 `/sandbox install` 时进行，不让第一条命令承担；修复性的重复遍历可跳过未变化的
    条目（约 29 µs 对 147 µs）。
  - 写入耗时是内核 CPU 时间，不是等磁盘：1 万个文件上，打开关闭 15.9 µs（内核 CPU
    14.1 µs），改属性 71.4 µs（65.6 µs），重命名来回 566 µs（523 µs）。即开销在 NTFS 和
    文件系统过滤驱动栈里，与存储硬件、写缓存无关（前一条关于存储的猜测不成立）。运行中的
    过滤驱动只有 Windows 自带的（WdFilter、bindflt、wcifs、CldFlt、luafv、FileInfo、Wof 等），
    没有第三方的；具体哪个驱动占多少需要提升权限做跟踪，未做。BitLocker 关闭。
  - Codex 对 write root 的做法相同（读源码，未运行）：先检查，缺失时用带 `CI|OI` 的条目调
    `SetSecurityInfo`，由 Windows 传播到每个已有后代，每个 write root 一个线程，setup 等它们
    完成；read root 的授权交给后台 helper 进程，不等。所以同一棵树在同一台机器上，Codex
    首次授权的每文件开销相同。
  - 本机 `toolRoots` 共 92,820 项（`.rustup` 67,600），首次授权按同样的每项开销估算约
    14 s，由 provisioner 在 Vanora 启动时后台完成，一次性。
  - 条目几乎全是生成物：Sandbox 的 `target` 占 93,995/94,336，vanora 的 `node_modules`
    占 26,862/29,655。之后由沙箱命令创建的文件在创建时继承授权，不产生传播开销。
  - 传播期间的并发检查是安全的：传播进行中 `workspace_grant_is_current` 一直返回未就绪
    （根目录最后才写入），第二个 session 会在锁上等待，不会提前放行。
  - 首次授权期间 bridge 的行为（真实 bridge 对一个 `CreateSession` 很慢的假 broker，临时探针
    未保留）：等待期间不输出任何事件；等待没有上限（35 s 正常完成）；命令自己的 timeout 不
    覆盖这段等待，命令启动后才开始计时；等待中收到的 cancel 要到 session 建好才处理，而且
    bridge 仍会先发 `Spawn` 再发 `Terminate`，即被取消的命令会被启动后立刻终止。
  - 上一条的 cancel 问题已修：`SandboxHost::run_unless` 在发 `Spawn` 之前再问一次调用方是否
    已取消，bridge 在这个时刻读取输入队列。创建 session 期间被取消的命令不再启动，bridge 报
    `exit` code 1，已建好的 session 留给下一条命令。回归测试
    `tests/windows_bridge.rs::a_command_cancelled_while_its_session_is_created_never_starts`
    用真实 bridge 对一个扣住 `CreateSession` 的假 broker：修复前 broker 收到
    `create_session, spawn, terminate`，修复后只收到 `create_session`。另有对照测试（运行中
    的命令被取消仍会 `terminate`）和 host client 的三个单元测试。等待本身仍不可中断；Linux
    bridge 的同一结构未改（那里创建 session 很快，且本机无法编译和测试 Linux 目标）。
  - 等待的报告和超时兜底已修：
    - 问题：Vanora 在 5 s 时把仍在等授权的命令交还为 job，文本是 "still running"，
      `job_output` 输出为空，页脚不变，模型无从知道命令根本没开始。Vanora bridge pool 的兜底
      计时从发请求开始（timeout + 30 s），授权超过这个时长时 pool 杀掉 bridge 并报
      `timeout:<n>`，而命令从未运行。
    - bridge 收到请求立即输出 `{"type":"preparing"}`，命令启动后输出 `{"type":"started"}`；
      失败或在启动前被取消的请求没有 `started`。旧宿主忽略这两行。
    - Vanora pool 收到 `preparing` 时取消兜底计时，收到 `started` 时从头开始计；没有这两行的
      bridge（旧 bridge、Linux bridge）仍从请求开始计。准备阶段只有取消能结束等待，后台 job
      的 30 分钟上限仍然有效。复用的 bridge 在准备阶段死掉时，pool 仍像以前一样换一个新
      bridge 重试一次（`preparing` 不算已应答）；收到 `started` 之后死掉不重试，命令可能已经
      运行，重试会运行两次。
    - 准备超过 2 s 时，页脚显示 "Sandbox: workspace-write, preparing (first use of a folder
      can take minutes)"；5 s 交还时文本为 "job <id> started (not running yet)" 加原因说明，
      job 的 `waiting` 字段（`job_output`、`job_list` 可见）在命令启动后清除。
    - 测试：`windows_bridge.rs` 断言各种请求的事件序列，慢 session 期间只有 `preparing`；
      Vanora `sandbox-bridge-pool.test.ts` 用假计时器验证准备期不计时、从 `started` 计时、
      无阶段的 bridge 从请求计时；`shell-tool-wait.test.ts` 验证交还文本和 `waiting` 字段。
    - 端到端（Vanora 真实扩展、pool 和 bridge，对假 broker，假模型，临时探针未保留）：授权
      8 s 时，页脚 2.25 s 显示 preparing，5.03 s 模型收到 "not running yet" 和原因，8.24 s
      页脚复原，8.28 s 结果送达；3 s 时按 Escape，页脚立即复原，broker 没有收到 `Spawn`；
      授权 40 s、命令 timeout 2 s 时，40.09 s 结果送达（exit 0），修改前 pool 会在 32 s 杀掉
      bridge 并报超时（按代码推断，未在修改前运行）。
  - 顺带发现的现有缺陷（未修）：`add_entries_without_propagation` 会丢掉被写对象的
    auto-inherited 标志。实测 `ensure_parent_delete_guard` 之后 workspace 父目录的 DACL 从
    `D:AI(...)` 变为 `D:(...)`，与函数注释不符。原因是文件系统只有在同时带
    `SE_DACL_AUTO_INHERIT_REQ` 时才保留该标志；原型里加上请求位后标志得以保留。访问判定
    不受影响，受影响的是工具对该目录继承状态的判断。
- 回归：Windows backend 151 单元 + 8 bridge + 10 provisioner + 全部集成测试通过，clippy
  对改动文件无告警，fmt 通过。
- 未验证：升级后的真实服务中的完整只读 session（需要管理员执行 `/sandbox upgrade`）；
  AppContainer 后端按设计拒绝只读 session。

### 2026-11-11 稳定化：实际开发流程、生命周期、TUI 审批与剩余延迟

- 延迟剖析：
  - 方法：bridge 的 `SANDBOX_BRIDGE_TIMING=1` 和 broker 新增的 `spawn.*`、`workload.*` 阶段计时。
  - 发现：复用 session 的 `cmd /c echo hi` 共 157 ms，其中每次 spawn 的 WFP 全量枚举 115 ms。
  - 修复：改为按 key 校验 plan 的 sublayer 和 filter，全量校验留在 health check（ARCHITECTURE 4 节）。
  - 结果：校验 0.9 ms，命令 157 → 45 ms；加上占位文件按命令释放后为 65 ms，分解见 10.3。
  - 未做：runner 10 ms 轮询和 broker 5 ms 轮询合计每条命令不到 10 ms，不值得改结构。
- 占位文件按命令释放（ARCHITECTURE 10.3）：
  - 起因：实测空闲 session 的隐藏 `.env` 让用户的 Node、Python、cmd 写 `.env` 失败。
  - 做法：workload 结束时释放，下一次 spawn 前取回。
  - 并发验证：两个持久 session 6 项全部通过。
  - 代价：约 20 ms/命令。
- 实际流程（持久 bridge，与 Vanora 相同的请求，25 项全部通过）：
  - git：status、log、diff、show、blame、grep、worktree；`git add` 按设计被拒绝。
  - Git Bash：管道、文本工具、here-document、后台任务、信号。
  - PowerShell：对象、作业、`Select-String`；网络请求被拒绝。
  - Node：worker threads、child_process。
  - npm：`init`、`pkg set`、`run build`（tsc）、`start`、本地包 `install`。
  - TypeScript：类型错误被报告。
  - 仓库：沙箱内跑 vitest，monorepo `tsc --noEmit` 4 s。
- 过程中发现并修复的问题：
  - 多行命令被拒绝（"input contains NUL or newline"）：Vanora 中任何 here-document 都会落到沙箱外审批。现在参数可以跨行。
  - cmd 引用：`"` 被转义成 `\"`，cmd 不认识。`node -e "process.exit(7)"` 退出码 0；`start "" /b` 一直阻塞。现在 `/s /c` 之后原样传递。
  - workload 环境缺 `SystemDrive`、`ProgramData`、`ProgramFiles` 等：一次 `Start-Process` 在 workspace 建了 `%SystemDrive%\ProgramData\...`。现在由 broker 提供。
  - session temp 无执行权限：`cd /tmp`、`cd /d %TEMP%` 被拒绝，temp 中的程序不能运行。现在授权含 `FILE_TRAVERSE`。
  - tool root 中的 Node 脚本（npm、pnpm）因 `lstat` profile 下的祖先目录得到 `EPERM`。现在给 profile 与 tool root 之间的目录授予只读属性权限，不能列目录。
  - 宿主被强杀时，持久 bridge 和没有输出的长命令一直运行。现在用 `--parent-pid` 监视宿主，写 stdout 失败也视为宿主已不在。
- 生命周期（15 项全部通过）：
  - 输出边运行边到达。
  - 前台长进程可取消（0.33 s）、可超时，之后 session 复用。
  - cmd `start /b`、`start "t" /b`、`Start-Process`、`nohup`/`setsid`、node `detached` 启动的进程都随命令结束。
  - 崩溃的 workload 报告其状态，退出码正确传回。
  - 强杀 bridge 后 workload 结束。
- 真实 TUI 审批：
  - 方法：ConPTY 驱动 Vanora 交互模式，扩展注册脚本化 faux 模型，`--tools bash,powershell,write,read`。
  - 结果：12 项全部通过，含一次批准、拒绝、本 session 前缀规则、复合命令不被覆盖、永久规则写入 `sandbox.json` 并在重启后生效、写 `.env` 的确认、沙箱内 `git add` 失败而不弹窗。
  - 未覆盖：默认的编排模式（审批由子代理触发）。
- 安全回归，全部通过：
  - 跨 session：读写内存、终止、station 枚举、clipboard/atom、station 写全部拒绝；temp 列目录和写入拒绝。
  - profile 与 `HKCU`：写入拒绝 5 项，读 `HKCU` 正常。
  - 文件与 deny：12 项隔离探针、12 项基础探针、重叠 `.env` deny、`.git`/`.env` 10 项。
  - 复用：复用 9 项、替换 `.env` 5 项、glob 隔离区 6 项。
  - 新祖先授权不能列出 profile、`scoop`、`scoop\apps`，也不能读 `.gitconfig`。
  - 负载场景：disconnect、cancel、mixed；持久 bridge 下强杀 broker 5 项。
- 已知限制，按要求保留：
  - Git Bash 跨 session 可见并可发信号，仍然存在（`ps -ef` 能看到另一个 session 的 `sleep`）。
  - 默认 policy 离线且不允许本地监听（ARCHITECTURE 13.2 第 10 条）。
- 性能：持久 bridge，3 轮中位数，Phase 3 → 本轮。
  - 1 并发：p50 0.157 → 0.064 s，吞吐 5.8 → 11.0。
  - 5 并发：p50 0.236 → 0.080 s，吞吐 17.3 → 42.7。
  - 10 并发：p50 0.254 → 0.092 s，吞吐 30.4 → 71.7。
  - 20 并发：p50 0.257 → 0.128 s，p95 0.657 → 0.353 s，吞吐 54.7 → 95.1。
  - 一次性 bridge：p50 0.185/0.260/0.270/0.321 s。
  - 基准共 1,950 条，全部成功。

### 2026-11-11 Phase 3：持久 bridge 与 session 复用

- 变化（ARCHITECTURE 10.2、10.3、7.4）：
  - bridge 在请求之间保持连接和 session。协议：每个请求以 `done` 结束；`{"type":"cancel"}` 取消；超时报告为 `timeout`；stdin 关闭后完成当前命令再退出。
  - Vanora 维护 bridge 池，并行命令各用一个 bridge，空闲 30 s 关闭。
  - session 只按 policy hash 和网络模式复用。超时改为每次 spawn 携带（`SpawnRequest.timeout_ms`，不超过 session 的 `timeoutMs`）。
  - runner 在 workload 结束时等待进程树退出，再报告结束。
  - 每次 spawn 核对本 session 每个 deny 条目的对象身份和 DACL（`verify_shared_denies`）。
  - 隔离区检查从 session 结束改到每个 workload 结束。
  - 复用的 session 被拒绝时，`SandboxHost` 释放它并在新 session 中重试一次。
- 修复的问题：一次性客户端写一个请求后立即关闭 stdin，第一版把 EOF 当作取消，命令被立即终止（回归套件发现）。现在 EOF 只表示没有新请求。
- 复用专项探针（全部通过）：
  - 连续命令共用 session：首条 0.45 s，复用 0.16 s。
  - 取消在 0.16 s 内结束，之后复用。
  - 超时报告为 `timeout`，之后复用；下一条命令不受前一条的超时限制。
  - 网络模式变化换 session。
  - 空闲期用户经临时文件替换 `.env`：下一条命令换了 session，写入被拒绝，内容不变。
  - 加 `*.sbxdeny` 测试 glob：agent 创建的匹配在命令结束时已进入隔离区，session 继续复用；空闲期用户创建的匹配触发新 session，保留原处且沙箱不能写入。
  - 持久 bridge 下强杀 broker：运行中的命令报错；空闲 bridge 的下一条命令自动重连（0.40 s）；journal 中 2 个 lease 恢复，temp 清空，无残留 runner。
- 回归（全部通过）：
  - 跨 session：读写内存、终止进程、station 枚举、clipboard/atom、station 写全部拒绝；temp 列目录和写入拒绝。
  - 文件和 deny：12 项隔离探针、`sandbox_probes` 12 项、重叠 `.env` deny、`.git`/`.env` 10 项。
  - 负载场景：disconnect（kill 后 0.06 s 无残留 runner）、cancel 5/5、mixed 30/30。
  - 测试：库 139 项、runner 集成 11 项（新增每 workload 超时测试）、frontend host client 12 项（新增复用和重试测试）、Vanora bridge 池 10 项。
- 性能：`echo hi`，前为当前版本一次性 bridge 3 轮，后为持久 bridge 3 轮，取中位数，前 → 后。每个客户端 5 条命令（1 并发 20 条），首条命令建 session。
  - 1 并发：p50 0.305 → 0.157 s，p95 0.380 → 0.254 s，吞吐 3.1 → 5.8 条/s。
  - 5 并发：p50 0.423 → 0.236 s，p95 0.742 → 0.449 s，吞吐 9.6 → 17.3。
  - 10 并发：p50 0.557 → 0.254 s，p95 0.831 → 0.485 s，吞吐 15.0 → 30.4。
  - 20 并发：p50 0.651 → 0.257 s，p95 1.062 → 0.657 s，吞吐 27.0 → 54.7。
  - 新版本的一次性模式（1 轮）：p50 0.297/0.378/0.490/0.717 s，吞吐 3.3/11.2/18.2/25.6，与之前相当。
  - 基准共 1,365 条命令，全部成功。
- 后续候选：复用 session 的 spawn 仍约 0.16 s（解析工具、firewall 验证、deny 集合与对象核对、cmd 启动、事件轮询、结束时的隔离区检查），可用阶段计时细分。

### 2026-11-10 Phase 2：每 session 单独登录与只读 profile

- 变化（ARCHITECTURE 8.1、8.2、8.3）：
  - 每个 session `LogonUserW(BATCH)` 一次，得到自己的 logon SID。temp、station/desktop 和 token default DACL 授予这个 logon SID。
  - profile 目录和 `HKEY_USERS\<sid>`、`<sid>_Classes` 的每个键对账户加 deny-write。
  - session 的 `HOME`/`USERPROFILE`/`APPDATA`/`LOCALAPPDATA` 指向 session temp 下的 `home`。
  - provisioner 把 `temp` 根目录改为只授予 SYSTEM 和 Administrators。
  - 账户 SID 保留为 restricting SID：试验去掉后 Git Bash 报 `couldn't create signal pipe, Win32 error 5`。
- 跨 session 探针（B 针对 A，两个并发 session）：
  - 读内存、写内存、终止进程、station 枚举、clipboard/atom、station 写全部拒绝；之前读内存、终止和枚举允许。
  - A 的 temp 列目录和写入拒绝。
  - `HKCU` 下新建键或写值拒绝（`Software`、`Command Processor`、`Environment`、`Classes`），读 `HKCU` 正常；profile 写入拒绝。
  - 自己的 `home` 可写。
- 遗留问题（ARCHITECTURE 13.2 第 3 条）：
  - B 的 `ps -ef` 能看到 A 的 Git Bash 进程和完整命令行。
  - B 的 `kill -9` 能结束 A 的进程：A 的 `sleep 25` 在 4.4 s 后以状态 2304（SIGKILL）退出。
  - 原因：MSYS2 进程表和 signal pipe 位于按安装路径共享的命名空间，用户 SID 描述符保护，而账户 SID 在每个 session 中都存在。
  - 修复需要每个并发 session 不同的用户 SID（账户池），本阶段未做。
- 回归，全部通过：
  - 安全：12 项隔离探针、`sandbox_probes` 12 项、重叠 `.env` deny、`.git`/`.env` 10 项。
  - Git Bash：管道、子 shell、后台任务与 `kill`。
  - PowerShell：`Start-Job`、`Add-Type`、`Stop-Process`、`Get-FileHash`、`ConvertTo-Json`。
  - cmd：`whoami`、`where`、嵌套 cmd。
  - git：`status`、`log`、`diff`。
  - 负载场景：long/mixed 30/30、disconnect（kill 后 0.05 s 无残留 runner）、cancel 5/5。
  - 崩溃测试：两个长命令运行时强杀 broker，runner 随 job 结束；重启后 2 个 lease 恢复，temp 清空，之后 15/15 成功。
- 性能：registry 版 3 轮对比本阶段 5 轮，取中位数，前 → 后。
  - 1 并发：p50 0.27 → 0.30 s，吞吐 3.6 → 3.2；另测 4 轮 p50 0.26–0.29 s。
  - 5 并发：p50 0.48 → 0.45 s，吞吐 9.6 → 9.0。
  - 10 并发：p50 0.55 → 0.57 s，p95 0.61 → 0.91 s，吞吐 18.1 → 14.9。
  - 20 并发：p50 0.65 → 0.63 s，p95 0.86 → 1.01 s，吞吐 28.2 → 28.5。
  - 975 条全部成功。
  - 第 1、2 轮所有阶段都慢一倍，包括与登录无关的 firewall，属于主机噪声；第 4、5 轮各并发数都等于或优于基线（10 并发 p50 0.48–0.49 s，吞吐 19.0–19.8）。
  - `session.logon`（在 `session.temp` 内）p50 为 13 ms（1 并发）到 23–29 ms（20 并发），不持锁。

### 2026-11-10 Phase 2：capability registry 写入、恢复修复与隔离调查

- registry：新 session 不再写 `capabilities.json`（核对见 ARCHITECTURE 6.2）。新增测试覆盖“无 registry 记录时崩溃恢复”。实测（各 3 轮中位数，前 → 后）：`bind` 1 并发 6 ms → 0、20 并发 p50 127 ms → 0；20 并发 cleanup p50 100 → 37 ms、p95 688 → 127 ms。端到端：1 并发 p50 0.29 → 0.27 s；10 并发 p95 1.03 → 0.61 s、吞吐 13.9 → 18.1；20 并发 p50 0.79 → 0.65 s、p95 1.57 → 0.86 s、吞吐 21.2 → 28.2；5 并发 0.41 → 0.48 s（在轮间波动范围内）。585 条全部成功；回归套件全部通过。
- 恢复修复：试验切到 AppContainer 后端时 session 无法创建（为 read root `C:\Windows` 授权失败），三个 lease 留在 journal，而 recovery 无条件写回 `C:\Windows` 的快照被拒绝，服务停在 degraded。restore 改为当前 DACL 等于快照时不写（ARCHITECTURE 7.3），修复后恢复完成。失败的 AppContainer session 还在 workspace 子项留下了继承的 package SID ACE（旧回滚用不传播的 `SetFileSecurityW` 恢复根目录）；已用 `SetNamedSecurityInfoW` 重新传播根 DACL 清除，抽查 300 个文件为 0，`.git` guard 保留。
- 崩溃测试发现既有问题：强杀 broker 后 profile hive 一直保持加载（2 分钟后仍在，已无 sandbox 进程），profile lease 检查拒绝启动，服务要到重启才能恢复。改为 owner 和 guardian 都已退出时接受该 lease 并沿用仍加载的 hive（ARCHITECTURE 8.1）；guardian 仍在运行时照旧等待。
- 修复后连续两次崩溃测试：长命令运行中强杀 broker，runner 随 job 结束；重启后服务 ready，journal 中 3 个和 2 个 lease 全部恢复，temp 清空，下一条命令成功。崩溃时存在的 `.env` 占位文件在下一个 session 被认领并删除（重启到下一个 session 之间它作为空的隐藏文件留在 workspace）。
- 隔离调查：所有 session 共用账户 profile 和 `HKCU` 且可写（已在下一阶段改为只读）。每 session 单独登录：`LogonUserW(BATCH)` p50 6 ms、p95 8 ms，30 次得到 30 个不同 logon SID。AppContainer 后端在本机无法创建 session，每次 10–13 s 后失败。

### 2026-11-10 Phase 2：window station/desktop 测量与跨 session 加固

- 测量（新增 `phase_timing`，见 ARCHITECTURE 14.0；release bridge，`cmd /c echo hi`）：创建 station 0.5 ms、desktop 0.2 ms，授权、撤销、关闭合计约 0.1 ms，1–20 并发下不变；session 创建 p50 89 ms（1 并发）到 425 ms（20 并发）。station 锁等待 p95 最高 16 ms，来自 runner spawn（每次约 5 ms）持锁。结论：station/desktop 不是瓶颈，不做复用（理由见 ARCHITECTURE 8.3）。
- 并发下真正增长的是落盘的阶段：`bind`（capability registry 写入并 fsync，20 并发 p50 104 ms）、`temp`、`acl` 和 cleanup（recovery journal）。
- 锁：runner 以 `station\desktop` 全名启动，不再持 station 锁；子进程错误模式在 broker 进程上设置一次。锁等待 p95 → 0。端到端（各 3 轮中位数，前 → 后）：1 并发 p50 0.29 → 0.29 s；5 并发 p50 0.47 → 0.41 s、吞吐 9.6 → 10.4；10 并发 p50 0.60 → 0.60 s；20 并发 p50 0.80 → 0.79 s、吞吐 21.8 → 21.2。10 和 20 并发 p95 分别 0.79 → 1.03 s、1.19 → 1.57 s：增长出现在 `bind`/`temp`/`acl`/cleanup，即更多 session 同时到达 fsync 写入。
- 跨 session 探针（两个并发 session，B 针对 A）发现既有问题：B 能以写内存、建远程线程、终止权限打开 A 的进程，以 hook/写对象/建窗口权限打开 A 的 desktop，打开 A 的 station（clipboard/atom）；sandbox 进程的 DACL 还给 `Everyone`、`RESTRICTED`、账户 SID `GENERIC_ALL`（`Everyone` 部分由 Option 1 引入）。原因：授权给了在每个 session 里同时是普通和 restricting SID 的账户 SID。
- 加固：token default DACL 改为 SYSTEM、logon SID、session SID 完全访问，`OWNER RIGHTS` 只给 `READ_CONTROL`；station/desktop participant 改为 logon SID + session SID。加固后 B → A：写内存、hook、写对象、建窗口、clipboard/atom、station 写都被拒绝；读内存、终止进程、枚举 station 仍允许（只按普通 SID 检查，见 ARCHITECTURE 13.2 第 3 条）。
- 回归：12 项隔离探针、跨 session temp、重叠 `.env` deny、`.git`/`.env` 10 项、Git Bash（管道、子 shell、后台任务与 `kill`）、PowerShell（`Start-Job`、`Stop-Process`、`Add-Type`）、cmd、git 均通过；long、mixed、disconnect（kill 后 0.39 s 无残留 runner）、cancel 场景通过；库测试 135 项和 desktop/workspace 集成测试通过。
- 下一步候选：新 lease 的 capability registry 记录已无可回收的组，可以不再每个 session fsync 写入两次；recovery journal 写入合并。

### 2026-11-10 Phase 2 第一步：session 身份不再使用本地组

- 变化：session、temp、network capability 改为每个 session 随机生成的 SID，不再创建、删除本地组；standing workspace 组每个 broker 进程只确认一次。capability registry 接受没有临时组的 lease。
- 依据：账户在服务启动时登录一次，之后创建的组从未进入 token，这三个 SID 只作为 restricting SID 和 ACE 使用（见 ARCHITECTURE 6.2）。
- 实测（release bridge，`cmd /c echo hi`，vanora workspace）：1 个客户端 p50 0.39 s → 0.30 s；10 个客户端各 5 条，p50 0.95 s → 0.62 s，p95 1.33 s → 0.78 s，吞吐 9.4 → 14.5 条/s，60 条全部成功；6 个 session 后本地组数不变（只剩 3 个 standing workspace 组）。
- 安全回归：12 项隔离探针通过；跨 session temp 写拒绝（列目录仍允许，同前）；重叠 session 的 `.env` deny 保持到最后一个 session 结束。
- Phase 2 剩余：window station/desktop（见上一条：测量后决定不复用）。网络部分已在并发阶段完成（账户级 WFP filter 空闲时保留并计数）。

### 2026-11-10 `.git` 只读与 denyWrite 覆盖新建对象

- 探针结论（真实 broker 上）：只保护 `.git/config` 和 `hooks` 不安全。`git add` 必须在 `.git` 顶层创建 `index.lock`，同一权限允许沙箱创建 `.git/commondir`；指向沙箱副本后，用户自己的 `git status` 执行了沙箱写入的 `core.fsmonitor`。沙箱新建的 `.git` 则由 git 自身的 ownership 检查拒绝（owner 是 sandbox 账户）。
- denyWrite 掩码改为不含 `SYNCHRONIZE`/`READ_CONTROL` 的写权限集合：之前 `FILE_GENERIC_WRITE` 让 denyWrite 文件在沙箱内也无法读取。
- write root 的 `.git`（及 gitdir 指针目标）得到持久、可继承的 deny-write ACE，先检查后写、只传播一次；provisioner 卸载或更换 workspace 时撤销。沙箱内 `status`/`diff`/`log` 可用，`add`/`commit` 失败。
- 不存在的精确 denyWrite 路径在 session 期间有占位文件（空、隐藏、带标记流），按 session 计数，最后释放时删除；被写入过则保留内容。
- denyWrite glob 只在 write roots 下展开，由目录监视器维护的索引回答；session 期间新出现的匹配在进程树结束后移入 `state\quarantine\<session>`。
- 实测（vanora workspace）：`.git` 内创建文件和 `git add` 被拒绝，`status`/`log` 可用；`.env` 占位在命令期间存在且不可写、删、换，命令后消失；已有 `.env` 可读不可写；临时 glob `*.sbxdeny` 下已有匹配可读不可写，新建匹配被隔离；首条命令建索引 8.0 s，之后 0.56–1.0 s（无 glob 0.55 s）。

### 2026-11-10 受信任文件夹的沙箱 git

- 问题：沙箱进程以 sandbox 账户运行，仓库属于用户，git 报 "detected dubious ownership" 并拒绝运行。
- 修复（与 Codex 相同）：bridge 请求新增 `git_safe_directories`，bridge 把它转成 `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n`（git 的 command scope 配置，git 只从受保护配置读取 `safe.directory`，不读仓库自身的 config）。最多两项：仓库根和 `<根>/*`（其下的嵌套仓库）。未传时设置 `GIT_CONFIG_COUNT=0`，忽略从宿主环境继承的同名变量。不写任何 gitconfig 文件。
- Vanora 打开 git 仓库时询问是否信任文件夹（与 `/trust` 共用 trust store），只为受信任的文件夹发送该字段。
- policy：五个变量名加入 workload environment allow list。`--upgrade` 现在会把缺少的 allow 名称补进已有的 `policies.json`（保留管理员自加的名称，失败时回滚），已安装的系统只需 `/sandbox upgrade`。
- 验证：已安装 broker 上，未受信任时 `git status` 仍报 dubious ownership 且 `GIT_CONFIG_COUNT=0`；受信任时 bash 和 PowerShell 中的 git、子目录 cwd、小写路径 cwd 均可用；工作区外写入和用户 profile 读取仍被拒绝。

### 2026-11-10 外部程序在沙箱内启动

- 根因：write-restricted token 的写检查要求 restricting SID 也被授予，而 Windows 把多数程序启动需要的写权限只授予 `Everyone`：session 0 的 `\BaseNamedObjects` 只允许 `Everyone` 创建对象（`user32`），`KsecDD`、`CNG`、`Afd` 等设备给 `RESTRICTED` 只读（.NET），MSYS2 创建只授予 `Everyone` 的目录对象（Git Bash）。另外 window station participant 缺少 `WINSTA_EXITWINDOWS`。所有加载 `user32` 的程序（`whoami`、`where`、git、PowerShell）都以 `0xC0000142` 失败。
- 修复：participant 加入 `WINSTA_EXITWINDOWS`；`RESTRICTED`（S-1-5-12）和 `Everyone`（S-1-1-0）加入 restricting SID（与 Codex 相同；按对象授予需要改系统设备 DACL 且覆盖不了 MSYS2，已放弃）；session temp 改为授予 temp SID 和 broker logon SID（不能用账户 SID，否则跨 session 可写）；负的退出码（NTSTATUS）不再被丢弃。Session limitation 由 `strict-token-user32-compatibility-unverified` 改为 `world-writable-objects-writable`。
- 结果：PowerShell 5.1、Git Bash 5.3（`/tmp` 落在 session temp）、git、`whoami`、`where`、写 `NUL`、写 session `%TEMP%` 可用；12 项隔离探针、重叠 session 的 `.env` deny、跨 session temp 写拒绝、`C:\Windows\Temp` 和兄弟项目写拒绝均通过；10 客户端 50 条命令并发通过。
- 代价审计（本机）：扫描 71,818 个目录，14 个授予 `Everyone` 写权限，包括 `C:\ProgramData\Alibaba*`、`boost_interprocess`、`C:\Users\Public\Wks`、用户 profile 下的 `uSmartView\temp_log`、`Microsoft\DeviceSync`、`Crypto\*\MachineKeys`（只能新建）等；扫描 200,852 个注册表项，真正可写的只有 `HKLM\SOFTWARE\Microsoft\DRM`（含 WOW6432Node）和 6 个 `Control\Nsi` 子项，其余 981 项只有读加 `KEY_CREATE_LINK`（受限 token 不能创建注册表链接）。
- profile lease：关机终止 guardian 后，旧 lease 没有 unload 确认，broker 永远拒绝启动。现在 owner 和 guardian 都已退出且 `HKEY_USERS\<sid>` 未加载时接受该 lease；hive 仍加载时继续拒绝。

### 2026-11-10 后续

- 可选：把审计到的 `Everyone` 可写目录加入默认 `denyWrite`。
- `.vanora`、`.agents` 等前端配置目录也会让用户进程执行代码（Codex 同样保护 `.codex`、`.agents`），可按 `.git` 的方式加入只读元数据。
- 卸载时清理残留的 denyWrite 占位文件和隔离区。

### 2026-11-10 并发 control plane 与 session 生命周期

- 根因（取代下文 Phase 1 条目中对失败原因的推测）：
  - bridge 收到 `NoEvent` 后立即再次请求 `ReadEvent`，没有任何等待；listener 在一个连接上累计 4096 个 request id 后断开连接。运行超过约 0.25 秒轮询的命令（约启动后 1.3 秒）因此以 `Transport` 失败，其 session 和 runner 留在 broker 中。
  - 控制管道只有一个 instance、一个服务线程，dispatch 持有全局 application 锁；客户端在 instance 忙时 `CreateFileW` 失败且不重试（`BrokerUnavailable`）。
  - 连接断开时不释放 session；本机一次测试后留下 13 个 runner，pending lease 让 install/upgrade/uninstall 拒绝执行，直到 service 停止。
- 修复：pipe instance 池和每连接线程；`ReadEvent` 在 broker 端最多等待 500 ms；request id 改为 1024 的滑动窗口；客户端遇到 `ERROR_PIPE_BUSY` 重试；session 归创建它的连接所有，连接结束即释放；coordinator 改为每 session 一把锁，共享主机状态各用短锁。
- 并发引出的安全修复：denyRead/denyWrite 改走 shared ACL ledger 计数（否则先结束的 session 会恢复原始 DACL，去掉另一个仍在运行的 session 依赖的 `.env` deny）；账户级 WFP filter 按 plan 计数（否则结束的 session 会删除刚开始的 session 已校验的 filter）；recovery journal 和 capability registry 的读改写加锁；修复 capability provisioner 的锁顺序反转；失败的 bind 不再删除共享的 workspace 组。
- 控制管道 SDDL 不再给客户端 `FILE_CREATE_PIPE_INSTANCE`；旧版 bridge 以 `GENERIC_WRITE` 打开管道，会被新 broker 拒绝，需要用同一版本重新构建。
- 性能：recovery journal group commit；WFP filter 在空闲时保留，不再每个 session 安装、删除；并发 Spawn 共享 filter 校验；read-isolation monitor 停止时立即唤醒。
- 实测（release bridge，16 逻辑 CPU；短命令为 `cmd /c echo hi`，每客户端顺序 5 条）：

  | 并发客户端 | 修复前 | 修复后：吞吐 | p50 / p95 延迟 | 失败 |
  | --- | --- | --- | --- | --- |
  | 2 | 0.7 条/秒，p50 2.3 秒 | 3.8 条/秒 | 0.47 / 0.66 秒 | 0 |
  | 5 | 15 条中 10 条失败 | 6.3 条/秒 | 0.71 / 0.93 秒 | 0 |
  | 10 | 30 条中 25 条失败 | 8.9 条/秒 | 1.06 / 1.39 秒 | 0 |
  | 20 | — | 12.5–16.4 条/秒 | 1.15–1.48 / 1.5–2.0 秒 | 0 |

  - 单客户端：每条命令约 0.42 秒（CreateSession 166 ms、运行 151 ms、ReleaseSession 28 ms），修复前约 1.15 秒。
  - 长时间 CPU 密集命令（单独运行约 7 秒）：2/5/10/20 个并发全部成功，p50 7.0/7.3/8.0/9.9 秒；修复前单独运行超过约 1.3 秒即以 `Transport` 失败。
  - 10 个长命令运行期间，5 个客户端的短命令 p50 0.70 秒，全部成功。
  - 杀死 5/20 个运行中的 bridge：runner 在 0.59/0.54 秒内全部结束，下一条命令正常。
  - 2 秒超时取消 5/20 个长命令：全部以超时结束，无残留 runner。
  - 运行 5 个长命令时重启 service：进行中的命令以 `Transport` 失败，无残留 runner 或 lease，重启后命令正常。
  - broker 资源（20 客户端）：线程不超过 46，句柄峰值约 510，工作集不超过 20 MB；空闲时句柄 203–206，两轮各 100 条命令后不增长。
  - 全部测试后 recovery lease、capability lease、session temp 目录均为 0。
- 剩余的主要串行部分是每个 session 创建、删除本地组（SAM），10 个并发时约占 CreateSession 的一半，已在 Phase 2 第一步改为随机 SID。AppContainer 后端的 read monitor 仍按轮询间隔休眠，未在本阶段修改。

### 2026-11-10 持久工作区写授权（Phase 1）

- writable root 改为持久、先检查的 workspace capability 组授权，父目录
  `FILE_DELETE_CHILD` guard 改为持久、不传播的 deny ACE；两者不再进入 shared ACL
  ledger，session release 和 recovery 不再恢复它们。下文 2026-10-30 中“writable root 与
  父目录 guard 复用 shared ledger”的描述已被取代；temp 仍使用 ledger。
- workspace 授权不再含 `FILE_DELETE_CHILD`，根本身不含 `DELETE`。实测
  write-restricted token 的 `FILE_DELETE_CHILD` 只检查普通 SID，而 runtime 账户是
  workspace 组常驻成员，旧授权允许沙箱通过目录删除带 deny-write 的子项。
- provisioner 在卸载和更换 workspace 时撤销 workspace 组授权和父目录 guard。
- 本机 `C:\Data\codes\js\vanora`：每条命令从约 25 秒降到约 1.2 秒；升级后首条命令
  一次性约 10.5 秒（替换旧授权并传播）。
- 已知未解决：broker 控制管道一次只服务一个连接，并在 `ReadEvent` 中阻塞到 runner
  产生事件，因此并发客户端被串行化，部分连接直接失败。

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
