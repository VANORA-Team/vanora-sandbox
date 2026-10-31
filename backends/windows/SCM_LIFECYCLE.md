# SCM 与专用账户阶段

`sandbox-broker` 的 install/service/uninstall 均接受 `--service-name`，默认
WindowsAgentSandboxBroker。安装 command line 同时包含服务名称与绝对 config 路径。
服务名称在 SCM 调用前校验。安装仅创建新服务，不替换已存在的同名服务。

新服务有受限的 crash recovery：5 秒后第一次重启，30 秒后第二次重启，后续不再重启；
一天重置失败计数。没有 reboot/任意 command action。明确报告非零 SERVICE_STOPPED
的配置/启动失败不会触发自动重启。配置 recovery 失败会尝试删除本次新建的服务。

## Pending 状态与 readiness

Service Host 在 application.start 和 listener prepare 期间每秒递增 START_PENDING
checkpoint，wait hint 为 30 秒；shutdown 同样维护 STOP_PENDING。阶段结束必须先
停止并 join heartbeat，随后才写 Running/Stopped，避免旧 pending 覆盖终态。
heartbeat 失败会阻止 Running 并进入清理；停止阶段即使状态更新失败仍执行清理。

Ready 仍要求 setup/hash、账户、profile、host/recovery、endpoint、日志与 marker 成功。
listener 在 SCM Running 后激活。长 provisioning 的主动取消仍未实现；SCM dispatcher
前的配置读取不在该 heartbeat 覆盖范围内。

## 专用账户与 profile authority

LogonUserW 接收单独的、NUL 终止的 UTF-16 密码副本；副本和原 secret 使用 volatile
清零，Debug 输出被遮蔽。此前缺少终止符在真实服务中导致了 1326。

service 建立由独立 guardian 持有的目标账户 profile lease。正常 shutdown 在会话全部
回收后请求 guardian 配对 UnloadUserProfile；broker 异常退出由 guardian 继续完成卸载。
AppContainer profile 的创建/删除在该账户的线程 impersonation context 内执行；ACL/Job/
pipe 操作保持 broker 身份。CreateProcessAsUserW 的低盒 userenv 初始化也临时选择
对应账户 context，随后恢复 broker，并在 Resume 前检查实际 User SID/package SID。
不会改用 ambient token。嵌套 context 和 panic unwind 的还原已有原生测试；无法还原
线程 token 时终止 broker，避免继续使用未知身份。

runner 路径来自已哈希文件的 GetFinalPathNameByHandleW。仅对该内核返回值把合法
verbatim disk/UNC 转成 ACL backend 可使用的 DOS/UNC 路径；Agent policy 仍拒绝设备
namespace。standing capability group 的复用同时处理 NetAPI 1379/1378，并校验 owner
comment，拒绝接管同名外部 group。

## 管理员验收

```powershell
cargo build --locked --bins --example scm-lifecycle-fixture
.\scripts\windows-service-isolated-e2e.ps1
```

脚本创建唯一 ProgramData 目录，owner/DACL 限定 Administrators/System，复制当前
broker/runner，创建两个临时普通账户和 batch logon right，密码以 machine DPAPI 保存。
不重置既有账户/服务。Timing 使用同一 Service Host 的可信 fixture；实际 workload
使用真实 broker、专用离线账户、普通 AppContainer、WFP 和认证 control pipe。

当前宿主管理员 `Scope=All` 观察通过（表中强杀项连续执行两次），整组
`cleanup_ok=true`：

| 用例 | 证据 |
| --- | --- |
| 35 秒启动、2.5 秒停止 | SCM startup checkpoints 1..35、stop checkpoints 1..3，Stopped marker 与 cleanup marker |
| runner hash 错误 | SCM 非零 Stopped、degraded marker，6 秒后仍未重启 |
| 只读 recovery audit | Ready 后 `--audit-recovery` 输出 lease/pending/profile/shared/legacy 全部为 0，不修改资源；随后完整 session/recovery 流程继续通过 |
| recovery audit 敏感字段 | 管理员 service-pipe 夹具断言摘要不含 `temp_path`、shared path、password 或 command line 字段 |
| capability registry trusted read | 受保护 `capabilities.json` 经过 trusted-file gate 后，capability bind/reconcile、并行 session 和 crash recovery 全部通过 |
| setup marker trusted read | 受保护 `setup.json` 经过 trusted-file gate 后，startup failure、audit、并行 session、crash recovery、兼容矩阵和 cleanup 全部通过 |
| profile lease trusted read | guardian/lock/reconcile/release 生产路径读取 profile lease 时经过 trusted-file gate，unit fixture loader 不作为 service authority |
| redacted security posture | `--print-security-posture` 返回 partial/backend/protocol/matrix 摘要且不包含路径、SID、密码或 policy 字段，随后完整 Provisioned flow 通过 |
| 真实服务多 workload | 同一低盒 session 顺序 cmd 两次，stdout 与 exit 0 |
| 真实服务并行 session | 两个独立 authenticated control clients 同时创建 session、各自执行两次 cmd workload 并 release；两套 session 的 policy hash/exit/stdout 均通过 |
| 并行 session crash recovery | 两个 active session 同时保留 workload 后强杀 broker；两条 recovery lease、两个 Job workload、共享账户 profile guardian 和各自 temp 均收敛，随后第二次单 session crash 仍在 SCM 两次自动 recovery 上限内通过 |
| 真实服务兼容矩阵 | 同一认证 control pipe 下 cmd、PowerShell、Python、Node、CNG `bcrypt.dll`、kernel32 DLL 在 pipe 和 ConPTY 两种模式全部 exit 0；Python/Node 从受控 tooling read root 执行 |
| 服务连续两次被强杀 | 活动 workload 随 Job 退出；两次 guardian 均配对卸载后 exit 0；SCM 自动重启，新 instance Ready、旧 temp 删除、recovery journal 清空 |
| 恢复后继续执行与停止 | 两次 cmd 再次通过，干净 Stopped marker、SCM exit 0；服务删除成功 |

活动进程 crash fixture 仍使用 PowerShell；完整兼容矩阵另由
`scripts/windows-compatibility-e2e.ps1` 通过同一 service pipe 执行，并写入
`scope=provisioned-service-control-pipe`、`isolation_verified=true` 的结果。
ConPTY 和低盒代理流量仍需分别解释其专门边界。

报告为 `target/windows-service-isolated-e2e.json`，结构化诊断保存在其 evidence_root。
脚本只复制 JSON/JSONL 诊断，不复制 DPAPI credential。失败部署的 manifest 在后续
测试前复制到 `target/windows-service-retained/`，每次最终报告也保存在 evidence_root/run.json。
`-CleanupOnly -ManifestPath <retained.json>` 仅在从 UUID 推导出的两种 owned 服务均不存在
且 recovery journal 为空时重试清理，校验账户 SID/comment、group 和绝对目录范围。

## Profile guardian 与恢复

同一受保护 broker image 的固定 `--profile-guardian` role 使用独立进程。角色要求提升的
非受限、非低盒身份，持有固定 SDK 所需的 Backup/Restore privileges；不执行 workload。
显式 HANDLE_LIST 仅传递目标账户 token、broker process、授权/ready/release events 和
独占 lease lock。guardian 不持有 workload Job，因此 broker 退出不会中断卸载 owner。

加载前先写入 `<service-state-stem>.profile-lease.json`，绑定随机 lease ID、账户 SID、
broker/guardian 的 PID 与 creation FILETIME，随后才通过私有 kernel event 授权加载。
Loaded 持久化完成后才发布 ready。原生 hive handle 只由 guardian 持有，卸载失败时
持续保留该引用并重试；broker 的 bounded wait 失败会阻止完成 readiness/正常停止。

guardian 同时监听 broker process 实例与正常 release event。broker 被强杀时，系统
关闭其 Job handles，workloads 终止；guardian 配对卸载，写入 Unloaded 后退出。新
broker 在独占 lock 上等待旧 guardian 结束，再核对旧 lease 的终态，之后才加载新引用。
锁在 broker/guardian 均有 handle 引用，避免父进程退出与重复启动之间的槽位竞态。
若 coordinator teardown 未确认进程树退出，则先关闭 Job/transport、停止 monitors，
保留 grants/journal，并让 guardian 等待 owner 退出；已完成启动的 lease Drop 不会提前
发送 release。正常卸载仍需显式 quiescence gate，启动未完成时的 Drop 可取消该 load。

lease 目录及 ancestor 拒绝 reparse、非管理员 owner、其他主体的有效 mutation 权限和
无法解释的 DACL shape。目录 handle 不共享 delete，绑定期间保持 namespace。读取
限于 8 KiB，未知字段/未绑定授权拒绝；PID 被复用不会被当作原进程，也不会按记录杀进程。

运行期 health check 检查 guardian，admitted control dispatch 忙时不阻塞 STOP 轮询。
每次 Spawn 也检查 profile health。若 guardian 自身被强制杀死且未确认卸载，新启动
会拒绝再次加载；该失败不伪装成已回收。重复强杀 broker 的两轮原生验收已通过。

## 历史遗留与验收范围

上阶段的裸 LoadUserProfile 在 broker 被强杀后遗留一次未配对引用；托管进程的正常
退出没有清掉旧引用。一次性测试账户经 owner/SID、服务不存在、空 recovery journal
及无账户进程核对后，对其已挂载 root key 调用正常 UnloadUserProfile 补偿。实测 hive
Loaded true→false，随后账户、profile、目录全部删除；记录保存在原 retained manifest
和 `target/legacy-profile-reclaim.json`。此补偿依据是该账户全部引用均由测试持有；
生产共享账户使用 guardian 的原始句柄来配对卸载。

当前 Rust 全量回归为 Windows backend 109 个通过、1 个显式 ignored，Windows 集成测试与 clippy/fmt
通过。真实 SCM 的长启动、失败日志、两轮自动恢复、多 workload、profile、策略
catalog、十三项 service-pipe 兼容矩阵及资源回收已有证据。temp、writable root、
deny-read/deny-write 和动态 AppContainer deny 的 ACL mutation 都在执行前写入
`pending_acl_snapshots`，成功后才并入正式 lease。AppContainer profile 名称也会先写入
`pending_app_container_name`；启动恢复或当前 cleanup 会删除半创建 profile、恢复
pending DACL，再继续正式 lease cleanup。Windows profile provider 自身的跨断电原子性、
完整 refcount、LPAC runner 兼容性和 MXC provider 仍保留，整体 enforcement 仍为 partial。
ACL snapshot 还绑定 volume serial/file index；恢复时对象被替换、变成 reparse 或普通文件
出现 hard-link 时会拒绝 SetFileSecurity，避免按旧路径修改新对象。
