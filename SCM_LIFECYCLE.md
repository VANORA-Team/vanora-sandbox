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

service 加载目标账户的用户 profile，正常 shutdown 在会话全部回收后 UnloadUserProfile。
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

当前宿主五项功能观察通过：

| 用例 | 证据 |
| --- | --- |
| 35 秒启动、2.5 秒停止 | SCM startup checkpoints 1..35、stop checkpoints 1..3，Stopped marker 与 cleanup marker |
| runner hash 错误 | SCM 非零 Stopped、degraded marker，6 秒后仍未重启 |
| 真实服务多 workload | 同一低盒 session 顺序 cmd 两次，stdout 与 exit 0 |
| 服务被强杀 | 活动 workload 随 Job 退出；SCM 无需手工 Start 自动重启；新 instance Ready、旧 temp 删除、recovery journal 清空 |
| 恢复后继续执行与停止 | 两次 cmd 再次通过，干净 Stopped marker、SCM exit 0；服务删除成功 |

PowerShell 在此仅作为活动进程 crash fixture，尚不足以证明完整 PowerShell 兼容性。
Python/Node/CNG/DLL 全矩阵、ConPTY 和低盒代理流量仍需专门验收。

报告为 `target/windows-service-isolated-e2e.json`，结构化诊断保存在其 evidence_root。
脚本只复制 JSON/JSONL 诊断，不复制 DPAPI credential。失败部署的 manifest 在后续
测试前复制到 `target/windows-service-retained/`。`-CleanupOnly` 仅在所有 owned 服务
已不存在且 recovery journal 为空时重试清理，校验账户 SID/comment 和绝对目录范围。

## 未通过的 profile crash cleanup

当前整组报告仍是 failed、cleanup_ok=false。broker 被强杀后，某次 LoadUserProfile
引用仍导致临时账户的 hive 保持 loaded；再次启动和正常 Unload 不足以回收该引用。
原生查询确认无该账户进程，DeleteProfile 返回 sharing violation。非强制卸载诊断返回
Access Denied，未保留无效的修复逻辑，也不强制关闭系统 handle/重启共享 profile 服务。

测试服务、workloads、WFP namespace、session temp 和 standby account 已回收；一个
临时离线账户及其受保护的状态目录仍保留，以报告中的 SID/root 为准。不能把五项
功能通过描述为完整 SCM cleanup 或 crash recovery 验收通过。

下一阶段需要让 user-profile lease 在 broker 异常退出后仍有可靠 owner：评估 Windows
托管的 profile 生命周期或专用 guardian，由其在 workload 静止后配对 unload，并验证
重复强杀不会累积 loaded hive。此 gate 与完整工具矩阵、ACL WAL/refcount、动态 deny
竞态和 MXC 一起继续保留，整体 enforcement 仍为 partial。
