# 网络实现与验收边界

当前网络 enforcement 为持久 WFP ALE filters。Defender 显式 block 会覆盖重叠 allow，
不能用 broad block 加 loopback allow 实现 proxy-only。原生 detached COM 测试也复现
了混合 `127.0.0.1,::1` 地址、ANY protocol 加端口属性的拒绝。`NetFwBackend` 现仅负责
Domain/Private/Public profile 检查、IEnumVARIANT 枚举及按 group/name 清理旧规则。

## 策略与原生对象

`FirewallPlan` version 2 只包含 canonical intent；prefix hash 覆盖版本、账户 SID、模式、
端口和 `allow_local_binding`。端口去重排序，拒绝零端口、超过 256 个端口，以及需要
代理/绑定但没有显式端口的计划。version 1 journal 仍可清理，不能作为新 enforcement。

六个 ALE 层分别覆盖 AUTH_CONNECT、RECV_ACCEPT、LISTEN 的 IPv4/IPv6。每层存在账户
SID fallback block；TCP loopback permit 使用更高 filter weight。connect 匹配 remote
端口，receive/listen 匹配 local 端口。receive 两端均限定 loopback；listen 不允许 wildcard
地址。UDP 没有隐式例外。SID 使用 ALE_USER_ID 的 security descriptor match。

Provider namespace 来自配置 group；provider/sublayer/filter key 均确定性生成。BFE 会
调整重复/保留权重，因此先请求最高 sublayer priority，再在同一事务内把实际分配值与
plan prefix 写入 providerData；权重低于 0xe000 拒绝启动。后续校验必须与持久记录完全
一致。filter 校验覆盖完整 owned set、provider、layer、sublayer、SID、动作、权重、条件
和 behavioral flags；只容许 BFE 自动加入的 INDEXED bit。permit 保持可被其他 provider
的 block 覆盖。其他管理员/组策略添加更高 hard permit 的影响仍需目标主机验收。

相同账户/计划可共享；同一 backend 中同账户的冲突计划拒绝并发。session release 在
最后一个引用消失后才撤销共享过滤。不同账户可以同时拥有独立计划。

## 持久性与恢复

Engine session 不是 dynamic。broker 崩溃不能在 descendants 退出前撤销 deny。coordinator
先写 network intent journal，再创建 WFP 对象。runner suspended 创建并绑定 Job，记录
PID 与 creation FILETIME 后才 Resume、accept 和握手。每次 foreground Spawn 回读
网络对象；普通 release 在 Job ActiveProcesses=0 且 root 已退出后才撤销限制。barrier
失败会保留 lease 与 grants/denies。Job barrier 在终止前保留可确认属于该 Job 的实际
process handles，计数归零后继续等待 handles signaled，覆盖 root 已退出但子进程仍存活
及 kernel teardown 尚未结束的情况。pipe failure 同样等待；失败保留 Job handle。

startup 先核对/终止 journal 中的 stale runner，再 reconcile 自身 provider 和旧 Defender
group。保留 active prefix 与其他 namespace，清理失败阻止 Ready。持久对象的重新打开
和 stale reconcile 已实测；这不等同于 SCM 崩溃重启或断电恢复验收。

AppContainer 非空 proxy ports 需要 outbound loopback exemption。代码先 journal ownership，
再读取并合并唯一 package SID，Set 后完整回读，撤销时仅移除 owned SID。原生测试确认
幂等和其他条目保留。API 是全局 read/modify/write，没有跨工具 CAS；进程内锁不能消除
与外部管理员工具并发修改的竞态。inbound authorization 尚未配置，因此 AppContainer
`allow_local_binding=true` 显式失败。exemption 增删测试不证明低盒代理流量兼容性。

## 运行管理员验收

在安装了 Rust 的管理员 PowerShell 中运行：

```powershell
.\scripts\windows-wfp-e2e.ps1
```

metadata 使用随机未分配 SID：创建、幂等 apply、多账户计划共存、重新打开后的验证、
stale 删除、active/其他 provider 保留和清理。不会给宿主用户 SID 安装限制。

traffic 测试创建带唯一 owner comment 的临时普通账户，随机密码仅在内存中。可信
fixture 通过 CreateProcessWithLogonW 启动，不加载用户 profile；先 suspended、核对
实际进程 SID、挂接 kill-on-close Job，再恢复。进程退出后才清理规则，账户删除还必须
回读为不存在。所有 packets 在 loopback 或主机自身地址内；route lookup 不发送 datagram。

当前宿主的 IPv4 观察通过：正向 baseline、指定端口允许/其他端口拒绝、主机自身非
loopback 地址拒绝、UDP 实际投递拒绝、默认禁止监听、offline、撤销后恢复、显式
loopback 监听/accept、wildcard 监听拒绝，以及宿主用户对照。测试会先探测临时普通账户
的 IPv6 loopback 能力；本机基线 IPv6 连接返回 10013（主机策略），因此 IPv6 观察被
记录为 `skipped-host-policy`，不会伪报成 enforcement 通过。UDP WSASend 可能在 ALE
完成前返回成功，因此测试同时检查真实接收端，不能把 send 成功当作送达。

最近一次提权报告 `target/windows-wfp-traffic.json` 为
`status=traffic-verified`、`traffic_enforcement_verified=true`、`cleanup_ok=true`；
同时记录了 IPv6 能力探测和该主机策略限制。

原生报告为 `target/windows-wfp-{schema,metadata,traffic}.json` 和
`target/windows-loopback-exemption.json`。脚本全部成功后复制到
`target/windows-wfp-elevated/` 并记录完成时间，避免后续普通测试覆盖管理员证据。
非提升 metadata 测试的 requires-elevation 结果不表示原生操作已通过；traffic 和
exemption 测试默认 ignored，管理员脚本显式运行它们。

尚待验收：真实 SCM/session 0 的专用账户、完整 AppContainer runner/代理流量、外部
NIC/企业策略组合、legacy Defender 规则实际删除、运行期 drift/健康探针，以及网络
限制与完整低盒工具矩阵、ACL recovery 的组合。当前证据不宣称生产环境 full isolation。
