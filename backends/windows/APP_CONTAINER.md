# AppContainer 实现与验证边界

`read_isolation_backend=app-container` 现在选择真实的普通 AppContainer。broker 创建
唯一 profile，为 runner 绑定 SECURITY_CAPABILITIES，进程保持 suspended，回读
TokenIsAppContainer、TokenAppContainerSid 和有效访问属性后才恢复线程。任何属性不匹配
都会终止 Job。该分支不再把 profile SID 放进 WRITE_RESTRICTED 来模拟读取隔离。

package SID 获取 read-root 的 read/execute、write-root 与 private temp 的有限写入、
runner image 的 read/execute、private desktop participant 和低完整性 named pipe 的访问。
每次 Spawn 强制使用 session TEMP/TMP。子进程创建复用 package SID 与有效低盒属性，
不重新登录、不开启 ambient retry。平台基础环境由选定 token 的 CreateEnvironmentBlock
提供，只选取所需 OS/profile 键，不复制服务的全部环境。

普通 AppContainer 保留 Windows 平台的隐式授权，因此它不表示“只能访问 readRoots”。
默认 enforcement 为 partial，service session 明确返回 app-container-platform-read-grants。
deny glob 仍是有限扫描与 ACL 快照：运行中在允许目录新增匹配对象由 monitor 标记，
foreground refresh 在 Spawn 发送前执行；新增 object 的原始 DACL 会先写入 pending
intent，成功后才并入正式 recovery lease。对象 identity、ancestor reparse 和外部 DACL
drift 会 fail-closed。

LPAC 创建原语支持 ALL_APPLICATION_PACKAGES_OPT_OUT。GetTokenInformation 的保留
TokenIsLessPrivilegedAppContainer 查询在当前宿主返回 Win32 87，代码改为检查真实
AccessCheck 结果；测试证明普通 AC 可通过的平台 AAP grant 在 LPAC 下被拒绝。
LPAC 直接进程已通过动态文件访问测试。显式 package read root 下的最小 staged child
也能由 LPAC runner 创建并保持 package identity；复制 `cmd.exe` 仍因 System32 runtime
dependency chain 缺少 ambient `ALL APPLICATION PACKAGES` 读取而返回 Win32 5。服务
backend 默认显式选择普通 AC。现在 LPAC 部署可以在 provisioning config 中设置
`app_container_less_privileged=true`，但必须同时提供非空、绝对、受保护的
`lpac_runtime_roots`；服务会把这些 root 作为 package read grants，缺失或未配置时在
session provisioning 前 fail-closed，不会自动放宽到普通 AC 或普通用户 token。管理员可用
[`scripts/stage-lpac-runtime.ps1`](scripts/stage-lpac-runtime.ps1) 按显式文件 manifest 原子
复制并记录 SHA-256；脚本不搜索 PATH，也不复制整个 System32。

运行：

```powershell
cargo test --locked --test windows_appcontainer
```

此前 5 项实测（本阶段另加 mandatory-token-source 校验）：

| 用例 | 观察结果 |
| --- | --- |
| 普通 AC 与 LPAC | 真实 token SID 匹配，有效 AAP 访问属性不同，进程退出 0 |
| Restricted primary token → AC | CreateProcessAsUserW 成功，回读低盒 SID 后执行 cmd |
| 动态文件访问 | 授权目录中的新旧文件可读；目录外新旧文件均 Access Denied；只读 grant 不能写；显式 write grant 后可写 |
| 普通 AC runner → child | 真实 named-pipe handshake；child 保留 package SID 与普通低盒属性 |
| LPAC staged child | 显式 package read root 下的最小 staged child 保持 package SID 并成功退出 |
| profile ownership | 拒绝接管已存在 profile；owner 删除后可重新创建 |

测试使用当前登录用户以及由其派生的 Restricted Token；管理员 SCM、专用账户 profile/
userenv、service session 0 private desktop、Firewall、跨重启 recovery、低盒 ConPTY 和
PowerShell/Python/Node/CNG/DLL 完整矩阵已由独立 SCM/兼容性报告覆盖。MXC provider
仍未实现。

## Private station 与 UI 初始化阶段

coordinator 的 AppContainer 路径现在使用独立的 AppContainerToken 来源：仅移除特权，
不加入传统 WRITE_RESTRICTED 自定义 SID；已有传统 restricting SIDs 的 base 会被拒绝。
这个类型只能交给强制要求 package identity 的 launch API。生成的真实低盒 SID/属性与
source 用户身份在 Resume 前回读验证，不允许缺少 AppContainer 时执行原命令。

read/write/runtime/temp grant 同时覆盖 dedicated account 正常访问检查与 package SID，
使用一个原始 snapshot 回滚。新增文件测试还验证：目录外即使显式 Everyone RWX，
低盒仍返回 Access Denied。File ACL mutation 的 crash-intent 缺口仍没有消除。

PrivateDesktop 现在持有独立、非交互的 station 和 desktop，授权不修改共享 WinSta0。
本机普通 AppContainer 的 USER32 hidden-window 与 CNG 初始化实测通过；严格 legacy
WRITE_RESTRICTED 在同一测试中仍返回 0xC0000142，未通过，也没有重试宽松身份。
没有发布自动加入 Everyone 的兼容模式。详细权限和测试边界见 [`DESKTOP_SCOPE.md`](DESKTOP_SCOPE.md)。

## 网络阶段

coordinator 已接入持久 WFP，以及按唯一 package SID 记录意图、合并、回读和撤销的
outbound loopback exemption。原生 exemption 增删/幂等/保留其他条目测试通过；普通
临时账户的 WFP 真实流量已验证。这两项尚未组合为专用账户低盒代理流量验收。
AppContainer inbound loopback authorization 未配置，local binding 请求显式拒绝。
网络证据及限制见 [`NETWORK_ISOLATION.md`](NETWORK_ISOLATION.md)。

## 专用账户 / service session 0

service 现加载专用账户 user profile，在该账户 context 创建/删除 AppContainer profile；
`LogonUserW` 返回的专用账户句柄在启动时和每个 token 派生入口都必须是
`TokenPrimary`，否则 fail-closed。
并仅在低盒 CreateProcessAsUserW 调用期间选择同一账户 context。线程原身份在后续
broker 操作前恢复；子进程 User/package SID 仍在 Resume 前严格验证。

真实 SYSTEM service/session 0 中的 AppContainer runner、顺序/并行 session、ConPTY
十三类兼容矩阵均已执行，其中可用工具的 pipe smoke 通过，缺少宿主工具或不适用
ConPTY 的行明确记录为 skip；连续强杀后的 workload 终止、自动重启和恢复后 workload
也已通过。非交互开发/归档工具的 ConPTY 行按设计记录为 skipped-conpty。
profile 引用由受保护 guardian 配对卸载，完整 SCM 测试资源清理通过，历史遗留也已
回收。MXC、LPAC runtime staging、外部 NIC/GPO 组合和完整对象级读取隔离仍保留，
详细证据及 guardian 自身失败的边界见 [`SCM_LIFECYCLE.md`](SCM_LIFECYCLE.md)。
