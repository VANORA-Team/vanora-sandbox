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
deny glob 仍是有限扫描与 ACL 快照：运行中在允许目录新增匹配对象仍存在竞态。
前台 refresh 的 journal 已移到 Spawn 发送之前，但 ACL 修改发生在 journal 更新之前，
该 crash window 仍需 intent log/rollback 设计。

LPAC 创建原语支持 ALL_APPLICATION_PACKAGES_OPT_OUT。GetTokenInformation 的保留
TokenIsLessPrivilegedAppContainer 查询在当前宿主返回 Win32 87，代码改为检查真实
AccessCheck 结果；测试证明普通 AC 可通过的平台 AAP grant 在 LPAC 下被拒绝。
LPAC 直接进程已通过动态文件访问测试；LPAC runner 创建 child 仍报 Win32 5。
服务 backend 显式选择普通 AC，LPAC 请求失败时不会改用普通 AC 或普通用户 token。

运行：

```powershell
cargo test --locked --test windows_appcontainer
```

当前 5 项实测：

| 用例 | 观察结果 |
| --- | --- |
| 普通 AC 与 LPAC | 真实 token SID 匹配，有效 AAP 访问属性不同，进程退出 0 |
| Restricted primary token → AC | CreateProcessAsUserW 成功，回读低盒 SID 后执行 cmd |
| 动态文件访问 | 授权目录中的新旧文件可读；目录外新旧文件均 Access Denied；只读 grant 不能写；显式 write grant 后可写 |
| 普通 AC runner → child | 真实 named-pipe handshake；child 保留 package SID 与普通低盒属性 |
| profile ownership | 拒绝接管已存在 profile；owner 删除后可重新创建 |

测试使用当前登录用户以及由其派生的 Restricted Token；未验证管理员 SCM、专用账户的
profile/userenv、服务 session 0 private desktop、Firewall、跨重启 recovery、低盒下 ConPTY
或完整 PowerShell/Python/Node/CNG/DLL 矩阵。MXC provider 仍未实现。
