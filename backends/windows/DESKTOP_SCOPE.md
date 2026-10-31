# Private station / desktop

每个 service session 创建独立的、非交互 window station，再在其中创建 private desktop。
不修改 WinSta0 或共享 service station 的 DACL；clipboard/global atoms 也处于独立 station。
station 创建后检查 WSF_VISIBLE 必须为 false。broker 不调用 SwitchDesktop。

Creator 获得 READ_CONTROL/WRITE_DAC 以保存和恢复 ACL；participant 获得 station 的
读取/枚举、私有 clipboard/global-atom 权限与 desktop 的窗口/菜单/消息相关权限，
没有 journaling、desktop switching、DELETE/WRITE_DAC/WRITE_OWNER；不授予 screen-read。恢复时保留原有 DACL_PROTECTED 控制位。
同一 account 的多个不互信主体仍须使用独立账户或更强隔离，不能仅依赖这些 UI 对象。

Win32 CreateDesktop 依赖进程 station，并可能关联调用线程。选择 station、恢复进程及
线程 UI context，以及库内 process creation 共用锁；任何恢复失败都会禁止后续 launch。
此 API 面向独立 broker/service 进程，其他线程不能绕过它自行 SetProcessWindowStation。
服务的 CREATE_ONLY 具名创建要求管理员。失败不会回退 WinSta0 或别人的既有对象。
显式 create_for_current_logon 使用 Windows 自动名称及 CREATE_ONLY，支持单个 logon
下的非提升兼容场景；这不是服务的自动 fallback。

日志/恢复 metadata 保存 station 名称、desktop 名称和两个原始 DACL；恢复拒绝无有效
owned-station binding 的 descriptor。正常结束时关闭 desktop/station，自有对象引用归零
后由 Windows 回收。已有句柄持有者与长期 provisioning 仍需各自生命周期管理。

## Token 与原生结果

AppContainerToken 仅移除 base 特权，不添加 legacy custom restricting SIDs；其句柄不
公开，只能通过必填 package identity 的 launch API 使用。Resume 前回读 source 用户
和实际 AppContainer SID/属性。传统 RestrictedToken 保留原限制，不自动加入 Everyone。

运行 `cargo test --locked --test windows_desktop`。当前非提升宿主通过 NETCREDENTIALS_ONLY
建立 fresh LSA logon ID，保留当前本地身份，不调用网络操作，使用无实际账户密码的占位
凭据；子 fixture 创建自己的匿名非交互 station。提升环境才执行具名创建路径。
测试创建并销毁隐藏窗口，确认 station 非交互，才检查 SwitchDesktop 被拒绝。

| Case | 当前结果 |
| --- | --- |
| grant | DACL capture/grant/restore 通过 |
| recovery | station + leaf 打开、重复对象拒绝通过 |
| restricted | **unsupported，0xC0000142；GUI 未通过** |
| appcontainer | USER32 初始化、隐藏窗口创建销毁、CNG、禁止切换通过 |

四个报告位于 target/windows-desktop-*.json。父测试实际调用了标记 ignored 的 child fixture；
其 ignored 属性只是避免独立误执行。测试成功不代表 restricted GUI 成功。

管理员 named-station、SCM service/session 0、专用 batch 账户的 profile/userenv、完整低盒
六类 workload、低盒 ConPTY 和 MXC 仍未验证/完成；默认 enforcement 保持 partial。
# Service session 0 补充观察

真实 SYSTEM service 已通过具名 private station/desktop 创建、专用账户普通 AppContainer
runner 和顺序 cmd workload；重启恢复后可再次创建并执行。此证据不替代 session 0
USER32 hidden-window/CNG 的专门测试，也不改变 strict token GUI 的 unsupported 结果。
SCM profile hive 的 broker-crash 回收已由 guardian 修复，两轮强杀和清理通过；
session 0 GUI/CNG 和完整工具/网络矩阵仍需验证，见 [`SCM_LIFECYCLE.md`](SCM_LIFECYCLE.md)。
