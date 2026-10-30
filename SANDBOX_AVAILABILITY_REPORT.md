# Windows Agent Sandbox 可用性报告

更新时间：2026-10-30（Asia/Singapore）

## 结论

当前 Windows 后端已经可以在受控 Windows 主机上运行通用 Agent 任务：真实 Windows Service、专用账户、session 资源、named pipe runner、Job、ConPTY、Firewall/WFP、AppContainer、恢复和常见工具兼容矩阵均已接入。整体安全声明仍为 `enforcement=partial`，因为完整对象级 read confinement、MXC、LPAC 全依赖闭包、跨断电 profile provider 原子性和外部 NIC/GPO/provider 组合尚未完成或尚未在目标环境验证。

## 已可用能力

| 能力 | 状态 | 证据 |
| --- | --- | --- |
| Windows Service 生命周期 | 可用 | SCM dispatcher、pending heartbeat、ready/stopping/stopped marker、失败日志、STOP/SHUTDOWN 已实现。 |
| session capability SID | 可用 | workspace/session/temp/network capability 映射到 broker 创建的本地组 SID；session/temp/network 按 lease 回收。 |
| private temp | 可用 | 每个 session 独立目录，`TEMP/TMP` 只指向该目录，temp SID ACL 和 crash recovery 已接入。 |
| private desktop | 可用 | 独立 window station/desktop、participant ACL、descriptor recovery 已实现。普通 AppContainer GUI/CNG 已验证。 |
| named pipe runner | 可用 | 随机命名、SID SDDL、PID handshake、overlapped I/O、断连和 runner crash 清理已验证。 |
| Job/stdio/ConPTY | 可用 | 进程树收敛、超时、取消、输出预算和 pipe/ConPTY 矩阵已覆盖。 |
| 专用账户 profile | 可用 | profile guardian、owner/creation-time 绑定、broker crash 后恢复和正常卸载已验证。 |
| primary token → Restricted Token | 实现可用 | `LogonUserW` 后强制验证 `TokenPrimary`；Restricted/AppContainer 派生入口再次验证。 |
| frontend → Windows authenticated pipe | 已实测 | 高完整性管理员 SCM 夹具通过根 frontend adapter 创建 registered-policy session、spawn cmd、接收 Started/stdout/Exited 并 release。 |
| HTTP/gRPC/WebSocket facade → Windows Service pipe | 已实测 | 高完整性 `Provisioned` SCM 夹具在同一真实 service 生命周期中启动 `sandbox-frontend-server`，分别完成 HTTP、gRPC、WebSocket 的 create→spawn→Started/stdout/Exited→release；三种传输共用 bearer auth 和同一个 authenticated named pipe。 |
| 交互式 sandbox-terminal | 已实测 | 同一夹具通过 WebSocket facade 启动 `cmd.exe`，自动写入 `echo sandbox-terminal-smoke` 和 `exit`，完成 stdin、stdout、Exited、release，并在退出后清理所有资源。 |
| Python/Node/npm runtime | Python/Node 已实测，npm 复验中 | 夹具复制 Python runtime 和完整 Node 安装目录（含 npm CLI），policy read roots/PATH 显式包含 staged roots；compatibility matrix 已加入 python、node、npm、cmd、PowerShell、CNG、DLL。之前管理员报告中的 Python/Node 已通过；新增 npm case 首次暴露 runtime parent traversal 缺口，代码已改为跳过卷根并使用 traverse-only ACL，需下一次管理员运行确认。 |
| 普通 AppContainer | 可用但 partial | package SID、read/write/runtime/temp/desktop/pipe 和子进程身份已验证；平台默认授权可能超出 policy。 |
| WFP 网络边界 | 可用但需目标环境复核 | IPv4 TCP/UDP、监听、offline、删除和宿主用户对照已有真实流量证据。 |

现有管理员 SCM 报告：[target/windows-service-isolated-e2e.json](target/windows-service-isolated-e2e.json)。最新报告的 `id=0cc88b1a4ac646f39d2920180dca6239`，`status=passed`、`scope=Provisioned`、`cleanup_ok=true`，包含 `external-http-grpc-websocket-facade` 和 `interactive-sandbox-terminal` case。对应 facade 测试日志位于 [target/windows-service-evidence/0cc88b1a4ac646f39d2920180dca6239/frontend-facade-e2e.log](target/windows-service-evidence/0cc88b1a4ac646f39d2920180dca6239/frontend-facade-e2e.log)。这次同一份报告还覆盖真实 install/start/stop、并行 session、crash recovery、profile guardian 和 PowerShell/cmd/Python/Node/CNG/DLL 矩阵。frontend adapter 的独立证据位于 [target/windows-frontend-adapter-e2e.json](target/windows-frontend-adapter-e2e.json)，同样为 `status=passed`、`cleanup_ok=true`，并包含 `frontend-adapter-control-pipe` case。

本地 Rust 回归基线为 `cargo test --workspace --all-targets --offline`：root frontend/service 4 passed，Windows backend 108 passed、1 ignored，0 failed；facade 管理员长流程额外运行 `windows_frontend_facade` 1 passed、0 failed。clippy 和格式检查通过。

## 当前可接受的使用范围

- 受控 Windows 主机上的 Agent shell、编译、脚本和工具调用。
- 需要独立 session、private temp、desktop、pipe、Job 和 crash recovery 的服务化执行。
- PowerShell、cmd、Python、Node、CNG、DLL 初始化等常见 workload。
- 可以接受 `enforcement=partial` 和普通 AppContainer 平台授权限制的开发、CI 和内部生产环境。

## 未完成边界

1. **MXC provider**：当前主机没有 MXC driver/API/provider。`MxcReadIsolation::new()` 会明确失败，不会回退到 Snapshot ACL 或普通 token。
2. **LPAC runtime dependency staging**：已提供 `app_container_less_privileged`、显式 `lpac_runtime_roots` 和 manifest staging 工具；真实系统 DLL/工具依赖闭包仍需部署者列入 manifest。未列出的依赖保持 Access Denied。
3. **profile provider 跨断电原子性**：guardian 能处理 broker crash 和不确定 lease phase，但 `LoadUserProfileW`/`UnloadUserProfile` 不提供本项目可证明的物理断电事务。
4. **object-level read confinement**：当前是 bounded ACL/AppContainer 路径语义和对象身份检查；真正对象级 open 拦截需要 MXC 或文件系统 minifilter。
5. **外部 NIC/GPO/provider 组合**：不同 NIC、企业 GPO、第三方 Firewall provider、IPv6 policy 和代理流量仍需目标主机验收。
6. **专用账户 Restricted Token SCM 验收**：高完整性 `snapshot-acl` 夹具已经实际运行，但当前宿主在 workload 创建阶段返回 `CreateProcessW` Win32 267；报告位于 [target/windows-restricted-token-e2e.json](target/windows-restricted-token-e2e.json)，`cleanup_ok=true`。这证明失败保持 fail-closed 并完成清理，但不能宣称 Restricted Token session 0 兼容性已经通过。AppContainer adapter 路径已经独立通过。
7. **新增 capability-terminal 管线的管理员复验**：本次新增 read/write root narrowing、offline/registered network 选项、PATH 传递和 runtime parent traverse-only ACL 后，管理员 npm 复验在旧实现阶段被 fail-closed 捕获；该次夹具已停止并清理 service/account/workspace，但宿主 C:\ 根 ACL 中本次旧实现留下的测试 ACE 需要在下一步管理员恢复操作中移除。后续验证必须先确认根 ACL 恢复，再重新运行矩阵。

## 安全声明

项目不把管理员、SYSTEM、内核漏洞、恶意驱动或完整 VM 隔离纳入第一版威胁模型。同一专用账户下的多个 session 通过 capability/ACL/Job/desktop/pipe 隔离资源，但不应被描述成互不信任的独立安全域。

运维可使用 Windows 后端提供的只读命令查看边界状态：

```powershell
agent-sandbox-windows.exe --audit-recovery --config C:\ProgramData\WindowsAgentSandbox\provisioning.json
agent-sandbox-windows.exe --print-security-posture --config C:\ProgramData\WindowsAgentSandbox\provisioning.json
```

