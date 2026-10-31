# Windows Agent Sandbox 可用性报告

更新时间：2026-10-31（Asia/Singapore）

> 文档性质：Windows backend 的当前可用性和证据报告。总体架构请看根目录 [`ARCHITECTURE.md`](ARCHITECTURE.md)；本文不替代代码、host client API 或 Windows 专题实现说明。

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
| host client → Windows authenticated pipe | 已实现 | `WindowsHostTransport` 复用 `WindowsControlPipeTransport`，执行 Hello、ControlFrame sequence/reply 校验，并把高层 run/event/stdin/resize/terminate/release 映射到 broker。 |
| HTTP/gRPC/WebSocket facade | 已删除 | 本地执行路径不再绑定网络 listener；OpenAPI、protobuf、旧 SDK 和 frontend-server 已从 workspace 移除。 |
| host client interactive workload | 已实现 | `WorkloadHandle` 提供 stdin、CloseStdin、ConPTY resize、events、cancel 和 release；管理员脚本通过 authenticated control pipe 验证。 |
| Python/Node/npm runtime | 已实测通过 | 夹具复制 Python runtime 和完整 Node 安装目录（含 npm CLI），policy read roots/PATH 显式包含 staged roots；13 个 compatibility cases 在 provisioned AppContainer 的 pipe/ConPTY 流程中通过或明确 skip。npm CLI 加载和 dependency-free `npm install --offline` 均在 workspace-scoped prefix 内通过，禁止 lifecycle scripts、audit 和网络依赖；通过 `node --preserve-symlinks` 在进程内加载 staged npm CLI，避免 npm.cmd 的 PATH 解析和 AppContainer 对 `C:\` 的非必要 `lstat`，没有放宽卷根 ACL。 |
| 开发/处理工具 | 已实测通过或明确 skip | Git、GCC、tar、7-Zip 的 pipe smoke 通过；这些非交互工具的 ConPTY 行记录为 `skipped-conpty`，ripgrep 因当前管理员环境没有可 stage 的宿主安装记录为 `skipped-missing-host-tool`，没有把缺失工具算作通过。 |
| 普通 AppContainer | 可用但 partial | package SID、read/write/runtime/temp/desktop/pipe 和子进程身份已验证；平台默认授权可能超出 policy。 |
| WFP 网络边界 | 可用但需目标环境复核 | IPv4 TCP/UDP、监听、offline、删除和宿主用户对照已有真实流量证据。 |

现有管理员 SCM 报告：[target/windows-service-isolated-e2e.json](target/windows-service-isolated-e2e.json)。最新报告的 `id=0b0a579c66a84d7e8816aa6572ce1ada`，`status=passed`、`scope=Provisioned`、`cleanup_ok=true`，包含 10 个生命周期、恢复、前端 adapter 和兼容性 case。对应证据目录为 [target/windows-service-evidence/0b0a579c66a84d7e8816aa6572ce1ada](target/windows-service-evidence/0b0a579c66a84d7e8816aa6572ce1ada)，其中 [compatibility-result.json](target/windows-service-evidence/0b0a579c66a84d7e8816aa6572ce1ada/compatibility-result.json) 记录 13 个 case 的 20 个 pipe/ConPTY 通过结果、5 个明确 skip 和 0 个失败；npm CLI 和离线本地 install 均通过，后者输出 `npm-install-ok` 并生成 workspace-scoped package lock。此次报告还覆盖真实 install/start/stop、并行 session、crash recovery、profile guardian、PowerShell/cmd/Python/Node/Git/GCC/tar/7-Zip/CNG/DLL 矩阵。frontend adapter 的独立证据位于 [target/windows-frontend-adapter-e2e.json](target/windows-frontend-adapter-e2e.json)。

本地 Rust 回归基线为 `cargo test --workspace --locked --all-targets`：host client、Windows backend、runner、service lifecycle 和安全单元测试全部通过；管理员专用测试按环境条件执行或明确 ignored。clippy 和格式检查通过。

## 当前可接受的使用范围

- 受控 Windows 主机上的 Agent shell、编译、脚本和工具调用。
- 需要独立 session、private temp、desktop、pipe、Job 和 crash recovery 的服务化执行。
- PowerShell、cmd、Python、Node、npm、Git、GCC、tar、7-Zip、CNG、DLL 初始化等常见 workload。
- 可以接受 `enforcement=partial` 和普通 AppContainer 平台授权限制的开发、CI 和内部生产环境。

## 未完成边界

1. **MXC provider**：本机 Codex 在同一 Windows build 上报告 `MXC availability: true` 并选择 `mxc`；本项目自身仍没有 MXC adapter，`MxcReadIsolation::new()` 会明确失败，不会回退到 Snapshot ACL 或普通 token。因此这里的缺口是本项目 provider 尚未实现/接入，而不是已经证明宿主机完全没有 MXC 能力。
2. **LPAC runtime dependency staging**：已提供 `app_container_less_privileged`、显式 `lpac_runtime_roots` 和 manifest staging 工具；真实系统 DLL/工具依赖闭包仍需部署者列入 manifest。未列出的依赖保持 Access Denied。
3. **profile provider 跨断电原子性**：guardian 能处理 broker crash 和不确定 lease phase，但 `LoadUserProfileW`/`UnloadUserProfile` 不提供本项目可证明的物理断电事务。
4. **object-level read confinement**：当前是 bounded ACL/AppContainer 路径语义和对象身份检查；真正对象级 open 拦截需要 MXC 或文件系统 minifilter。
5. **外部 NIC/GPO/provider 组合**：不同 NIC、企业 GPO、第三方 Firewall provider、IPv6 policy 和代理流量仍需目标主机验收。
6. **专用账户 Restricted Token SCM 验收**：高完整性 `snapshot-acl` 夹具已经实际运行，但当前宿主在 workload 创建阶段返回 `CreateProcessW` Win32 267；报告位于 [target/windows-restricted-token-e2e.json](target/windows-restricted-token-e2e.json)，`cleanup_ok=true`。这证明失败保持 fail-closed 并完成清理，但不能宣称 Restricted Token session 0 兼容性已经通过。AppContainer adapter 路径已经独立通过。

## 安全声明

项目不把管理员、SYSTEM、内核漏洞、恶意驱动或完整 VM 隔离纳入第一版威胁模型。同一专用账户下的多个 session 通过 capability/ACL/Job/desktop/pipe 隔离资源，但不应被描述成互不信任的独立安全域。

运维可使用 Windows 后端提供的只读命令查看边界状态：

```powershell
agent-sandbox-windows.exe --audit-recovery --config C:\ProgramData\WindowsAgentSandbox\provisioning.json
agent-sandbox-windows.exe --print-security-posture --config C:\ProgramData\WindowsAgentSandbox\provisioning.json
```


