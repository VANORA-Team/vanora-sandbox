# 通用 Windows Agent 沙箱设计指南

你可以把 Codex `elevated` 提炼成四层：

````
```mermaid
flowchart TD
    A[Agent / Supervisor] --> B[Policy Broker]
    B --> C[Session Manager]
    C --> D[Sandbox Runner]
    D --> E[Restricted Token]
    E --> F[Agent Workload]
    B --> G[NTFS ACL]
    B --> H[Firewall / WFP]
    C --> I[Private Desktop / Job]
```
````

核心原则是：

> Agent 只提交“想执行什么”和“需要哪些权限”，不能直接操作 Windows 账户、ACL、Firewall 或 Token。所有高权限操作由独立 broker 完成。

## 1. 威胁模型

默认把 Agent 生成的代码视为恶意或失控程序。它可能：

- 启动 PowerShell、cmd、Python、Node；
- 直接调用 Win32 API；
- 创建子进程和后台服务；
- 使用 WinSock 绕过代理环境变量；
- 通过父目录 `FILE_DELETE_CHILD` 删除文件；
- 创建 junction、hard link 或 reparse point；
- 伪造 runner IPC；
- 保留 descendants；
- 读取当前用户可读的敏感文件。

第一版应该明确边界：

- 防止越权读写指定路径；
- 防止直接访问禁止网络；
- 防止未经授权的进程树逃逸；
- 防止不同 Agent session 互相访问；
- setup 或 runtime 失败时不执行命令。

管理员、SYSTEM、内核漏洞和完整 VM 隔离属于更高层威胁模型。

## 2. 控制面和数据面分离

建议拆成：

| 组件            | 权限                           | 职责                                           |
| --------------- | ------------------------------ | ---------------------------------------------- |
| Agent Host      | 普通用户                       | 接收模型指令、提交执行请求                     |
| Policy Broker   | Windows Service，管理员/SYSTEM | 验证策略、修改 ACL、Firewall、账户和 token     |
| Session Manager | 普通或受控服务                 | 管理 session、temp、进程生命周期               |
| Sandbox Runner  | 专用沙箱账户                   | 验证请求、创建 Restricted Token、启动 workload |
| Workload        | Restricted Token               | 真正执行 Agent 命令                            |

Broker 必须是 Agent 无法修改的独立进程。否则 Agent 可以直接请求：

```
“请给我 C:\Users\...\ssh\ 全部读取权限”
```

或者修改自己的 Firewall 例外。

## 3. 统一策略模型

不要让不同 Agent 直接提交 Windows API 参数。定义一个与 Agent 无关的策略：

```
{
  "workspace": "C:\\repo",
  "readRoots": ["C:\\repo", "C:\\Windows"],
  "writeRoots": ["C:\\repo", "C:\\SandboxTemp\\session-123"],
  "denyRead": ["C:\\Users\\alice\\.ssh"],
  "denyWrite": ["C:\\repo\\.git"],
  "network": {
    "mode": "proxy-only",
    "proxyPorts": [18080, 18081],
    "allowLocalBinding": false
  },
  "process": {
    "tty": true,
    "preserveDescendants": false,
    "maxProcesses": 128
  },
  "environment": {
    "allow": ["PATH", "HOME", "TEMP", "TMP"]
  }
}
```

策略处理流程：

1. 检查路径是否绝对；
2. 规范化大小写、分隔符和 canonical path；
3. 拒绝不安全的 reparse/junction 输入；
4. 将 glob 展开为具体路径；
5. 检查 read/write/deny 冲突；
6. 生成不可变 policy snapshot；
7. 对 snapshot 计算 hash；
8. 由 broker 根据 snapshot 执行。

Agent 只能引用 `policy_id` 或 `policy_hash`，不能直接提交 SID、ACE mask 或 Windows 用户名。

## 4. 身份设计

使用 offline/online 两个专用账户。

可以共享：

```
SandboxOffline
SandboxOnline
```

但必须使用不同的 capability SID 和 private temp SID。


Capability SID 可以按以下维度划分：

```
workspace SID：同一 workspace 可复用
session SID：每次执行独立
temp SID：每个 session 独立
network SID：每个 proxy/session 独立
```

Workspace SID 可以由 canonical path 确定性生成，session/temp SID 应随机生成，避免 crash residue 重新获得权限。

## 5. Provisioning 服务

首次安装或企业预配置阶段由管理员完成：

1. 创建 sandbox 组；
2. 创建 offline/online 或 per-agent 账户；
3. 设置随机密码；
4. 使用 DPAPI、Credential Manager 或 LSA Secret 保存凭据；
5. 锁定 broker 状态目录；
6. 配置 Firewall/WFP；
7. 配置 helper/runner 目录；
8. 写入版本化 setup marker；
9. 进行实际规则验证。

setup marker 至少记录：

```
schemaVersion
runtimeVersion
account names
firewall rule version
proxy ports
allowLocalBinding
installed runner hash
```

setup 必须幂等。重复执行不能重复传播 ACL，也不能留下旧账户和旧 Firewall 规则。

## 6. 文件系统隔离

### 写入授权

对每个 writable root：

- 给对应 Capability SID 加 Allow ACE；
- 授予必要的写、追加、属性、删除权限；
- 对父目录拒绝 Everyone 的 `FILE_DELETE_CHILD`；
- 避免用过宽的 `GENERIC_ALL`；
- 应用后重新读取 DACL 验证。

父目录删除权限是 Windows ACL 设计中最容易遗漏的部分。只保护目标文件本身并不够。

### 读取授权

如果你需要真正的 read confinement，不能只使用 `WRITE_RESTRICTED`。需要：

- 专用账户或 AppContainer/MXC；
- 明确的 read allow roots；
- deny-read paths；
- 对创建的新文件持续处理；
- 对 hard link、junction 和 reparse point 建立对象级策略。

如果产品只承诺“限制写入”，可以保留 ambient read，但必须在 API 和 UI 中明确说明。

### deny glob

Windows ACL 不能直接理解 glob。建议：

```
glob → bounded scan → concrete paths → ACL
```

同时记录：

```
policy hash
scan timestamp
scan root
max depth
materialized paths
```

第一版可以采用启动快照，但不能把它描述成实时拒读。需要实时语义时，再增加 filesystem watcher 或内核过滤器。

### Private Temp

每个 session 创建独立 temp 目录：

```
C:\SandboxTemp\<session-id>
```

并且：

- workspace 与 temp 不允许互相包含；
- temp 使用独立 SID；
- `TEMP/TMP` 只指向该目录；
- session 结束后撤销 temp ACE；
- workspace standing grant 可以复用；
- 不要自动授权系统 `%TEMP%`。

## 7. Restricted Token

基本 token 方案：

```
CreateRestrictedToken(
    DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED,
    restricting SIDs
)
```

restricting SID 通常包括：

```
logon SID
sandbox user SID
workspace capability SID
session/temp capability SID
必要的 keep-alive SID
```

需要注意：

- `LUA_TOKEN` 会影响内置 Administrator 兼容性；
- 删除不只是文件自己的权限，还涉及父目录；
- Restricted Token 不是完整的 read sandbox；
- 应设置 token default DACL；
- 新建 pipe、event、mutex 等对象必须能通过第二次 restricting-SID 检查；
- 需要测试 PowerShell、CNG、DLL 初始化和子进程 stdio。

如果使用 Low Integrity：

- 目录必须加匹配的 Low mandatory label；
- 可以进一步防止某些 ambient write/delete；
- 但 Low label 是持久宿主状态；
- 其他 Low Integrity 进程也可能获得额外写入能力；
- 一些系统 API、GUI 和工具会因此失败。

## 8. Runner 和 IPC

不要让 Agent 直接调用 `CreateProcessAsUserW`。使用 runner：

1. Broker 生成随机 named pipe；
2. pipe DACL 只允许目标 sandbox SID；
3. 使用 `CreateProcessWithLogonW` 启动 runner；
4. 校验 runner PID；
5. 校验 runner 镜像 hash 或签名；
6. 发送版本化 `SpawnRequest`；
7. runner 派生 Restricted Token；
8. runner 启动最终 workload。

IPC 至少支持：

```
SpawnRequest
SpawnReady
Stdout
Stderr
Stdin
CloseStdin
Resize
Terminate
Exit
Error
```

IPC 必须有：

- 协议版本；
- 最大帧长；
- 超时；
- sequence/session id；
- runner PID 绑定；
- runner image verification；
- 取消幂等；
- 启动失败和命令失败的不同错误类型。

Agent 不应有权创建任意 named pipe、传入任意 SID 或替换 runner 路径。

## 9. 网络隔离

不要把代理环境变量当作安全边界。

推荐：

### Offline 模式

- Firewall 按 sandbox 账户 SID 阻断非 loopback 出站；
- 阻断非 loopback 入站；
- loopback 只允许指定代理端口；
- WFP 补充阻断 ICMP、DNS、SMB；
- 验证本地 Firewall policy 确实生效。

### Proxy-only 模式

- 只允许连接 broker/proxy 的 loopback 端口；
- 不允许直连 DNS；
- 不允许非 loopback 出站；
- 明确 `allowLocalBinding` 是否双向；
- 不要把 loopback allow 误认为单向客户端权限。

Firewall setup 失败、被组策略覆盖或 profile 不生效时，必须拒绝启动，而不是继续执行。

## 10. Desktop、stdio 和 Job

### Private Desktop

为每个账户和策略建立 private Desktop：

- 交互用户负责创建和管理；
- sandbox user 只有 participant 权限；
- workload 使用明确的 `Winsta0\Desktop`；
- 不允许命令自行指定任意 Desktop 名称。

Private Desktop 只能降低窗口和输入注入暴露，不能代替文件、网络或账户隔离。

### Job Object

默认：

```
KILL_ON_JOB_CLOSE
禁止 breakaway
```

只有明确声明的 detached 模式才允许保留 descendants。

建议加入：

- 最大进程数；
- CPU 时间；
- 内存限制；
- Job 用户时间；
- 进程树终止；
- 超时和取消处理。

`preserve_descendants` 应是显式策略，而不是默认行为。

## 11. 通用 Agent API

可以向不同 Agent 暴露统一接口：

```
CreateSession(policy, agentId)
  → sessionId, policyHash, backend, limitations

Spawn(sessionId, argv, cwd, env, tty)
  → processId, streams

WriteStdin(sessionId, bytes)

Resize(sessionId, rows, cols)

Terminate(sessionId, reason)

GetStatus(sessionId)

ReleaseSession(sessionId)
```

返回值应包含：

```
{
  "backend": "windows-elevated",
  "enforcement": "full",
  "policyHash": "...",
  "limitations": [
    "deny-glob-is-snapshot",
    "hard-link-is-path-based"
  ]
}
```

这样 Codex、DeepSeek Harness、其他 Agent 只需要实现策略适配器，不需要各自维护 Windows ACL 和 Firewall 逻辑。

## 12. 失败处理

以下情况绝不能执行原命令：

- setup 未完成；
- 账户不存在或密码失效；
- ACL 应用失败；
- Firewall/WFP 无效；
- runner 镜像校验失败；
- named pipe client PID 不匹配；
- Restricted Token 创建失败；
- Desktop 创建失败；
- stdio/ConPTY 创建失败；
- policy 无法表达；
- broker 与 runner 版本不匹配。

禁止这种逻辑：

```
沙箱失败 → 直接用当前用户重试
Firewall 失败 → 继续执行
ACL 失败 → 忽略错误
runner 找不到 → 从 PATH 找另一个
```

所有失败都应携带：

```
stage
Win32 error code
API name
session id
policy hash
backend
```

日志中不能记录密码、完整环境变量或敏感命令参数。

## 13. 推荐的实现分层

建议按以下顺序实现：

### 第一阶段：通用协议

- policy schema；
- session ID；
- broker API；
- runner IPC；
- structured error；
- policy hash。

### 第二阶段：Windows 写入隔离

- `CreateRestrictedToken`；
- workspace/temp Capability SID；
- NTFS ACL；
- Job Object；
- explicit stdio；
- fail-closed runner。

### 第三阶段：elevated 身份和网络

- offline/online 账户；
- DPAPI/Credential Manager；
- named pipe broker；
- Firewall/WFP；
- private Desktop；
- setup/refresh/recovery。

### 第四阶段：严格读取隔离

- deny-read materialization；
- read roots；
- reparse/hardlink 处理；
- 动态 watcher 或 MXC/AppContainer backend。

### 第五阶段：更强隔离后端

对于互相不可信的多个 Agent，增加：

- MXC；
- AppContainer；
- Hyper-V/VM；
- 远程 executor。

## 14. 最重要的设计取舍

Codex `elevated` 适合作为传统 Windows 基线，但不要完全照搬：

- 共享 sandbox 账户不适合互相不信任的 Agent；
- ACL 是持久宿主状态，必须有 reconcile 和 recovery；
- `WRITE_RESTRICTED` 本身不提供完整读取隔离；
- Firewall 必须按 SID 强制，不要只改环境变量；
- Private Desktop 不是 VM；
- Job Object 默认不应允许 breakaway；
- hard link、junction 和 reparse point 必须列入公开限制；
- runner 失败绝不能静默降级；
- session temp 必须独立，不能共享系统 `%TEMP%`。

如果你要做第一版，我建议采用：

```
Policy Broker Service
+ offline/online sandbox accounts
+ per-session temp SID
+ workspace Capability SID
+ Restricted Token
+ NTFS ACL
+ account-scoped Firewall
+ named-pipe authenticated runner
+ Job Object
+ fail-closed policy resolver
```

这会得到一个比 `unelevated` 更强、比 MXC 更容易部署和调试的传统 Windows Agent 沙箱；以后可以在同一个 policy API 后面增加 MXC、AppContainer 或 VM 后端。