# Codex Windows 沙箱与本项目方案对比

更新时间：2026-10-31（Asia/Singapore）

> 文档性质：外部实现和本机运行时的背景对比，不是本项目的实现规范、权限配置或安全承诺。项目当前架构和能力边界请以根目录 [`ARCHITECTURE.md`](ARCHITECTURE.md) 与 [`SANDBOX_AVAILABILITY_REPORT.md`](SANDBOX_AVAILABILITY_REPORT.md) 为准。

这份对比基于 Codex 官方文档和本机只读运行时证据：

- 官方 [Windows sandbox](https://learn.chatgpt.com/docs/windows/windows-sandbox)
- 官方 [Sandbox](https://learn.chatgpt.com/docs/sandboxing)
- 官方 [Advanced Configuration](https://learn.chatgpt.com/docs/config-file/config-advanced)
- 本机 Codex 配置：C:\Users\lingxh\.codex\config.toml
- 本机 sandbox 日志：C:\Users\lingxh\.codex\.sandbox\sandbox.2026-10-30.log
- 本机 command runner：C:\Users\lingxh\AppData\Local\OpenAI\Codex\bin\0ab0e7a8f3779036\codex-command-runner.exe
- 本机 sandbox setup helper：C:\Users\lingxh\AppData\Local\OpenAI\Codex\bin\0ab0e7a8f3779036\codex-windows-sandbox-setup.exe

本报告不复制或记录 Codex 配置中的认证 token、cookie、DPAPI 密钥或其他凭据。

## Codex 实际采用的模型

官方文档把 Windows 实现分为三种：

| 模式 | 运行身份/边界 | 工具可用性 |
| --- | --- | --- |
| mxc | Windows 原生 Microsoft Execution Containers；不需要额外 sandbox 用户、管理员批准 setup 或本地 Firewall 规则 | 统一限制命令和子进程，工具继续通过普通 shell/PATH 查找 |
| elevated | 专用低权限 sandbox 用户、文件系统权限、Firewall 和必要本地策略 | 兼容性较好，但工具依赖仍必须能被该身份读取 |
| unelevated | 从当前用户派生 Restricted Token，使用 ACL 文件边界和环境级离线控制 | 最接近宿主用户的工具可用性，但网络隔离更弱，不支持 deny-read paths |

官方文档明确说，沙箱边界应用于 spawned commands 及其 child processes；Git、package manager、test runner 等工具继承同一边界。它没有要求每个工具先注册成独立 capability。

本机证据与这一模型一致：

- Codex command runner 的协议字段包含 command、cwd、env、permission_profile、workspace_roots、codex_home、real_codex_home、cap_sids、network_proxy_restricting_sid、timeout_ms、tty 和 private_desktop_name。
- command runner 的字符串和导入表包含 CreateProcessW、CreateProcessAsUserW、CreateRestrictedToken、CreateJobObjectW、SetInformationJobObject、CreatePipe 和 CreateNamedPipe 等 Windows 原语。
- runner 日志显示实际命令以运行时 PowerShell 的绝对路径启动；后续命令可以直接使用 git、bun、bunx 等命令名，说明 Codex 主要依靠受控 shell 环境和 PATH 解析，而不是为每个命令建立静态矩阵。
- 本机 Codex app-server 进程带有 features.prefer_mxc=true；同一时期的 sandbox 日志记录了 MXC availability: true 和 Windows sandbox selection: mxc。用户配置文件中的 legacy windows.sandbox = "unelevated" 是 fallback 配置，不能单独推断当前 app-server 一定使用 unelevated。
- 同一主机当前 Windows build 为 26200.9711；Codex 官方文档把 Windows 11 25H2 build 26200.9278 作为 MXC 引入版本，本机 Codex 也确实报告 MXC availability: true。因此本项目文档中“当前主机没有 MXC provider”应理解为本项目没有实现/接入 MXC provider，而不是这台主机完全没有 MXC 能力。
- Codex runtime bundle 自带受信运行时目录，包括 PowerShell、Node、Python、pnpm 和 Git 依赖；这些是 Codex 自己的 runtime/tool roots，不等于把整个用户 profile 公开给 workload。

## 与本项目的关键差异

| 维度 | Codex | 本项目 |
| --- | --- | --- |
| 进程入口 | 通用 shell command runner，命令和 child process 继承 sandbox | broker 接收绝对 executable/argv，启动固定 runner，再由 runner 创建 workload |
| Windows 首选隔离 | MXC；不需要额外账户和本地 Firewall setup | 专用账户 + AppContainer/Restricted Token + WFP + ACL + private desktop |
| Legacy fallback | elevated 专用账户；unelevated 当前用户 Restricted Token | 主要路径是专用账户 service/session；Restricted Token 作为单独兼容性边界 |
| 工具发现 | 受控环境中的 PATH/命令名解析 | policy catalog 先授权，兼容性脚本解析宿主工具后复制到 staging root |
| 新工具安装后 | 只要 executable、DLL、插件、配置和 cwd 在当前 sandbox permission profile 可读，通常能被命令名找到 | 默认不会自动出现；必须加入 staging/runtime roots 和 policy，之后新建 session |
| 环境变量 | shell_environment_policy 控制继承、过滤、显式 set；环境策略与文件权限分开 | policy 的 environment allowlist 更严格，兼容性脚本为 npm 显式传入少量变量 |
| npm | 通过 Node/npm CLI 的正常 shell/runtime 路径运行；MXC/legacy 只约束其文件和网络访问 | 使用 node --preserve-symlinks 进程内加载 npm CLI，并把 cache/config/prefix 限定到 workspace |
| deny-read | MXC/elevated 在每个 sandboxed process 启动时 materialize glob 匹配；unelevated 不支持 deny-read | AppContainer 动态 materialization、ACL snapshot、reparse/hard-link 检查；MXC provider 缺失时 fail-closed |
| 网络 | MXC/elevated/unelevated 分层；unelevated 网络隔离更弱；MXC 受 effective policy 和 loopback 条件约束 | WFP 按账户 SID 的 ALE filters，Offline/ProxyOnly，显式 loopback 规则 |
| 可观测性 | sandbox 日志、setup/selection/fallback telemetry、/status 和 /debug-config | service state、JSONL diagnostics、recovery audit、compatibility evidence |

## 为什么 Codex 看起来能自动使用新安装的工具

这不是因为 Codex 默认给当前用户整个 profile 的无限读权限，而是几层机制叠加：

1. 命令解析仍是通用 shell/PATH 模型。安装到 PATH 中的工具不需要加入静态兼容性表。
2. MXC 或 unelevated 使用接近当前用户的可见文件环境。这让用户安装在 Scoop、用户级 runtime 或项目工具目录中的程序更容易被找到。
3. 权限 profile 决定能否真正打开文件。PATH 能找到命令不代表 DLL、插件、配置、工作目录和子进程依赖一定可读；打开失败仍由 sandbox 返回拒绝。
4. Codex 自己的 runtime 有受信目录。PowerShell、Node、Python、pnpm、Git 等核心运行时由 bundle 管理，减少宿主安装差异。
5. 环境继承是独立控制面。shell_environment_policy 可以继承 none、core 或过滤后的环境，降低 token/secret 通过环境变量进入命令的风险。

因此，Codex 的“新工具即用”是兼容性优先的动态发现模型，前提仍是该工具和完整依赖闭包落在 active sandbox permission profile 可读范围内。

## 本项目目前更强和更弱的地方

本项目在安全边界上更强：

- workload 默认使用专用账户和 AppContainer package identity。
- workspace、temp、desktop、runner pipe、Job、WFP namespace 和 recovery lease 都有明确归属。
- broker 不从 PATH 解析 runner，runner image 有 hash/owner/reparse 校验。
- npm 不通过扩大卷根 ACL 来绕过 AppContainer 的 lstat 限制。
- 没有把当前用户 profile、SSH keys、.npmrc、浏览器数据或云凭据默认加入 read roots。

本项目在工具即插即用上更弱：

- 新工具需要 staging 或显式 policy/runtime root。
- 依赖闭包必须一起授权；只把一个 exe 放进 PATH 不够。
- 兼容性矩阵验证的是已知工具，不是任意未来工具。
- AppContainer 与 Node、Git、GUI、native addon 等工具的路径探测行为更容易暴露平台差异。

当前最重要的实现差距是 MXC：本项目的 `MxcReadIsolation::new()` 仍然无条件返回 provider 未安装，coordinator 选择 `ReadIsolationBackendKind::Mxc` 时也明确 fail-closed；而本机 Codex 已在同一 Windows build 上选择 MXC。要达到 Codex 的动态工具可用性与原生进程隔离组合，本项目需要实现真正的 MXC process/read-isolation adapter，不能只把配置枚举值改成 mxc。

这两个取舍是有意的：Codex 的 MXC 可以把“动态命令发现”和“统一进程隔离”结合起来；本项目当前的 AppContainer/service 方案把“显式 capability 与 fail-closed”放在更高优先级。

## 对本项目最值得借鉴的改进

不建议直接把当前用户整个 profile 加入默认 readRoots。更合适的是引入一个 managed tool registry，把 Codex 的动态发现方式限制在管理员认可的范围内：

1. 管理员配置固定的 trusted tool roots，例如 Node、Python、Git、GCC、7-Zip 和组织内部工具目录。
2. 每次创建新 session 时重新扫描这些 roots，而不是把工具列表永久写死在兼容性矩阵。
3. 对每个 root 和依赖闭包验证 owner、canonical path、reparse/hard-link 状态、文件身份和可选 hash。
4. 由 broker 生成受控 PATH；workload 仍只能读 policy 中已授权的 roots。
5. registry 只允许管理员-owned roots，拒绝用户 profile、Downloads、临时随机目录和 volume/share root 作为自动 trusted root。
6. 记录本次 session 使用了哪些 tool roots 和版本，写入 redacted compatibility/recovery evidence。
7. 保留显式 staging 作为不支持动态依赖闭包的工具的 fallback。

可以进一步增加一个只读 discovery 命令，输出 tool_id、absolute executable path、version、root identity、dependency roots、policy hash compatibility 和 available/skipped/denied 原因。

## 结论

Codex 的工具调用本质是：通用 shell/PATH 发现，加上受控环境继承、MXC/elevated/unelevated 统一进程边界和运行时 bundle。

本项目当前是：注册 policy，加上 staging/runtime roots、专用账户/AppContainer、ACL/WFP/Job/desktop/pipe/recovery 和 fail-closed 兼容性矩阵。

如果目标是“以后安装的工具尽量能用，同时保持安全”，最佳合并方向不是默认开放当前用户读权限，而是把 Codex 的动态 PATH 发现引入受保护的管理员 managed tool registry，并保留现有 AppContainer、ACL、WFP 和 fail-closed 依赖验证。
