# Codex Windows 沙箱与本项目方案对比

更新时间：2026-11-10（Asia/Singapore）

> 文档性质：外部实现和本机运行时的背景对比，不是本项目的实现规范、权限配置或安全承诺。项目当前架构和能力边界请以根目录 [`ARCHITECTURE.md`](ARCHITECTURE.md) 与 [`SANDBOX_AVAILABILITY_REPORT.md`](SANDBOX_AVAILABILITY_REPORT.md) 为准。

本版依据 Codex 源码，并用本机运行时证据核对：

- Codex 源码：[`openai/codex@e787af9`](https://github.com/openai/codex/tree/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs)（2026-11-09）的 `codex-rs/windows-sandbox-rs`、`codex-rs/mxc-sandbox` 和 `codex-rs/core/src/windows_sandbox_read_grants.rs`。下文 `源码:` 链接都指向该提交。
- 官方文档：[Windows sandbox](https://learn.chatgpt.com/docs/windows/windows-sandbox)、[Sandbox](https://learn.chatgpt.com/docs/sandboxing)、[Advanced Configuration](https://learn.chatgpt.com/docs/config-file/config-advanced)。
- 本机 sandbox 日志：`C:\Users\lingxh\.codex\.sandbox\sandbox.*.log`（2026-10-08 至 2026-11-09）。
- 本机 ACL、本地账户和本地组（2026-11-09 用 `icacls`、`Get-LocalGroupMember` 只读查询）。

本报告不复制或记录 Codex 配置中的认证 token、cookie、DPAPI 密钥或其他凭据。

> 修正说明：2026-10-31 版本仅凭运行时证据推断，称 Codex 不是靠“给整个用户 profile 读权限”让新工具可用。源码表明这一结论不成立：elevated 后端会把用户 profile 的几乎所有一级目录授权给沙箱组，unelevated 和 MXC 后端则直接以当前用户身份读取。

## 核心结论

Codex 让用户目录中的工具可用，靠的是“读取默认几乎不受限”，而不是 PATH 解析本身。当 permission profile 授予根目录读取（`:root` read）时，Codex 沙箱主要是写入和网络边界；读取只通过 deny-read 路径收紧。三种后端用不同方式实现这一点：

| 后端 | 运行身份 | 用户目录工具如何可读 |
| --- | --- | --- |
| elevated | 专用账户 `CodexSandboxOffline`/`CodexSandboxOnline`，均属于本地组 `CodexSandboxUsers` | setup 给 `CodexSandboxUsers` 授予可继承的读取/执行 ACE：平台目录，加上 `%USERPROFILE%` 下除 12 个名称外的每个一级项；每次命令前以非提升方式刷新 |
| unelevated | 从当前用户 token 派生的 restricted token | 读取按当前用户检查，无需任何授权 |
| mxc | 当前用户，运行在 Microsoft BaseContainer 中 | 内核执行的路径策略；根目录读取展开为每个本地卷的只读授权；不修改 ACL |

本项目则以专用账户运行，读取按该账户自身的 ACL 判断，用户 profile 默认不可读；用户目录工具只能通过用户列出的 tool roots 开放（见下文）。

## elevated 后端：给沙箱组授予 profile 读取

**读取根的来源。** `gather_full_read_roots_for_permissions` 在 profile 含根目录读取时收集：helper 目录、`C:\Windows`、`C:\Program Files`、`C:\Program Files (x86)`、`C:\ProgramData`、`%USERPROFILE%` 的每个一级子项、cwd，以及 profile 的可写和可读根。不含根目录读取的 profile 只收集 helper 目录、可选的平台目录和 profile 显式列出的可读根。（源码：[`setup.rs:59-78`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/setup.rs#L59-L78)、[`setup.rs:555-650`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/setup.rs#L555-L650)）

**排除和过滤。** profile 一级子项中排除 12 个名称：`.ssh`、`.tsh`、`.brev`、`.gnupg`、`.aws`、`.azure`、`.kube`、`.docker`、`.config`、`.npm`、`.pki`、`.terraform.d`。`build_payload_roots` 再把 profile 根本身展开为其子项并去掉根，去掉排除项和 ssh config 引用的依赖路径（如 `IdentityFile`），并去掉可写根和 deny-read 路径。因此 profile 根本身从不获得 ACE，但 `AppData`、`Documents`、`Downloads`、`.cargo`、`.claude` 等都在授权范围内。（源码：[`setup.rs:1271-1330`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/setup.rs#L1271-L1330)、[`setup.rs:1356-1425`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/setup.rs#L1356-L1425)）

**应用方式。** setup 另起一个后台 `ReadAclsOnly` helper 进程。对每个根，如果 `Users`、`Authenticated Users`、`Everyone` 或 `CodexSandboxUsers` 已有 `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`，就跳过；否则添加一条 `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` 的允许 ACE。单个根失败只记入日志。（源码：[`setup_provisioning.rs:212-307`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/setup_provisioning.rs#L212-L307)、[`setup_provisioning.rs:653-714`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/setup_provisioning.rs#L653-L714)、[`setup_provisioning.rs:993-1023`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/setup_provisioning.rs#L993-L1023)）

**时机：每次命令前，无需 UAC。** `require_logon_sandbox_creds` 在每个 elevated 命令前调用 setup refresh；refresh 明确不请求提升，以当前用户运行。这之所以可行，是因为用户拥有自己 profile 目录的 `WRITE_DAC`，修改这些目录的 DACL 不需要管理员权限。结果是：新建的一级目录在下一次命令时自动获得授权；已授权目录中新安装的工具通过继承 ACE 立即可读。`grant_read_root_non_elevated` 还允许按需追加一个读取目录。（源码：[`identity.rs:267-311`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/identity.rs#L267-L311)、[`setup.rs:391`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/setup.rs#L391)、[`windows_sandbox_read_grants.rs`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/core/src/windows_sandbox_read_grants.rs)）

**撤销：无。** 卸载明确保留用户文件和 ACL（“retain all user files, including sandbox caches and ACLs”）。没有记录哪些根持有 ACE，切换后端也不会清理。（源码：[`uninstall_windows.rs:33`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/uninstall_windows.rs#L33)）

**环境变量。** 调用方环境原样传入，`inherit_path_env` 只补齐缺失的 `PATH`/`PATHEXT`。该 crate 不重定向 `CARGO_HOME`、`RUSTUP_HOME` 或 npm 配置，因此工具看到真实的 `USERPROFILE`、`~\.cargo` 和 `~\.rustup`。离线模式只追加代理和离线变量，并在 `PATH` 前插入拦截 `ssh`/`scp` 的目录。（源码：[`env.rs:35-46`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/env.rs#L35-L46)、[`env.rs:126-177`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/env.rs#L126-L177)）

## unelevated 后端：以当前用户读取

unelevated 后端用 `CreateRestrictedToken` 从当前进程 token 派生 token，标志为 `DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED`。`WRITE_RESTRICTED` 只对写入检查 restricting SIDs，读取仍按当前用户的 SID 检查，所以用户能运行的工具在沙箱内同样可读，不需要任何授权；写入由 capability SID 限制。官方文档说明该模式网络隔离更弱，且不支持 deny-read 路径。（源码：[`token.rs:500`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/token.rs#L500)）

## MXC 后端：路径策略，不改 ACL

`mxc-sandbox` 把命令交给 Microsoft MXC 的 `BaseContainerRunner`，要求可用的 Windows process security environment（PSEC）。README 明确说它从不编辑宿主 ACL、不创建沙箱用户、不运行 setup、不请求提升。（源码：[`mxc-sandbox/README.md`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/mxc-sandbox/README.md)）

- **文件系统策略**：生成 `ContainerPolicy` 的 `readonly_paths`、`readwrite_paths` 和 `denied_paths`，并设置 `allow_dacl_mutation: false`。根目录读取展开为每个本地卷的只读授权；与策略和 cwd 无关的网络共享不纳入隐式读取。（源码：[`policy.rs:332-340`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/mxc-sandbox/src/policy.rs#L332-L340)、[`policy.rs:381-418`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/mxc-sandbox/src/policy.rs#L381-L418)）
- **可写卷根**：MXC 的可写卷根授权不递归，因此展开为当时已有的一级子项；运行期间在卷根下新建的子项不会自动可写。（源码：[`policy.rs:420-462`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/mxc-sandbox/src/policy.rs#L420-L462)）
- **环境变量**：子进程继承命令环境；只有 `SystemDrive` 和 `LOCALAPPDATA` 强制使用宿主值，且 Windows 可能把子进程的 `LOCALAPPDATA` 虚拟化到 profile 下的沙箱目录。
- **deny glob**：启动前用与 legacy 后端相同的 resolver 展开为具体路径，具有相同的快照语义和扫描上限。
- **选择**：`windows.sandbox = "mxc"` 是严格选择；默认关闭的 `features.prefer_mxc` 在 MXC 可用时优先选择它，Desktop 可按 rollout 决定在下次启动时打开。命令失败不会回退到其他后端。

## 工作区写授权：持久、先检查

**Codex。** elevated setup 给每个可写根添加 `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` 允许 ACE，掩码为 `FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE`，SID 是保存在 `codex_home\cap_sid` 中的随机 capability SID。写入前先检查：已有完整掩码且没有显式 `FILE_DELETE_CHILD` 时跳过。ACE 不随命令撤销。源码注释说明不授予 `FILE_DELETE_CHILD` 的原因：父目录上的该权限会绕过子项（如 `.git`）上的 deny-write ACE。（源码：[`acl.rs:505-539`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/acl.rs#L505-L539)、[`acl.rs:753-761`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/acl.rs#L753-L761)、[`cap.rs:35-57`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/cap.rs#L35-L57)、[`setup_provisioning.rs:1100`](https://github.com/openai/codex/blob/e787af96240815c01ac6d89a04a0f66791dfef49/codex-rs/windows-sandbox-rs/src/setup_provisioning.rs#L1100)）

**本项目，2026-11-10 之前。** 每个 session 都给 workspace 加 workspace capability 组的可继承授权（含 `FILE_DELETE_CHILD`），给父目录加 `FILE_DELETE_CHILD` deny guard，最后一个 session 结束时恢复。两次 `SetNamedSecurityInfoW` 都把继承 ACE 传播到整个子树；本机 `C:\Data\codes\js\vanora` 每条命令约 25 秒，几乎全部花在这里。

**本项目，现在。** 与 Codex 一样改为持久、先检查，但范围更窄：

- workspace 根只有根级 `READ | WRITE | EXECUTE` 和 inherit-only `READ | WRITE | EXECUTE | DELETE` 两条 ACE：根本身不可删除，任何层级都没有 `FILE_DELETE_CHILD`。
- 父目录保留 runtime 账户 SID 的 `FILE_DELETE_CHILD` deny guard，改为持久并用不传播的 `SetFileSecurityW` 写入。
- 两者都已存在时不写 ACL；卸载和更换 workspace 时撤销。

**为什么本项目需要父目录 guard 而 Codex 不需要。** write-restricted token 检查写权限和 `DELETE` 时，普通 SID 和 restricting SID 两遍都要通过；`FILE_DELETE_CHILD` 只检查普通 SID（本项目集成测试实测）。本项目 runtime 账户是 workspace 组的常驻成员，该组 SID 因此也是普通 SID；父目录若给账户的任一普通 SID 授予 `FILE_DELETE_CHILD`，沙箱就能删除或重命名 workspace 根。Codex 的根授权本身含 `DELETE`，并不保护根目录。

**本机实测（2026-11-10）。** 每条命令约 25 秒降到约 1.2 秒；升级后首条命令约 10.5 秒，用于替换旧授权并传播一次。

## 本机证据（2026-11-09）

**后端时间线。** 根据 `~\.codex\.sandbox` 日志：2026-10-08 的日志记录了 elevated setup 的 `read-acl-only` helper 运行两次，全部 44 条 “granting read ACE” 都出现在这一天；2026-10-16 至 10-27 只选择 unelevated；10-29 起以 mxc 为主；11-06 起只有 mxc。所有记录 MXC availability 的日志都是 `true`。

**残留的组授权。** `CodexSandboxUsers` 的成员是 `CodexSandboxOffline` 和 `CodexSandboxOnline`。当前 profile 中仍有 36 个一级项带该组的读取 ACE，包括 `.cargo`、`.rustup`、`scoop`、`.claude`（含凭据文件）、`.codex`、`Documents`、`Downloads`、`OneDrive` 和 `NTUSER.DAT` 系列文件。这些 ACE 在 Codex 改用 MXC 后仍然存在，组成员账户至今可以读取这些目录。

- 排除列表中的 `.ssh`、`.gnupg`、`.config` 没有该 ACE。
- 日志显示 `AppData` 在 10-08 获得过授权，但当前没有该 ACE；Codex 日志中没有移除记录，无法判断是什么移除了它。
- 不在 10-08 那次授权列表中的一级项（如 `.bun`、`.local`、`.dotnet`、`.vanora`）没有该 ACE；此后 Codex 没有再运行 elevated refresh。

**Codex 自带 runtime。** 日志还记录了对 `AppData\Local\OpenAI\Codex` 的读取/执行授权和对其 runtime 目录的校验。Codex 自带 PowerShell、Node、Python、pnpm 和 Git 依赖，这些是 Codex 自己的 runtime 根，与用户安装的工具无关。

## 与本项目的关键差异

| 维度 | Codex | 本项目 |
| --- | --- | --- |
| Windows 首选隔离 | MXC；不需要额外账户、ACL 修改或本地 Firewall setup | 专用账户 + AppContainer/Restricted Token + WFP + ACL + private desktop |
| Legacy fallback | elevated 专用账户；unelevated 当前用户 restricted token | 专用账户 service/session；snapshot-acl 下 restricted token 只限制写入 |
| 读取默认 | profile 含根目录读取时几乎全盘可读，只用 deny-read 收紧 | 按 runtime 账户 ACL 判断；用户 profile 默认不可读 |
| 用户目录工具 | elevated 授权 profile 一级项（排除 12 个名称），每次命令前非提升刷新；unelevated/MXC 无需授权 | 只授权用户列出的目录（Vanora `sandbox.json` 的 `toolRoots`）：host 以当前用户运行 `sandbox-provisioner --sync-tool-roots`，给 runtime 账户可继承读取/执行，不需要 UAC |
| 新目录 | elevated 下次命令自动授权；unelevated/MXC 自动可读 | 已列出目录内的新工具立即可读；新目录要加入 `toolRoots`，`/sandbox suggest` 从 PATH 提出候选，授权在会话启动或 `/sandbox sync` 时生效 |
| 撤销 | 不撤销；卸载保留 ACE | 先写 host agent 目录中的 `sandbox-tool-roots.json` 再改 ACL；每次 sync 撤销不再列出的目录，uninstall 在删除账户前全部撤销 |
| 工作区写授权 | 随机 capability SID 的持久 ACE，先检查；含 `DELETE`，不含 `FILE_DELETE_CHILD` | workspace 组的持久 ACE，先检查；根不含 `DELETE`，不含 `FILE_DELETE_CHILD`，父目录有 deny guard；卸载和更换 workspace 时撤销 |
| 环境变量 | 调用方环境透传，真实 `USERPROFILE`、`CARGO_HOME`、`RUSTUP_HOME` | cargo/rustup/npm/pip 家目录重定向到 cwd；`RUSTUP_HOME` 仅在 host 显式传入时替换，Vanora 只在 rustup 目录已列为 tool root 时传入 |
| npm | 通过 Node/npm CLI 的正常 shell/runtime 路径运行 | cache/config/prefix 限定到 workspace；兼容性测试用 `node --preserve-symlinks` 进程内加载 npm CLI |
| deny-read | MXC/elevated 启动前把 glob 展开为具体路径；unelevated 不支持 | AppContainer 动态 materialization、ACL snapshot、reparse/hard-link 检查；MXC provider 缺失时 fail-closed |
| 网络 | MXC/elevated/unelevated 分层；unelevated 网络隔离更弱 | WFP 按账户 SID 的 ALE filters，Offline/ProxyOnly，显式 loopback 规则 |
| 可观测性 | sandbox 日志、setup/selection/fallback telemetry、`/status` 和 `/debug-config` | service state、JSONL diagnostics、recovery audit、compatibility evidence |

用户目录工具的实现细节见 [Windows backend 用户目录工具根](backends/windows/README.md#用户目录工具根)。

## 本项目更强和更弱的地方

本项目在安全边界上更强：

- 用户 profile 只开放用户列出的工具目录，且范围检查拒绝整个 profile、`AppData` 和 host 的 agent 目录。Codex elevated 的排除列表默认开放了 `.claude`、`.codex`、`Documents`、`Downloads` 等目录，本机证据也显示这些授权一直保留。
- 授权有记录和撤销路径，不会在切换后端或卸载后残留。
- workspace、temp、desktop、runner pipe、Job、WFP namespace 和 recovery lease 都有明确归属。
- broker 不从 PATH 解析 runner，runner image 有 hash/owner/reparse 校验。

本项目在工具即插即用上更弱：

- 新的工具目录需要加入 `toolRoots`（可从 `/sandbox suggest` 选择）；Codex elevated 在下一次命令时自动覆盖 profile 的新一级目录。
- 候选推导只覆盖可执行文件所在目录；启动器引用的上级目录或依赖的数据目录（如 Scoop 持久化的 Python 包）需要手动添加。
- cargo/rustup/npm/pip 家目录被重定向到 workspace，宿主的缓存和用户级配置不可用；`CARGO_HOME` 在离线时尤其意味着依赖必须 vendored 或已在 workspace 内。
- 依赖闭包必须一起可读；只把一个 exe 放进 PATH 不够。
- 没有 MXC：`MxcReadIsolation::new()` 仍无条件返回 provider 未安装，coordinator 选择 `ReadIsolationBackendKind::Mxc` 时 fail-closed。

## 对本项目最值得借鉴的改进

已采纳：

1. **非提升刷新授权。** 与 Codex 相同，授权依赖用户对自己 profile 目录的 `WRITE_DAC`：host 以当前用户运行 `--sync-tool-roots`，只把账户、服务和 policy 的创建留给提升步骤。授权记录在 host agent 目录中；已持有授权的根被跳过；单个根失败（例如非当前用户拥有的文件）记录原因而不中断其他根。
2. **从 PATH 推导候选 tool roots。** `--suggest-tool-roots` 把 profile 下的 PATH 目录和 Scoop shim 目标映射为候选目录（`scoop\apps\<app>\current\bin` 映射为 `scoop\apps\<app>`），Vanora 的 `/sandbox suggest` 由用户勾选后写入 `toolRoots`，保留 allowlist 语义。
3. **持久、先检查的工作区写授权。** 见上文“工作区写授权”。
4. **并发会话。** Codex 每条命令启动独立 runner，进程之间只靠命名互斥量（`Global\CodexSandboxSetup`、`Local\CodexSandboxReadAcl`）串行化 setup。本项目的 broker 现在同时服务多个连接（pipe instance 池、每连接一个线程），`ReadEvent` 在 broker 端等待事件而不是让客户端空转，共享主机状态只在各自的短锁内修改；断开的客户端留下的 session 由 broker 释放。剩余的串行部分是每个 session 创建本地组（SAM），见 [`backends/windows/ROADMAP.md`](backends/windows/ROADMAP.md)。

仍待决定：

5. **接入 MXC。** MXC 是 Codex 的长期方案：用内核路径策略表达“读取系统和 tool roots、只写 workspace”，无需修改 ACL，也没有残留授权。但 MXC 以当前用户身份在容器中运行，与本项目“专用账户 + broker service”的身份模型不同，并引入 Microsoft MXC SDK 依赖；本项目需要实现真正的 MXC process/read-isolation adapter，不能只把配置枚举值改成 mxc。
6. **broker 管理的 tool registry。** 每个 session 重新扫描 tool roots、校验 owner/canonical path/reparse/hard-link 和可选 hash、由 broker 生成受控 PATH，以及在 compatibility/recovery evidence 中记录 session 使用的 tool roots 和版本。这要求 broker 知道 tool roots，而目前它们由 host 以用户身份管理，二者的归属需要先决定。

不建议借鉴的部分：

- 排除列表式的默认授权：它开放了排除列表之外的所有一级目录，包括保存凭据的工具配置目录。
- 不记录、不撤销的 ACE：本机在 Codex 改用 MXC 两周后仍保留 36 个目录的授权。

## 结论

Codex 的“新工具即用”来自宽松的默认读取：unelevated 和 MXC 以当前用户读取，elevated 把用户 profile 的几乎所有一级目录授权给沙箱组，并在每次命令前无需提升地刷新。PATH 解析只是让命令被找到，真正决定可用性的是这种读取范围。

本项目保持 fail-closed 和 allowlist：用户目录工具只在用户列出的 tool roots 内可读，授权可追踪、可撤销，并且像 Codex 一样无需 UAC 刷新。进一步缩小可用性差距的方向是接入 MXC，而不是采用排除列表式的全 profile 授权。
