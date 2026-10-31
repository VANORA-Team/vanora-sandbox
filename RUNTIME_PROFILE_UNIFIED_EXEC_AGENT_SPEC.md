# Runtime Profile / Unified Exec 实现任务说明

目标：在 C:\Data\codes\Sandbox 的 codex/runtime-roots 分支上，把当前 host-level sandbox 演进成接近 Codex 的通用 runtime/command runner；让同级 C:\Data\codes\SandboxDemo 使用命令名调用 Git、Node/npm、Cargo/Rustc，并由受控 runtime 解析。

实现 Agent 只能读取和修改 C:\Data\codes\Sandbox 与 C:\Data\codes\SandboxDemo，不得枚举 C:\Data\codes 下其他同层目录。每个阶段必须单独 commit，完成一个阶段先运行测试再提交。

## 参考方向

参考公开 Codex 源码的结构：

- https://github.com/openai/codex/blob/main/codex-rs/shell-command/src/parse_command.rs
- https://github.com/openai/codex/blob/main/codex-rs/shell-command/src/shell_detect.rs
- https://github.com/openai/codex/blob/main/codex-rs/shell-command/src/shell_snapshot.rs
- https://github.com/openai/codex/blob/main/codex-rs/windows-sandbox-rs/src/spawn_prep.rs
- https://github.com/openai/codex/blob/main/codex-rs/windows-sandbox-rs/src/unified_exec/mod.rs
- https://github.com/openai/codex/blob/main/codex-rs/windows-sandbox-rs/src/lib.rs

公开实现体现的模式是：通用 command/shell runner、shell environment snapshot、PATH 和环境过滤、permission profile、unified spawn context、Windows provider。不要为 npm、git、cargo、python 各写独立 authority。

## 当前基础

当前分支已有 SandboxHost、HostTransport、WorkloadHandle、authenticated named pipe、ControlFrame v2、broker/service/runner、AppContainer/Restricted Token、ACL、WFP、Job、desktop、ConPTY、recovery、ListTools/ResolveTool、registered_tools 和 runtime roots。

当前缺口：RegisteredTool 仍偏向 command 到 executable 的映射；没有统一 RuntimeProfile、launcher args、shell snapshot、dependency closure、DLL/search roots 和统一 SpawnContext；npm 仍需要兼容性特例。

## 最终架构

Agent 只能提交命令名和 argv：

    ["npm", "install", "--offline"]
    ["git", "status", "--short"]
    ["cargo", "test", "--offline"]

Agent 不接触绝对 executable、runtime bundle 路径、SID、ACL、token、HANDLE、runner pipe、service config 或 recovery journal。

实现统一 runtime 模型：

    RuntimeProfile
      bundle_id
      version
      shell
      runtime_roots
      dependency_roots
      path_entries
      environment_defaults
      environment_allow
      launcher_rules
      policy_compatible
      manifest_hash

    LauncherRule
      command_name
      executable
      prefix_args
      runtime_profile_id

npm 示例：command_name 为 npm，executable 为 node.exe，prefix_args 为 node_modules/npm/bin/npm-cli.js。Agent 只传 npm install，内部才展开为 node.exe npm-cli.js install。

## Environment 要求

统一 EnvironmentPolicy/EnvironmentSnapshot，不能让 host client、Windows adapter、runner 各自拼环境。

优先级：runtime defaults、过滤后的 shell snapshot、profile allowlist、Agent allowlisted overrides、host-generated private paths。

必须支持 PATH 合并、SystemRoot、COMSPEC、PATHEXT、TEMP/TMP、NPM_CONFIG_CACHE、NPM_CONFIG_USERCONFIG、NPM_CONFIG_PREFIX、CARGO_HOME、RUSTUP_HOME、CARGO_TARGET_DIR、Git safe-directory、non-interactive pager 和 secret 环境过滤。不要复制完整宿主环境，不允许 Agent 覆盖 private path。

shell snapshot 只能处理明确支持的非求值路径表达式，不得执行任意 startup script。

## Unified SpawnContext

建议类型：

    SpawnContext {
      command,
      executable,
      argv_prefix,
      cwd,
      environment,
      runtime_profile_id,
      policy_hash,
      timeout,
      tty,
      stdin_open
    }

所有 workload 都必须经过统一 context。argv 仍是数组；不得自动拼任意 shell 字符串。子进程必须继承相同 token、Job、desktop、environment、runtime roots 和网络边界。

## Windows provider

继续使用现有 coordinator，不得绕过 broker。RuntimeProfile 和 PermissionProfile 选择 elevated、legacy 或未来 MXC provider。当前 AppContainer/elevated/legacy 可作为第一实现；MXC 是后续兼容性提升。不得把整个用户 profile 加入 read roots，不得回退当前用户 token。

Runtime bundle 必须校验绝对 canonical path、owner、reparse/hard-link、文件身份、manifest hash、dependency roots；不得覆盖 service state、policy catalog、runner image、DPAPI credential 或 recovery journal。

## Control protocol

继续复用 ControlFrame/ControlReplyFrame v2。提供：ListRuntimeProfiles、ResolveTool、ResolveRuntime、GetRuntimeStatus。返回只含 bundle/runtime id、command name、version、runtime root identity/hash、launcher 稳定投影和 available/skipped/denied 原因，不返回 SID、ACL、token、HANDLE、密码或 policy file path。未知 profile、未授权 runtime、hash mismatch、dependency unreadable 必须 fail-closed。

## 分阶段实施和 commit

### 阶段 1：模型

新增 RuntimeProfile、LauncherRule、ResolvedLaunch 和 manifest 校验；兼容现有 RegisteredTool；补 absolute/canonical/root/hash/unknown-field 单测。

commit：feat: add runtime profile and launcher manifest model

### 阶段 2：协议

增加 ListRuntimeProfiles、ResolveTool、GetRuntimeStatus；service 按当前 peer/profile 授权；补 sequence、profile authorization、hash mismatch、unknown runtime 测试。

commit：feat: expose authenticated runtime discovery over control pipe

### 阶段 3：环境

新增统一 EnvironmentSnapshot；实现 PATH/shell snapshot/private TEMP/npm/Cargo/Python/Git 环境；过滤 secret；补 inherit/filter/set 测试。

commit：feat: add filtered shell environment snapshot for runtime profiles

### 阶段 4：统一 spawn

Host client resolve runtime 后构造 SpawnContext；Windows adapter 处理 launcher executable/prefix args；runner 继承完整环境和 child-process policy；补 timeout/cancel/cleanup。

commit：feat: unify runtime resolution and workload spawn context

### 阶段 5：bundle

Provisioning 支持 staged runtime bundle。至少提供 Node/npm、Git、Rust/Cargo、Python manifest，包含依赖闭包、DLL、launcher、cache/config/prefix 规则；新 session 发现新 bundle。

commit：feat: stage and validate managed runtime bundles

### 阶段 6：SandboxDemo

Demo Agent 必须用命令名执行：git init/config/add/commit/log；node 创建 package；npm install offline 和 test；cargo init；cargo add serde offline；cargo test offline；rustc version。还要覆盖 stdout/stderr/Exit、stdin、resize、timeout、cancel、parallel session、crash recovery、unregistered runtime、dependency unreadable、hash mismatch 和无 TCP listener。

commit：feat: migrate SandboxDemo to unified runtime profiles

### 阶段 7：管理员 E2E

UAC 创建临时账户、DPAPI、policy catalog、runtime manifest、runner/service；运行 SandboxDemo live Agent；执行兼容性矩阵、restart/crash/parent death/pipe disconnect/recovery；cleanup_ok 必须为 true；只保存 redacted evidence。

commit：test: run managed runtime profile administrator acceptance

## npm 验收

npm 必须通过 launcher rule 解析到 Node + npm CLI；cache/config/prefix 必须在 workspace/session-private 路径；offline install 不能访问网络；package-lock 和 metadata 必须写入 workspace；lifecycle/test child process 继承 sandbox；runtime 缺失、hash mismatch、dependency unreadable 必须 fail-closed；不得放宽 C:\、整个用户 profile 或任意 PATH ACL。

## 禁止捷径

不得恢复 HTTP/gRPC/WebSocket/TCP；不得开放完整用户 profile；不得把任意 PATH 当 authority；不得回退 ambient token；不得关闭 AppContainer/WFP/Job/desktop/pipe validation；不得为 npm/git/cargo 每个子命令建立独立 authority；不得丢弃 cleanup/recovery error；不得伪造 live E2E 通过。

## 完成标准

cargo fmt --all -- --check、cargo test --workspace --locked --all-targets、cargo clippy --workspace --all-targets -- -D warnings、PowerShell parser、runtime/launcher/environment/protocol 单测、SandboxDemo deterministic tests、管理员 live E2E 全部通过或明确记录真实 blocker。最终报告列出每个 commit、命令、结果、evidence 路径和剩余 provider 边界。
