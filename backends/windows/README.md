# Windows Agent Sandbox backend

Windows backend 是 host-level client 背后的唯一特权 authority。`WindowsControlPipeTransport` 只连接 provisioning 指定的 authenticated named pipe；`WindowsHostTransport` 把高层 profile/tool/run/stdin/resize/terminate/release 映射到 `ControlFrame`/`ControlReplyFrame` 和 per-session runner IPC。SID、ACL、token、WFP、desktop、runner image hash 和 recovery journal 只在 service/broker/coordinator 内部可见。

`WindowsHostTransport::connect_service` 支持 SCM service 模式；`WindowsHostTransport::connect_sidecar` 启动 `sandbox-broker.exe --sidecar`，使用随机 private pipe、trusted config 和 parent PID。sidecar 默认不启动网络 listener，连接失败或 host close 会杀掉 sidecar，并保留 broker cleanup/recovery 语义。

## 文档索引

### 架构与控制面

- [`ARCHITECTURE.md`](ARCHITECTURE.md)：Windows service、policy catalog、coordinator、native provider、recovery 和 control pipe 的详细架构。
- [`../../ARCHITECTURE.md`](../../ARCHITECTURE.md)：整个 workspace 的 host client 主线、service/sidecar 和跨平台边界。
- [`../../HOST_LEVEL_CLIENT_IMPLEMENTATION_SPEC.md`](../../HOST_LEVEL_CLIENT_IMPLEMENTATION_SPEC.md)：host client API、tool registry、C ABI 和实现边界。

### 隔离实现专题

- [`APP_CONTAINER.md`](APP_CONTAINER.md)：普通 AppContainer、LPAC、read isolation、动态 deny 和 runtime staging。
- [`NETWORK_ISOLATION.md`](NETWORK_ISOLATION.md)：WFP ALE filters、offline/proxy-only、loopback 和网络恢复。
- [`DESKTOP_SCOPE.md`](DESKTOP_SCOPE.md)：private window station/desktop、participant DACL、GUI 和 ConPTY 范围。
- [`SCM_LIFECYCLE.md`](SCM_LIFECYCLE.md)：SCM 状态、专用账户、profile guardian、crash recovery 和 cleanup。

### 兼容性与路线

- [`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md)：broker workload 兼容性矩阵和 service-pipe/runner 验收范围。
- [`ROADMAP.md`](ROADMAP.md)：实现阶段历史、当前状态和后续验证项；当前能力以代码和根目录可用性报告为准。
- [`../../SANDBOX_AVAILABILITY_REPORT.md`](../../SANDBOX_AVAILABILITY_REPORT.md)：已验证能力、证据和不能宣称的安全边界。

## 运行入口

```powershell
# 构建和运行回归
cargo test -p windows-agent-sandbox --all-targets
cargo test --workspace --locked --all-targets
cargo clippy --workspace --all-targets -- -D warnings
```

管理员 E2E 脚本位于 [`scripts`](scripts)，覆盖 service/sidecar 生命周期、工具兼容性（cmd、PowerShell、Python、Node、npm、Git、GCC、tar、7-Zip）、stdout/stderr/Exit、stdin、resize、timeout/cancel、断开清理、broker crash recovery、policy hash mismatch、unauthorized peer 和无 TCP listener。

所有失败路径都 fail-closed；不会回退到当前用户 token，也不会把任意 PATH、workspace root 或 Agent 提供的 Windows 原语提升为 trusted authority。

Vanora 集成的日常更新通过 `/sandbox upgrade` 调用 `sandbox-provisioner --upgrade`。升级只替换 managed broker/runner、更新 setup marker 中的 runner hash，并在服务启动失败时回滚；账户、DPAPI、policy、capability 和 recovery 状态保持不变。完整重建仍使用 `/sandbox reinstall`。

### 用户目录工具根

snapshot-acl backend 只限制写入，读取按 runtime 账户自身的 ACL 判断。用户 profile 默认只授权 SYSTEM、Administrators 和 profile 所有者，所以安装在 `%USERPROFILE%` 下的工具（Scoop、`.cargo\bin`、pnpm、uv 等）在沙箱内即使出现在 `PATH` 中也无法读取或执行。

用户拥有自己 profile 下目录的 `WRITE_DAC`，修改这些目录的 DACL 不需要管理员权限。因此工具根由 host 以当前用户身份管理，不经过 UAC：

```powershell
# 让列表成为完整的授权集合：授予新根，撤销不再列出的根
sandbox-provisioner --sync-tool-roots --tool-roots-record <host 目录>\sandbox-tool-roots.json --tool-root <dir> ...
# 从当前 PATH 推导候选根，输出 JSON，不修改任何 ACL
sandbox-provisioner --suggest-tool-roots --tool-roots-record <host 目录>\sandbox-tool-roots.json
```

`--sync-tool-roots` 为每个根给 runtime 账户添加一条可继承的 `(OI)(CI)(RX)` ACE。修改 ACL 之前，它先把所有可能持有该 ACE 的根写入 `--tool-roots-record`，因此中断的运行由下一次 sync 或 uninstall 完成清理。

- 已经带有该 ACE 的根会被跳过，避免每次 sync 都把继承重新传播到目录树中的每个文件。
- 单个根失败不影响其他根；撤销失败的根保留在记录中，命令以非零状态退出并输出失败原因。
- 拒绝盘符根、UNC 路径、profiles 目录、整个用户 profile、`AppData` 及其 `Local`/`LocalLow`/`Roaming`、与 managed install root 重叠的路径、与记录所在目录（host 的 agent 目录，保存凭据）重叠的路径，以及本身是 reparse point 的根。解析 junction 后的真实路径也必须通过同样检查。
- 只授予工具目录：不要授予 `%USERPROFILE%\.cargo` 整体（其中的 `credentials.toml` 保存 registry token）或 `.ssh` 等目录。
- `--uninstall --tool-roots-record <file>` 在删除 runtime 账户之前撤销记录中的全部授权；撤销失败时 uninstall 中止。
- 工具根不加入 policy `readRoots`；AppContainer backend 目前不会为它们授予 package SID 读取权限。

`--suggest-tool-roots` 只考虑 `%USERPROFILE%` 下的 `PATH` 目录，机器级目录通常已对 `Users` 可读：

- 每个目录映射为其路径上第一个 junction 的上级目录。Scoop 的 `apps\<app>\current` 是每次更新都会移动的 junction，因此映射为稳定的 `apps\<app>`。
- 目录中的 Scoop `.shim` 文件按其 `path = "..."` 目标用同样规则映射，所以只在 `scoop\shims` 中出现的应用也会被提出。
- `.cargo\bin` 中有 `rustup.exe` 时，同时提出 `RUSTUP_HOME`（默认 `%USERPROFILE%\.rustup`）。
- 跳过 `WindowsApps`（应用执行别名只对安装它的用户有效）、未通过范围检查的目录，以及位于另一个候选目录之内的目录。
- 只覆盖可执行文件所在目录。启动器引用上级目录（如 VS Code 的 `bin\code.cmd` 运行 `..\Code.exe`）或依赖其他数据目录（如 Scoop 持久化到 `persist` 的 Python 包、uv tool 环境）时，需要手动添加对应目录。
