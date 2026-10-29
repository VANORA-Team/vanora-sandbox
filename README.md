# Windows Agent Sandbox

这是《通用 Windows Agent 沙箱设计指南》第一阶段的 Rust 骨架，先实现与
Windows API 无关的控制面协议：

- `Policy::resolve()` 将策略规范化为不可变 `PolicySnapshot`，并计算 SHA-256
  `policy_hash`；
- 所有路径必须是绝对 Windows 路径，设备路径、`GLOBALROOT` 和越界 `..` 会被拒绝；
- session 保存完整的 `PolicySnapshot`，spawn 在进入 runner 前校验 cwd、denyRead、环境变量、TTY 和 NUL；
- `Broker` 暴露 `CreateSession`、`Spawn`、`Terminate`、`GetStatus`、`ReleaseSession`；
- `IpcFrame`/`FrameDecoder` 提供带协议版本、session id、sequence 和 1 MiB 上限的长度前缀协议，支持 named pipe 分片读取；
- `SandboxError` 固定携带 stage、API、可选 Win32 错误、session、policy hash 和 backend；
- `InMemoryBroker` 和两个命令行入口都 fail-closed，未安装 Windows 后端时不会用当前用户重试。

## 当前边界

当前版本没有声称已经完成 ACL、Restricted Token、Firewall/WFP、Private Desktop、
ConPTY 或 Job Object。`PolicySnapshot` 中显式记录了 deny glob 是启动快照、hard link
是基于路径等限制。下一阶段应在 Windows service 中接入这些能力，并在每一步失败时拒绝
启动 workload。

## 验证

```powershell
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```
