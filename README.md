# Agent Sandbox

这是一个以 host-level client 为唯一本地执行入口的跨平台 Agent Sandbox。Agent 只提交 `command`、绝对 `cwd`、profile、TTY、stdin 和受控环境变量；Windows service/broker 继续负责 token、ACL、WFP、private desktop、runner、ConPTY、named-pipe peer identity 和 recovery。客户端不会接触 SID、ACL、token、HANDLE、runner pipe 或 policy 文件路径。

根 crate 的稳定入口位于 [`src/host_client.rs`](src/host_client.rs)：

```rust
use agent_sandbox::{RunOptions, SandboxHost, SandboxHostConfig};

let config = SandboxHostConfig::service("workspace", r"\\.\pipe\agent-sandbox-control")?;
let host = SandboxHost::connect(config)?;
let mut workload = host.run(
    &["git".into(), "status".into(), "--short".into()],
    RunOptions::new(r"C:\workspace"),
)?;
for event in workload.events() { println!("{event:?}"); }
workload.release()?;
host.close()?;
```

`SandboxHostConfig::service` 使用 provisioning 中的固定 named pipe；sidecar adapter 会启动 `sandbox-broker.exe --sidecar`，为当前 host 生成随机 private pipe，并绑定 parent PID。两种模式都必须先完成 Hello、protocol version、request id 和递增 sequence 校验。transport 断开时客户端 fail-closed，并尽力 terminate/release；cleanup 错误会附加在原始错误上。

环境变量是 override。客户端自动设置 session-private `TEMP`/`TMP`、runtime `PATH`、`SystemRoot`、`COMSPEC`、`PATHEXT` 和 workspace-scoped npm cache/config/prefix；未被 registered profile allowlist 明确允许的变量会被拒绝。command 是 argv 数组，绝不自动拼接 shell 字符串；工具必须来自管理员 registry，Windows 第一阶段可暂时要求绝对 executable。

本地执行不绑定 HTTP、gRPC、WebSocket 或 loopback TCP。旧的 OpenAPI、protobuf、网络 SDK、`sandbox-frontend-server` 和 WebSocket terminal 已从 workspace 删除。跨语言场景使用 [`src/host_client_ffi.rs`](src/host_client_ffi.rs) 的 opaque C ABI：版本协商、caller-owned buffer、polling `next_event` 和 panic-safe `host_free`。

## 目录

```text
src/                         portable host client and internal contract
backends/windows/            authenticated service/broker/runner implementation
backends/linux/              fail-closed placeholder
backends/macos/              fail-closed placeholder
HOST_LEVEL_CLIENT_IMPLEMENTATION_SPEC.md
```

运行完整 Rust 回归：

```powershell
cargo fmt --all -- --check
cargo test --workspace --locked --all-targets
cargo clippy --workspace --all-targets -- -D warnings
```

Windows 管理员验收入口位于 [`backends/windows/scripts`](backends/windows/scripts)。服务模式使用已 provisioning 的 authenticated control pipe；sidecar 验收必须验证随机 pipe、parent death、broker crash recovery、unauthorized peer、policy hash mismatch、registered tool root、stdin/CloseStdin、ConPTY resize、timeout/cancel，以及没有任何 HTTP/gRPC/WebSocket listener。
