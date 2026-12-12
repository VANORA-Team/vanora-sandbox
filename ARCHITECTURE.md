# Architecture

The trusted host authorizes an action. `agent-sandbox` translates its effective
policy into a local OS boundary and streams the result. The command and its
descendants run inside that boundary.

## Crates

| Component | Responsibility |
| --- | --- |
| [agent-sandbox](src/lib.rs) | Portable `Sandbox`, `SandboxConfig`, `Command` and `SandboxProbe`. The build target selects one transport. |
| [agent-sandbox-core](core/src/lib.rs) | Policies, host transport contract, capabilities, workload events, environment handling and a shared managed HTTP proxy |
| [linux-agent-sandbox](backends/linux/src/lib.rs) | Bubblewrap, seccomp, PID 1 launcher, state recovery and optional bridge |
| [macos-agent-sandbox](backends/macos/src/lib.rs) | Parameterized Seatbelt rules, process supervision and managed proxy access |
| [windows-agent-sandbox](backends/windows/) | Microsoft MXC ProcessContainer integration |

The facade depends on core and the selected backend. Backends depend on
core. Platform-specific launch details stay below the portable API.

## Command lifecycle

1. **Resolve the request.** The host selects a workspace, profile, read-only
   setting and `ResourcePolicy`. This includes tool directories, additional
   read and write directories, read and write denials, and exact proxy
   destinations. For each destination the host supplies a normalized hostname
   and an explicit port. Command text supplies no authority.
2. **Check availability.** The application probes the execution host and checks
   individual capabilities. The backend rejects an unsupported combination
   before running the workload. A successful offline probe alone does not
   authorize direct traffic or a managed proxy.
3. **Open the transport.** `SandboxHost` resolves the profile and tool, prepares
   argv and an allowlisted environment, and creates or reuses a matching
   session. Do not share a transport between different workspaces or effective
   grants. The embedding application owns one-shot approval consumption.
4. **Start the workload.** `run_unless` supports cancellation during preparation.
   The backend prepares the OS policy, private temporary storage and pipes
   or terminal. Once dispatch may have occurred, an ambiguous transport error
   must never cause a second dispatch.
5. **Stream events.** The active handle identifies a workload and provides
   stdin, terminal resize, cancellation and output events. `Exited` carries
   the application's status. Setup errors and timeouts are reported separately.
6. **Finish.** The transport stops the remaining process tree and any managed
   proxy. Release the handle, then close a one-shot sandbox. Ordinary instances
   can reuse idle sessions. A shared session can retain private files between
   commands, so concurrent or differently authorized work needs separate
   instances.

## Platform execution

### Linux

The in-process engine reads the trusted Linux policy and merges approved
directory grants before checking denials. It hashes the resolved policy,
including proxy targets. It holds directory descriptors across the session,
checks their identities again at launch and reserves missing protected names.
State is private to the user and journalled for recovery.

The host starts system Bubblewrap directly with an explicit filesystem
view and a fresh PID namespace. `linux-sandbox-runner` runs as PID 1 inside
that view. In proxy mode it passes the isolated loopback listener to the
host over a private socketpair. Its child acquires the controlling terminal,
closes the control channel and installs the native syscall filter before
executing the requested command. PID 1 kills and reaps remaining jobs when
the command ends. The host drains streams, stops proxy workers, releases
placeholders and handles quarantine. See the [Linux lifecycle](backends/linux/README.md#how-a-command-runs).

### macOS

The [policy compiler](backends/macos/src/policy.rs) emits a fixed set of SBPL
rule forms. Paths travel as parameters to `/usr/bin/sandbox-exec`. The
transport sets up a private home, temporary storage and a new process group.
Proxy mode uses a per-command loopback endpoint and credentials. Separate
network probes check the permitted endpoint and an unrelated host listener.
The [supervisor](backends/macos/src/tree.rs) also checks inherited sandbox
identity to locate detached descendants.

### Windows

The trusted Windows transport prepares a private MXC configuration and
launches the verified `wxc-exec.exe` for the execution architecture. The
selected backend is ProcessContainer. Filesystem rules express read-only,
read-write and denied paths. The host manages terminal input and output,
lifetime and cleanup. There is no Windows service installation or per-user
ACL provisioning stage. See the [Windows guide](backends/windows/README.md).

## Protocols

| Boundary | Interface |
| --- | --- |
| Rust host and backend | In-process [HostTransport](core/src/host_client.rs), profile and workload IDs, typed events |
| Rust-opened sandbox and C caller | [Host ABI v1.1](src/host_client_ffi.rs), UTF-8 JSON events and errors copied into caller-owned buffers |
| Standalone Linux bridge | [JSON lines](backends/linux/README.md#using-the-bridge) on stdin and stdout with a cancellation message |
| Linux host and PID 1 | [Runner Protocol v3](backends/linux/src/spec.rs), private `AF_UNIX` `SOCK_SEQPACKET` on fd 3. A single JSON spec is limited to 128 KiB. Proxy mode transfers a listener with `SCM_RIGHTS` and waits for acknowledgement before start. The launcher reports startup failure or the command PID followed by exit or failure. |
