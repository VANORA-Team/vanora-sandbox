# Security model

## Threat model

Assume shell commands and their descendants can be influenced by untrusted
project files, model output and tool responses. The trusted application
decides whether to run a command and which resources it can use. This
library applies operating-system restrictions to that command.

The trusted computing base includes the execution host, kernel, system
launchers, host policy and application that embeds the library. A compromised
host process, administrator, kernel or toolchain distribution is outside this
boundary. Model calls, web tools, plugins and other host-side operations
require their own controls.

## Host responsibilities

- Bind every approval to its command, session, host, workspace identity,
  effective resource set and policy version. Recheck them before launch.
  Use a new instance for one-time grants and close it when the workload ends.
- Grant the smallest usable directories. Reject filesystem roots, whole home
  directories, credential locations and grants that override denials. Keep
  trusted tools, configuration and installed executables outside writable roots.
- Treat workspace contents as readable unless an explicit read denial applies.
  Preventing a write to `.env` or Git metadata does not hide its contents.
  Avoid exposing credentials through the environment, command line, logs or
  package-manager configuration.
- Treat normal command failure separately from failure to establish a sandbox.
  Refuse requests whose required controls cannot be enforced. Never reroute a
  failed restricted launch to unrestricted execution.
- A capability reported by the OS backend describes an available mechanism.
  The host decides whether the current session may use it. Run readiness
  checks on the actual execution host, including every network mode in use.

## Network boundaries

Offline is the default. A direct-network grant permits host networking and
may expose local services. It does not relax filesystem controls. Direct
networking and managed proxy access are separate capabilities.

The [managed HTTP proxy](src/contract/managed_proxy.rs) checks destination rules
and exact approved host and port pairs, resolves names, rejects prohibited
addresses and connects to the vetted addresses. A redirect requires a new
request. HTTP CONNECT authorizes the destination socket. The proxy does not
inspect TLS names, URLs or application data inside the tunnel. An authorized
server can relay content. Linux's explicit `allowLocalBinding` option permits
only exact-allowed loopback targets through the proxy. It does not expose a
workload listener to the host.

## Platform enforcement and limits

### Linux

System Bubblewrap creates the mount, user, PID, IPC, UTS and cgroup namespaces.
Offline and proxy-only commands also receive a private network namespace.
The application provides a read-only system runtime, approved root mounts
and private temporary storage. Linux uses the caller's UID. Bubblewrap
mounts the host executable read-only as the PID 1 launcher. When its source
is in a writable root, the backend uses a verified copy from private state.
The launcher closes inherited descriptors, drops capabilities and applies
`no_new_privs` and a native BPF filter before running the command. PID 1
reaps descendants. Bubblewrap's parent-death handling ends the namespace
if the host disappears.

The workspace and granted directories expose their contents. The system
runtime includes `/etc` and `/usr`. Protect sensitive material outside those
paths. Path-based controls require special care with pre-existing aliases,
nested repositories and concurrent changes. The Linux guide describes the
[exact limitations](src/backend/linux/README.md#known-limits), including the
post-exit quarantine for new `denyWrite` pattern matches. Quarantine cannot
guarantee that a matching file was never created.

### macOS

Seatbelt evaluates a per-workload allowlist under the calling user's identity.
The system's privacy controls can restrict access further. The managed proxy
requires verification of endpoint isolation. Cleanup uses a process group and
the inherited sandbox identity for detached descendants. macOS offers no
Linux-style PID namespace here. Crash recovery and isolation of detached
workloads require separate validation on the target machine.

### Windows

The Windows backend checks Microsoft MXC ProcessContainer capabilities at
runtime. Keep Windows security updates current. The probe cannot establish
patch status. The trusted host stores successful isolation checks in the
user's local registry outside workspace grants. A cached result never grants
access to files or the network. Existing Windows
access controls still apply. The host must decline unsupported filesystem
rules and unverified network modes. Strict proxy-only domain grants are
unavailable. Do not replace them with unrestricted networking. See the
[Windows backend guide](src/backend/windows/README.md) for packaging and checks.

## Readiness and recovery

Call `agent_sandbox::init()` before argument parsing or thread creation.
Use `Sandbox::probe` on the intended configuration, then inspect
`Sandbox::capabilities` and its limitations after opening the sandbox.
The [Linux state journal](src/backend/linux/README.md#crash-recovery)
tracks temporary directories and placeholder identities for recovery. Check
the target platform's own lifecycle behavior when qualifying a release.
