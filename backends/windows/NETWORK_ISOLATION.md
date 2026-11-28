# Windows network isolation

Sandboxed commands on Windows run without network access by default. The broker
enforces network policy directly through persistent **Windows Filtering
Platform (WFP)** ALE filters scoped to the sandbox account (`VanoraSandboxRuntime`)
rather than Windows Defender Firewall rules.

## Default offline posture

The default provisioned policy (`state\policies.json`) sets `mode: "offline"`
and `allowLocalBinding: false`:

- Outbound TCP and UDP connections initiated by the sandbox account are
  blocked, including to `127.0.0.1` and `::1`.
- Listening sockets and accepted inbound connections are blocked (local servers
  fail with `EACCES`).
- Direct UDP datagrams and direct DNS queries sent from the command's own
  sockets are blocked.
- Direct execution bypasses via BITS, WebDAV, scheduled tasks, and WMI
  `Win32_Process.Create` are refused by the restricted token and account
  permissions.

### System-service scope boundaries

WFP `ALE_USER_ID` filters match socket operations initiated directly by
`VanoraSandboxRuntime`. Traffic originated by Windows system services on a
command's behalf runs under system identities and is outside per-account ALE
filters:

- **DNS Client service**: Name resolution through standard OS resolvers
  (`getaddrinfo`, `Resolve-DnsName`, `Dns.GetHostAddresses`) is issued by the
  DNS Client service and can resolve names against configured resolvers (which
  means data could be encoded into DNS lookups). Direct UDP DNS from a sandbox
  socket is blocked.
- **SMB redirector**: UNC paths (`\\host\share`) cause the kernel SMB
  redirector to initiate a network connection to the named host before the
  remote server evaluates credentials.

Filtering these system services per account would require altering host-wide
DNS or SMB behavior, which the sandbox does not do. Treat Windows network
isolation as blocking downloads, uploads, direct sockets, and local listeners —
not as a guarantee against DNS-based exfiltration.

## Network modes

Callers can only narrow the administrator's published policy (`offline` always
wins over a looser request; requesting `NetworkMode::Offline` or
`NetworkMode::ProxyOnly` via `WindowsHostTransport` maps to `constraints.offline
= true`, while `NetworkMode::Unrestricted` defers to the catalog policy). An
administrator may configure `network` in `state\policies.json`:

| Setting | Permitted traffic |
| --- | --- |
| `mode: "offline"`, `allowLocalBinding: false` *(default)* | None. |
| `mode: "proxy-only"`, `proxyPorts: [...]` | Outbound TCP to the listed loopback ports (`127.0.0.1` / `::1`) for a host-side proxy. |
| `allowLocalBinding: true` *(with `proxyPorts`)* | Listening on, accepting loopback connections on, and connecting to the listed loopback TCP ports. |

Validation rules:

- Duplicate ports, port `0`, and lists exceeding **256 ports** are rejected;
  port lists are normalized in sorted order.
- `proxy-only` and `allowLocalBinding: true` both require at least one explicit
  port.
- `offline` with `allowLocalBinding: false` rejects non-empty `proxyPorts`
  (every listed port generates an outbound loopback permit, which would
  otherwise behave like `proxy-only`).
- `allowLocalBinding: true` is refused on the `AppContainer` backend.

## WFP filter architecture

A network plan is compiled into persistent WFP objects under provider
`WindowsAgentSandbox-WFP:<firewall_group>` (using `firewall_group` from
`provisioning.json`) and a single deterministic sublayer across six ALE layers:

- `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `FWPM_LAYER_ALE_AUTH_CONNECT_V6`
- `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` and `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6`
- `FWPM_LAYER_ALE_AUTH_LISTEN_V4` and `FWPM_LAYER_ALE_AUTH_LISTEN_V6`

Filter semantics:

- **Default block (weight `1`)**: Installed on all six layers matching
  `FWPM_CONDITION_ALE_USER_ID == VanoraSandboxRuntime`.
- **Loopback TCP permits (weight `100`)**: Added only for explicitly listed
  ports:
  - *Connect*: `ALE_USER_ID`, `IP_PROTOCOL = TCP (6)`, loopback remote address
    (`127.0.0.1` / `::1`), and matching `IP_REMOTE_PORT`.
  - *Listen*: `ALE_USER_ID`, loopback local address, and matching
    `IP_LOCAL_PORT`. Wildcard binds (`0.0.0.0` / `::`) are never permitted.
  - *Recv/Accept*: `ALE_USER_ID`, `IP_PROTOCOL = TCP (6)`, loopback local and
    remote addresses, and matching `IP_LOCAL_PORT`.
- **No UDP exceptions**: UDP is never exempted by port rules.
- **Persistence**: Provider, sublayer, and filters are persistent (`FWPM_*_FLAG_PERSISTENT`),
  so a broker crash cannot drop active network blocks while a workload exits.

## Sublayer weight and verification

When installing the sublayer, the broker requests the highest available weight
and records the actual assigned weight in the sublayer's `providerData` (the
2-byte little-endian weight followed by
`WindowsAgentSandbox/WFP/sublayer/v2\0<prefix>`) within the same transaction.
If Windows assigns a weight below `0xe000`, installation fails closed and no
session is created.

Verification compares every field of each filter (provider, layer, sublayer,
SID condition, action, weight, conditions, and flags, ignoring only the
kernel-managed `INDEXED` flag) in two tiers:

| Tier | Frequency | Scope |
| --- | --- | --- |
| **By-key verification** (`verify_filters`) | Before every command spawn | Looks up the sublayer and every required filter by deterministic GUID; catches missing or modified filters. |
| **Full enumeration** (`verify`) | At plan installation and every 5 seconds in the service health check | Enumerates machine filters to detect both missing/modified filters and unauthorized extra filters inside the sandbox sublayer or using its name prefix. |

A failed full verification in the health check transitions the service to
`degraded` and stops it. The broker also checks at startup and session creation
that all three Windows Defender Firewall profiles (Domain, Private, Public) are
enabled.

Because WFP evaluates sublayers across providers, another provider's block
stacks cleanly with the sandbox, whereas a higher-weight permit installed by
another WFP provider or enterprise Group Policy can override sandbox filters
and must be accounted for by host administrators.

## Plan lifetime and crash recovery

- **Reference-counted sharing**: All sessions of `VanoraSandboxRuntime` using
  the same network plan share one set of WFP filters. Two conflicting network
  plans for the same account cannot be active concurrently.
- **Idle retention**: When the last session using a plan ends, its filters
  remain installed (constraining an idle account) until a different plan is
  required or the service stops cleanly.
- **Journal-first recovery**: The coordinator records the network plan in
  `state\recovery.json` before creating WFP objects. Restrictions are lifted
  only after the session Job reports no remaining processes and all held
  process handles have exited; if that wait fails, the filters and journal
  entry remain in place. On startup after a crash, the broker terminates any
  leftover runners from the journal, removes orphaned filters and sublayers
  under its own provider without touching other providers, and refuses to
  become ready if cleanup fails.
