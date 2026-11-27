# Network isolation

Sandboxed commands have no network by default. The broker enforces this with
Windows Filtering Platform (WFP) filters that match the sandbox account, not
with Windows Defender Firewall rules. This document explains which filters are
installed, how they are checked, and what was observed on a real machine.

## What Vanora gets

The installed policy is `offline` with `allowLocalBinding: false`:

- no outbound connection, including to `127.0.0.1` and `::1`;
- no accepted inbound connection;
- no listening socket, so a dev server fails with `listen EACCES`;
- no UDP from the command's own sockets.

The filters match the connections the sandbox account makes. Traffic that a
Windows service makes on a command's behalf is that service's, and they do
not match it. Probed from a sandboxed session on Windows 11 (26200):

| Path | Result |
| --- | --- |
| Name lookup through the DNS Client service (`Resolve-DnsName`, `getaddrinfo`, `Dns.GetHostAddresses`) | **Resolves.** The service queries the configured resolver for the command. |
| Direct DNS over UDP (`nslookup <name> 1.1.1.1`) | Blocked. |
| SMB through the redirector (`net use \\127.0.0.1\IPC$`) | **Reaches the server**, which then refuses the sandbox account's credentials. |
| WebDAV (`\\host@SSL\DavWWWRoot`), BITS (`Start-BitsTransfer`) | Access denied. |
| A scheduled task (`schtasks /create /np`), WMI `Win32_Process.Create` | Refused, so no process outside the session's Job. |

So a sandboxed command can leak data in the names it looks up, and can make
the SMB redirector open a connection to a host it names. Neither can be
filtered per account without changing the machine's DNS or SMB for everyone,
which the sandbox does not do. Treat the network as closed to downloads,
uploads and servers, not as a guarantee against exfiltration through DNS.

A caller can only make a policy stricter, so Vanora's `networkAccess: true`
does not change this. An administrator can publish a policy with a different
network mode in `state\policies.json`:

| Mode | Allows |
| --- | --- |
| `offline` | Nothing. |
| `proxy-only` | Outbound TCP to the listed loopback ports, for a local proxy that decides what goes further. |
| `allowLocalBinding` (with either mode) | Listening and accepting on the listed loopback ports, and connecting to them, so a test can reach a server the command started. |

Every listed port gets an outbound permit, so the policy check refuses an
`offline` policy that lists ports without `allowLocalBinding`; it would
otherwise behave like `proxy-only`.

## The filters

A network plan is stored as intent: the plan version, the account SID, the mode,
the ports and `allowLocalBinding`. Ports are sorted and deduplicated; port 0,
more than 256 ports, or a mode that needs ports without listing any are
rejected.

The plan becomes filters at six ALE layers: connect, accept and listen, each for
IPv4 and IPv6.

- Each layer blocks the sandbox account. The account is matched through an
  `ALE_USER_ID` condition, so the filters apply to every process the account
  runs and to nobody else.
- Permits for listed ports have a higher weight than the block. Connect permits
  match the remote port on loopback. Listen permits match the local port and a
  loopback local address; accept permits also require a loopback remote address.
  A wildcard listen is never permitted, and UDP has no exception.

The filters, their sublayer and their provider are persistent. They are not
removed when the broker crashes, so a crash can never lift a block while a
command's processes are still running.

WFP replaced Defender Firewall rules because Defender cannot express "block
everything except these loopback ports": an overlapping block always wins over
an allow, and Defender refused rules that mixed `127.0.0.1` and `::1` or used
port conditions with any protocol.

## Priority and verification

The provider's name is derived from the firewall group in `provisioning.json`,
and all keys are derived deterministically from it and the plan. The broker asks
for the highest sublayer weight; Windows may adjust it, so the weight actually
assigned is stored in the sublayer's `providerData` in the same transaction. A
weight below `0xe000` makes the plan installation fail, so the session is not
created.

Verification compares the provider, layer, sublayer, SID condition, action,
weight, conditions and flags of every filter, tolerating only the `INDEXED` flag
Windows adds itself. It runs in two forms:

| Check | When | Cost | Finds |
| --- | --- | --- | --- |
| By key | Before every command | under 1 ms | A removed or changed filter or sublayer. |
| Full listing | When a plan is installed, and every 5 seconds in the health check | about 115 ms | The above, plus extra filters in the plan's sublayer or named with the plan's prefix. |

Windows cannot list filters by provider across layers, so the full check lists
every filter on the machine. Doing that before every command took 115 ms of a
157 ms command, which is why it moved to the health check. A failed full check
in the health check stops the service.

Another provider's block still applies on top of these filters, as intended. A
higher-weight permit added by an administrator or by group policy is outside the
broker's control and has to be checked on the machine that matters.

## Lifetime

All sessions of one account and plan share the same filters. The coordinator
counts how many sessions use a plan. When the last one ends, the filters stay:
they only constrain an account that is then running nothing, and the next
session skips a WFP transaction. They are removed when a different plan has to
be installed for the account, or when the service stops. Two different plans for
the same account cannot be active at once.

## Recovery

The coordinator records the plan in the recovery journal before it creates any
WFP object. Restrictions are lifted only after the Job object reports no
running processes and the command's processes have exited; the broker holds
handles to those processes and waits for them, which covers a main process that
exited while a child still runs. If that wait fails, the filters, the session's
other grants and the journal entry are kept.

On start, the broker first deals with leftover runners from the journal, then
removes filters and sublayers in its own provider that no active session uses,
and leaves other providers' objects alone. A failure here keeps the service from
becoming ready. Defender's own profile state (Domain, Private, Public) is still
checked at start, and old Defender rules from earlier versions are removed by
group and name.

## Tested behaviour

```powershell
.\scripts\windows-wfp-e2e.ps1   # elevated
```

The harness never restricts your own account. The filter tests use random,
unassigned SIDs: creation, repeated application, plans for several accounts at
once, verification after reopening the engine, removal of stale filters while
keeping active and foreign ones, and cleanup. The traffic tests create a
temporary local account with a random in-memory password, start a test process
as that account (suspended, checked, placed in a kill-on-close Job, then
resumed), and remove the rules and the account afterwards. All traffic stays on
loopback or the machine's own address.

Observed on the development machine: a permitted port reaches its listener while
other ports are refused; the machine's own non-loopback address is refused; UDP
delivery is refused; listening is refused by default; offline mode blocks
everything; access returns after the plan is removed; an explicitly allowed
loopback port can listen and accept; a wildcard listen is refused. On that
machine IPv6 loopback was already blocked by host policy, so the IPv6 results
are recorded as `skipped-host-policy`, not as passes. UDP `WSASend` can report
success before WFP decides, so the tests check what a real receiver got.

Reports are written to `target\windows-wfp-{schema,metadata,traffic}.json` and
copied to `target\windows-wfp-elevated\` after a successful elevated run, so a
later non-elevated run cannot overwrite them.

Not covered: extra network adapters, enterprise group policy and third-party
firewall providers, and the removal of old Defender rules on a live
installation. Results from one machine do not establish isolation on another.
