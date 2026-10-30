# Agent Sandbox cross-language SDKs

The stable public contract is versioned as `agent.sandbox.v1`:

- HTTP/JSON and WebSocket: [`schema/agent-sandbox.openapi.json`](../schema/agent-sandbox.openapi.json)
- gRPC/protobuf: [`proto/agent_sandbox.proto`](../proto/agent_sandbox.proto)

The SDKs deliberately expose only portable IDs, policy references, workload
events and the `SecurityModel`. They never expose Windows SIDs, ACL masks,
native handles, credentials or provider-private objects. Clients must treat a
`unavailable` or `fail-closed` security assurance as a hard capability boundary.

The v1 clients use semantic version `1.0.0`; additive fields are allowed, while
removing or changing an operation requires a new API version. Included
dependency-free clients:

- `python/agent_sandbox.py` for Python 3.10+
- `typescript/index.ts` for Node 18+/browser `fetch`
- `go/agent_sandbox.go` for Go 1.21+

For gRPC clients, generate language-specific stubs from the protobuf with the
normal ecosystem tools (`protoc-gen-go`, `grpcio-tools`, `ts-proto`, etc.). The
Rust service uses the same source file at build time, so protocol drift is a
build error rather than an undocumented runtime variation.
