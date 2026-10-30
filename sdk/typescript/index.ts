/** Stable Agent Sandbox v1 HTTP client; uses only the standard fetch API. */
export type Json = Record<string, unknown>;
export const PROTOCOL_VERSION = "1.0.0";

export class AgentSandboxClient {
  constructor(private readonly baseUrl: string, private readonly bearerToken: string) {
    if (!bearerToken) throw new Error("bearerToken is required; anonymous mode is disabled");
  }
  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const response = await fetch(this.baseUrl.replace(/\/$/, "") + path, {
      method,
      headers: { Authorization: `Bearer ${this.bearerToken}`, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!response.ok) throw new Error(`${response.status}: ${await response.text()}`);
    return response.status === 204 ? (undefined as T) : await response.json() as T;
  }
  capabilities<T extends Json = Json>() { return this.request<T>("GET", "/v1/capabilities"); }
  createSession<T extends Json = Json>(agentId: string, policy: Json) { return this.request<T>("POST", "/v1/sessions", { agent_id: agentId, policy }); }
  spawn<T extends Json = Json>(sessionId: string, argv: string[], cwd: string, environment: Record<string, string> = {}, tty = false) { return this.request<T>("POST", `/v1/sessions/${sessionId}/workloads`, { session_id: sessionId, argv, cwd, environment, tty }); }
  pollEvent<T extends Json = Json>(sessionId: string) { return this.request<T>("GET", `/v1/sessions/${sessionId}/events`); }
  writeStdin(sessionId: string, bytes: Uint8Array) { return this.request<void>("POST", `/v1/sessions/${sessionId}/stdin`, { bytes: [...bytes] }); }
  terminate(sessionId: string, reason: string) { return this.request<void>("POST", `/v1/sessions/${sessionId}/terminate`, { reason }); }
  releaseSession(sessionId: string) { return this.request<void>("DELETE", `/v1/sessions/${sessionId}`); }
}
