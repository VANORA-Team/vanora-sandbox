"""Small stable HTTP client for Agent Sandbox v1 (stdlib only)."""
from __future__ import annotations
import json
import urllib.request
from typing import Any

PROTOCOL_VERSION = "1.0.0"

class SandboxError(RuntimeError):
    pass


class AgentSandboxClient:
    def __init__(self, base_url: str, bearer_token: str, timeout: float = 30.0):
        if not bearer_token:
            raise ValueError("bearer_token is required; anonymous mode is disabled")
        self.base_url = base_url.rstrip("/")
        self._token = bearer_token
        self.timeout = timeout

    def _request(self, method: str, path: str, body: Any | None = None) -> Any:
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(self.base_url + path, data=data, method=method)
        request.add_header("Authorization", "Bearer " + self._token)
        request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                if response.status == 204:
                    return None
                return json.loads(response.read().decode("utf-8"))
        except Exception as exc:
            raise SandboxError(str(exc)) from exc

    def capabilities(self) -> dict[str, Any]:
        return self._request("GET", "/v1/capabilities")

    def create_session(self, agent_id: str, policy: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/sessions", {"agent_id": agent_id, "policy": policy})

    def spawn(self, session_id: str, argv: list[str], cwd: str, environment: dict[str, str] | None = None, tty: bool = False) -> dict[str, Any]:
        return self._request("POST", f"/v1/sessions/{session_id}/workloads", {"session_id": session_id, "argv": argv, "cwd": cwd, "environment": environment or {}, "tty": tty})

    def poll_event(self, session_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/sessions/{session_id}/events")

    def write_stdin(self, session_id: str, data: bytes) -> None:
        self._request("POST", f"/v1/sessions/{session_id}/stdin", {"bytes": list(data)})

    def terminate(self, session_id: str, reason: str) -> None:
        self._request("POST", f"/v1/sessions/{session_id}/terminate", {"reason": reason})

    def release_session(self, session_id: str) -> None:
        self._request("DELETE", f"/v1/sessions/{session_id}")
