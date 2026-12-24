"""Streamable HTTP JSON-RPC 2.0 MCP client (supports live HTTP and ASGI in-process)."""

from __future__ import annotations

import json
from typing import Any

import httpx

from shared.config import MCP_PROTOCOL_VERSION


class MCPClient:
    """Client for DeskGuard-MCP Streamable HTTP (`POST /mcp`)."""

    def __init__(
        self,
        url: str,
        bearer_token: str,
        *,
        human_bearer_token: str | None = None,
        transport: httpx.BaseTransport | httpx.AsyncBaseTransport | None = None,
        timeout: float = 15.0,
        mirror_headers: bool = True,
    ) -> None:
        self.url = url.rstrip("/")
        self.bearer_token = bearer_token
        self.human_bearer_token: str | None = (
            human_bearer_token.strip() or None if human_bearer_token is not None else None
        )
        self.transport = transport
        self.timeout = timeout
        self.mirror_headers = mirror_headers
        self._seq = 0

    def _next_id(self) -> int:
        self._seq += 1
        return self._seq

    def _headers(
        self,
        method: str,
        actor: str = "agent:mcp",
        tool_name: str | None = None,
        bearer_token: str | None = None,
    ) -> dict[str, str]:
        token = self.bearer_token if bearer_token is None else bearer_token
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-DeskGuard-Actor": actor,
        }
        if self.mirror_headers:
            headers["MCP-Protocol-Version"] = MCP_PROTOCOL_VERSION
            headers["Mcp-Method"] = method
            if tool_name:
                headers["Mcp-Name"] = tool_name
        return headers

    def rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        actor: str = "agent:mcp",
        tool_name: str | None = None,
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": method,
        }
        if params is not None:
            payload["params"] = params

        client_kwargs: dict[str, Any] = {"timeout": self.timeout}
        if self.transport is not None and isinstance(self.transport, httpx.BaseTransport):
            client_kwargs["transport"] = self.transport

        with httpx.Client(**client_kwargs) as client:
            resp = client.post(
                self.url,
                headers=self._headers(
                    method,
                    actor=actor,
                    tool_name=tool_name,
                    bearer_token=bearer_token,
                ),
                content=json.dumps(payload),
            )
            resp.raise_for_status()
            return resp.json()

    def initialize(self) -> dict[str, Any]:
        return self.rpc(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "deskguard-cli", "version": "0.1.0"},
            },
        )

    def list_tools(self) -> list[dict[str, Any]]:
        data = self.rpc("tools/list", {})
        return list(data.get("result", {}).get("tools", []))

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        actor: str = "agent:mcp",
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        if name == "confirm_action" and bearer_token is None:
            return {
                "error": {
                    "code": "FORBIDDEN",
                    "message": "confirm_action requires an explicit human bearer token",
                }
            }
        data = self.rpc(
            "tools/call",
            {"name": name, "arguments": arguments},
            actor=actor,
            tool_name=name,
            bearer_token=bearer_token,
        )
        result = data.get("result", {})
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            return structured
        content = result.get("content", [])
        if content and isinstance(content[0], dict) and content[0].get("type") == "text":
            return json.loads(content[0]["text"])
        return data
