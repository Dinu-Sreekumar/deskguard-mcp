"""Tests for FastAPI Streamable HTTP MCP endpoint, auth, and header mirroring."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import anyio
import httpx

from deskguard_server.app import create_app
from deskguard_server.collector import seed_demo_telemetry
from shared.config import MCP_PROTOCOL_VERSION, load_settings


class TestServerMCP(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.token = "dgmc_test_secret_token_123456"
        self.settings = load_settings(
            telemetry_db_path=root / "telemetry.db",
            state_db_path=root / "state.db",
            audit_jsonl_path=root / "audit.jsonl",
            bearer_token=self.token,
        )
        seed_demo_telemetry(self.settings.telemetry_db_path)
        self.app = create_app(self.settings, bearer_token=self.token)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _req(self, method: str, path: str, **kwargs) -> httpx.Response:
        async def _go():
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8800") as ac:
                return await ac.request(method, path, **kwargs)

        return anyio.run(_go)

    def test_health_unauthenticated(self) -> None:
        resp = self._req("GET", "/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["service"], "deskguard-mcp")
        self.assertEqual(data["telemetry_mode"], "read_only")
        self.assertIn(data["sandbox_backend"], {"bwrap", "podman", "unavailable"})

    def test_mcp_requires_bearer_token(self) -> None:
        r1 = self._req("POST", "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(r1.status_code, 401)
        r2 = self._req(
            "POST",
            "/mcp",
            headers={"Authorization": "Bearer wrong-token"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        self.assertEqual(r2.status_code, 401)

    def test_tools_list_and_call_jsonrpc(self) -> None:
        headers = {
            "Authorization": f"Bearer {self.token}",
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            "Mcp-Method": "tools/list",
        }
        r = self._req("POST", "/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers.get("mcp-protocol-version"), MCP_PROTOCOL_VERSION)
        tools = {t["name"] for t in r.json()["result"]["tools"]}
        self.assertEqual(
            tools,
            {"sql_query", "hybrid_search", "py_analyze", "netwatch_snapshot", "propose_action", "confirm_action"},
        )

        # Call sql_query over Streamable HTTP JSON-RPC 2.0
        r_call = self._req(
            "POST",
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "sql_query",
                    "arguments": {
                        "incident_id": "inc_http",
                        "sql": "SELECT id, pid, dst_port FROM events WHERE dst_port = 4444",
                    },
                },
            },
        )
        self.assertEqual(r_call.status_code, 200)
        self.assertEqual(r_call.headers.get("mcp-name"), "sql_query")
        structured = r_call.json()["result"]["structuredContent"]
        self.assertEqual(structured["rows"][0]["pid"], 24190)
        self.assertFalse(r_call.json()["result"]["isError"])
