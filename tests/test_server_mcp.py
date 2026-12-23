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

    def test_confirm_action_blocks_agent_token_and_ignores_spoofed_actor(self) -> None:
        human_token = "dgmc_human_only_token_987654"
        app = create_app(
            self.settings,
            bearer_token=self.token,
            human_bearer_token=human_token,
        )

        async def _req(method: str, path: str, **kwargs) -> httpx.Response:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8800") as ac:
                return await ac.request(method, path, **kwargs)

        def req(method: str, path: str, **kwargs) -> httpx.Response:
            return anyio.run(lambda: _req(method, path, **kwargs))

        r_prop = req(
            "POST",
            "/mcp",
            headers={
                "Authorization": f"Bearer {self.token}",
                "X-DeskGuard-Actor": "human:dashboard",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "propose_action",
                    "arguments": {
                        "incident_id": "inc_spoof",
                        "action": "kill_pid",
                        "target": "24190",
                        "reason": "test",
                    },
                },
            },
        )
        self.assertEqual(r_prop.status_code, 200)
        challenge = r_prop.json()["result"]["structuredContent"]["challenge"]
        entries = app.state.runtime.audit_store.list_entries("inc_spoof")
        self.assertEqual(entries[-1].actor, "agent:mcp")

        r_self = req(
            "POST",
            "/mcp",
            headers={
                "Authorization": f"Bearer {self.token}",
                "X-DeskGuard-Actor": "human:dashboard",
            },
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "confirm_action",
                    "arguments": {
                        "incident_id": "inc_spoof",
                        "nonce": challenge["nonce"],
                        "args_hash": challenge["args_hash"],
                        "approved": True,
                    },
                },
            },
        )
        self.assertEqual(r_self.status_code, 403)
        self.assertEqual(r_self.json()["error"]["code"], "FORBIDDEN")

        r_dash_agent = req(
            "POST",
            f"/api/pending-actions/{challenge['nonce']}/confirm",
            headers={"Authorization": f"Bearer {self.token}"},
            json={"incident_id": "inc_spoof", "args_hash": challenge["args_hash"]},
        )
        self.assertEqual(r_dash_agent.status_code, 401)

        r_human = req(
            "POST",
            "/mcp",
            headers={
                "Authorization": f"Bearer {human_token}",
                "X-DeskGuard-Actor": "human:forged",
            },
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "confirm_action",
                    "arguments": {
                        "incident_id": "inc_spoof",
                        "nonce": challenge["nonce"],
                        "args_hash": challenge["args_hash"],
                        "approved": False,
                    },
                },
            },
        )
        self.assertEqual(r_human.status_code, 200)
        self.assertEqual(r_human.json()["result"]["structuredContent"]["status"], "DENIED")
        entries_after = app.state.runtime.audit_store.list_entries("inc_spoof")
        self.assertEqual(entries_after[-1].actor, "human:operator")

    def test_oversized_mcp_body_returns_413(self) -> None:
        small_app = create_app(self.settings, bearer_token=self.token, max_body_bytes=256)

        async def _send() -> httpx.Response:
            transport = httpx.ASGITransport(app=small_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8800") as ac:
                payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/list",
                        "pad": "x" * 512,
                    }
                )
                return await ac.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {self.token}",
                        "Content-Type": "application/json",
                    },
                    content=payload,
                )

        resp = anyio.run(_send)
        self.assertEqual(resp.status_code, 413)
        self.assertEqual(resp.json()["error"]["code"], "PAYLOAD_TOO_LARGE")
        self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")

    def test_auth_rate_limiter_and_non_ascii_bearer_header(self) -> None:
        r_bad = self._req(
            "POST",
            "/mcp",
            headers=[(b"authorization", b"Bearer \xe9")],
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        self.assertEqual(r_bad.status_code, 401)

        saw_429 = False
        for _ in range(25):
            r = self._req(
                "POST",
                "/mcp",
                headers={"Authorization": "Bearer wrong-token"},
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            if r.status_code == 429:
                saw_429 = True
                break
        self.assertTrue(saw_429)
