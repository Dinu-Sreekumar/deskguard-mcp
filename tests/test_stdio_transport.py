"""Tests for the stdlib stdio MCP transport alongside Streamable HTTP."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from deskguard_server.app import DeskGuardRuntime, run_stdio_server
from deskguard_server.collector import seed_demo_telemetry
from shared.config import MCP_PROTOCOL_VERSION, VERSION, load_settings


class TestStdioTransport(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.settings = load_settings(
            telemetry_db_path=self.root / "telemetry.db",
            state_db_path=self.root / "state.db",
            audit_jsonl_path=self.root / "audit.jsonl",
            bearer_token="dgmc_unused_for_stdio",
        )
        seed_demo_telemetry(self.settings.telemetry_db_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_lines(
        self,
        lines: list[bytes],
        *,
        max_line_bytes: int | None = None,
    ) -> list[dict]:
        runtime = DeskGuardRuntime(self.settings)
        stdin = io.BytesIO(b"\n".join(lines) + b"\n")
        stdout = io.StringIO()
        run_stdio_server(
            runtime,
            max_line_bytes=max_line_bytes,
            stdin=stdin,
            stdout=stdout,
        )
        raw_out = stdout.getvalue()
        if not raw_out:
            return []
        return [json.loads(line) for line in raw_out.splitlines()]

    def test_initialize_tools_list_and_call_via_subprocess(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "sql_query",
                    "arguments": {
                        "incident_id": "inc_stdio",
                        "sql": "SELECT id, pid, dst_port FROM events WHERE dst_port = 4444",
                    },
                },
            },
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        env = os.environ.copy()
        env.pop("DESKGUARD_BEARER_TOKEN", None)
        env["DESKGUARD_TELEMETRY_DB"] = str(self.settings.telemetry_db_path)
        env["DESKGUARD_STATE_DB"] = str(self.settings.state_db_path)
        env["DESKGUARD_AUDIT_JSONL"] = str(self.settings.audit_jsonl_path)
        env["XDG_CONFIG_HOME"] = str(self.root / "empty_config")

        proc = subprocess.run(
            [sys.executable, "-m", "deskguard_agent.cli", "serve", "--transport", "stdio"],
            input=stdin_payload,
            capture_output=True,
            text=True,
            env=env,
            timeout=15.0,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        # Only requests 1, 2, 3 produce responses; notification stays silent.
        self.assertEqual(len(lines), 3, proc.stdout)
        parsed = [json.loads(line) for line in lines]

        init_resp, list_resp, call_resp = parsed
        self.assertEqual(init_resp["id"], 1)
        self.assertEqual(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], VERSION)

        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {
                "sql_query",
                "hybrid_search",
                "py_analyze",
                "netwatch_snapshot",
                "propose_action",
                "confirm_action",
            },
        )

        self.assertEqual(call_resp["id"], 3)
        self.assertFalse(call_resp["result"]["isError"])
        self.assertEqual(call_resp["result"]["structuredContent"]["rows"][0]["pid"], 24190)

        # Ensure banner never leaked to stdout
        self.assertNotIn("listening on", proc.stdout.lower())

    def test_notifications_emit_nothing_on_stdout(self) -> None:
        responses = self._run_lines(
            [
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode(),
                json.dumps({"jsonrpc": "2.0", "method": "ping"}).encode(),
                json.dumps({"jsonrpc": "2.0", "method": "unknown/notify"}).encode(),
            ]
        )
        self.assertEqual(responses, [])

    def test_oversized_and_malformed_lines(self) -> None:
        oversized = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "pad": "x" * 512}
        ).encode()
        responses = self._run_lines(
            [
                b"{not-valid-json",
                b"\xff\xfe",
                oversized,
                json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"}).encode(),
            ],
            max_line_bytes=128,
        )
        self.assertEqual(len(responses), 4)
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertEqual(responses[1]["error"]["code"], -32700)
        self.assertEqual(responses[2]["error"]["code"], -32600)
        self.assertIn("exceeds 128 byte limit", responses[2]["error"]["message"])
        # Server stays healthy after bad/oversized lines.
        self.assertEqual(responses[3], {"jsonrpc": "2.0", "id": 9, "result": {}})

    def test_confirm_action_always_forbidden_over_stdio(self) -> None:
        propose_msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "propose_action",
                "arguments": {
                    "incident_id": "inc_stdio_mrtr",
                    "action": "kill_pid",
                    "target": "24190",
                    "reason": "test",
                },
            },
        }
        first = self._run_lines([json.dumps(propose_msg).encode()])
        challenge = first[0]["result"]["structuredContent"]["challenge"]

        confirm_msg = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "confirm_action",
                "arguments": {
                    "incident_id": "inc_stdio_mrtr",
                    "nonce": challenge["nonce"],
                    "args_hash": challenge["args_hash"],
                    "approved": True,
                },
            },
        }
        second = self._run_lines([json.dumps(confirm_msg).encode()])
        self.assertEqual(len(second), 1)
        self.assertEqual(second[0]["id"], 2)
        self.assertTrue(second[0]["result"]["isError"])
        self.assertEqual(second[0]["result"]["structuredContent"]["error"]["code"], "FORBIDDEN")
