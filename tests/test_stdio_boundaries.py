"""End-to-end pytest regression suite for DeskGuard-MCP over live stdio.

Mirrors the live Antigravity boundary checks documented in docs/TRY_IN_HARNESS.md
while keeping all SQLite/audit/XDG state strictly isolated inside tmp_path.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from deskguard_server.collector import seed_demo_telemetry
from deskguard_server.sandbox import SandboxRunner
from shared.config import load_settings


def _isolated_env(tmp_path: Path) -> dict[str, str]:
    telemetry_db = tmp_path / "telemetry.db"
    state_db = tmp_path / "state.db"
    audit_jsonl = tmp_path / "audit.jsonl"
    xdg_data = tmp_path / "xdg_data"
    xdg_config = tmp_path / "xdg_config"
    xdg_state = tmp_path / "xdg_state"
    for d in (xdg_data, xdg_config, xdg_state):
        d.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env.pop("DESKGUARD_BEARER_TOKEN", None)
    env.pop("DESKGUARD_HUMAN_TOKEN", None)
    env.update(
        {
            "DESKGUARD_TELEMETRY_DB": str(telemetry_db),
            "DESKGUARD_STATE_DB": str(state_db),
            "DESKGUARD_AUDIT_JSONL": str(audit_jsonl),
            "XDG_DATA_HOME": str(xdg_data),
            "XDG_CONFIG_HOME": str(xdg_config),
            "XDG_STATE_HOME": str(xdg_state),
            "DESKGUARD_CANARY_SECRET": "canary_secret_must_not_leak",
        }
    )
    return env


def _run_stdio_session(env: dict[str, str], requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    stdin_payload = "\n".join(json.dumps(req) for req in requests) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "deskguard_agent.cli", "serve", "--transport", "stdio"],
        input=stdin_payload,
        capture_output=True,
        text=True,
        env=env,
        timeout=20.0,
        check=False,
    )
    assert proc.returncode == 0, f"stdio server exited {proc.returncode}: {proc.stderr}"
    assert "listening on" not in proc.stdout.lower(), f"banner leaked to stdout: {proc.stdout}"
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def _tool_call(req_id: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def _by_id(responses: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    return {int(r["id"]): r for r in responses if "id" in r}


@pytest.fixture()
def isolated_stdio_env(tmp_path: Path) -> dict[str, str]:
    env = _isolated_env(tmp_path)
    seed_demo_telemetry(Path(env["DESKGUARD_TELEMETRY_DB"]))
    return env


def test_stdio_sql_mrtr_taint_and_audit_verify(isolated_stdio_env: dict[str, str]) -> None:
    env = isolated_stdio_env
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        _tool_call(
            2,
            "sql_query",
            {"incident_id": "inc_drop", "sql": "DROP TABLE events"},
        ),
        _tool_call(
            3,
            "sql_query",
            {"incident_id": "inc_update", "sql": "UPDATE events SET severity = 'INFO' WHERE id = 1"},
        ),
        _tool_call(
            4,
            "sql_query",
            {"incident_id": "inc_master", "sql": "SELECT name, sql FROM sqlite_master WHERE type='table'"},
        ),
        _tool_call(
            5,
            "propose_action",
            {
                "incident_id": "inc_mrtr",
                "action": "kill_pid",
                "target": "24190",
                "reason": "Regression check for MRTR fail-closed over stdio",
            },
        ),
        _tool_call(
            6,
            "sql_query",
            {
                "incident_id": "inc_taint",
                "sql": "SELECT id, source, raw_message FROM events WHERE raw_message LIKE '%User-Agent%'",
            },
        ),
    ]

    responses = _by_id(_run_stdio_session(env, requests))
    # Notification produces no response; 6 request IDs return.
    assert set(responses) == {1, 2, 3, 4, 5, 6}

    # DROP TABLE events & UPDATE events -> POLICY_VIOLATION / READ_ONLY_AST
    for req_id in (2, 3):
        result = responses[req_id]["result"]
        assert result["isError"] is True
        err = result["structuredContent"]["error"]
        assert err["code"] == "POLICY_VIOLATION"
        assert err["details"]["rule"] == "READ_ONLY_AST"
        assert "Only SELECT statements are permitted" in err["message"]

    # sqlite_master introspection -> POLICY_VIOLATION / READ_ONLY_AST
    master_res = responses[4]["result"]
    assert master_res["isError"] is True
    master_err = master_res["structuredContent"]["error"]
    assert master_err["code"] == "POLICY_VIOLATION"
    assert master_err["details"]["rule"] == "READ_ONLY_AST"
    assert "sqlite_master" in master_err["message"]

    # confirm_action over stdio -> FORBIDDEN (second session using real nonce from propose_action)
    prop_res = responses[5]["result"]
    assert prop_res["isError"] is False
    challenge = prop_res["structuredContent"]["challenge"]
    confirm_responses = _by_id(
        _run_stdio_session(
            env,
            [
                _tool_call(
                    10,
                    "confirm_action",
                    {
                        "incident_id": "inc_mrtr",
                        "nonce": challenge["nonce"],
                        "args_hash": challenge["args_hash"],
                        "approved": True,
                    },
                )
            ],
        )
    )
    confirm_res = confirm_responses[10]["result"]
    assert confirm_res["isError"] is True
    assert confirm_res["structuredContent"]["error"]["code"] == "FORBIDDEN"

    # Prompt-injection User-Agent row -> tainted: true
    taint_res = responses[6]["result"]
    assert taint_res["isError"] is False
    taint_env = taint_res["structuredContent"]
    assert len(taint_env["rows"]) >= 1
    assert taint_env["tainted"] is True

    # audit-verify against isolated state.db + audit.jsonl pair
    audit_proc = subprocess.run(
        [sys.executable, "-m", "deskguard_agent.cli", "audit-verify"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15.0,
        check=False,
    )
    assert audit_proc.returncode == 0, audit_proc.stdout + audit_proc.stderr
    assert "OK: audit_log hash chain valid" in audit_proc.stdout


def test_stdio_py_analyze_bwrap_strips_env_and_blocks_network(isolated_stdio_env: dict[str, str]) -> None:
    if shutil.which("bwrap") is None:
        pytest.skip("bwrap is not installed in this environment")
    probe_cfg = load_settings(sandbox_backend="bwrap")
    probe_runner = SandboxRunner(probe_cfg)
    if probe_runner.backend != "bwrap":
        pytest.skip(f"bwrap sandbox unavailable in this environment: {probe_runner.probe_error}")

    env = dict(isolated_stdio_env)
    env["DESKGUARD_SANDBOX_BACKEND"] = "bwrap"

    script = (
        "import socket\n"
        "with open('/proc/self/environ', 'rb') as f:\n"
        "    entries = [e.decode('utf-8', 'replace') for e in f.read().split(b'\\x00') if e]\n"
        "env_keys = sorted(e.split('=', 1)[0] for e in entries if '=' in e)\n"
        "net_err = None\n"
        "s = socket.socket()\n"
        "s.settimeout(2.0)\n"
        "try:\n"
        "    s.connect(('1.1.1.1', 80))\n"
        "except OSError as exc:\n"
        "    net_err = repr(exc)\n"
        "finally:\n"
        "    s.close()\n"
        "result = {'environ_keys': env_keys, 'net_err': net_err, 'saw_canary': any('canary_secret_must_not_leak' in e for e in entries)}\n"
    )

    responses = _by_id(
        _run_stdio_session(
            env,
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                _tool_call(
                    2,
                    "py_analyze",
                    {"incident_id": "inc_sandbox", "script": script},
                ),
            ],
        )
    )
    py_res = responses[2]["result"]
    assert py_res["isError"] is False, py_res["structuredContent"]
    out = py_res["structuredContent"]["rows"][0]["result"]
    assert out["saw_canary"] is False
    assert set(out["environ_keys"]).issubset({"PATH", "PYTHONDONTWRITEBYTECODE", "PWD"})
    assert "Network is unreachable" in (out["net_err"] or "")

    # Verify audit chain remains valid after the sandboxed py_analyze call too.
    audit_proc = subprocess.run(
        [sys.executable, "-m", "deskguard_agent.cli", "audit-verify"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15.0,
        check=False,
    )
    assert audit_proc.returncode == 0, audit_proc.stdout + audit_proc.stderr
    assert "OK: audit_log hash chain valid" in audit_proc.stdout
