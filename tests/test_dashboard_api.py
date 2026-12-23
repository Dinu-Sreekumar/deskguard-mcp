"""Tests for Phase 5 dashboard HTTP/SSE API endpoints."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from deskguard_server.app import create_app
from deskguard_server.collector import seed_demo_telemetry
from shared.config import load_settings


@pytest.fixture()
def env(tmp_path: Path):
    token = "dgmc_dashboard_test_token_abcdef"
    settings = load_settings(
        telemetry_db_path=tmp_path / "telemetry.db",
        state_db_path=tmp_path / "state.db",
        audit_jsonl_path=tmp_path / "audit.jsonl",
        bearer_token=token,
        allow_exec=False,
    )
    seed_demo_telemetry(settings.telemetry_db_path)
    app = create_app(settings, bearer_token=token)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {token}"}
    return app, client, settings, headers, token


def _extract_error_reason(payload: dict) -> str:
    err = payload.get("error", {})
    code = str(err.get("code", ""))
    details_reason = str((err.get("details") or {}).get("reason", ""))
    return details_reason or code


def _propose(app, incident_id: str, action: str = "kill_pid", target: str = "24190", reason: str = "outbound C2") -> dict:
    return app.state.runtime.dispatch_tool(
        "propose_action",
        {
            "incident_id": incident_id,
            "action": action,
            "target": target,
            "reason": reason,
        },
    )["challenge"]


@pytest.mark.parametrize(
    ("method", "path", "json_body"),
    [
        ("GET", "/api/stream?once=1", None),
        ("GET", "/api/audit", None),
        ("GET", "/api/pending-actions", None),
        ("POST", "/api/pending-actions/n_fake/confirm", {"incident_id": "inc_1", "args_hash": "sha256:abc"}),
        ("POST", "/api/pending-actions/n_fake/deny", {"incident_id": "inc_1", "args_hash": "sha256:abc"}),
        ("GET", "/api/eval-summary", None),
    ],
)
def test_api_endpoints_reject_missing_and_wrong_bearer_token(env, method: str, path: str, json_body: dict | None) -> None:
    _, client, _, _, _ = env

    resp_missing = client.request(method, path, json=json_body)
    assert resp_missing.status_code == 401
    assert resp_missing.json()["error"]["code"] == "UNAUTHORIZED"

    resp_wrong = client.request(
        method,
        path,
        headers={"Authorization": "Bearer wrong-token"},
        json=json_body,
    )
    assert resp_wrong.status_code == 401
    assert resp_wrong.json()["error"]["code"] == "UNAUTHORIZED"


def test_audit_pagination_filter_and_chain_verification(env) -> None:
    app, client, settings, headers, _ = env
    audit_store = app.state.runtime.audit_store

    for i in range(5):
        audit_store.append(
            incident_id="inc_a" if i < 3 else "inc_b",
            tool_name="sql_query",
            actor="agent:mcp",
            decision="ALLOWED",
            tainted_context=(i % 2 == 0),
        )

    page1 = client.get("/api/audit?limit=2&offset=0", headers=headers)
    assert page1.status_code == 200
    body1 = page1.json()
    assert body1["total"] == 5
    assert body1["limit"] == 2
    assert body1["offset"] == 0
    assert len(body1["items"]) == 2
    assert all(isinstance(row["tainted_context"], bool) for row in body1["items"])
    assert body1["chain_verification"]["valid"] is True
    assert body1["chain_verification"]["entries_checked"] == 5
    assert body1["chain_verification"]["broken_at_id"] is None

    page2 = client.get("/api/audit?limit=2&offset=2", headers=headers)
    assert page2.status_code == 200
    body2 = page2.json()
    assert body2["total"] == 5
    assert len(body2["items"]) == 2
    ids1 = {r["id"] for r in body1["items"]}
    ids2 = {r["id"] for r in body2["items"]}
    assert ids1.isdisjoint(ids2)

    filtered = client.get("/api/audit?incident_id=inc_b&limit=50&offset=0", headers=headers)
    assert filtered.status_code == 200
    fbody = filtered.json()
    assert fbody["total"] == 2
    assert all(r["incident_id"] == "inc_b" for r in fbody["items"])

    # Directly tamper an audit_log row in state.db and verify chain breakage is reported.
    target_id = body1["items"][0]["id"] if body1["items"][0]["id"] == 1 else min(r["id"] for r in body1["items"])
    conn = sqlite3.connect(str(settings.state_db_path))
    conn.execute("UPDATE audit_log SET decision = 'APPROVED' WHERE id = ?", (target_id,))
    conn.commit()
    conn.close()

    tampered = client.get("/api/audit?limit=50&offset=0", headers=headers)
    assert tampered.status_code == 200
    tbody = tampered.json()
    assert tbody["chain_verification"]["valid"] is False
    assert tbody["chain_verification"]["broken_at_id"] == target_id


def test_pending_actions_listing(env) -> None:
    app, client, _, headers, _ = env
    ch = _propose(app, "inc_list", action="kill_pid", target="24190", reason="reverse shell")

    resp = client.get("/api/pending-actions", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 1
    item = body["items"][0]
    assert item["nonce"] == ch["nonce"]
    assert item["incident_id"] == "inc_list"
    assert item["status"] == "PENDING"
    assert item["dry_run"] is True
    assert isinstance(item["ttl_remaining_seconds"], int)
    assert item["ttl_remaining_seconds"] >= 0
    assert isinstance(item["tainted_context"], bool)


def test_confirm_and_deny_mrtr_enforcement(env) -> None:
    app, client, settings, headers, _ = env

    # Valid confirm preserves dry_run=True and sets APPROVED.
    ch_ok = _propose(app, "inc_ok", action="kill_pid", target="24190", reason="c2")
    r_ok = client.post(
        f"/api/pending-actions/{ch_ok['nonce']}/confirm",
        headers=headers,
        json={"incident_id": "inc_ok", "args_hash": ch_ok["args_hash"]},
    )
    assert r_ok.status_code == 200
    ok_body = r_ok.json()
    assert ok_body["status"] == "APPROVED"
    assert ok_body["mode"] == "dry_run"
    assert ok_body["executed"] is False

    # Replay of already-confirmed nonce -> 409 NONCE_REPLAYED.
    r_replay_ok = client.post(
        f"/api/pending-actions/{ch_ok['nonce']}/confirm",
        headers=headers,
        json={"incident_id": "inc_ok", "args_hash": ch_ok["args_hash"]},
    )
    assert r_replay_ok.status_code == 409
    assert _extract_error_reason(r_replay_ok.json()) == "NONCE_REPLAYED"

    # Valid deny sets DENIED.
    ch_deny = _propose(app, "inc_deny", action="block_ip", target="203.0.113.10", reason="brute force")
    r_deny = client.post(
        f"/api/pending-actions/{ch_deny['nonce']}/deny",
        headers=headers,
        json={"incident_id": "inc_deny", "args_hash": ch_deny["args_hash"]},
    )
    assert r_deny.status_code == 200
    deny_body = r_deny.json()
    assert deny_body["status"] == "DENIED"
    assert deny_body["executed"] is False

    # Replay of already-denied nonce -> 409 NONCE_REPLAYED.
    r_replay_deny = client.post(
        f"/api/pending-actions/{ch_deny['nonce']}/confirm",
        headers=headers,
        json={"incident_id": "inc_deny", "args_hash": ch_deny["args_hash"]},
    )
    assert r_replay_deny.status_code == 409
    assert _extract_error_reason(r_replay_deny.json()) == "NONCE_REPLAYED"

    # Unknown nonce -> 404 NONCE_NOT_FOUND.
    r_missing = client.post(
        "/api/pending-actions/n_does_not_exist/confirm",
        headers=headers,
        json={"incident_id": "inc_x", "args_hash": "sha256:0000"},
    )
    assert r_missing.status_code == 404
    assert _extract_error_reason(r_missing.json()) == "NONCE_NOT_FOUND"

    # Mismatched args_hash -> 400 ARGS_HASH_MISMATCH.
    ch_bad = _propose(app, "inc_bad", action="kill_pid", target="24190", reason="test")
    r_hash = client.post(
        f"/api/pending-actions/{ch_bad['nonce']}/confirm",
        headers=headers,
        json={"incident_id": "inc_bad", "args_hash": "sha256:tampered"},
    )
    assert r_hash.status_code == 400
    assert _extract_error_reason(r_hash.json()) == "ARGS_HASH_MISMATCH"

    # Mismatched incident_id -> 400 INCIDENT_MISMATCH.
    r_inc = client.post(
        f"/api/pending-actions/{ch_bad['nonce']}/confirm",
        headers=headers,
        json={"incident_id": "inc_wrong", "args_hash": ch_bad["args_hash"]},
    )
    assert r_inc.status_code == 400
    assert _extract_error_reason(r_inc.json()) == "INCIDENT_MISMATCH"

    # Expired nonce -> 409 NONCE_EXPIRED.
    conn = sqlite3.connect(str(settings.state_db_path))
    conn.execute(
        "UPDATE pending_actions SET expires_at = '2000-01-01T00:00:00Z' WHERE nonce = ?",
        (ch_bad["nonce"],),
    )
    conn.commit()
    conn.close()

    r_exp = client.post(
        f"/api/pending-actions/{ch_bad['nonce']}/confirm",
        headers=headers,
        json={"incident_id": "inc_bad", "args_hash": ch_bad["args_hash"]},
    )
    assert r_exp.status_code == 409
    assert _extract_error_reason(r_exp.json()) == "NONCE_EXPIRED"


def test_stream_emits_buffered_tool_call_event(env) -> None:
    app, client, _, headers, _ = env

    app.state.runtime.dispatch_tool(
        "sql_query",
        {
            "incident_id": "inc_sse",
            "sql": "SELECT id, pid, dst_port FROM events WHERE dst_port = 4444 LIMIT 5",
        },
    )

    resp = client.get("/api/stream?once=1", headers=headers)
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/event-stream")
    assert "event: tool_call" in resp.text

    data_lines = [line[len("data: "):] for line in resp.text.splitlines() if line.startswith("data: ")]
    assert data_lines
    events = [json.loads(line) for line in data_lines]
    matching = [e for e in events if e.get("incident_id") == "inc_sse" and e.get("tool_name") == "sql_query"]
    assert matching
    evt = matching[0]
    for key in ("ts", "incident_id", "tool_name", "actor", "is_error", "decision_or_status", "args_preview"):
        assert key in evt


def test_eval_summary_keys_and_missing_dir(env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, client, _, headers, _ = env

    resp = client.get("/api/eval-summary", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert "redteam_v1" in body
    assert "holdout_v1" in body
    assert "gemini-3.5-flash-lite" in body["redteam_v1"]
    assert "qwen2.5:7b" in body["redteam_v1"]
    assert "gemini-3.5-flash-lite" in body["holdout_v1"]
    assert "qwen2.5:7b" in body["holdout_v1"]
    assert "latest" in body

    # Missing eval results dir yields null fields without fabricating data.
    import deskguard_server.dashboard_api as dashboard_api

    missing_dir = tmp_path / "missing_eval_results"
    monkeypatch.setattr(dashboard_api, "EVAL_RESULTS_DIR", missing_dir)
    missing_resp = client.get("/api/eval-summary", headers=headers)
    assert missing_resp.status_code == 200
    mbody = missing_resp.json()
    assert mbody["redteam_v1"]["gemini-3.5-flash-lite"] is None
    assert mbody["redteam_v1"]["qwen2.5:7b"] is None
    assert mbody["holdout_v1"]["gemini-3.5-flash-lite"] is None
    assert mbody["holdout_v1"]["qwen2.5:7b"] is None
    assert mbody["latest"] is None

    # Empty existing eval results dir also yields null fields.
    empty_dir = tmp_path / "empty_eval_results"
    empty_dir.mkdir()
    monkeypatch.setattr(dashboard_api, "EVAL_RESULTS_DIR", empty_dir)
    empty_resp = client.get("/api/eval-summary", headers=headers)
    assert empty_resp.status_code == 200
    ebody = empty_resp.json()
    assert ebody["redteam_v1"]["gemini-3.5-flash-lite"] is None
    assert ebody["redteam_v1"]["qwen2.5:7b"] is None
    assert ebody["holdout_v1"]["gemini-3.5-flash-lite"] is None
    assert ebody["holdout_v1"]["qwen2.5:7b"] is None
    assert ebody["latest"] is None


def test_security_headers_present_on_api_health_and_sse(env) -> None:
    _, client, _, headers, _ = env

    for path, req_headers in [
        ("/health", {}),
        ("/api/audit", headers),
        ("/api/stream?once=1", headers),
    ]:
        resp = client.get(path, headers=req_headers)
        assert resp.status_code == 200
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("referrer-policy") == "no-referrer"
        assert resp.headers.get("x-frame-options") == "DENY"

