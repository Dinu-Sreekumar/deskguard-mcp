"""Optional fail-silent bridge to DevDesk (NetWatch :8766 and workpulse.db RO)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import httpx

from shared.config import DeskGuardSettings
from shared.db import AuditStore
from shared.sanitize import sanitize_value, wrap_untrusted
from shared.schemas import EvidenceEnvelope, new_id, sha256_prefixed


def fetch_netwatch_snapshot(
    *,
    settings: DeskGuardSettings,
    audit_store: AuditStore,
    incident_id: str,
    port: int | None = None,
    actor: str = "agent:forensics",
) -> EvidenceEnvelope:
    """300ms fail-silent HTTP GET to DevDesk NetWatch (:8766/api/v1/scan)."""
    timeout_s = max(0.05, settings.netwatch_timeout_ms / 1000.0)
    params = {"port": str(port)} if port is not None else {}
    rows: list[dict[str, Any]] = []
    source = "netwatch:unavailable"
    tainted = False

    try:
        resp = httpx.get(settings.netwatch_url, params=params, timeout=timeout_s)
        if resp.status_code == 200:
            payload = resp.json()
            raw_items = payload.get("sockets", payload) if isinstance(payload, dict) else payload
            if isinstance(raw_items, list):
                for item in raw_items[:200]:
                    if isinstance(item, dict):
                        cleaned = sanitize_value(item, wrap_strings=False)
                        if "raw_message" in cleaned and isinstance(cleaned["raw_message"], str):
                            cleaned["raw_message"] = wrap_untrusted(cleaned["raw_message"])
                        rows.append(cleaned)
                source = "netwatch:api"
                tainted = bool(rows)
            elif isinstance(raw_items, dict):
                rows.append(sanitize_value(raw_items, wrap_strings=False))
                source = "netwatch:api"
                tainted = True
    except Exception:
        # Strict fail-silent per spec when DevDesk NetWatch is offline
        rows = []
        source = "netwatch:unavailable"
        tainted = False

    evidence_id = new_id("ev")
    envelope = EvidenceEnvelope(
        evidence_id=evidence_id,
        incident_id=incident_id,
        source=source,
        query_hash=sha256_prefixed({"url": settings.netwatch_url, "port": port}),
        tainted=tainted,
        taint_fields=["raw_message"] if tainted else [],
        rows=rows,
    )
    audit_store.record_evidence(envelope)
    audit_store.append(
        incident_id=incident_id,
        evidence_id=evidence_id,
        tool_name="netwatch_snapshot",
        actor=actor,
        decision="ALLOWED",
        tainted_context=tainted,
        details={"source": source, "rows": len(rows)},
    )
    return envelope


def read_workpulse_snapshot(db_path: Path | None, limit: int = 20) -> list[dict[str, Any]]:
    """Optional read-only snapshot from DevDesk workpulse.db."""
    if not db_path or not db_path.is_file():
        return []
    uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON;")
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' LIMIT 10"
            ).fetchall()
        ]
        if not tables:
            return []
        target = tables[0]
        rows = conn.execute(f'SELECT * FROM "{target}" LIMIT ?', (limit,)).fetchall()
        return [dict(r) for r in rows]
    except Exception:
        return []
    finally:
        if conn is not None:
            conn.close()
