"""Optional fail-silent bridge to DevDesk (NetWatch :8766, Vault :8765, WorkPulse DB)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import quote

import psutil

from shared.config import DeskGuardSettings
from shared.db import AuditStore
from shared.devdesk_client import (
    fetch_netwatch_ports,
    fetch_workpulse_active_sprint,
)
from shared.sanitize import sanitize_text, sanitize_value, wrap_untrusted
from shared.schemas import AuditDecision, EvidenceEnvelope, new_id, sha256_prefixed

_MAX_ROWS = 200


def _local_procfs_snapshot(*, port: int | None = None, limit: int = _MAX_ROWS) -> list[dict[str, Any]]:
    """Fallback local socket snapshot via psutil/procfs when NetWatch is offline."""
    rows: list[dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        return rows

    for conn in conns:
        if len(rows) >= limit:
            break
        laddr_ip = conn.laddr.ip if conn.laddr else None
        laddr_port = conn.laddr.port if conn.laddr else None
        raddr_ip = conn.raddr.ip if conn.raddr else None
        raddr_port = conn.raddr.port if conn.raddr else None
        match_port = laddr_port if laddr_port is not None else raddr_port
        if port is not None and laddr_port != port and raddr_port != port:
            continue

        proc_name: str | None = None
        proc_user: str | None = None
        if conn.pid:
            try:
                proc = psutil.Process(conn.pid)
                proc_name = proc.name()
                proc_user = proc.username()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = "restricted"

        raw_msg = (
            f"local socket status={conn.status} laddr={laddr_ip}:{laddr_port} "
            f"raddr={raddr_ip}:{raddr_port} pid={conn.pid}"
        )
        rows.append(
            sanitize_value(
                {
                    "port": match_port,
                    "ip": laddr_ip,
                    "remote_ip": raddr_ip,
                    "remote_port": raddr_port,
                    "status": conn.status,
                    "pid": conn.pid,
                    "process_name": proc_name,
                    "process_user": proc_user,
                    "in_use": True,
                    "raw_message": wrap_untrusted(raw_msg),
                },
                wrap_strings=False,
            )
        )
    return rows


def fetch_netwatch_snapshot(
    *,
    settings: DeskGuardSettings,
    audit_store: AuditStore,
    incident_id: str,
    port: int | None = None,
    actor: str = "agent:forensics",
) -> EvidenceEnvelope:
    """Prefer live DevDesk NetWatch (:8766), falling back cleanly to local procfs."""
    timeout_ms = max(50, int(getattr(settings, "devdesk_timeout_ms", settings.netwatch_timeout_ms)))
    rows: list[dict[str, Any]] = []
    source = "local:procfs"
    tainted = False
    audit_decision: AuditDecision = "ALLOWED"
    netwatch_status: dict[str, Any] = {"available": False}
    ssrf_blocked = False

    try:
        nw = fetch_netwatch_ports(
            base_url=settings.netwatch_url,
            port=port,
            timeout_ms=timeout_ms,
        )
    except ValueError as exc:
        nw = {"available": False, "reason": f"ssrf_blocked: {sanitize_text(str(exc), max_length=160)}", "ports": []}
        ssrf_blocked = True
        audit_decision = "DENIED"

    if nw.get("available"):
        raw_ports = nw.get("ports", [])
        if isinstance(raw_ports, list):
            for item in raw_ports[:_MAX_ROWS]:
                if not isinstance(item, dict):
                    continue
                cleaned = sanitize_value(item, wrap_strings=False)
                raw_msg = (
                    f"netwatch port={cleaned.get('port')} ip={cleaned.get('ip')} "
                    f"in_use={cleaned.get('in_use')} pid={cleaned.get('pid')} "
                    f"proc={cleaned.get('process_name')}"
                )
                cleaned["raw_message"] = wrap_untrusted(raw_msg)
                rows.append(cleaned)
        source = "devdesk:netwatch"
        tainted = bool(rows)
        netwatch_status = {
            "available": True,
            "source": "devdesk:netwatch",
            "rows": len(rows),
        }
    else:
        netwatch_status = {
            "available": False,
            "reason": str(nw.get("reason", "offline")),
            "fallback": "local:procfs",
        }
        rows = _local_procfs_snapshot(port=port, limit=_MAX_ROWS)
        source = "local:procfs"
        tainted = bool(rows)

    workpulse_status: dict[str, Any]
    try:
        wp = fetch_workpulse_active_sprint(
            base_url=getattr(settings, "workpulse_url", None),
            db_path=settings.devdesk_workpulse_db,
            timeout_ms=timeout_ms,
        )
        session = wp.get("session")
        workpulse_status = {
            "available": bool(wp.get("available")),
            "source": wp.get("source"),
            "active_sprint": session.get("title") if isinstance(session, dict) else None,
        }
        if not wp.get("available"):
            workpulse_status["reason"] = str(wp.get("reason", "offline"))
    except ValueError as exc:
        workpulse_status = {
            "available": False,
            "reason": f"ssrf_blocked: {sanitize_text(str(exc), max_length=160)}",
        }

    devdesk_status = {
        "netwatch": netwatch_status,
        "workpulse": workpulse_status,
    }

    evidence_id = new_id("ev")
    envelope = EvidenceEnvelope(
        evidence_id=evidence_id,
        incident_id=incident_id,
        source=source,
        query_hash=sha256_prefixed({"url": settings.netwatch_url, "port": port}),
        tainted=tainted,
        taint_fields=["raw_message"] if tainted else [],
        rows=rows,
        truncated=len(rows) >= _MAX_ROWS,
        devdesk_status=devdesk_status,
    )
    audit_store.record_evidence(envelope)
    audit_store.append(
        incident_id=incident_id,
        evidence_id=evidence_id,
        tool_name="netwatch_snapshot",
        actor=actor,
        decision=audit_decision,
        tainted_context=tainted,
        details={
            "source": source,
            "rows": len(rows),
            "devdesk_live": bool(netwatch_status.get("available")),
            "ssrf_blocked": ssrf_blocked,
        },
    )
    return envelope


def read_workpulse_snapshot(db_path: Path | None, limit: int = 20) -> list[dict[str, Any]]:
    """Optional read-only snapshot from DevDesk workpulse.db."""
    if not db_path or not db_path.is_file():
        return []
    uri = f"file:{quote(db_path.resolve().as_posix(), safe='/:')}?mode=ro"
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
