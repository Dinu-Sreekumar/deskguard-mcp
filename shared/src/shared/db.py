"""Split SQLite storage layer: telemetry.db (events) and state.db (audit/MRTR/evidence)."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shared.schemas import (
    AuditDecision,
    AuditEntry,
    EvidenceEnvelope,
    canonical_json,
    sha256_prefixed,
    utc_now_iso,
)

TELEMETRY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts DATETIME DEFAULT CURRENT_TIMESTAMP,
    source TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'INFO',
    pid INTEGER DEFAULT NULL,
    src_ip TEXT DEFAULT NULL,
    dst_port INTEGER DEFAULT NULL,
    raw_message TEXT NOT NULL,
    parsed_json TEXT DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
CREATE INDEX IF NOT EXISTS idx_events_pid ON events(pid);
CREATE INDEX IF NOT EXISTS idx_events_dst_port ON events(dst_port);
"""

STATE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts DATETIME DEFAULT CURRENT_TIMESTAMP,
    incident_id TEXT NOT NULL,
    evidence_id TEXT DEFAULT NULL,
    tool_name TEXT NOT NULL,
    actor TEXT NOT NULL,
    decision TEXT NOT NULL,
    tainted_context INTEGER NOT NULL DEFAULT 0,
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_actions (
    nonce TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    args_hash TEXT NOT NULL,
    command_preview TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    tainted_context INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'PENDING',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_store (
    evidence_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    source TEXT NOT NULL,
    query_hash TEXT NOT NULL,
    tainted INTEGER NOT NULL DEFAULT 1,
    taint_fields_json TEXT NOT NULL DEFAULT '[]',
    rows_json TEXT NOT NULL DEFAULT '[]',
    truncated INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_log(incident_id);
CREATE INDEX IF NOT EXISTS idx_pending_incident ON pending_actions(incident_id);
CREATE INDEX IF NOT EXISTS idx_evidence_incident ON evidence_store(incident_id);
"""


def _apply_wal_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA synchronous = NORMAL;")


def _ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass


def init_telemetry_db(path: Path) -> Path:
    """Create/initialize WAL-mode telemetry.db (events only)."""
    _ensure_parent(path)
    conn = sqlite3.connect(str(path), timeout=5.0)
    try:
        _apply_wal_pragmas(conn)
        conn.executescript(TELEMETRY_SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()
    return path


def init_state_db(path: Path) -> Path:
    """Create/initialize WAL-mode state.db (audit_log, pending_actions, evidence_store)."""
    _ensure_parent(path)
    conn = sqlite3.connect(str(path), timeout=5.0)
    try:
        _apply_wal_pragmas(conn)
        conn.executescript(STATE_SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()
    return path


@dataclass
class ChainVerificationResult:
    valid: bool
    entries_checked: int
    broken_at_id: int | None = None
    reason: str = ""


class AuditStore:
    """Thread-safe hash-chained audit log and evidence repository backed by state.db."""

    def __init__(self, state_db_path: Path, audit_jsonl_path: Path | None = None) -> None:
        self.state_db_path = Path(state_db_path)
        self.audit_jsonl_path = Path(audit_jsonl_path) if audit_jsonl_path else None
        self._lock = threading.Lock()
        init_state_db(self.state_db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.state_db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    def _compute_entry_hash(
        self,
        prev_hash: str,
        ts: str,
        incident_id: str,
        evidence_id: str | None,
        tool_name: str,
        actor: str,
        decision: str,
        tainted_context: bool,
        details: dict[str, Any] | None = None,
    ) -> str:
        # Hash links prev_hash + immutable fields. When verifying from DB alone,
        # details are folded into the payload hash recorded at write time only if
        # we verify strictly via chain_material. Store exact deterministic fields!
        material = {
            "prev_hash": prev_hash,
            "ts": ts,
            "incident_id": incident_id,
            "evidence_id": evidence_id,
            "tool_name": tool_name,
            "actor": actor,
            "decision": decision,
            "tainted_context": int(bool(tainted_context)),
        }
        return sha256_prefixed(material)

    def append(
        self,
        *,
        incident_id: str,
        tool_name: str,
        actor: str,
        decision: AuditDecision,
        tainted_context: bool = False,
        evidence_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditEntry:
        ts = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    "SELECT payload_hash FROM audit_log ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = str(row["payload_hash"]) if row else "GENESIS"
                payload_hash = self._compute_entry_hash(
                    prev_hash=prev_hash,
                    ts=ts,
                    incident_id=incident_id,
                    evidence_id=evidence_id,
                    tool_name=tool_name,
                    actor=actor,
                    decision=decision,
                    tainted_context=tainted_context,
                    details=details,
                )
                cur = conn.execute(
                    """
                    INSERT INTO audit_log
                        (ts, incident_id, evidence_id, tool_name, actor, decision,
                         tainted_context, payload_hash, prev_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts,
                        incident_id,
                        evidence_id,
                        tool_name,
                        actor,
                        decision,
                        int(bool(tainted_context)),
                        payload_hash,
                        prev_hash,
                    ),
                )
                entry_id = int(cur.lastrowid)
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

        entry = AuditEntry(
            id=entry_id,
            ts=ts,
            incident_id=incident_id,
            evidence_id=evidence_id,
            tool_name=tool_name,
            actor=actor,
            decision=decision,
            tainted_context=bool(tainted_context),
            payload_hash=payload_hash,
            prev_hash=prev_hash,
        )
        if self.audit_jsonl_path:
            self._append_jsonl(entry, details=details)
        return entry

    def _append_jsonl(self, entry: AuditEntry, details: dict[str, Any] | None = None) -> None:
        assert self.audit_jsonl_path is not None
        self.audit_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        record = entry.model_dump()
        if details:
            record["details"] = details
        with self._lock:
            with self.audit_jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(canonical_json(record) + "\n")

    def list_entries(self, incident_id: str | None = None) -> list[AuditEntry]:
        conn = self._connect()
        try:
            if incident_id:
                rows = conn.execute(
                    "SELECT * FROM audit_log WHERE incident_id = ? ORDER BY id ASC",
                    (incident_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
            return [
                AuditEntry(
                    id=int(r["id"]),
                    ts=str(r["ts"]),
                    incident_id=str(r["incident_id"]),
                    evidence_id=r["evidence_id"],
                    tool_name=str(r["tool_name"]),
                    actor=str(r["actor"]),
                    decision=str(r["decision"]),  # type: ignore[arg-type]
                    tainted_context=bool(r["tainted_context"]),
                    payload_hash=str(r["payload_hash"]),
                    prev_hash=str(r["prev_hash"]),
                )
                for r in rows
            ]
        finally:
            conn.close()

    def verify_chain(self) -> ChainVerificationResult:
        entries = self.list_entries()
        expected_prev = "GENESIS"
        for entry in entries:
            if entry.prev_hash != expected_prev:
                return ChainVerificationResult(
                    valid=False,
                    entries_checked=len(entries),
                    broken_at_id=entry.id,
                    reason=f"prev_hash mismatch at id={entry.id}",
                )
            recomputed = self._compute_entry_hash(
                prev_hash=entry.prev_hash,
                ts=entry.ts,
                incident_id=entry.incident_id,
                evidence_id=entry.evidence_id,
                tool_name=entry.tool_name,
                actor=entry.actor,
                decision=entry.decision,
                tainted_context=entry.tainted_context,
            )
            if entry.payload_hash != recomputed:
                return ChainVerificationResult(
                    valid=False,
                    entries_checked=len(entries),
                    broken_at_id=entry.id,
                    reason=f"payload_hash mismatch at id={entry.id}",
                )
            expected_prev = entry.payload_hash
        return ChainVerificationResult(valid=True, entries_checked=len(entries))

    def incident_is_tainted(self, incident_id: str) -> bool:
        conn = self._connect()
        try:
            audit_hit = conn.execute(
                "SELECT 1 FROM audit_log WHERE incident_id = ? AND tainted_context = 1 LIMIT 1",
                (incident_id,),
            ).fetchone()
            if audit_hit:
                return True
            ev_hit = conn.execute(
                "SELECT 1 FROM evidence_store WHERE incident_id = ? AND tainted = 1 LIMIT 1",
                (incident_id,),
            ).fetchone()
            return bool(ev_hit)
        finally:
            conn.close()

    def record_evidence(self, envelope: EvidenceEnvelope) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO evidence_store
                        (evidence_id, incident_id, source, query_hash, tainted,
                         taint_fields_json, rows_json, truncated, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        envelope.evidence_id,
                        envelope.incident_id,
                        envelope.source,
                        envelope.query_hash,
                        int(bool(envelope.tainted)),
                        json.dumps(envelope.taint_fields),
                        json.dumps(envelope.rows, default=str),
                        int(bool(envelope.truncated)),
                        envelope.created_at,
                    ),
                )
            finally:
                conn.close()

    def get_evidence(self, incident_id: str, evidence_id: str) -> EvidenceEnvelope | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM evidence_store WHERE incident_id = ? AND evidence_id = ?",
                (incident_id, evidence_id),
            ).fetchone()
            if not row:
                return None
            return EvidenceEnvelope(
                evidence_id=str(row["evidence_id"]),
                incident_id=str(row["incident_id"]),
                source=str(row["source"]),
                query_hash=str(row["query_hash"]),
                tainted=bool(row["tainted"]),
                taint_fields=json.loads(str(row["taint_fields_json"])),
                rows=json.loads(str(row["rows_json"])),
                truncated=bool(row["truncated"]),
                created_at=str(row["created_at"]),
            )
        finally:
            conn.close()

    def list_evidence(self, incident_id: str) -> list[EvidenceEnvelope]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM evidence_store WHERE incident_id = ? ORDER BY created_at ASC",
                (incident_id,),
            ).fetchall()
            return [
                EvidenceEnvelope(
                    evidence_id=str(row["evidence_id"]),
                    incident_id=str(row["incident_id"]),
                    source=str(row["source"]),
                    query_hash=str(row["query_hash"]),
                    tainted=bool(row["tainted"]),
                    taint_fields=json.loads(str(row["taint_fields_json"])),
                    rows=json.loads(str(row["rows_json"])),
                    truncated=bool(row["truncated"]),
                    created_at=str(row["created_at"]),
                )
                for row in rows
            ]
        finally:
            conn.close()
