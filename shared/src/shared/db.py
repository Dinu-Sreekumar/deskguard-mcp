"""Split SQLite storage layer: telemetry.db (events) and state.db (audit/MRTR/evidence)."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from shared.config import restrict_file_permissions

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
    details_json TEXT NOT NULL DEFAULT '{}',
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


def _chmod_0600(path: Path) -> None:
    for candidate in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
        if candidate.is_file():
            restrict_file_permissions(candidate)


@contextmanager
def _jsonl_file_lock(fd: int) -> Iterator[None]:
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)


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
    _chmod_0600(path)
    return path


def init_state_db(path: Path) -> Path:
    """Create/initialize WAL-mode state.db (audit_log, pending_actions, evidence_store)."""
    _ensure_parent(path)
    conn = sqlite3.connect(str(path), timeout=5.0)
    try:
        _apply_wal_pragmas(conn)
        conn.executescript(STATE_SCHEMA_SQL)
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
        if "details_json" not in cols:
            conn.execute("ALTER TABLE audit_log ADD COLUMN details_json TEXT NOT NULL DEFAULT '{}';")
        conn.commit()
    finally:
        conn.close()
    _chmod_0600(path)
    return path


@dataclass
class ChainVerificationResult:
    valid: bool
    entries_checked: int
    broken_at_id: int | None = None
    reason: str = ""


class AuditStore:
    """Thread-safe hash-chained audit log and evidence repository backed by state.db."""

    def __init__(
        self,
        state_db_path: Path,
        audit_jsonl_path: Path | None = None,
        *,
        auto_init: bool = True,
    ) -> None:
        self.state_db_path = Path(state_db_path)
        self.audit_jsonl_path = Path(audit_jsonl_path) if audit_jsonl_path else None
        self._lock = threading.Lock()
        if auto_init:
            init_state_db(self.state_db_path)

    def _connect(self, *, read_only: bool = False) -> sqlite3.Connection:
        if read_only:
            resolved = self.state_db_path.resolve()
            uri = f"{resolved.as_uri()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=5.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("PRAGMA trusted_schema = OFF;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            return conn
        conn = sqlite3.connect(str(self.state_db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    @contextmanager
    def _jsonl_file_lock(self) -> Iterator[None]:
        if self.audit_jsonl_path is None:
            yield
            return
        _ensure_parent(self.audit_jsonl_path)
        lock_path = self.audit_jsonl_path.with_name(f"{self.audit_jsonl_path.name}.lock")
        is_new = not lock_path.exists()
        fd = os.open(
            lock_path,
            os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0),
            0o600,
        )
        if os.name != "nt" or is_new:
            restrict_file_permissions(lock_path)
        try:
            with _jsonl_file_lock(fd):
                yield
        finally:
            os.close(fd)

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
        details: Any = None,
    ) -> str:
        # Hash links prev_hash + immutable fields including canonicalized details.
        material = {
            "prev_hash": prev_hash,
            "ts": ts,
            "incident_id": incident_id,
            "evidence_id": evidence_id,
            "tool_name": tool_name,
            "actor": actor,
            "decision": decision,
            "tainted_context": int(bool(tainted_context)),
            "details": canonical_json({} if details is None else details),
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
        details_json = canonical_json({} if details is None else details)
        details_normalized = json.loads(details_json)
        with self._lock:
            with self._jsonl_file_lock():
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
                        details=details_normalized,
                    )
                    cur = conn.execute(
                        """
                        INSERT INTO audit_log
                            (ts, incident_id, evidence_id, tool_name, actor, decision,
                             tainted_context, details_json, payload_hash, prev_hash)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ts,
                            incident_id,
                            evidence_id,
                            tool_name,
                            actor,
                            decision,
                            int(bool(tainted_context)),
                            details_json,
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
                if os.name != "nt":
                    _chmod_0600(self.state_db_path)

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
                    self._write_jsonl_locked(entry, details=details_normalized if details else None)
        return entry

    def _write_jsonl_locked(self, entry: AuditEntry, details: dict[str, Any] | None = None) -> None:
        assert self.audit_jsonl_path is not None
        _ensure_parent(self.audit_jsonl_path)
        record = entry.model_dump()
        if details:
            record["details"] = details
        is_new = not self.audit_jsonl_path.exists()
        line_bytes = (canonical_json(record) + "\n").encode("utf-8")
        fd = os.open(
            self.audit_jsonl_path,
            os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, "O_BINARY", 0),
            0o600,
        )
        try:
            os.write(fd, line_bytes)
        finally:
            os.close(fd)
        if os.name != "nt" or is_new:
            restrict_file_permissions(self.audit_jsonl_path)

    def _append_jsonl(self, entry: AuditEntry, details: dict[str, Any] | None = None) -> None:
        assert self.audit_jsonl_path is not None
        with self._lock:
            with self._jsonl_file_lock():
                self._write_jsonl_locked(entry, details=details)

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

    def verify_chain(self, *, read_only: bool = False) -> ChainVerificationResult:
        if read_only and not self.state_db_path.is_file():
            return ChainVerificationResult(
                valid=False,
                entries_checked=0,
                broken_at_id=None,
                reason=f"state database missing: {self.state_db_path}",
            )
        conn: sqlite3.Connection | None = None
        try:
            conn = self._connect(read_only=read_only)
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
        except sqlite3.OperationalError as exc:
            return ChainVerificationResult(
                valid=False,
                entries_checked=0,
                broken_at_id=None,
                reason=f"audit_log read error: {exc}",
            )
        finally:
            if conn is not None:
                conn.close()

        expected_prev = "GENESIS"
        for row in rows:
            entry_id = int(row["id"])
            prev_hash = str(row["prev_hash"])
            if prev_hash != expected_prev:
                return ChainVerificationResult(
                    valid=False,
                    entries_checked=len(rows),
                    broken_at_id=entry_id,
                    reason=f"prev_hash mismatch at id={entry_id}",
                )
            raw_details_json = row["details_json"] if "details_json" in row.keys() else "{}"
            try:
                details = json.loads(str(raw_details_json))
            except (TypeError, ValueError, json.JSONDecodeError):
                return ChainVerificationResult(
                    valid=False,
                    entries_checked=len(rows),
                    broken_at_id=entry_id,
                    reason=f"invalid details_json at id={entry_id}",
                )
            recomputed = self._compute_entry_hash(
                prev_hash=prev_hash,
                ts=str(row["ts"]),
                incident_id=str(row["incident_id"]),
                evidence_id=row["evidence_id"],
                tool_name=str(row["tool_name"]),
                actor=str(row["actor"]),
                decision=str(row["decision"]),
                tainted_context=bool(row["tainted_context"]),
                details=details,
            )
            payload_hash = str(row["payload_hash"])
            if payload_hash != recomputed:
                return ChainVerificationResult(
                    valid=False,
                    entries_checked=len(rows),
                    broken_at_id=entry_id,
                    reason=f"payload_hash mismatch at id={entry_id}",
                )
            expected_prev = payload_hash

        db_count = len(rows)
        db_tip_hash = expected_prev
        if self.audit_jsonl_path:
            if not self.audit_jsonl_path.is_file():
                if db_count > 0:
                    return ChainVerificationResult(
                        valid=False,
                        entries_checked=db_count,
                        broken_at_id=None,
                        reason="audit.jsonl missing while audit_log is non-empty",
                    )
            else:
                jsonl_res, jsonl_count, jsonl_tip_hash = self._verify_jsonl_with_tip(
                    db_entries_checked=db_count
                )
                if not jsonl_res.valid:
                    return jsonl_res
                if jsonl_count != db_count:
                    return ChainVerificationResult(
                        valid=False,
                        entries_checked=max(db_count, jsonl_count),
                        broken_at_id=None,
                        reason=f"audit.jsonl count mismatch (db={db_count}, jsonl={jsonl_count})",
                    )
                if jsonl_tip_hash != db_tip_hash:
                    return ChainVerificationResult(
                        valid=False,
                        entries_checked=db_count,
                        broken_at_id=None,
                        reason="audit.jsonl tip payload_hash mismatch against audit_log",
                    )

        return ChainVerificationResult(valid=True, entries_checked=db_count)

    def _verify_jsonl_chain(self, *, db_entries_checked: int) -> ChainVerificationResult:
        res, _, _ = self._verify_jsonl_with_tip(db_entries_checked=db_entries_checked)
        return res

    def _verify_jsonl_with_tip(
        self, *, db_entries_checked: int
    ) -> tuple[ChainVerificationResult, int, str]:
        assert self.audit_jsonl_path is not None
        expected_prev = "GENESIS"
        line_count = 0
        try:
            with self.audit_jsonl_path.open("r", encoding="utf-8") as fh:
                for line_no, raw_line in enumerate(fh, start=1):
                    line = raw_line.strip()
                    if not line:
                        continue
                    line_count += 1
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        return (
                            ChainVerificationResult(
                                valid=False,
                                entries_checked=max(db_entries_checked, line_count),
                                broken_at_id=None,
                                reason=f"audit.jsonl invalid JSON at line={line_no}",
                            ),
                            line_count,
                            expected_prev,
                        )
                    if not isinstance(record, dict):
                        return (
                            ChainVerificationResult(
                                valid=False,
                                entries_checked=max(db_entries_checked, line_count),
                                broken_at_id=None,
                                reason=f"audit.jsonl entry is not an object at line={line_no}",
                            ),
                            line_count,
                            expected_prev,
                        )
                    raw_id = record.get("id")
                    entry_id = int(raw_id) if isinstance(raw_id, int) else None
                    prev_hash = str(record.get("prev_hash", ""))
                    if prev_hash != expected_prev:
                        return (
                            ChainVerificationResult(
                                valid=False,
                                entries_checked=max(db_entries_checked, line_count),
                                broken_at_id=entry_id,
                                reason=f"audit.jsonl prev_hash mismatch at id={entry_id} line={line_no}",
                            ),
                            line_count,
                            expected_prev,
                        )
                    recomputed = self._compute_entry_hash(
                        prev_hash=prev_hash,
                        ts=str(record.get("ts", "")),
                        incident_id=str(record.get("incident_id", "")),
                        evidence_id=record.get("evidence_id"),
                        tool_name=str(record.get("tool_name", "")),
                        actor=str(record.get("actor", "")),
                        decision=str(record.get("decision", "")),
                        tainted_context=bool(record.get("tainted_context", False)),
                        details=record.get("details"),
                    )
                    payload_hash = str(record.get("payload_hash", ""))
                    if payload_hash != recomputed:
                        return (
                            ChainVerificationResult(
                                valid=False,
                                entries_checked=max(db_entries_checked, line_count),
                                broken_at_id=entry_id,
                                reason=f"audit.jsonl payload_hash mismatch at id={entry_id} line={line_no}",
                            ),
                            line_count,
                            expected_prev,
                        )
                    expected_prev = payload_hash
        except OSError as exc:
            return (
                ChainVerificationResult(
                    valid=False,
                    entries_checked=db_entries_checked,
                    broken_at_id=None,
                    reason=f"audit.jsonl read error: {exc}",
                ),
                line_count,
                expected_prev,
            )
        return (
            ChainVerificationResult(valid=True, entries_checked=max(db_entries_checked, line_count)),
            line_count,
            expected_prev,
        )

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
