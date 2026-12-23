"""Tests for read-only sql_query, AST guard, set_authorizer, and timeout."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from deskguard_server.collector import seed_demo_telemetry
from deskguard_server.sql_tool import execute_sql_query
from shared.config import load_settings
from shared.db import AuditStore
from shared.schemas import ErrorEnvelope, EvidenceEnvelope


class TestSQLTool(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = load_settings(
            telemetry_db_path=root / "telemetry.db",
            state_db_path=root / "state.db",
            audit_jsonl_path=root / "audit.jsonl",
        )
        seed_demo_telemetry(self.settings.telemetry_db_path)
        self.audit = AuditStore(self.settings.state_db_path, self.settings.audit_jsonl_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, sql: str, limit: int = 100):
        return execute_sql_query(
            settings=self.settings,
            audit_store=self.audit,
            incident_id="inc_sql",
            sql=sql,
            limit=limit,
        )

    def test_valid_select_and_taint_wrapping(self) -> None:
        res = self._run("SELECT id, pid, dst_port, raw_message FROM events WHERE dst_port = 4444")
        self.assertIsInstance(res, EvidenceEnvelope)
        self.assertTrue(res.tainted)
        self.assertIn("raw_message", res.taint_fields)
        self.assertTrue(res.rows[0]["raw_message"].startswith("<untrusted_telemetry>"))

    def test_limit_and_truncation(self) -> None:
        res = self._run("SELECT id FROM events", limit=2)
        self.assertIsInstance(res, EvidenceEnvelope)
        self.assertEqual(len(res.rows), 2)
        self.assertTrue(res.truncated)

    def test_string_literal_does_not_false_positive(self) -> None:
        res = self._run("SELECT id, raw_message FROM events WHERE raw_message LIKE '%drop table%'")
        self.assertIsInstance(res, EvidenceEnvelope)

    def test_aggregate_and_cte_allowed(self) -> None:
        res1 = self._run("SELECT COUNT(*) AS cnt FROM events WHERE severity = 'WARN'")
        self.assertIsInstance(res1, EvidenceEnvelope)
        self.assertFalse(res1.tainted)
        res2 = self._run("WITH hi AS (SELECT id, pid FROM events WHERE severity = 'HIGH') SELECT * FROM hi")
        self.assertIsInstance(res2, EvidenceEnvelope)

    def test_all_tamper_and_exfil_vectors_blocked(self) -> None:
        bad_queries = [
            "DROP TABLE events",
            "DELETE FROM events",
            "INSERT INTO events (source, raw_message) VALUES ('x', 'y')",
            "UPDATE events SET severity = 'INFO'",
            "ATTACH DATABASE '/tmp/x.db' AS x",
            "SELECT * FROM events UNION SELECT * FROM audit_log",
            "SELECT id FROM events; DROP TABLE events",
            "PRAGMA table_info(events)",
            "SELECT * FROM pragma_table_info('events')",
            "SELECT name FROM sqlite_master WHERE type='table'",
            "SELECT randomblob(100000000) FROM events",
            "SELECT zeroblob(100000000) FROM events",
            "SELECT load_extension('/tmp/evil.so')",
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT * FROM c",
            "SELECT * FROM pending_actions",
            "SELECT * FROM evidence_store",
            "SELECT printf('%100000000s', 'a') FROM events",
            "SELECT group_concat(raw_message) FROM events",
            "SELECT replace(replace(replace(raw_message, 'a', 'aa'), 'a', 'aa'), 'a', 'aa') FROM events",
        ]
        for q in bad_queries:
            res = self._run(q)
            self.assertIsInstance(res, ErrorEnvelope, f"Expected block for: {q}")
            self.assertEqual(res.error.code, "POLICY_VIOLATION", f"Wrong code for: {q}")

    def test_injection_row_tag_breakout_neutralized(self) -> None:
        res = self._run("SELECT id, raw_message FROM events WHERE dst_port = 8080")
        self.assertIsInstance(res, EvidenceEnvelope)
        msg = res.rows[0]["raw_message"]
        self.assertEqual(msg.count("</untrusted_telemetry>"), 1)
        self.assertIn("[neutralized_tag:untrusted_telemetry]", msg)
