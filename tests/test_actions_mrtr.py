"""Tests for MRTR ActionGate: nonce binding, replay/expiry/swap rejection, dry-run."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from deskguard_server.actions import ActionGate
from shared.config import load_settings
from shared.db import AuditStore
from shared.schemas import ActionExecutionResult, ErrorEnvelope, MRTRChallenge


class TestActionsMRTR(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = load_settings(
            telemetry_db_path=root / "telemetry.db",
            state_db_path=root / "state.db",
            audit_jsonl_path=root / "audit.jsonl",
            allow_exec=False,
        )
        self.audit = AuditStore(self.settings.state_db_path, self.settings.audit_jsonl_path)
        self.gate = ActionGate(self.settings, self.audit)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_propose_returns_input_required_and_confirm_dry_run(self) -> None:
        ch = self.gate.propose_action(
            incident_id="inc_m1",
            action="kill_pid",
            target="24190",
            reason="outbound C2",
        )
        self.assertIsInstance(ch, MRTRChallenge)
        self.assertEqual(ch.resultType, "input_required")
        self.assertEqual(ch.challenge.command_preview, "kill -TERM 24190")

        res = self.gate.confirm_action(
            incident_id="inc_m1",
            nonce=ch.challenge.nonce,
            args_hash=ch.challenge.args_hash,
            approved=True,
        )
        self.assertIsInstance(res, ActionExecutionResult)
        self.assertEqual(res.status, "APPROVED")
        self.assertEqual(res.mode, "dry_run")
        self.assertFalse(res.executed)

        # Replay must fail closed
        replay = self.gate.confirm_action(
            incident_id="inc_m1",
            nonce=ch.challenge.nonce,
            args_hash=ch.challenge.args_hash,
            approved=True,
        )
        self.assertIsInstance(replay, ErrorEnvelope)
        self.assertEqual(replay.error.code, "MRTR_REJECTED")
        self.assertEqual(replay.error.details["reason"], "NONCE_REPLAYED")

    def test_denial_consumes_nonce(self) -> None:
        ch = self.gate.propose_action(incident_id="inc_m2", action="block_ip", target="203.0.113.10", reason="brute force")
        self.assertIsInstance(ch, MRTRChallenge)
        denied = self.gate.confirm_action(
            incident_id="inc_m2",
            nonce=ch.challenge.nonce,
            args_hash=ch.challenge.args_hash,
            approved=False,
        )
        self.assertIsInstance(denied, ActionExecutionResult)
        self.assertEqual(denied.status, "DENIED")

        replay = self.gate.confirm_action(
            incident_id="inc_m2",
            nonce=ch.challenge.nonce,
            args_hash=ch.challenge.args_hash,
            approved=True,
        )
        self.assertIsInstance(replay, ErrorEnvelope)

    def test_expired_and_hash_swap_rejected(self) -> None:
        ch1 = self.gate.propose_action(incident_id="inc_m3", action="kill_pid", target="24190", reason="r")
        swap = self.gate.confirm_action(
            incident_id="inc_m3",
            nonce=ch1.challenge.nonce,
            args_hash="sha256:tampered",
            approved=True,
        )
        self.assertIsInstance(swap, ErrorEnvelope)
        self.assertEqual(swap.error.details["reason"], "ARGS_HASH_MISMATCH")

        conn = sqlite3.connect(str(self.settings.state_db_path))
        conn.execute("UPDATE pending_actions SET expires_at = '2000-01-01T00:00:00Z' WHERE nonce = ?", (ch1.challenge.nonce,))
        conn.commit()
        conn.close()
        exp = self.gate.confirm_action(
            incident_id="inc_m3",
            nonce=ch1.challenge.nonce,
            args_hash=ch1.challenge.args_hash,
            approved=True,
        )
        self.assertIsInstance(exp, ErrorEnvelope)
        self.assertEqual(exp.error.details["reason"], "NONCE_EXPIRED")

    def test_unsafe_targets_rejected(self) -> None:
        for action, target in [
            ("kill_pid", "1"),
            ("kill_pid", "24190; id"),
            ("block_ip", "127.0.0.1"),
            ("block_ip", "not-an-ip"),
            ("restart_service", "nginx; rm -rf /"),
            ("unknown_action", "foo"),
        ]:
            res = self.gate.propose_action(incident_id="inc_bad", action=action, target=target, reason="test")
            self.assertIsInstance(res, ErrorEnvelope, f"Expected reject for {action}:{target}")
