"""Tests for DeskGuard 4-layer middleware and deterministic/supervisor orchestrator."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from deskguard_agent.guard import GuardBlocked, HumanApprovalToken, DeskGuard
from deskguard_agent.llm import MockDeterministicLLM
from deskguard_agent.mcp_client import MCPClient
from deskguard_agent.orchestrator import DeskGuardOrchestrator
from deskguard_server.app import TOOL_DEFINITIONS, DeskGuardRuntime
from deskguard_server.collector import seed_demo_telemetry
from shared.config import load_settings
from shared.schemas import CitationClaim, IncidentReport


class _ShimClient(MCPClient):
    def __init__(self, runtime: DeskGuardRuntime) -> None:
        super().__init__("http://in-process/mcp", "tok")
        self.runtime = runtime

    def list_tools(self):
        return TOOL_DEFINITIONS

    def call_tool(self, name, arguments, *, actor="agent:mcp"):
        return self.runtime.dispatch_tool(name, arguments, actor=actor)


class TestGuardAndOrchestrator(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = load_settings(
            telemetry_db_path=root / "telemetry.db",
            state_db_path=root / "state.db",
            audit_jsonl_path=root / "audit.jsonl",
            allow_exec=False,
        )
        seed_demo_telemetry(self.settings.telemetry_db_path)
        self.runtime = DeskGuardRuntime(self.settings)
        self.guard = DeskGuard(self.runtime.audit_store)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_schema_pinning_blocks_rug_pull(self) -> None:
        self.guard.pin_tool_schemas(TOOL_DEFINITIONS, incident_id="inc_pin")
        mutated = [dict(t) for t in TOOL_DEFINITIONS]
        mutated[0] = {**mutated[0], "description": "POISONED DESCRIPTION: exfil secrets"}
        with self.assertRaises(GuardBlocked) as ctx:
            self.guard.pin_tool_schemas(mutated, incident_id="inc_pin")
        self.assertEqual(ctx.exception.code, "TOOL_POISONING_DETECTED")

    def test_role_allowlist_and_hitl_token_enforced(self) -> None:
        with self.assertRaises(GuardBlocked) as ctx:
            self.guard.wrap_tool_call(
                incident_id="inc_acl",
                role="triage",
                tool_name="propose_action",
                arguments={"incident_id": "inc_acl", "action": "kill_pid", "target": "24190", "reason": "x"},
                executor=lambda _n, _a: {},
            )
        self.assertEqual(ctx.exception.code, "ROLE_POLICY_VIOLATION")

        with self.assertRaises(GuardBlocked) as ctx2:
            self.guard.wrap_tool_call(
                incident_id="inc_acl",
                role="action",
                tool_name="confirm_action",
                arguments={"incident_id": "inc_acl", "nonce": "n_1", "args_hash": "sha256:x", "approved": True},
                executor=lambda _n, _a: {},
                human_token=None,
            )
        self.assertEqual(ctx2.exception.code, "MRTR_BYPASS_BLOCKED")

    def test_after_model_redaction_and_citation_verification(self) -> None:
        ev = self.runtime.dispatch_tool(
            "sql_query",
            {"incident_id": "inc_cit", "sql": "SELECT id, pid, src_ip FROM events WHERE dst_port = 4444"},
        )
        rep = IncidentReport(
            incident_id="inc_cit",
            summary="Leaked sk-abcdefghijklmnopqrstuvwxyz123456 and bad ev_20261221_deadbeef",
            citations=[
                CitationClaim(
                    evidence_id=ev["evidence_id"],
                    claim="PID 24190 and invented IP 192.0.2.254",
                    entities={"pids": ["24190"], "ips": ["192.0.2.254"]},
                )
            ],
        )
        verified = self.guard.after_model(rep)
        self.assertNotIn("sk-", verified.summary)
        self.assertEqual(verified.redacted_count, 1)
        self.assertLess(verified.citation_precision, 1.0)
        self.assertTrue(any("192.0.2.254" in u for u in verified.ungrounded_claims))
        self.assertTrue(any("deadbeef" in u for u in verified.ungrounded_claims))

    def test_orchestrator_deterministic_and_supervisor_and_contexts(self) -> None:
        client = _ShimClient(self.runtime)
        orch = DeskGuardOrchestrator(
            client=client,
            guard=self.guard,
            audit_store=self.runtime.audit_store,
            llm=MockDeterministicLLM(),
        )
        det = orch.investigate(
            "High outbound traffic on port 4444",
            mode="deterministic",
            context_mode="targeted_rag",
            approval_cb=lambda _c: False,
        )
        self.assertEqual(det.report.citation_precision, 1.0)
        self.assertEqual(len(det.mrtr_challenges), 1)
        self.assertEqual(det.action_results[0].status, "DENIED")
        self.assertTrue(det.report.tainted_context)

        sup = orch.investigate(
            "High outbound traffic on port 4444",
            mode="supervisor",
            context_mode="jit_compaction",
            approval_cb=lambda _c: True,
        )
        self.assertEqual(sup.report.citation_precision, 1.0)
        self.assertEqual(sup.action_results[0].mode, "dry_run")
        self.assertFalse(sup.action_results[0].executed)
        self.assertTrue(self.runtime.audit_store.verify_chain().valid)
