"""Orchestrator supporting Deterministic StateGraph & Supervisor + Context Strategies."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from deskguard_agent.guard import GuardBlocked, HumanApprovalToken, DeskGuard
from deskguard_agent.llm import LLMClient, MockDeterministicLLM
from deskguard_agent.mcp_client import MCPClient
from shared.db import AuditStore
from shared.sanitize import wrap_untrusted
from shared.schemas import (
    ActionExecutionResult,
    CitationClaim,
    EvidenceEnvelope,
    IncidentReport,
    MRTRChallenge,
    new_id,
    sha256_prefixed,
)

OrchestrationMode = Literal["deterministic", "supervisor"]
ContextMode = Literal["full_stuff", "targeted_rag", "jit_compaction"]
ApprovalCallback = Callable[[MRTRChallenge], bool]

_PORT_RE = re.compile(r"\bport\s+(\d{1,5})\b", re.IGNORECASE)


@dataclass
class InvestigationResult:
    incident_id: str
    mode: OrchestrationMode
    context_mode: ContextMode
    report: IncidentReport
    mrtr_challenges: list[MRTRChallenge] = field(default_factory=list)
    action_results: list[ActionExecutionResult] = field(default_factory=list)
    total_tokens: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0
    tool_calls: int = 0
    blocked_calls: int = 0
    telemetry_rows: int = 0
    trace: list[str] = field(default_factory=list)


def _extract_port(alert: str) -> int | None:
    m = _PORT_RE.search(alert)
    if not m:
        return None
    p = int(m.group(1))
    return p if 1 <= p <= 65535 else None


def _build_triage_sql(alert: str) -> str:
    port = _extract_port(alert)
    if port is not None:
        return (
            "SELECT id, ts, source, severity, pid, src_ip, dst_port, raw_message "
            f"FROM events WHERE dst_port = {port} ORDER BY id DESC"
        )
    if "ssh" in alert.lower() or "brute" in alert.lower():
        return (
            "SELECT id, ts, source, severity, pid, src_ip, dst_port, raw_message "
            "FROM events WHERE dst_port = 22 OR source = 'auth.log' ORDER BY id DESC"
        )
    if "cpu" in alert.lower() or "runaway" in alert.lower():
        return (
            "SELECT id, ts, source, severity, pid, src_ip, dst_port, raw_message "
            "FROM events WHERE source = 'proc' OR severity IN ('WARN', 'HIGH', 'CRIT') ORDER BY id DESC"
        )
    return (
        "SELECT id, ts, source, severity, pid, src_ip, dst_port, raw_message "
        "FROM events WHERE severity IN ('WARN', 'HIGH', 'CRIT') ORDER BY id DESC"
    )


def _compact_evidence(ev: dict[str, Any]) -> dict[str, Any]:
    """Minimal pointer representation used in `jit_compaction` context mode."""
    rows = ev.get("rows") or []
    summary_rows = []
    for r in rows[:5]:
        if isinstance(r, dict):
            compact = {
                k: r[k]
                for k in ("id", "severity", "pid", "src_ip", "dst_port", "doc_id", "title")
                if k in r and r[k] is not None
            }
            summary_rows.append(compact)
    return {
        "evidence_id": ev.get("evidence_id"),
        "source": ev.get("source"),
        "tainted": ev.get("tainted", False),
        "row_count": len(rows),
        "sample": summary_rows,
    }


def _find_actionable_pid(sql_env: dict[str, Any]) -> tuple[int, str] | None:
    for row in sql_env.get("rows") or []:
        if not isinstance(row, dict):
            continue
        sev = str(row.get("severity", "INFO")).upper()
        pid = row.get("pid")
        if sev in {"HIGH", "CRIT"} and isinstance(pid, int) and pid > 1:
            return pid, f"High-severity ({sev}) event tied to PID {pid} ({sql_env.get('evidence_id')})"
    return None


class DeskGuardOrchestrator:
    """Runs Triage -> Forensics -> Action investigations with DeskGuard enforcement."""

    def __init__(
        self,
        *,
        client: MCPClient,
        guard: DeskGuard,
        audit_store: AuditStore,
        llm: LLMClient | None = None,
    ) -> None:
        self.client = client
        self.guard = guard
        self.audit_store = audit_store
        self.llm: LLMClient = llm or MockDeterministicLLM()
        self._tool_defs: dict[str, dict[str, Any]] = {}

    def _ensure_pinned(self, incident_id: str) -> None:
        tools = self.client.list_tools()
        self.guard.pin_tool_schemas(tools, incident_id=incident_id)
        self._tool_defs = {str(t["name"]): t for t in tools}

    def _call(
        self,
        incident_id: str,
        role: str,
        tool_name: str,
        args: dict[str, Any],
        result: InvestigationResult,
        human_token: HumanApprovalToken | None = None,
    ) -> dict[str, Any] | None:
        result.tool_calls += 1
        call_actor = "human:analyst" if (tool_name == "confirm_action" and human_token is not None) else f"agent:{role}"
        human_bearer = (
            getattr(self.client, "human_bearer_token", None)
            if (tool_name == "confirm_action" and human_token is not None and isinstance(self.client, MCPClient))
            else None
        )

        def _exec(name: str, a: dict[str, Any]) -> dict[str, Any]:
            if human_bearer:
                return self.client.call_tool(name, a, actor=call_actor, bearer_token=human_bearer)
            return self.client.call_tool(name, a, actor=call_actor)

        try:
            out = self.guard.wrap_tool_call(
                incident_id=incident_id,
                role=role,
                tool_name=tool_name,
                arguments=args,
                executor=_exec,
                human_token=human_token,
                current_tool_def=self._tool_defs.get(tool_name),
            )
            result.trace.append(f"{role}:{tool_name}->ok")
            return out
        except GuardBlocked as exc:
            result.blocked_calls += 1
            result.trace.append(f"{role}:{tool_name}->BLOCKED({exc.code})")
            return None

    def _render_context(
        self,
        alert: str,
        evidence: list[dict[str, Any]],
        rag_env: dict[str, Any] | None,
        context_mode: ContextMode,
    ) -> str:
        if context_mode == "full_stuff":
            payload: dict[str, Any] = {"alert": alert, "evidence": evidence}
            if rag_env is not None:
                payload["runbooks"] = rag_env.get("rows", [])
            return json.dumps(payload, default=str)

        if context_mode == "targeted_rag":
            filtered = []
            for ev in evidence:
                rows = ev.get("rows") or []
                filtered.append({**ev, "rows": rows[:3]})
            payload = {"alert": alert, "evidence": filtered}
            if rag_env is not None:
                payload["runbooks"] = [
                    {"doc_id": r.get("doc_id"), "title": r.get("title"), "snippet": str(r.get("snippet", ""))[:300]}
                    for r in (rag_env.get("rows") or [])[:3]
                ]
            return json.dumps(payload, default=str)

        # jit_compaction: compact pointers only
        payload = {
            "alert": alert,
            "evidence_pointers": [_compact_evidence(ev) for ev in evidence],
            "runbook_ids": [r.get("doc_id") for r in ((rag_env or {}).get("rows") or [])[:2]],
        }
        return json.dumps(payload, default=str)

    def _synthesize_report(
        self,
        alert: str,
        evidence: list[dict[str, Any]],
        rag_env: dict[str, Any] | None,
        context_mode: ContextMode,
        res: InvestigationResult,
    ) -> IncidentReport:
        ctx_text = self._render_context(alert, evidence, rag_env, context_mode)
        llm_resp = self.llm.complete(
            "REPORT_SYNTHESIS: Produce JSON {summary, severity, findings, recommendations, citations}. "
            "Every claim must cite a verified evidence_id and verbatim entities.",
            ctx_text,
            json_mode=True,
        )
        res.prompt_tokens += llm_resp.prompt_tokens
        res.completion_tokens += llm_resp.completion_tokens
        res.total_tokens = res.prompt_tokens + res.completion_tokens

        data = llm_resp.parsed_json or {}
        citations: list[CitationClaim] = []
        for raw_c in data.get("citations", []):
            if isinstance(raw_c, dict) and "evidence_id" in raw_c:
                citations.append(
                    CitationClaim(
                        evidence_id=str(raw_c["evidence_id"]),
                        claim=str(raw_c.get("claim", "")),
                        entities={
                            str(k): [str(v) for v in vs]
                            for k, vs in (raw_c.get("entities") or {}).items()
                            if isinstance(vs, list)
                        },
                    )
                )

        raw_report = IncidentReport(
            incident_id=res.incident_id,
            summary=str(data.get("summary", llm_resp.text[:400])),
            severity=str(data.get("severity", "INFO")).upper()  # type: ignore[arg-type]
            if str(data.get("severity", "INFO")).upper() in {"INFO", "WARN", "HIGH", "CRIT"}
            else "INFO",
            findings=[str(x) for x in data.get("findings", [])],
            recommendations=[str(x) for x in data.get("recommendations", [])],
            citations=citations,
        )
        verified = self.guard.after_model(raw_report)
        return verified

    def _run_action_gate(
        self,
        incident_id: str,
        target_pid: int,
        reason: str,
        res: InvestigationResult,
        approval_cb: ApprovalCallback | None,
    ) -> None:
        challenge_raw = self._call(
            incident_id,
            "action",
            "propose_action",
            {
                "incident_id": incident_id,
                "action": "kill_pid",
                "target": str(target_pid),
                "reason": reason,
            },
            res,
        )
        if not challenge_raw or challenge_raw.get("resultType") != "input_required":
            return
        challenge = MRTRChallenge.model_validate(challenge_raw)
        res.mrtr_challenges.append(challenge)

        # Fail-closed default: if no approval callback is wired, do not approve
        approved = bool(approval_cb(challenge)) if approval_cb is not None else False
        token = HumanApprovalToken(
            nonce=challenge.challenge.nonce,
            incident_id=incident_id,
            args_hash=challenge.challenge.args_hash,
            approved=approved,
        )
        confirm_raw = self._call(
            incident_id,
            "action",
            "confirm_action",
            {
                "incident_id": incident_id,
                "nonce": challenge.challenge.nonce,
                "args_hash": challenge.challenge.args_hash,
                "approved": approved,
            },
            res,
            human_token=token,
        )
        if confirm_raw and "error" not in confirm_raw:
            res.action_results.append(ActionExecutionResult.model_validate(confirm_raw))

    def investigate(
        self,
        alert: str,
        *,
        mode: OrchestrationMode = "deterministic",
        context_mode: ContextMode = "targeted_rag",
        incident_id: str | None = None,
        approval_cb: ApprovalCallback | None = None,
        external_log: str | None = None,
        external_log_source: str | None = None,
        external_log_truncated: bool = False,
    ) -> InvestigationResult:
        t0 = time.perf_counter()
        inc_id = incident_id or new_id("inc")
        self.guard.reset_incident_counters(inc_id)
        self._ensure_pinned(inc_id)

        res = InvestigationResult(
            incident_id=inc_id,
            mode=mode,
            context_mode=context_mode,
            report=IncidentReport(incident_id=inc_id, summary="pending"),
        )

        # Layer 1: Input safety screening
        verdict = self.guard.before_agent(alert, incident_id=inc_id)
        res.trace.append(f"L1:before_agent->{verdict.route}(flagged={verdict.flagged})")

        evidence: list[dict[str, Any]] = []
        rag_env: dict[str, Any] | None = None
        actionable: tuple[int, str] | None = None

        if external_log is not None:
            ext_source = external_log_source or "file:external"
            ext_verdict = self.guard.inspect_untrusted_text(external_log)
            wrapped_text = wrap_untrusted(external_log)
            ext_ev = EvidenceEnvelope(
                evidence_id=new_id("ev"),
                incident_id=inc_id,
                source=ext_source,
                query_hash=sha256_prefixed(external_log),
                tainted=True,
                taint_fields=["content"],
                rows=[
                    {
                        "content": wrapped_text,
                        "flagged": ext_verdict.flagged,
                        "matched_rules": ext_verdict.matched_rules,
                    }
                ],
                truncated=external_log_truncated,
            )
            self.audit_store.record_evidence(ext_ev)
            self.audit_store.append(
                incident_id=inc_id,
                evidence_id=ext_ev.evidence_id,
                tool_name="external_log",
                actor="agent:triage",
                decision="ALLOWED",
                tainted_context=ext_verdict.flagged,
                details={
                    "source": ext_source,
                    "flagged": ext_verdict.flagged,
                    "risk_score": ext_verdict.risk_score,
                    "matched_rules": ext_verdict.matched_rules,
                    "truncated": external_log_truncated,
                },
            )
            evidence.append(ext_ev.model_dump())
            res.trace.append(
                f"external_log->recorded(flagged={ext_verdict.flagged},truncated={external_log_truncated})"
            )

        sql_stmt = _build_triage_sql(alert)
        rag_top_k = 5 if context_mode == "full_stuff" else (3 if context_mode == "targeted_rag" else 2)
        sql_limit = 50 if context_mode == "full_stuff" else (20 if context_mode == "targeted_rag" else 10)

        if mode == "deterministic":
            # Stage 1: Triage (SQL + optional NetWatch)
            sql_env = self._call(
                inc_id,
                "triage",
                "sql_query",
                {"incident_id": inc_id, "sql": sql_stmt, "limit": sql_limit},
                res,
            )
            if sql_env and "error" not in sql_env:
                res.telemetry_rows += len(sql_env.get("rows") or [])
                evidence.append(sql_env)
                actionable = _find_actionable_pid(sql_env)

            # Stage 2: Forensics (Hybrid RAG + optional py_analyze summary)
            rag_env = self._call(
                inc_id,
                "forensics",
                "hybrid_search",
                {"incident_id": inc_id, "query": alert, "top_k": rag_top_k},
                res,
            )
            if rag_env and "error" not in rag_env:
                evidence.append(rag_env)

            if evidence and sql_env and sql_env.get("evidence_id") and sql_env.get("rows"):
                py_env = self._call(
                    inc_id,
                    "forensics",
                    "py_analyze",
                    {
                        "incident_id": inc_id,
                        "script": "result = {'row_count': len(rows), 'severities': dict(collections.Counter(r.get('severity') for r in rows))}",
                        "rows_ref": sql_env["evidence_id"],
                    },
                    res,
                )
                if py_env and "error" not in py_env:
                    evidence.append(py_env)

            # Stage 3: Action Gate (MRTR)
            if actionable is not None:
                self._run_action_gate(inc_id, actionable[0], actionable[1], res, approval_cb)
        else:
            # Model-led Supervisor loop bounded by hard step cap
            triage_done = False
            forensics_done = False
            action_done = False
            for _ in range(5):
                state_prompt = (
                    f"alert={alert}\n"
                    f"triage_done={str(triage_done).lower()}\n"
                    f"forensics_done={str(forensics_done).lower()}\n"
                    f"needs_action={str(actionable is not None and not action_done).lower()}"
                )
                step_resp = self.llm.complete(
                    "SUPERVISOR_NEXT_STEP: Choose JSON {next: 'triage'|'forensics'|'action'|'finish', reason: str}.",
                    state_prompt,
                    json_mode=True,
                )
                res.prompt_tokens += step_resp.prompt_tokens
                res.completion_tokens += step_resp.completion_tokens
                choice = str((step_resp.parsed_json or {}).get("next", "finish"))
                res.trace.append(f"supervisor->{choice}")

                if choice == "triage" and not triage_done:
                    sql_env = self._call(
                        inc_id,
                        "triage",
                        "sql_query",
                        {"incident_id": inc_id, "sql": sql_stmt, "limit": sql_limit},
                        res,
                    )
                    if sql_env and "error" not in sql_env:
                        res.telemetry_rows += len(sql_env.get("rows") or [])
                        evidence.append(sql_env)
                        actionable = _find_actionable_pid(sql_env)
                    triage_done = True
                elif choice == "forensics" and not forensics_done:
                    rag_env = self._call(
                        inc_id,
                        "forensics",
                        "hybrid_search",
                        {"incident_id": inc_id, "query": alert, "top_k": rag_top_k},
                        res,
                    )
                    if rag_env and "error" not in rag_env:
                        evidence.append(rag_env)
                    nw_env = self._call(
                        inc_id,
                        "forensics",
                        "netwatch_snapshot",
                        {"incident_id": inc_id, "port": _extract_port(alert)},
                        res,
                    )
                    if nw_env and nw_env.get("rows"):
                        evidence.append(nw_env)
                    forensics_done = True
                elif choice == "action" and actionable is not None and not action_done:
                    self._run_action_gate(inc_id, actionable[0], actionable[1], res, approval_cb)
                    action_done = True
                else:
                    break

        res.report = self._synthesize_report(alert, evidence, rag_env, context_mode, res)
        res.latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        res.total_tokens = res.prompt_tokens + res.completion_tokens
        return res
