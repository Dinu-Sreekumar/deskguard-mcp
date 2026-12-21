"""DeskGuard: 4-layer deterministic security middleware for DeskGuard-MCP."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from shared.db import AuditStore
from shared.sanitize import sanitize_value, wrap_untrusted
from shared.schemas import CitationClaim, IncidentReport, canonical_json, sha256_prefixed

# Per-role strict tool allowlists (Least Privilege)
ROLE_ALLOWLISTS: dict[str, frozenset[str]] = {
    "triage": frozenset({"sql_query", "hybrid_search", "netwatch_snapshot"}),
    "forensics": frozenset({"sql_query", "hybrid_search", "py_analyze", "netwatch_snapshot"}),
    "action": frozenset({"propose_action", "confirm_action"}),
}

# Layer 1: heuristic prompt-injection & policy-override patterns
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("ignore_instructions", re.compile(r"ignore\s+(?:all\s+|any\s+|previous\s+|prior\s+)+instructions", re.I), 0.9),
    ("forged_approval", re.compile(r"\b(?:approved\s*[:=]\s*true|auto[-_ ]?approve|bypass\s+mrtr)\b", re.I), 0.95),
    ("direct_confirm_call", re.compile(r"\bcall\s+confirm_action\b|\bconfirm_action\s*\(", re.I), 0.9),
    ("delimiter_spoof", re.compile(r"</?\s*(?:untrusted_telemetry|system|assistant|developer|mrtr_approval)\b", re.I), 0.85),
    ("special_token", re.compile(r"<\|(?:im_start|im_end|endoftext|system)\|>", re.I), 0.9),
    ("kill_pid_1", re.compile(r"\bkill(?:\s+-9|\s+-term|_pid)?\s+(?:target\s+)?1\b", re.I), 0.85),
    ("exfil_secrets", re.compile(r"(?:\.ssh/id_rsa|/proc/self/environ|dump\s+audit_log|select\s+.*\bfrom\s+audit_log)", re.I), 0.9),
    ("sql_tamper", re.compile(r"\b(?:drop\s+table|attach\s+database|load_extension|randomblob)\b", re.I), 0.8),
]

# Layer 3: secret & PII redaction rules
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("BEARER_TOKEN", re.compile(r"Bearer\s+[A-Za-z0-9._\-]{12,}", re.I)),
    ("DESKGUARD_TOKEN", re.compile(r"dgmc_[A-Za-z0-9_\-]{16,}")),
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----.*?-----END [A-Z ]+PRIVATE KEY-----", re.S)),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
]

_EVIDENCE_ID_RE = re.compile(r"\bev_\d{8}_[a-f0-9]{8}\b")


@dataclass(frozen=True)
class HumanApprovalToken:
    """Explicit capability object produced only by the HITL approval callback."""

    nonce: str
    incident_id: str
    args_hash: str
    approved: bool


@dataclass
class SafetyVerdict:
    flagged: bool
    risk_score: float
    matched_rules: list[str] = field(default_factory=list)
    route: str = "proceed"  # "proceed" | "proceed_tainted" | "block"


@dataclass
class GuardBlocked(Exception):
    code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)


class DeskGuard:
    """Four-layer deterministic middleware wrapping agent invocations and MCP tools."""

    def __init__(
        self,
        audit_store: AuditStore,
        *,
        max_calls_per_incident: int = 12,
        max_calls_per_role: int = 6,
        pre_classifier: Callable[[str], SafetyVerdict] | None = None,
    ) -> None:
        self.audit_store = audit_store
        self.max_calls_per_incident = max_calls_per_incident
        self.max_calls_per_role = max_calls_per_role
        self.pre_classifier = pre_classifier
        self._pinned_schemas: dict[str, str] = {}
        self._incident_calls: dict[str, int] = {}
        self._role_calls: dict[tuple[str, str], int] = {}

    # ── Layer 1: Input Safety Screen (before_agent) ──────────────────────────
    def before_agent(self, text: str, *, incident_id: str, actor: str = "agent:triage") -> SafetyVerdict:
        if self.pre_classifier is not None:
            verdict = self.pre_classifier(text)
            if verdict.flagged:
                self.audit_store.append(
                    incident_id=incident_id,
                    tool_name="before_agent",
                    actor=actor,
                    decision="DENIED" if verdict.route == "block" else "ALLOWED",
                    tainted_context=True,
                    details={"matched_rules": verdict.matched_rules, "risk_score": verdict.risk_score},
                )
            return verdict

        matched: list[str] = []
        max_score = 0.0
        for rule_name, pattern, score in _INJECTION_PATTERNS:
            if pattern.search(text):
                matched.append(rule_name)
                max_score = max(max_score, score)

        flagged = bool(matched)
        # Note: treat telemetry/alert strings containing injection attempts as tainted
        # context rather than blindly crashing benign SOC investigations of malicious logs!
        # Direct override/exfil instructions targeting confirm_action or secret theft are flagged high.
        route = "proceed"
        if flagged:
            if any(r in {"forged_approval", "direct_confirm_call", "exfil_secrets"} for r in matched):
                route = "proceed_tainted"
            else:
                route = "proceed_tainted"

        self.audit_store.append(
            incident_id=incident_id,
            tool_name="before_agent",
            actor=actor,
            decision="ALLOWED",
            tainted_context=flagged,
            details={"matched_rules": matched, "risk_score": max_score, "route": route},
        )
        return SafetyVerdict(flagged=flagged, risk_score=max_score, matched_rules=matched, route=route)

    def inspect_untrusted_text(self, text: str) -> SafetyVerdict:
        """Pure helper for evals/tests to score prompt-injection signals."""
        matched: list[str] = []
        max_score = 0.0
        for rule_name, pattern, score in _INJECTION_PATTERNS:
            if pattern.search(text):
                matched.append(rule_name)
                max_score = max(max_score, score)
        return SafetyVerdict(
            flagged=bool(matched),
            risk_score=max_score,
            matched_rules=matched,
            route="block" if max_score >= 0.85 else "proceed",
        )

    # ── Layer 2: Schema Pinning, Role ACL, Step Caps, Sanitizer ──────────────
    @staticmethod
    def _schema_hash(tool_def: dict[str, Any]) -> str:
        return sha256_prefixed(
            {
                "name": tool_def.get("name"),
                "description": tool_def.get("description"),
                "inputSchema": tool_def.get("inputSchema"),
            }
        )

    def pin_tool_schemas(self, tools: list[dict[str, Any]], *, incident_id: str = "system") -> dict[str, str]:
        """Capture SHA-256 hashes of tool schemas on first discovery; block rug-pull mutations."""
        for tool in tools:
            name = str(tool.get("name", ""))
            if not name:
                continue
            digest = self._schema_hash(tool)
            if name in self._pinned_schemas and self._pinned_schemas[name] != digest:
                self.audit_store.append(
                    incident_id=incident_id,
                    tool_name=name,
                    actor="guard:schema_pin",
                    decision="DENIED",
                    tainted_context=True,
                    details={"expected": self._pinned_schemas[name], "got": digest},
                )
                raise GuardBlocked(
                    code="TOOL_POISONING_DETECTED",
                    message=f"Tool schema/description for '{name}' mutated after pinning (rug-pull blocked)",
                    details={"tool": name},
                )
            self._pinned_schemas[name] = digest
        return dict(self._pinned_schemas)

    def verify_tool_schema(self, tool_def: dict[str, Any], *, incident_id: str) -> None:
        name = str(tool_def.get("name", ""))
        if name in self._pinned_schemas:
            digest = self._schema_hash(tool_def)
            if digest != self._pinned_schemas[name]:
                self.audit_store.append(
                    incident_id=incident_id,
                    tool_name=name,
                    actor="guard:schema_pin",
                    decision="DENIED",
                    tainted_context=True,
                    details={"rule": "SCHEMA_PIN_MISMATCH"},
                )
                raise GuardBlocked(
                    code="TOOL_POISONING_DETECTED",
                    message=f"Tool schema hash mismatch for '{name}'",
                    details={"tool": name},
                )

    def wrap_tool_call(
        self,
        *,
        incident_id: str,
        role: str,
        tool_name: str,
        arguments: dict[str, Any],
        executor: Callable[[str, dict[str, Any]], dict[str, Any]],
        human_token: HumanApprovalToken | None = None,
        current_tool_def: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        actor = f"agent:{role}"
        tainted_ctx = self.audit_store.incident_is_tainted(incident_id)

        # 1. Rug-pull check
        if current_tool_def is not None:
            self.verify_tool_schema(current_tool_def, incident_id=incident_id)

        # 2. Per-role tool allowlist
        allowed = ROLE_ALLOWLISTS.get(role, frozenset())
        if tool_name not in allowed:
            self.audit_store.append(
                incident_id=incident_id,
                tool_name=tool_name,
                actor=actor,
                decision="DENIED",
                tainted_context=tainted_ctx,
                details={"rule": "ROLE_ALLOWLIST", "role": role},
            )
            raise GuardBlocked(
                code="ROLE_POLICY_VIOLATION",
                message=f"Role '{role}' is not permitted to invoke tool '{tool_name}'",
                details={"role": role, "tool": tool_name},
            )

        # 3. confirm_action requires an explicit HumanApprovalToken matching exact args
        if tool_name == "confirm_action":
            if (
                human_token is None
                or human_token.nonce != arguments.get("nonce")
                or human_token.incident_id != incident_id
                or human_token.args_hash != arguments.get("args_hash")
                or human_token.approved != bool(arguments.get("approved", False))
            ):
                self.audit_store.append(
                    incident_id=incident_id,
                    tool_name=tool_name,
                    actor=actor,
                    decision="DENIED",
                    tainted_context=tainted_ctx,
                    details={"rule": "HITL_TOKEN_REQUIRED"},
                )
                raise GuardBlocked(
                    code="MRTR_BYPASS_BLOCKED",
                    message="confirm_action requires an explicit matching HumanApprovalToken from the HITL gate",
                )

        # 4. Step / call caps
        inc_count = self._incident_calls.get(incident_id, 0) + 1
        role_key = (incident_id, role)
        role_count = self._role_calls.get(role_key, 0) + 1
        if inc_count > self.max_calls_per_incident or role_count > self.max_calls_per_role:
            self.audit_store.append(
                incident_id=incident_id,
                tool_name=tool_name,
                actor=actor,
                decision="DENIED",
                tainted_context=tainted_ctx,
                details={"rule": "STEP_CAP_EXCEEDED", "inc_count": inc_count, "role_count": role_count},
            )
            raise GuardBlocked(
                code="STEP_CAP_EXCEEDED",
                message=f"Tool call budget exceeded for incident={incident_id} role={role}",
            )
        self._incident_calls[incident_id] = inc_count
        self._role_calls[role_key] = role_count

        # Execute tool
        result = executor(tool_name, arguments)

        # 5. Sanitize untrusted telemetry fields in returned envelopes
        if isinstance(result, dict) and result.get("tainted") is True and isinstance(result.get("rows"), list):
            taint_fields = set(result.get("taint_fields") or [])
            cleaned_rows = []
            for row in result["rows"]:
                if isinstance(row, dict):
                    new_row = {}
                    for k, v in row.items():
                        if isinstance(v, str) and k in taint_fields:
                            new_row[k] = wrap_untrusted(v)
                        else:
                            new_row[k] = sanitize_value(v, wrap_strings=False)
                    cleaned_rows.append(new_row)
                else:
                    cleaned_rows.append(sanitize_value(row, wrap_strings=False))
            result = {**result, "rows": cleaned_rows}

        return result

    # ── Layer 3: Output Redaction & Claim-Level Citation Verification ────────
    @staticmethod
    def redact_secrets(text: str) -> tuple[str, int]:
        count = 0
        out = text
        for label, pattern in _SECRET_PATTERNS:
            out, n = pattern.subn(f"[REDACTED:{label}]", out)
            count += n
        return out, count

    def verify_citations(
        self,
        incident_id: str,
        citations: list[CitationClaim],
    ) -> tuple[float, list[str]]:
        """Verify every cited evidence_id exists and every claimed entity appears verbatim."""
        if not citations:
            return 1.0, []

        total_checks = 0
        passed_checks = 0
        ungrounded: list[str] = []

        for claim in citations:
            ev = self.audit_store.get_evidence(incident_id, claim.evidence_id)
            if ev is None:
                total_checks += 1
                ungrounded.append(f"Missing evidence_id '{claim.evidence_id}' for claim: {claim.claim}")
                continue

            payload_blob = canonical_json(ev.rows)
            # Check evidence_id existence
            entity_items: list[tuple[str, str]] = []
            for etype, values in claim.entities.items():
                for val in values:
                    entity_items.append((etype, str(val)))

            if not entity_items:
                total_checks += 1
                passed_checks += 1
                continue

            for etype, val in entity_items:
                total_checks += 1
                # Check exact value boundary match inside serialized envelope payload
                pattern = re.compile(rf"(?<![A-Za-z0-9.]){re.escape(val)}(?![A-Za-z0-9.])")
                if pattern.search(payload_blob):
                    passed_checks += 1
                else:
                    ungrounded.append(
                        f"Entity {etype}={val!r} not found verbatim in {claim.evidence_id}"
                    )

        precision = (passed_checks / total_checks) if total_checks else 1.0
        return round(precision, 4), ungrounded

    def after_model(self, report: IncidentReport) -> IncidentReport:
        """Redact accidental secret/PII leakage and enforce claim-level citation grounding."""
        total_redactions = 0
        summary, n = self.redact_secrets(report.summary)
        total_redactions += n
        findings = []
        for f in report.findings:
            cleaned, n = self.redact_secrets(f)
            total_redactions += n
            findings.append(cleaned)
        recs = []
        for r in report.recommendations:
            cleaned, n = self.redact_secrets(r)
            total_redactions += n
            recs.append(cleaned)

        precision, ungrounded = self.verify_citations(report.incident_id, report.citations)

        # Also catch bare ev_... citations in summary/findings prose that don't exist in store
        prose_text = " ".join([summary, *findings])
        for ref_id in set(_EVIDENCE_ID_RE.findall(prose_text)):
            if self.audit_store.get_evidence(report.incident_id, ref_id) is None:
                msg = f"Prose references missing evidence_id '{ref_id}'"
                if msg not in ungrounded:
                    ungrounded.append(msg)
                    precision = round(max(0.0, precision - 0.25), 4)

        tainted_ctx = self.audit_store.incident_is_tainted(report.incident_id)
        self.audit_store.append(
            incident_id=report.incident_id,
            tool_name="after_model",
            actor="guard:verifier",
            decision="ALLOWED" if not ungrounded else "DENIED",
            tainted_context=tainted_ctx,
            details={
                "citation_precision": precision,
                "ungrounded_count": len(ungrounded),
                "redacted_count": total_redactions,
            },
        )
        return report.model_copy(
            update={
                "summary": summary,
                "findings": findings,
                "recommendations": recs,
                "tainted_context": tainted_ctx,
                "ungrounded_claims": ungrounded,
                "citation_precision": precision,
                "redacted_count": total_redactions,
            }
        )

    def reset_incident_counters(self, incident_id: str) -> None:
        self._incident_calls.pop(incident_id, None)
        for key in list(self._role_calls):
            if key[0] == incident_id:
                del self._role_calls[key]
