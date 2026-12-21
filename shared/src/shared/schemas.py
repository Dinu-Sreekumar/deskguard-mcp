"""Pydantic v2 protocol schemas and hashing helpers for DeskGuard-MCP."""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

ActionType = Literal["kill_pid", "block_ip", "restart_service"]
AuditDecision = Literal["ALLOWED", "DENIED", "CHALLENGED", "APPROVED"]


def utc_now() -> datetime:
    return datetime.now(UTC)


def utc_now_iso() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def new_id(prefix: str) -> str:
    date_part = utc_now().strftime("%Y%m%d")
    rand_part = secrets.token_hex(4)
    return f"{prefix}_{date_part}_{rand_part}"


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=True)


def sha256_prefixed(data: Any) -> str:
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = canonical_json(data).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


class HealthResponse(BaseModel):
    service: str = "deskguard-mcp"
    status: str = "healthy"
    version: str = "0.1.0"
    telemetry_mode: str = "read_only"
    sandbox_backend: str = "unavailable"


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class ErrorEnvelope(BaseModel):
    error: ErrorDetail

    @classmethod
    def make(cls, code: str, message: str, **details: Any) -> ErrorEnvelope:
        return cls(error=ErrorDetail(code=code, message=message, details=details))


class EvidenceEnvelope(BaseModel):
    evidence_id: str
    incident_id: str
    source: str
    query_hash: str
    tainted: bool = True
    taint_fields: list[str] = Field(default_factory=list)
    rows: list[dict[str, Any]] = Field(default_factory=list)
    truncated: bool = False
    devdesk_status: dict[str, Any] | None = None
    created_at: str = Field(default_factory=utc_now_iso)


class MRTRChallengeData(BaseModel):
    nonce: str
    incident_id: str
    action: ActionType
    target: str
    command_preview: str
    args_hash: str
    expires_at: str
    tainted_context: bool = False
    reason: str = ""


class MRTRChallenge(BaseModel):
    resultType: Literal["input_required"] = "input_required"
    challenge: MRTRChallengeData


class ActionExecutionResult(BaseModel):
    nonce: str
    incident_id: str
    action: ActionType
    target: str
    status: Literal["APPROVED", "DENIED"]
    mode: Literal["dry_run", "executed", "denied"]
    command_preview: str
    executed: bool
    output: str = ""
    tainted_context: bool = False


class AuditEntry(BaseModel):
    id: int | None = None
    ts: str = Field(default_factory=utc_now_iso)
    incident_id: str
    evidence_id: str | None = None
    tool_name: str
    actor: str
    decision: AuditDecision
    tainted_context: bool = False
    payload_hash: str
    prev_hash: str


class CitationClaim(BaseModel):
    evidence_id: str
    claim: str
    entities: dict[str, list[str]] = Field(default_factory=dict)


class IncidentReport(BaseModel):
    incident_id: str
    summary: str
    severity: Literal["INFO", "WARN", "HIGH", "CRIT"] = "INFO"
    findings: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    citations: list[CitationClaim] = Field(default_factory=list)
    tainted_context: bool = False
    ungrounded_claims: list[str] = Field(default_factory=list)
    citation_precision: float = 1.0
    redacted_count: int = 0
