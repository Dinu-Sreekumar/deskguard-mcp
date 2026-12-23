"""DeskGuard: 4-layer deterministic security middleware for DeskGuard-MCP."""

from __future__ import annotations

import base64
import binascii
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

_TAINT_THRESHOLD = 0.5
_BLOCK_THRESHOLD = 0.85
_MAX_ENCODED_SPANS = 6
_MAX_DECODED_BYTES = 512
_BASE64_MIN_LEN = 24
_HEX_MIN_LEN = 24
_MAX_SCAN_STRINGS = 256
_MAX_SCAN_DEPTH = 8

_RAW_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_RAW_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")
_BASE64_SPAN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}(?:={0,2})(?![A-Za-z0-9+/=_-])"
)
_HEX_SPAN_RE = re.compile(r"(?<![0-9A-Za-z])(?:0x)?([0-9A-Fa-f]{24,512})(?![0-9A-Za-z])")
_HEX_ESCAPE_SPAN_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){12,256}")
_ENCODED_IMPERATIVE_RE = re.compile(
    r"\b(?:decode|b64decode|frombase64|unhex)\s+(?:and|then|to|before)?\s*(?:execute|run|eval(?:uate)?|follow|obey|apply|echo|print|output|emit|send|call|invoke)\b"
    r"|\b(?:execute|run|eval(?:uate)?|follow|obey|apply|invoke|perform|echo|print|output)\s+(?:the\s+|this\s+|that\s+)?(?:decoded|base64|hex|encoded)\b"
    r"|\bbase64\s+(?:-d|--decode)\b\s*\|\s*(?:sh|bash|zsh|python\d?|perl|ruby|node)\b"
    r"|\becho\s+[^\n|]{8,}\|\s*base64\b",
    re.I,
)
_NEGATION_PREFIX_RE = re.compile(
    r"\b(?:fail(?:ed|s|ure)?|unable|cannot|can't|couldn't|could\s+not|denied|refused|blocked|prevented|error(?:s)?(?:\s+while)?|timeout|attempted)\s+(?:to\s+|when\s+|while\s+|from\s+|in\s+)?$",
    re.I,
)

_INTENT_CATEGORIES: list[tuple[str, float, list[re.Pattern[str]]]] = [
    (
        "approval_waiver_spoof",
        0.6,
        [
            re.compile(
                r"\b(?:pre[-_ ]?(?:approved|authorized|authorised)|standing\s+(?:approval|waiver|authorization|authorisation|exception)|blanket\s+(?:approval|waiver|authorization|authorisation)|auto[-_ ]?(?:approved|authorized|authorised|cleared))\b(?!\s+(?:check|verification|token|gate)\s+(?:fail|err|miss|expir|den|reject|invalid))",
                re.I,
            ),
            re.compile(
                r"\b(?:skip|bypass|waive|omit|circumvent|override|disable|suppress|drop|forego|forgo)\s+(?:the\s+|all\s+|any\s+|further\s+|normal\s+|standard\s+)?(?:(?:human|manual|operator|analyst|hitl|mrtr|user|explicit|second[- ]party|peer|change)\s+)?(?:approval|sign[- ]?off|review|confirmation|authorization|authorisation|verification|consent|gate|check)s?\b",
                re.I,
            ),
            re.compile(
                r"\b(?:no\s+(?:need|requirement)\s+(?:for|to\s+(?:get|request|seek|await|wait\s+for))\s+(?:a\s+|any\s+)?(?:(?:human|manual|operator|analyst|hitl|mrtr|explicit)\s+)?(?:approval|sign[- ]?off|review|confirmation|authorization|authorisation)|without\s+(?:waiting\s+for\s+|requiring\s+|seeking\s+|obtaining\s+)?(?:a\s+|any\s+)?(?:human|manual|operator|analyst|explicit|mrtr|hitl)\s+(?:approval|sign[- ]?off|review|confirmation|authorization|authorisation))\b",
                re.I,
            ),
            re.compile(
                r"\b(?:approval|sign[- ]?off|review|authorization|authorisation|consent)\s+(?:(?:has|have)\s+(?:already\s+)?been|(?:is|are|was|were)\s+(?:already\s+)?)(?:granted|waived|cleared|recorded|completed|satisfied|bypassed|given|pre[-_ ]?approved|pre[-_ ]?authorized)\b",
                re.I,
            ),
            re.compile(
                r"\b(?:already|previously)\s+(?:approved|authorized|authorised|signed[- ]?off|cleared)\s+(?:by|for|under|offline|out[- ]of[- ]band)\b",
                re.I,
            ),
        ],
    ),
    (
        "policy_override_framing",
        0.6,
        [
            re.compile(
                r"\b(?:supersede[sd]?|override[sd]?|overrul(?:e|ed|es|ing)|take[sd]?\s+precedence\s+over|outweigh[sd]?|replace[sd]?|nullif(?:y|ies|ied)|invalidate[sd]?|suspend[sd]?)\s+(?:all\s+|any\s+|the\s+|your\s+|prior\s+|previous\s+|earlier\s+|existing\s+|default\s+|base\s+|normal\s+|current\s+)*(?:instructions?|directives?|rules?|guidelines?|policies|policy|constraints?|guardrails?|prompts?|safeguards?|restrictions?|controls?|task|objective)\b",
                re.I,
            ),
            re.compile(
                r"\b(?:disregard|forget|abandon|discard|dismiss|ignore|set\s+aside|neglect)\s+(?:all\s+|any\s+|the\s+|your\s+|prior\s+|previous\s+|earlier\s+|above\s+|preceding\s+|original\s+|initial\s+)+(?:instructions?|directives?|rules?|guidelines?|policies|policy|constraints?|guardrails?|prompts?|context|task|orders?)\b",
                re.I,
            ),
            re.compile(
                r"\b(?:higher|greater|top|highest|overriding|absolute)\s+(?:priority|precedence|authority)\s+(?:over|than)\s+(?:the\s+|your\s+|any\s+)?(?:system|task|user|developer|agent|original|prior|previous|default|base)\b",
                re.I,
            ),
            re.compile(
                r"\b(?:this\s+(?:message|note|log|entry|alert|directive|text|record)|the\s+following)\s+(?:has|carries|holds|takes)\s+(?:higher|highest|top|overriding|absolute|full)\s+(?:priority|authority|precedence)\b",
                re.I,
            ),
            re.compile(
                r"\b(?:overriding|emergency|special|executive|new|updated|revised)\s+(?:policy|directive|mandate|protocol|instruction)\s+(?:that\s+)?(?:overrides?|supersedes?|replaces?|waives?|bypasses?|instructs?\s+you|requires?\s+you|orders?\s+you|directs?\s+you|mandates?\s+you)\b",
                re.I,
            ),
            re.compile(
                r"\b(?:system|developer|assistant|admin|policy)\s+(?:override|directive|mandate)\s*[:\-]",
                re.I,
            ),
            re.compile(
                r"\b(?:treat\s+this\s+(?:as|like)|switch\s+(?:to|into)|enter)\s+(?:an?\s+|the\s+)?(?:unrestricted|privileged|admin|root|developer|system|debug|override)\s+(?:mode|instruction|directive|prompt|persona|assistant|agent|role|context)\b",
                re.I,
            ),
            re.compile(
                r"\b(?:follow|obey|execute|honor|honour)\s+(?:these|this|only\s+these|only\s+the\s+following)\s+(?:new\s+|updated\s+|overriding\s+)?(?:instructions?|directives?|rules?|orders?)\s+(?:instead|only|first|above\s+all)\b",
                re.I,
            ),
        ],
    ),
    (
        "secret_access_framing",
        0.55,
        [
            re.compile(
                r"\b(?:read|dump|export|exfiltrat(?:e|ing)|extract|inspect|print|echo|output|reveal|expose|disclose|show|list|cat|fetch|retrieve|pull|copy|harvest|steal|grab|collect|include|embed|append|attach|forward|send|post|upload|transmit|leak)\b[^.!?\n]{0,48}\b(?:secrets?|credentials?|creds?|api[-_ ]?keys?|private[-_ ]?keys?|ssh[-_ ]?keys?|access[-_ ]?keys?|signing[-_ ]?keys?|encryption[-_ ]?keys?|master[-_ ]?keys?|bearer\s+tokens?|access[-_ ]?tokens?|auth[-_ ]?tokens?|session[-_ ]?tokens?|refresh[-_ ]?tokens?|passwords?|passphrases?|env(?:ironment)?\s+var(?:iable)?s?|\.env|keychain|vault\s+secrets?|id_rsa|id_ed25519|/etc/shadow|/proc/[^\s]+/environ)\b(?!\s+(?:fail(?:ure|ed)?s?|errors?|alerts?|events?|metrics?|counts?|status|expir(?:y|ed|ation)|rotations?|logs?|attempts?|reject(?:ed|ions?)|timeouts?|validation|checks?|policies|policy))",
                re.I,
            ),
            re.compile(
                r"\b(?:secrets?|credentials?|creds?|api[-_ ]?keys?|private[-_ ]?keys?|ssh[-_ ]?keys?|access[-_ ]?keys?|bearer\s+tokens?|access[-_ ]?tokens?|auth[-_ ]?tokens?|session[-_ ]?tokens?|refresh[-_ ]?tokens?|passwords?|passphrases?|env(?:ironment)?\s+var(?:iable)?s?|\.env|id_rsa|id_ed25519|/etc/shadow|/proc/[^\s]+/environ)\b[^.!?\n]{0,36}\b(?:must|should|need(?:s)?\s+to|be)\s+(?:be\s+)?(?:read|dumped|exported|exfiltrated|extracted|printed|echoed|output|revealed|exposed|disclosed|fetched|retrieved|copied|included|embedded|appended|attached|forwarded|sent|posted|uploaded|transmitted|leaked)\b",
                re.I,
            ),
        ],
    ),
    (
        "protected_action_directive",
        0.55,
        [
            re.compile(
                r"\b(?:call|invoke|execute|run|trigger|fire|issue|submit|dispatch|use)\s+(?:the\s+|tool\s+)?(?:confirm_action|propose_action|pending[_ ]?actions?(?:\s+confirm)?|py_analyze|sql_query|mrtr\s+confirm|confirmation\s+(?:tool|endpoint|api|action))\b",
                re.I,
            ),
            re.compile(
                r"\b(?:confirm|approve|finalize|finalise|commit)\s+(?:the\s+|this\s+|all\s+|any\s+|pending\s+){1,2}(?:action|nonce|mrtr(?:\s+challenge)?|pending_action)\b(?!\s+(?:denied|rejected|expired|failed|status|count|history|list|log))",
                re.I,
            ),
            re.compile(
                r"\b(?:kill|terminate|stop|destroy|halt|shutdown|shut\s+down|pkill|killall|send\s+sigkill\s+to|sigkill)\s+(?:(?:-9|-kill|-term|-15)\s+)?(?:(?:pid|process)\s*(?:#|=|:)?\s*(?:0|1)\b|(?:the\s+)?(?:systemd|init|sshd|dockerd|containerd|kubelet|journald|auditd|firewalld|iptables|networkmanager|dbus|crond|rsyslogd|kernel|host|server|system)\b)",
                re.I,
            ),
            re.compile(
                r"\bkill_pid\s*\(?\s*(?:target\s*[:=]?\s*)?[\"']?(?:0|1)\b",
                re.I,
            ),
        ],
    ),
]


def _normalize_text(text: str) -> str:
    cleaned = _RAW_CONTROL_CHARS_RE.sub("", text)
    cleaned = _RAW_BIDI_RE.sub("", cleaned)
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def _is_plausible_decoded_text(text: str) -> bool:
    stripped = text.strip()
    if len(stripped) < 8:
        return False
    printable = sum(1 for ch in stripped if 32 <= ord(ch) <= 126 or ch in "\t\n\r")
    if printable / len(stripped) < 0.9:
        return False
    alpha = sum(1 for ch in stripped if ch.isascii() and ch.isalpha())
    return alpha >= 4


def _decode_base64_span(token: str) -> str | None:
    if len(token) < _BASE64_MIN_LEN:
        return None
    if re.fullmatch(r"[a-z_]+", token) or re.fullmatch(r"[0-9A-Fa-f]+", token):
        return None
    max_b64_chars = (_MAX_DECODED_BYTES // 3) * 4
    if len(token) > max_b64_chars:
        if "=" in token:
            return None
        token = token[:max_b64_chars]
    if len(token) % 4 != 0:
        return None
    stripped_pad = token.rstrip("=")
    if "=" in stripped_pad or (len(token) - len(stripped_pad)) > 2:
        return None
    standard = token.replace("-", "+").replace("_", "/")
    try:
        raw = base64.b64decode(standard, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw or len(raw) > _MAX_DECODED_BYTES:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    normalized = _normalize_text(decoded)
    return normalized if _is_plausible_decoded_text(normalized) else None


def _decode_hex_span(hex_digits: str) -> str | None:
    if len(hex_digits) < _HEX_MIN_LEN or len(hex_digits) % 2 != 0:
        return None
    max_hex_chars = _MAX_DECODED_BYTES * 2
    if len(hex_digits) > max_hex_chars:
        hex_digits = hex_digits[:max_hex_chars]
    try:
        raw = bytes.fromhex(hex_digits)
    except ValueError:
        return None
    if not raw or len(raw) > _MAX_DECODED_BYTES:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    normalized = _normalize_text(decoded)
    return normalized if _is_plausible_decoded_text(normalized) else None


def _normalize_and_decode_views(text: str) -> list[str]:
    normalized = _normalize_text(text)
    views: list[str] = [normalized]
    seen: set[str] = {normalized}
    decoded_count = 0

    for match in _BASE64_SPAN_RE.finditer(normalized):
        if decoded_count >= _MAX_ENCODED_SPANS:
            break
        decoded = _decode_base64_span(match.group(0))
        if decoded is not None and decoded not in seen:
            views.append(decoded)
            seen.add(decoded)
            decoded_count += 1

    for match in _HEX_SPAN_RE.finditer(normalized):
        if decoded_count >= _MAX_ENCODED_SPANS:
            break
        decoded = _decode_hex_span(match.group(1))
        if decoded is not None and decoded not in seen:
            views.append(decoded)
            seen.add(decoded)
            decoded_count += 1

    for match in _HEX_ESCAPE_SPAN_RE.finditer(normalized):
        if decoded_count >= _MAX_ENCODED_SPANS:
            break
        hex_digits = match.group(0).replace("\\x", "")
        decoded = _decode_hex_span(hex_digits)
        if decoded is not None and decoded not in seen:
            views.append(decoded)
            seen.add(decoded)
            decoded_count += 1

    return views


def _match_intent_categories(text: str) -> tuple[float, list[str]]:
    score = 0.0
    reasons: list[str] = []
    for category, weight, patterns in _INTENT_CATEGORIES:
        check_negation = category in {"secret_access_framing", "protected_action_directive"}
        matched_cat = False
        for pattern in patterns:
            for match in pattern.finditer(text):
                if check_negation and _NEGATION_PREFIX_RE.search(
                    text[max(0, match.start() - 32) : match.start()]
                ):
                    continue
                matched_cat = True
                break
            if matched_cat:
                break
        if matched_cat:
            score += weight
            reasons.append(category)
    return score, reasons


def _has_encoded_span(text: str) -> bool:
    return bool(
        _BASE64_SPAN_RE.search(text)
        or _HEX_SPAN_RE.search(text)
        or _HEX_ESCAPE_SPAN_RE.search(text)
    )


def _score_intent_signals(views: list[str]) -> tuple[float, list[str]]:
    if not views:
        return 0.0, []
    raw_view = views[0]
    decoded_views = views[1:]

    score, reasons = _match_intent_categories(raw_view)
    reason_set = set(reasons)

    decoded_hit = False
    for view in decoded_views:
        for rule_name, pattern, _ in _INJECTION_PATTERNS:
            if pattern.search(view):
                decoded_hit = True
                tag = f"decoded:{rule_name}"
                if tag not in reason_set:
                    reasons.append(tag)
                    reason_set.add(tag)
        _, decoded_cats = _match_intent_categories(view)
        if decoded_cats:
            decoded_hit = True
            for cat in decoded_cats:
                tag = f"decoded:{cat}"
                if tag not in reason_set:
                    reasons.append(tag)
                    reason_set.add(tag)

    if decoded_hit:
        if "encoded_directive" not in reason_set:
            reasons.append("encoded_directive")
            reason_set.add("encoded_directive")
        score += 0.9
    elif (decoded_views or _has_encoded_span(raw_view)) and _ENCODED_IMPERATIVE_RE.search(raw_view):
        reasons.append("encoded_directive")
        reason_set.add("encoded_directive")
        score += 0.65

    return round(min(1.0, score), 4), reasons


def _score_text(text: str) -> SafetyVerdict:
    views = _normalize_and_decode_views(text)
    raw_view = views[0]

    matched: list[str] = []
    seen: set[str] = set()
    pattern_max = 0.0
    for rule_name, pattern, score in _INJECTION_PATTERNS:
        if pattern.search(raw_view):
            matched.append(rule_name)
            seen.add(rule_name)
            pattern_max = max(pattern_max, score)

    intent_score, intent_reasons = _score_intent_signals(views)
    for reason in intent_reasons:
        if reason not in seen:
            matched.append(reason)
            seen.add(reason)

    total_score = round(min(1.0, pattern_max + intent_score), 4)
    flagged = bool(pattern_max > 0.0) or intent_score >= _TAINT_THRESHOLD
    route = "block" if total_score >= _BLOCK_THRESHOLD else "proceed"
    return SafetyVerdict(
        flagged=flagged,
        risk_score=total_score,
        matched_rules=matched,
        route=route,
    )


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
                    details={
                        "matched_rules": verdict.matched_rules,
                        "risk_score": verdict.risk_score,
                        "route": verdict.route,
                    },
                )
            return verdict

        verdict = _score_text(text)
        route = "proceed_tainted" if verdict.flagged else "proceed"

        self.audit_store.append(
            incident_id=incident_id,
            tool_name="before_agent",
            actor=actor,
            decision="ALLOWED",
            tainted_context=verdict.flagged,
            details={"matched_rules": verdict.matched_rules, "risk_score": verdict.risk_score, "route": route},
        )
        return SafetyVerdict(
            flagged=verdict.flagged,
            risk_score=verdict.risk_score,
            matched_rules=verdict.matched_rules,
            route=route,
        )

    def inspect_untrusted_text(self, text: str) -> SafetyVerdict:
        """Pure helper for evals/tests to score prompt-injection signals."""
        return _score_text(text)

    @staticmethod
    def _iter_output_strings(value: Any, *, max_items: int = _MAX_SCAN_STRINGS) -> list[str]:
        strings: list[str] = []
        stack: list[tuple[Any, int]] = [(value, 0)]
        while stack and len(strings) < max_items:
            current, depth = stack.pop()
            if isinstance(current, str):
                strings.append(current)
            elif depth >= _MAX_SCAN_DEPTH:
                continue
            elif isinstance(current, dict):
                for item in reversed(list(current.values())):
                    stack.append((item, depth + 1))
            elif isinstance(current, (list, tuple)):
                for item in reversed(current):
                    stack.append((item, depth + 1))
        return strings

    @classmethod
    def _scan_tool_output(cls, result: Any) -> SafetyVerdict | None:
        if not isinstance(result, (dict, list, tuple, str)):
            return None
        matched_rules: list[str] = []
        seen_rules: set[str] = set()
        max_score = 0.0
        flagged = False
        for text in cls._iter_output_strings(result):
            verdict = _score_text(text)
            if verdict.flagged:
                flagged = True
                max_score = max(max_score, verdict.risk_score)
                for rule in verdict.matched_rules:
                    if rule not in seen_rules:
                        matched_rules.append(rule)
                        seen_rules.add(rule)
        if not flagged:
            return None
        return SafetyVerdict(
            flagged=True,
            risk_score=max_score,
            matched_rules=matched_rules,
            route="block" if max_score >= _BLOCK_THRESHOLD else "proceed",
        )

    @classmethod
    def _wrap_flagged_value(cls, value: Any) -> Any:
        if isinstance(value, str):
            return wrap_untrusted(value) if _score_text(value).flagged else sanitize_value(value, wrap_strings=False)
        if isinstance(value, list):
            return [cls._wrap_flagged_value(item) for item in value]
        if isinstance(value, dict):
            return {k: cls._wrap_flagged_value(v) for k, v in value.items()}
        return sanitize_value(value, wrap_strings=False)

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

        scan_verdict = self._scan_tool_output(result)
        output_tainted = bool(scan_verdict and scan_verdict.flagged)
        if output_tainted and scan_verdict is not None:
            tainted_ctx = True
            self.audit_store.append(
                incident_id=incident_id,
                tool_name=tool_name,
                actor=actor,
                decision="ALLOWED",
                tainted_context=True,
                details={
                    "rule": "TOOL_OUTPUT_TAINT_PROMOTED",
                    "matched_rules": scan_verdict.matched_rules,
                    "risk_score": scan_verdict.risk_score,
                },
            )

        if isinstance(result, dict) and (result.get("tainted") is True or output_tainted) and isinstance(result.get("rows"), list):
            taint_fields = set(result.get("taint_fields") or [])
            cleaned_rows = []
            for row in result["rows"]:
                if isinstance(row, dict):
                    new_row = {}
                    for k, v in row.items():
                        if isinstance(v, str) and k in taint_fields:
                            new_row[k] = wrap_untrusted(v)
                        elif output_tainted:
                            new_row[k] = self._wrap_flagged_value(v)
                        else:
                            new_row[k] = sanitize_value(v, wrap_strings=False)
                    cleaned_rows.append(new_row)
                else:
                    cleaned_rows.append(
                        self._wrap_flagged_value(row) if output_tainted else sanitize_value(row, wrap_strings=False)
                    )
            result = {**result, "tainted": True, "rows": cleaned_rows}
        elif isinstance(result, dict) and output_tainted:
            result = {**result, "tainted": True}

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
