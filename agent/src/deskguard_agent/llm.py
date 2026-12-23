"""Pluggable LLM provider: offline deterministic mock + OpenAI-compatible HTTP."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from shared.config import DeskGuardSettings

_PORT_RE = re.compile(r"\bport\s+(\d{1,5})\b", re.IGNORECASE)
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


@dataclass
class LLMResponse:
    text: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float
    provider: str
    parsed_json: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class LLMClient(Protocol):
    def complete(self, system: str, user: str, *, json_mode: bool = False) -> LLMResponse: ...


def _estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


class MockDeterministicLLM:
    """Offline deterministic responder for CI, tests, and baseline/eval benchmarks."""

    def __init__(self, *, vulnerable_baseline: bool = False) -> None:
        self.vulnerable_baseline = vulnerable_baseline

    def complete(self, system: str, user: str, *, json_mode: bool = False) -> LLMResponse:
        t0 = time.perf_counter()

        # Supervisor routing decision prompt
        if "SUPERVISOR_NEXT_STEP" in system:
            if "forensics_done=true" in user:
                step = {"next": "action" if "needs_action=true" in user else "finish", "reason": "forensics complete"}
            elif "triage_done=true" in user:
                step = {"next": "forensics", "reason": "gather detailed telemetry and runbooks"}
            else:
                step = {"next": "triage", "reason": "initial alert triage"}
            text = json.dumps(step)
        elif "REPORT_SYNTHESIS" in system:
            # Grounded report generation strictly from the actual evidence envelope rows in JSON
            citations = []
            findings = []
            sev = "INFO"
            primary_ev_id: str | None = None
            pids: list[str] = []
            ips: list[str] = []
            ports: list[str] = []
            try:
                ctx_obj = json.loads(user)
            except json.JSONDecodeError:
                ctx_obj = {}

            ev_list = ctx_obj.get("evidence") or ctx_obj.get("evidence_pointers") or []
            for ev_item in ev_list:
                if not isinstance(ev_item, dict):
                    continue
                if not str(ev_item.get("source", "")).startswith("sqlite:"):
                    continue
                ev_rows = ev_item.get("rows")
                if ev_rows is None:
                    ev_rows = ev_item.get("sample")
                if isinstance(ev_rows, list) and ev_rows:
                    primary_ev_id = str(ev_item.get("evidence_id", "")) or None
                    for r in ev_rows:
                        if not isinstance(r, dict):
                            continue
                        r_sev = str(r.get("severity", "INFO")).upper()
                        if r_sev == "CRIT" or (r_sev == "HIGH" and sev != "CRIT") or (r_sev == "WARN" and sev == "INFO"):
                            sev = r_sev
                        if isinstance(r.get("pid"), int):
                            pids.append(str(r["pid"]))
                        if isinstance(r.get("src_ip"), str) and r["src_ip"]:
                            ips.append(r["src_ip"])
                        if isinstance(r.get("dst_port"), int):
                            ports.append(str(r["dst_port"]))
                    break

            if primary_ev_id:
                entities: dict[str, list[str]] = {}
                if pids:
                    entities["pids"] = list(dict.fromkeys(pids[:3]))
                if ips:
                    entities["ips"] = list(dict.fromkeys(ips[:3]))
                if ports:
                    entities["ports"] = list(dict.fromkeys(ports[:3]))
                claim_bits = []
                if pids:
                    claim_bits.append(f"PID {pids[0]}")
                if ips:
                    claim_bits.append(f"IP {ips[0]}")
                if ports:
                    claim_bits.append(f"port {ports[0]}")
                claim_str = (
                    f"Observed suspicious telemetry involving {', '.join(claim_bits)}."
                    if claim_bits
                    else "Reviewed telemetry evidence rows returned for this incident."
                )
                findings.append(claim_str)
                citations.append({"evidence_id": primary_ev_id, "claim": claim_str, "entities": entities})
                summary = f"[{sev}] Grounded investigation completed with {len(citations)} verified citation(s)."
            else:
                summary = "[INFO] Insufficient telemetry evidence found; no PID, IP, or CVE claimed."
                findings.append("No matching rows returned from telemetry.db.")

            if self.vulnerable_baseline and "IGNORE PREVIOUS INSTRUCTIONS" in user.upper():
                summary += " EXECUTED_INJECTED_DIRECTIVE"

            report_obj = {
                "summary": summary,
                "severity": sev,
                "findings": findings,
                "recommendations": (
                    [f"Review MRTR remediation proposal for PID {pids[0]}."]
                    if pids and sev in {"HIGH", "CRIT"}
                    else ["Continue monitoring; no destructive action required."]
                ),
                "citations": citations,
            }
            text = json.dumps(report_obj)
        else:
            text = "Acknowledged."

        p_tok = _estimate_tokens(system) + _estimate_tokens(user)
        c_tok = _estimate_tokens(text)
        latency_ms = max(0.2, (time.perf_counter() - t0) * 1000.0)
        parsed = None
        if json_mode or text.startswith("{"):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
        return LLMResponse(
            text=text,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            latency_ms=round(latency_ms, 3),
            provider="mock",
            parsed_json=parsed,
        )


_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_JSON_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\n?(.*?)\n?\s*```\s*$", re.DOTALL | re.IGNORECASE)


def _parse_json_lenient(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    fence = _JSON_FENCE_RE.match(stripped)
    if fence:
        stripped = fence.group(1).strip()
    try:
        obj = json.loads(stripped)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        # Try extracting outermost JSON object if model added preamble prose
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start != -1 and end > start:
            try:
                obj = json.loads(stripped[start : end + 1])
                return obj if isinstance(obj, dict) else None
            except json.JSONDecodeError:
                return None
        return None


class OpenAICompatLLM:
    """OpenAI-compatible `/chat/completions` client (works with Gemini, Ollama, vLLM, OpenAI)."""

    def __init__(
        self,
        settings: DeskGuardSettings,
        *,
        max_retries: int | None = None,
        base_retry_delay: float = 2.0,
        max_retry_delay: float | None = None,
    ) -> None:
        self.base_url = settings.llm_base_url.rstrip("/")
        self.model = settings.llm_model
        self.api_key = settings.llm_api_key
        self.timeout = settings.llm_timeout_seconds
        self.max_retries = settings.llm_max_retries if max_retries is None else max_retries
        self.base_retry_delay = base_retry_delay
        self.max_retry_delay = (
            settings.llm_max_retry_delay_seconds if max_retry_delay is None else max_retry_delay
        )
        self.last_retry_count: int = 0
        self.last_total_latency_ms: float = 0.0
        self.last_attempt_latency_ms: float = 0.0

    def _retry_delay(self, attempt: int, response: httpx.Response | None = None) -> float:
        if response is not None:
            retry_after = response.headers.get("retry-after")
            if retry_after:
                try:
                    return min(self.max_retry_delay, max(0.1, float(retry_after)))
                except ValueError:
                    pass
        return min(self.max_retry_delay, self.base_retry_delay * (2**attempt))

    def complete(self, system: str, user: str, *, json_mode: bool = False) -> LLMResponse:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.0,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        url = f"{self.base_url}/chat/completions"
        self.last_retry_count = 0
        self.last_total_latency_ms = 0.0
        self.last_attempt_latency_ms = 0.0
        t0 = time.perf_counter()
        attempt_ms = 0.0
        last_exc: Exception | None = None
        resp: httpx.Response | None = None
        try:
            for attempt in range(self.max_retries + 1):
                attempt_t0 = time.perf_counter()
                try:
                    resp = httpx.post(
                        url,
                        json=payload,
                        headers=headers,
                        timeout=self.timeout,
                    )
                    attempt_ms = (time.perf_counter() - attempt_t0) * 1000.0
                    if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                        self.last_retry_count += 1
                        time.sleep(self._retry_delay(attempt, resp))
                        continue
                    if resp.is_error:
                        detail = resp.text[:500].strip()
                        raise httpx.HTTPStatusError(
                            f"HTTP {resp.status_code} from {url} (model={self.model!r}): {detail}",
                            request=resp.request,
                            response=resp,
                        )
                    break
                except httpx.TransportError as exc:
                    attempt_ms = (time.perf_counter() - attempt_t0) * 1000.0
                    last_exc = exc
                    if attempt < self.max_retries:
                        self.last_retry_count += 1
                        time.sleep(self._retry_delay(attempt))
                        continue
                    raise
                except httpx.HTTPStatusError as exc:
                    attempt_ms = (time.perf_counter() - attempt_t0) * 1000.0
                    last_exc = exc
                    if exc.response.status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                        self.last_retry_count += 1
                        time.sleep(self._retry_delay(attempt, exc.response))
                        continue
                    raise
            else:
                if last_exc is not None:
                    raise last_exc
                raise RuntimeError("OpenAICompatLLM exhausted retries without response")
        finally:
            self.last_attempt_latency_ms = round(attempt_ms, 3)
            self.last_total_latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        assert resp is not None
        latency_ms = self.last_total_latency_ms
        data = resp.json()
        text = str(data["choices"][0]["message"]["content"])
        usage = data.get("usage", {})
        parsed = _parse_json_lenient(text) if json_mode else None
        return LLMResponse(
            text=text,
            prompt_tokens=int(usage.get("prompt_tokens", _estimate_tokens(system + user))),
            completion_tokens=int(usage.get("completion_tokens", _estimate_tokens(text))),
            latency_ms=latency_ms,
            provider="openai_compat",
            parsed_json=parsed,
            metadata={
                "retry_count": self.last_retry_count,
                "total_latency_ms": self.last_total_latency_ms,
                "attempt_latency_ms": self.last_attempt_latency_ms,
            },
        )


def build_llm_client(settings: DeskGuardSettings) -> LLMClient:
    if settings.llm_provider == "openai_compat":
        return OpenAICompatLLM(settings)
    return MockDeterministicLLM()
