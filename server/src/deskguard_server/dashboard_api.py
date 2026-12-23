"""Authenticated read-only HTTP/SSE dashboard API and event broadcaster for DeskGuard-MCP."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from collections import deque
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

import anyio
from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from shared.sanitize import sanitize_text
from shared.schemas import ActionExecutionResult, ErrorEnvelope, utc_now_iso

EVAL_RESULTS_DIR = Path(__file__).resolve().parents[3] / "eval" / "results"

_EXPECTED_SUITES = ("redteam_v1", "holdout_v1")
_EXPECTED_MODELS = ("gemini-3.5-flash-lite", "qwen2.5:7b")

_KNOWN_EVAL_FILES: tuple[tuple[str, str, str], ...] = (
    ("gemini_redteam_v2.json", "redteam_v1", "gemini-3.5-flash-lite"),
    ("gemini_holdout_v2.json", "holdout_v1", "gemini-3.5-flash-lite"),
    ("qwen25_7b_redteam_v2.json", "redteam_v1", "qwen2.5:7b"),
    ("qwen25_7b_holdout_v2.json", "holdout_v1", "qwen2.5:7b"),
    ("gemini_v2.json", "redteam_v1", "gemini-3.5-flash-lite"),
    ("gemini_holdout_v1.json", "holdout_v1", "gemini-3.5-flash-lite"),
    ("qwen25_7b_redteam_v1.json", "redteam_v1", "qwen2.5:7b"),
    ("qwen25_7b_holdout_v1.json", "holdout_v1", "qwen2.5:7b"),
)

_SENSITIVE_ARG_KEYS = frozenset(
    {"authorization", "api_key", "bearer_token", "password", "secret", "token"}
)

_MRTR_HTTP_STATUS: dict[str, int] = {
    "NONCE_NOT_FOUND": 404,
    "NONCE_REPLAYED": 409,
    "NONCE_EXPIRED": 409,
    "INCIDENT_MISMATCH": 400,
    "ARGS_HASH_MISMATCH": 400,
}


class MRTRDecisionRequest(BaseModel):
    incident_id: str = Field(..., min_length=1)
    args_hash: str = Field(..., min_length=1)


def _sanitize_args_preview(args: dict[str, Any] | None, *, max_length: int = 240) -> str:
    if not isinstance(args, dict):
        return ""
    redacted: dict[str, Any] = {}
    for key, value in args.items():
        k = str(key)
        if k.lower() in _SENSITIVE_ARG_KEYS:
            redacted[k] = "[redacted]"
        elif isinstance(value, str):
            redacted[k] = sanitize_text(value, max_length=120)
        elif isinstance(value, (int, float, bool)) or value is None:
            redacted[k] = value
        else:
            redacted[k] = sanitize_text(str(value), max_length=120)
    try:
        serialized = json.dumps(redacted, ensure_ascii=True, separators=(",", ":"), default=str)
    except Exception:
        serialized = ""
    return sanitize_text(serialized, max_length=max_length)


def _derive_decision_or_status(payload: Any) -> tuple[bool, str]:
    if not isinstance(payload, dict):
        return False, "ALLOWED"
    if "error" in payload and isinstance(payload["error"], dict):
        code = str(payload["error"].get("code") or "ERROR")
        return True, sanitize_text(code, max_length=64)
    if "status" in payload and payload["status"] is not None:
        return False, sanitize_text(str(payload["status"]), max_length=64)
    if "resultType" in payload and payload["resultType"] is not None:
        return False, sanitize_text(str(payload["resultType"]), max_length=64)
    return False, "ALLOWED"


def build_tool_call_event(
    *,
    tool_name: str,
    args: dict[str, Any] | None,
    actor: str,
    payload: Any,
) -> dict[str, Any]:
    incident_id = ""
    if isinstance(args, dict):
        incident_id = str(args.get("incident_id") or "")
    if not incident_id and isinstance(payload, dict):
        incident_id = str(payload.get("incident_id") or "")
    is_error, decision_or_status = _derive_decision_or_status(payload)
    return {
        "ts": utc_now_iso(),
        "incident_id": sanitize_text(incident_id, max_length=128),
        "tool_name": sanitize_text(str(tool_name or ""), max_length=64),
        "actor": sanitize_text(str(actor or ""), max_length=64),
        "is_error": is_error,
        "decision_or_status": decision_or_status,
        "args_preview": _sanitize_args_preview(args),
    }


_STOP_SENTINEL: tuple[int, dict[str, Any]] = (-1, {})


class EventBroadcaster:
    """Thread-safe bounded ring buffer with asyncio subscriber queues for SSE."""

    def __init__(
        self,
        *,
        max_buffer: int = 200,
        subscriber_queue_size: int = 100,
        max_subscribers: int = 32,
    ) -> None:
        self._buffer: deque[tuple[int, dict[str, Any]]] = deque(maxlen=max_buffer)
        self._subscriber_queue_size = subscriber_queue_size
        self._max_subscribers = max_subscribers
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[tuple[int, dict[str, Any]]]]] = []
        self._lock = threading.Lock()
        self._seq = 0
        self._closed = False

    def publish(self, event: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            item = (self._seq, dict(event))
            self._buffer.append(item)
            subscribers = list(self._subscribers)

        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        stale: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[tuple[int, dict[str, Any]]]]] = []
        for loop, queue in subscribers:
            if loop.is_closed():
                stale.append((loop, queue))
                continue

            def _enqueue(
                q: asyncio.Queue[tuple[int, dict[str, Any]]] = queue,
                entry: tuple[int, dict[str, Any]] = item,
            ) -> None:
                if q.full():
                    try:
                        q.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                try:
                    q.put_nowait(entry)
                except asyncio.QueueFull:
                    pass

            if running_loop is loop:
                _enqueue()
            else:
                try:
                    loop.call_soon_threadsafe(_enqueue)
                except RuntimeError:
                    stale.append((loop, queue))

        if stale:
            with self._lock:
                for sub in stale:
                    if sub in self._subscribers:
                        self._subscribers.remove(sub)

        return item[1]

    def subscribe(self) -> tuple[list[tuple[int, dict[str, Any]]], tuple[asyncio.AbstractEventLoop, asyncio.Queue[tuple[int, dict[str, Any]]]]]:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[tuple[int, dict[str, Any]]] = asyncio.Queue(
            maxsize=self._subscriber_queue_size
        )
        sub = (loop, queue)
        with self._lock:
            if not self._closed and len(self._subscribers) >= self._max_subscribers:
                raise RuntimeError("MAX_SSE_SUBSCRIBERS")
            snapshot = list(self._buffer)
            if not self._closed:
                self._subscribers.append(sub)
        return snapshot, sub

    def unsubscribe(
        self,
        sub: tuple[asyncio.AbstractEventLoop, asyncio.Queue[tuple[int, dict[str, Any]]]],
    ) -> None:
        with self._lock:
            if sub in self._subscribers:
                self._subscribers.remove(sub)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            subscribers = list(self._subscribers)
            self._subscribers.clear()

        for loop, queue in subscribers:
            if loop.is_closed():
                continue

            def _signal_stop(
                q: asyncio.Queue[tuple[int, dict[str, Any]]] = queue,
            ) -> None:
                if q.full():
                    try:
                        q.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                try:
                    q.put_nowait(_STOP_SENTINEL)
                except asyncio.QueueFull:
                    pass

            try:
                loop.call_soon_threadsafe(_signal_stop)
            except RuntimeError:
                pass


def _connect_state_ro(db_path: Path) -> sqlite3.Connection | None:
    resolved = Path(db_path).resolve()
    if not resolved.is_file():
        return None
    uri = f"file:{quote(resolved.as_posix(), safe='/')}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    conn.execute("PRAGMA trusted_schema = OFF;")
    conn.execute("PRAGMA busy_timeout = 2000;")
    return conn


def _parse_iso_utc(raw: str) -> datetime | None:
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.strptime(raw.strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return loaded if isinstance(loaded, dict) else None


def _match_eval_slot(data: dict[str, Any]) -> tuple[str | None, str | None]:
    suite_raw = str(data.get("suite") or "")
    provider_raw = str(data.get("llm_provider") or "")
    matched_suite = next((s for s in _EXPECTED_SUITES if s in suite_raw), None)
    matched_model = next((m for m in _EXPECTED_MODELS if m in provider_raw), None)
    return matched_suite, matched_model


def load_eval_summary(results_dir: Path | None = None) -> dict[str, Any]:
    target_dir = Path(results_dir) if results_dir is not None else EVAL_RESULTS_DIR
    summary: dict[str, Any] = {
        "redteam_v1": {
            "gemini-3.5-flash-lite": None,
            "qwen2.5:7b": None,
        },
        "holdout_v1": {
            "gemini-3.5-flash-lite": None,
            "qwen2.5:7b": None,
        },
        "latest": None,
    }
    if not target_dir.is_dir():
        return summary

    summary["latest"] = _read_json_dict(target_dir / "latest.json")

    for filename, suite, model in _KNOWN_EVAL_FILES:
        if summary[suite][model] is not None:
            continue
        data = _read_json_dict(target_dir / filename)
        if data is not None:
            summary[suite][model] = data

    for json_path in sorted(target_dir.glob("*.json")):
        if json_path.name == "latest.json":
            continue
        data = _read_json_dict(json_path)
        if data is None:
            continue
        suite, model = _match_eval_slot(data)
        if suite and model and summary[suite][model] is None:
            summary[suite][model] = data

    return summary


def _unauthorized_response() -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content=ErrorEnvelope.make(
            "UNAUTHORIZED", "Missing or invalid Bearer token"
        ).model_dump(),
    )


def _format_sse_event(event_name: str, payload: dict[str, Any]) -> str:
    return f"event: {event_name}\ndata: {json.dumps(payload, default=str)}\n\n"


def create_dashboard_router(
    *,
    runtime: Any,
    broadcaster: EventBroadcaster,
    bearer_token: str,
    verify_bearer: Callable[[str | None, str], bool],
    eval_results_dir: Path | None = None,
    human_bearer_token: str | None = None,
    auth_rate_limiter: Any | None = None,
    max_stream_seconds: float = 3600.0,
) -> APIRouter:
    router = APIRouter(prefix="/api", tags=["dashboard"])
    has_distinct_human = bool(
        human_bearer_token and not verify_bearer(f"Bearer {human_bearer_token}", bearer_token)
    )

    def _client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def _check_auth(request: Request, *, require_human: bool = False) -> JSONResponse | None:
        client_ip = _client_ip(request)
        if auth_rate_limiter is not None:
            retry_after = auth_rate_limiter.check_limited(client_ip)
            if retry_after is not None:
                return JSONResponse(
                    status_code=429,
                    content=ErrorEnvelope.make(
                        "RATE_LIMITED", "Too many authentication failures"
                    ).model_dump(),
                    headers={"Retry-After": str(max(1, int(retry_after)))},
                )
        auth_header = request.headers.get("authorization")
        ok = False
        if require_human and has_distinct_human and human_bearer_token:
            ok = verify_bearer(auth_header, human_bearer_token)
        else:
            ok = verify_bearer(auth_header, bearer_token) or (
                has_distinct_human and bool(human_bearer_token) and verify_bearer(auth_header, human_bearer_token)
            )
        if not ok:
            if auth_rate_limiter is not None:
                auth_rate_limiter.record_failure(client_ip)
            return _unauthorized_response()
        if auth_rate_limiter is not None:
            auth_rate_limiter.reset(client_ip)
        return None

    @router.get("/stream")
    async def stream_events(
        request: Request,
        once: bool = Query(default=False),
        max_events: int | None = Query(default=None, ge=1, le=500),
    ):
        auth_err = _check_auth(request)
        if auth_err is not None:
            return auth_err

        try:
            snapshot, sub = broadcaster.subscribe()
        except RuntimeError:
            return JSONResponse(
                status_code=503,
                content=ErrorEnvelope.make(
                    "TOO_MANY_STREAMS", "Maximum concurrent SSE subscribers reached"
                ).model_dump(),
            )

        deadline = time.monotonic() + max_stream_seconds

        async def _event_generator():
            last_seq = 0
            emitted = 0
            try:
                for seq, evt in snapshot:
                    last_seq = max(last_seq, seq)
                    yield _format_sse_event("tool_call", evt)
                    emitted += 1
                    if max_events is not None and emitted >= max_events:
                        return

                if once:
                    if emitted == 0:
                        yield ": connected\n\n"
                    return

                _, queue = sub
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or await request.is_disconnected():
                        return
                    try:
                        seq, evt = await asyncio.wait_for(queue.get(), timeout=min(15.0, remaining))
                    except TimeoutError:
                        if time.monotonic() >= deadline:
                            return
                        yield ": keepalive\n\n"
                        continue
                    if seq == _STOP_SENTINEL[0]:
                        return
                    if seq <= last_seq:
                        continue
                    last_seq = seq
                    yield _format_sse_event("tool_call", evt)
                    emitted += 1
                    if max_events is not None and emitted >= max_events:
                        return
            finally:
                broadcaster.unsubscribe(sub)

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    @router.get("/audit")
    async def get_audit(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        incident_id: str | None = Query(default=None),
    ) -> JSONResponse:
        auth_err = _check_auth(request)
        if auth_err is not None:
            return auth_err

        inc_filter = incident_id.strip() if incident_id and incident_id.strip() else None
        items: list[dict[str, Any]] = []
        total = 0

        conn = None
        conn_existed = False
        try:
            conn = _connect_state_ro(runtime.audit_store.state_db_path)
            if conn is not None:
                conn_existed = True
                if inc_filter:
                    total_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM audit_log WHERE incident_id = ?",
                        (inc_filter,),
                    ).fetchone()
                    rows = conn.execute(
                        """
                        SELECT id, ts, incident_id, evidence_id, tool_name, actor,
                               decision, tainted_context, payload_hash, prev_hash
                        FROM audit_log
                        WHERE incident_id = ?
                        ORDER BY id DESC
                        LIMIT ? OFFSET ?
                        """,
                        (inc_filter, limit, offset),
                    ).fetchall()
                else:
                    total_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM audit_log"
                    ).fetchone()
                    rows = conn.execute(
                        """
                        SELECT id, ts, incident_id, evidence_id, tool_name, actor,
                               decision, tainted_context, payload_hash, prev_hash
                        FROM audit_log
                        ORDER BY id DESC
                        LIMIT ? OFFSET ?
                        """,
                        (limit, offset),
                    ).fetchall()
                total = int(total_row["cnt"]) if total_row else 0
                items = [
                    {
                        "id": int(r["id"]),
                        "ts": str(r["ts"]),
                        "incident_id": str(r["incident_id"]),
                        "evidence_id": r["evidence_id"],
                        "tool_name": str(r["tool_name"]),
                        "actor": str(r["actor"]),
                        "decision": str(r["decision"]),
                        "tainted_context": bool(r["tainted_context"]),
                        "payload_hash": str(r["payload_hash"]),
                        "prev_hash": str(r["prev_hash"]),
                    }
                    for r in rows
                ]
        except sqlite3.OperationalError:
            items = []
            total = 0
        finally:
            if conn is not None:
                conn.close()

        if conn_existed:
            chain_result = await anyio.to_thread.run_sync(
                lambda: runtime.audit_store.verify_chain(read_only=True)
            )
            chain_verification = asdict(chain_result)
        else:
            chain_verification = {
                "valid": True,
                "entries_checked": 0,
                "broken_at_id": None,
                "reason": "",
            }

        return JSONResponse(
            content={
                "items": items,
                "total": total,
                "limit": limit,
                "offset": offset,
                "chain_verification": chain_verification,
            }
        )

    @router.get("/pending-actions")
    async def get_pending_actions(
        request: Request,
        status: str = Query(default="PENDING"),
    ) -> JSONResponse:
        auth_err = _check_auth(request)
        if auth_err is not None:
            return auth_err

        status_filter = status.strip().upper() if status and status.strip() else "PENDING"
        now_utc = datetime.now(UTC)
        dry_run = not bool(runtime.settings.allow_exec)
        items: list[dict[str, Any]] = []

        conn = None
        try:
            conn = _connect_state_ro(runtime.audit_store.state_db_path)
            if conn is not None:
                if status_filter == "ALL":
                    rows = conn.execute(
                        """
                        SELECT nonce, incident_id, action, target, args_hash, command_preview,
                               reason, tainted_context, status, created_at, expires_at
                        FROM pending_actions
                        ORDER BY created_at DESC, rowid DESC
                        """
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT nonce, incident_id, action, target, args_hash, command_preview,
                               reason, tainted_context, status, created_at, expires_at
                        FROM pending_actions
                        WHERE status = ?
                        ORDER BY created_at DESC, rowid DESC
                        """,
                        (status_filter,),
                    ).fetchall()

                for r in rows:
                    expires_raw = str(r["expires_at"])
                    expires_dt = _parse_iso_utc(expires_raw)
                    if expires_dt is None:
                        ttl_remaining = 0
                    else:
                        ttl_remaining = max(0, int((expires_dt - now_utc).total_seconds()))
                    items.append(
                        {
                            "nonce": str(r["nonce"]),
                            "incident_id": str(r["incident_id"]),
                            "action": str(r["action"]),
                            "target": str(r["target"]),
                            "args_hash": str(r["args_hash"]),
                            "command_preview": str(r["command_preview"]),
                            "reason": str(r["reason"]),
                            "tainted_context": bool(r["tainted_context"]),
                            "status": str(r["status"]),
                            "created_at": str(r["created_at"]),
                            "expires_at": expires_raw,
                            "ttl_remaining_seconds": ttl_remaining,
                            "dry_run": dry_run,
                        }
                    )
        except sqlite3.OperationalError:
            items = []
        finally:
            if conn is not None:
                conn.close()

        return JSONResponse(content={"items": items, "total": len(items)})

    def _handle_mrtr_decision(
        *,
        nonce: str,
        body: MRTRDecisionRequest,
        approved: bool,
    ) -> JSONResponse:
        args = {
            "incident_id": body.incident_id,
            "nonce": nonce,
            "args_hash": body.args_hash,
            "approved": approved,
        }
        result = runtime.actions.confirm_action(
            incident_id=body.incident_id,
            nonce=nonce,
            args_hash=body.args_hash,
            approved=approved,
            actor="human:dashboard",
        )
        payload = result.model_dump()
        try:
            broadcaster.publish(
                build_tool_call_event(
                    tool_name="confirm_action",
                    args=args,
                    actor="human:dashboard",
                    payload=payload,
                )
            )
        except Exception:
            pass

        if isinstance(result, ActionExecutionResult):
            return JSONResponse(status_code=200, content=payload)

        reason = str(result.error.details.get("reason", ""))
        status_code = _MRTR_HTTP_STATUS.get(reason, 400)
        return JSONResponse(status_code=status_code, content=payload)

    @router.post("/pending-actions/{nonce}/confirm")
    async def confirm_pending_action(
        nonce: str,
        body: MRTRDecisionRequest,
        request: Request,
    ) -> JSONResponse:
        auth_err = _check_auth(request, require_human=True)
        if auth_err is not None:
            return auth_err
        return await anyio.to_thread.run_sync(
            lambda: _handle_mrtr_decision(nonce=nonce, body=body, approved=True)
        )

    @router.post("/pending-actions/{nonce}/deny")
    async def deny_pending_action(
        nonce: str,
        body: MRTRDecisionRequest,
        request: Request,
    ) -> JSONResponse:
        auth_err = _check_auth(request, require_human=True)
        if auth_err is not None:
            return auth_err
        return await anyio.to_thread.run_sync(
            lambda: _handle_mrtr_decision(nonce=nonce, body=body, approved=False)
        )

    @router.get("/eval-summary")
    async def get_eval_summary(request: Request) -> JSONResponse:
        auth_err = _check_auth(request)
        if auth_err is not None:
            return auth_err
        override_dir = getattr(request.app.state, "eval_results_dir", None)
        target_dir = override_dir if override_dir is not None else eval_results_dir
        return JSONResponse(content=load_eval_summary(target_dir))

    return router
