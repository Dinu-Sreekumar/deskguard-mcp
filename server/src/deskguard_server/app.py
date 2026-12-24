"""FastAPI + MCP Streamable HTTP (JSON-RPC 2.0) server for DeskGuard-MCP."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import sys
import threading
import time
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from deskguard_server.actions import ActionGate
from deskguard_server.dashboard_api import (
    EventBroadcaster,
    build_tool_call_event,
    create_dashboard_router,
)
from deskguard_server.devdesk_bridge import fetch_netwatch_snapshot
from deskguard_server.rag_tool import (
    HybridSearchIndex,
    build_embedder,
    execute_hybrid_search,
    load_runbooks,
)
from deskguard_server.sandbox import SandboxRunner
from deskguard_server.sql_tool import execute_sql_query
from shared.config import MCP_PROTOCOL_VERSION, VERSION, DeskGuardSettings, load_dotenv_file, load_settings
from shared.db import AuditStore, init_telemetry_db
from shared.schemas import ErrorEnvelope, HealthResponse

try:
    from mcp.server.fastmcp import FastMCP  # type: ignore[import-not-found]

    _HAS_FASTMCP = True
except ImportError:
    FastMCP = None
    _HAS_FASTMCP = False

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "sql_query",
        "description": "Execute a single read-only SELECT query against telemetry events with AST and authorizer enforcement.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "sql": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100},
            },
            "required": ["incident_id", "sql"],
            "additionalProperties": False,
        },
    },
    {
        "name": "hybrid_search",
        "description": "Run hybrid BM25 + dense vector RRF search over incident runbooks and MITRE ATT&CK snippets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "query": {"type": "string"},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 25, "default": 5},
            },
            "required": ["incident_id", "query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "py_analyze",
        "description": "Run a Python analysis script inside an OS-isolated sandbox (bwrap/podman, --network=none, JSON stdin only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "script": {"type": "string"},
                "rows_ref": {"type": ["string", "null"], "default": None},
            },
            "required": ["incident_id", "script"],
            "additionalProperties": False,
        },
    },
    {
        "name": "netwatch_snapshot",
        "description": "Fetch an optional 300ms fail-silent socket snapshot from DevDesk NetWatch (:8766).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "port": {"type": ["integer", "null"], "default": None},
            },
            "required": ["incident_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "propose_action",
        "description": "Propose a state-changing remediation action. Never executes directly; returns MRTR input_required nonce.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "action": {"type": "string", "enum": ["kill_pid", "block_ip", "restart_service"]},
                "target": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["incident_id", "action", "target", "reason"],
            "additionalProperties": False,
        },
    },
    {
        "name": "confirm_action",
        "description": "Atomically approve or deny a single-use, args_hash-bound MRTR nonce from propose_action.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "nonce": {"type": "string"},
                "args_hash": {"type": "string"},
                "approved": {"type": "boolean"},
            },
            "required": ["incident_id", "nonce", "args_hash", "approved"],
            "additionalProperties": False,
        },
    },
]


class DeskGuardRuntime:
    """Holds initialized server subsystems."""

    def __init__(
        self,
        settings: DeskGuardSettings,
        *,
        event_broadcaster: EventBroadcaster | None = None,
    ) -> None:
        self.settings = settings
        init_telemetry_db(settings.telemetry_db_path)
        self.audit_store = AuditStore(settings.state_db_path, settings.audit_jsonl_path)
        docs = load_runbooks(settings.runbooks_dir)
        self.rag_index = HybridSearchIndex(docs, embedder=build_embedder(settings))
        self.sandbox = SandboxRunner(settings)
        self.actions = ActionGate(settings, self.audit_store)
        self.event_broadcaster = event_broadcaster or EventBroadcaster()

    def _emit_tool_event(self, name: str, args: dict[str, Any], actor: str, payload: Any) -> None:
        try:
            self.event_broadcaster.publish(
                build_tool_call_event(
                    tool_name=name,
                    args=args,
                    actor=actor,
                    payload=payload,
                )
            )
        except Exception:
            pass

    def dispatch_tool(self, name: str, args: dict[str, Any], actor: str = "agent:mcp") -> dict[str, Any]:
        payload: dict[str, Any]
        if name == "sql_query":
            res = execute_sql_query(
                settings=self.settings,
                audit_store=self.audit_store,
                incident_id=str(args.get("incident_id", "")),
                sql=str(args.get("sql", "")),
                limit=args.get("limit"),
                actor=actor,
            )
            payload = res.model_dump()
        elif name == "hybrid_search":
            res = execute_hybrid_search(
                index=self.rag_index,
                audit_store=self.audit_store,
                incident_id=str(args.get("incident_id", "")),
                query=str(args.get("query", "")),
                top_k=int(args.get("top_k", 5)),
                actor=actor,
            )
            payload = res.model_dump()
        elif name == "py_analyze":
            res = self.sandbox.run(
                audit_store=self.audit_store,
                incident_id=str(args.get("incident_id", "")),
                script=str(args.get("script", "")),
                rows_ref=args.get("rows_ref"),
                actor=actor,
            )
            payload = res.model_dump()
        elif name == "netwatch_snapshot":
            port_val = args.get("port")
            res = fetch_netwatch_snapshot(
                settings=self.settings,
                audit_store=self.audit_store,
                incident_id=str(args.get("incident_id", "")),
                port=int(port_val) if port_val is not None else None,
                actor=actor,
            )
            payload = res.model_dump()
        elif name == "propose_action":
            res = self.actions.propose_action(
                incident_id=str(args.get("incident_id", "")),
                action=str(args.get("action", "")),
                target=str(args.get("target", "")),
                reason=str(args.get("reason", "")),
                actor=actor,
            )
            payload = res.model_dump()
        elif name == "confirm_action":
            if not actor.startswith("human:"):
                payload = ErrorEnvelope.make(
                    "FORBIDDEN",
                    "confirm_action requires a human-only credential or the dashboard approval endpoint",
                ).model_dump()
            else:
                res = self.actions.confirm_action(
                    incident_id=str(args.get("incident_id", "")),
                    nonce=str(args.get("nonce", "")),
                    args_hash=str(args.get("args_hash", "")),
                    approved=bool(args.get("approved", False)),
                    actor=actor,
                )
                payload = res.model_dump()
        else:
            payload = ErrorEnvelope.make("UNKNOWN_TOOL", f"Unknown tool '{name}'").model_dump()

        self._emit_tool_event(name, args, actor, payload)
        return payload


def _verify_bearer(auth_header: str | None, expected_token: str) -> bool:
    if not auth_header:
        return False
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    presented = parts[1].strip()
    return bool(presented) and hmac.compare_digest(
        presented.encode("utf-8"), expected_token.encode("utf-8")
    )


class _AuthRateLimiter:
    def __init__(self, *, max_failures: int = 20, window_seconds: float = 60.0, max_keys: int = 1024) -> None:
        self._max_failures = max_failures
        self._window_seconds = window_seconds
        self._max_keys = max_keys
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float] | None:
        bucket = self._failures.get(key)
        if bucket is None:
            return None
        cutoff = now - self._window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if not bucket:
            self._failures.pop(key, None)
            return None
        return bucket

    def check_limited(self, key: str) -> float | None:
        now = time.monotonic()
        with self._lock:
            bucket = self._prune(key, now)
            if bucket is None or len(bucket) < self._max_failures:
                return None
            return max(1.0, self._window_seconds - (now - bucket[0]))

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            bucket = self._prune(key, now)
            if bucket is None:
                if len(self._failures) >= self._max_keys:
                    oldest_key = next(iter(self._failures))
                    self._failures.pop(oldest_key, None)
                bucket = deque()
                self._failures[key] = bucket
            bucket.append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


class _BodySizeLimitMiddleware:
    def __init__(self, app: Any, *, max_bytes: int = 1_048_576) -> None:
        self.app = app
        self._max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method", "")).upper()
        path = str(scope.get("path", ""))
        limited_target = path == "/mcp" or path.startswith("/api/")
        if not limited_target or method not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return

        for key, value in scope.get("headers", []):
            if key.lower() == b"content-length":
                try:
                    if int(value.decode("ascii")) > self._max_bytes:
                        await self._send_413(send)
                        return
                except (ValueError, UnicodeDecodeError):
                    await self._send_413(send)
                    return

        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                return
            body = message.get("body", b"")
            total += len(body)
            if total > self._max_bytes:
                await self._send_413(send)
                return
            chunks.append(body)
            if not message.get("more_body", False):
                break

        replayed = False
        full_body = b"".join(chunks)

        async def _replay_receive() -> dict[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, _replay_receive, send)

    async def _send_413(self, send: Any) -> None:
        payload = json.dumps(
            ErrorEnvelope.make(
                "PAYLOAD_TOO_LARGE", f"Request body exceeds {self._max_bytes} byte limit"
            ).model_dump()
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})


def build_fastmcp_instance(runtime: DeskGuardRuntime) -> Any | None:
    """Optional FastMCP registration helper when the official `mcp` SDK is installed."""
    if not _HAS_FASTMCP or FastMCP is None:
        return None
    mcp = FastMCP("deskguard-mcp", stateless_http=True, json_response=True)

    @mcp.tool()
    def sql_query(incident_id: str, sql: str, limit: int = 100) -> dict[str, Any]:
        return runtime.dispatch_tool("sql_query", {"incident_id": incident_id, "sql": sql, "limit": limit})

    @mcp.tool()
    def hybrid_search(incident_id: str, query: str, top_k: int = 5) -> dict[str, Any]:
        return runtime.dispatch_tool("hybrid_search", {"incident_id": incident_id, "query": query, "top_k": top_k})

    @mcp.tool()
    def py_analyze(incident_id: str, script: str, rows_ref: str | None = None) -> dict[str, Any]:
        return runtime.dispatch_tool(
            "py_analyze", {"incident_id": incident_id, "script": script, "rows_ref": rows_ref}
        )

    @mcp.tool()
    def netwatch_snapshot(incident_id: str, port: int | None = None) -> dict[str, Any]:
        return runtime.dispatch_tool("netwatch_snapshot", {"incident_id": incident_id, "port": port})

    @mcp.tool()
    def propose_action(incident_id: str, action: str, target: str, reason: str) -> dict[str, Any]:
        return runtime.dispatch_tool(
            "propose_action",
            {"incident_id": incident_id, "action": action, "target": target, "reason": reason},
        )

    @mcp.tool()
    def confirm_action(incident_id: str, nonce: str, args_hash: str, approved: bool) -> dict[str, Any]:
        return runtime.dispatch_tool(
            "confirm_action",
            {"incident_id": incident_id, "nonce": nonce, "args_hash": args_hash, "approved": approved},
        )

    return mcp


class _SecurityHeadersMiddleware:
    """Pure-ASGI middleware attaching baseline security headers without buffering SSE."""

    _HEADERS = (
        (b"x-content-type-options", b"nosniff"),
        (b"referrer-policy", b"no-referrer"),
        (b"x-frame-options", b"DENY"),
    )

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                raw_headers = list(message.get("headers", []))
                existing = {k.lower() for k, _ in raw_headers}
                for key, val in self._HEADERS:
                    if key not in existing:
                        raw_headers.append((key, val))
                message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _handle_jsonrpc_message(
    runtime: DeskGuardRuntime,
    body: Any,
    *,
    actor: str,
    is_human_auth: bool,
    raw_forbidden: bool = False,
) -> tuple[int, dict[str, Any] | None, dict[str, str]]:
    """Shared JSON-RPC 2.0 dispatcher for Streamable HTTP (/mcp) and stdio transports."""
    if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
        return (
            400,
            {
                "jsonrpc": "2.0",
                "id": body.get("id") if isinstance(body, dict) else None,
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
            },
            {},
        )

    is_notification = "id" not in body
    req_id = body.get("id")
    method = str(body.get("method", ""))
    params = body.get("params") if isinstance(body.get("params"), dict) else {}
    meta_headers: dict[str, str] = {"Mcp-Method": method}

    if method == "notifications/initialized":
        return (202, None if is_notification else {}, meta_headers)

    if method == "ping":
        if is_notification:
            return (202, None, meta_headers)
        return (200, {"jsonrpc": "2.0", "id": req_id, "result": {}}, meta_headers)

    if method == "initialize":
        if is_notification:
            return (202, None, meta_headers)
        return (
            200,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "deskguard-mcp", "version": VERSION},
                },
            },
            meta_headers,
        )

    if method == "tools/list":
        if is_notification:
            return (202, None, meta_headers)
        return (
            200,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOL_DEFINITIONS},
            },
            meta_headers,
        )

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            if is_notification:
                return (202, None, meta_headers)
            return (
                400,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "arguments must be an object"},
                },
                meta_headers,
            )
        meta_headers["Mcp-Name"] = tool_name
        if tool_name == "confirm_action" and not is_human_auth:
            err_payload = ErrorEnvelope.make(
                "FORBIDDEN",
                "confirm_action requires a human-only credential or the dashboard approval endpoint",
            ).model_dump()
            if raw_forbidden:
                return (403, err_payload, meta_headers)
            if is_notification:
                return (202, None, meta_headers)
            return (
                403,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(err_payload)}],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                },
                meta_headers,
            )
        payload = runtime.dispatch_tool(tool_name, arguments, actor=actor)
        if is_notification:
            return (202, None, meta_headers)
        is_error = isinstance(payload, dict) and "error" in payload
        return (
            200,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "structuredContent": payload,
                    "isError": is_error,
                },
            },
            meta_headers,
        )

    if is_notification:
        return (202, None, meta_headers)
    return (
        404,
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        },
        meta_headers,
    )


def run_stdio_server(
    runtime: DeskGuardRuntime,
    *,
    max_line_bytes: int | None = None,
    stdin: Any | None = None,
    stdout: Any | None = None,
) -> None:
    """Serve DeskGuard-MCP over line-delimited JSON-RPC 2.0 on stdio (agent-scoped only)."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout
    limit = runtime.settings.max_body_bytes if max_line_bytes is None else max_line_bytes

    def _emit(message: dict[str, Any]) -> None:
        out_stream.write(json.dumps(message, separators=(",", ":")) + "\n")
        out_stream.flush()

    while True:
        raw = in_stream.readline(limit + 1)
        if not raw:
            break
        if len(raw) > limit:
            if not raw.endswith(b"\n"):
                while True:
                    chunk = in_stream.readline(65_536)
                    if not chunk or chunk.endswith(b"\n"):
                        break
            elif len(raw.rstrip(b"\r\n")) <= limit:
                raw = raw.rstrip(b"\r\n")
            else:
                _emit(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32600,
                            "message": f"Request line exceeds {limit} byte limit",
                        },
                    }
                )
                continue
            if len(raw) > limit:
                _emit(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32600,
                            "message": f"Request line exceeds {limit} byte limit",
                        },
                    }
                )
                continue

        try:
            text = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            _emit(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
            )
            continue

        if not text:
            continue

        try:
            body = json.loads(text)
        except json.JSONDecodeError:
            _emit(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
            )
            continue

        _, response_body, _ = _handle_jsonrpc_message(
            runtime,
            body,
            actor="agent:mcp",
            is_human_auth=False,
            raw_forbidden=False,
        )
        if response_body is not None:
            _emit(response_body)


def create_app(
    settings: DeskGuardSettings | None = None,
    *,
    bearer_token: str | None = None,
    human_bearer_token: str | None = None,
    max_body_bytes: int | None = None,
    max_sse_subscribers: int | None = None,
    max_sse_seconds: float | None = None,
) -> FastAPI:
    cfg = settings or load_settings()
    token = bearer_token or cfg.resolve_bearer_token(auto_create_for_loopback=True)
    human_token = (
        human_bearer_token
        if human_bearer_token is not None
        else (cfg.human_bearer_token.strip() or None)
    )
    has_distinct_human = bool(
        human_token and not hmac.compare_digest(human_token.encode("utf-8"), token.encode("utf-8"))
    )
    effective_body_bytes = cfg.max_body_bytes if max_body_bytes is None else max_body_bytes
    effective_sse_subs = cfg.max_sse_subscribers if max_sse_subscribers is None else max_sse_subscribers
    effective_sse_secs = cfg.max_sse_seconds if max_sse_seconds is None else max_sse_seconds
    auth_limiter = _AuthRateLimiter(
        max_failures=cfg.auth_max_failures,
        window_seconds=cfg.auth_window_seconds,
    )
    broadcaster = EventBroadcaster(max_subscribers=effective_sse_subs)
    runtime = DeskGuardRuntime(cfg, event_broadcaster=broadcaster)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            broadcaster.close()

    app = FastAPI(title="DeskGuard-MCP", version=VERSION, lifespan=lifespan)
    app.add_middleware(_BodySizeLimitMiddleware, max_bytes=effective_body_bytes)
    app.add_middleware(_SecurityHeadersMiddleware)
    app.state.runtime = runtime
    app.state.settings = cfg
    app.state.bearer_token = token
    app.state.human_bearer_token = human_token if has_distinct_human else None
    app.state.auth_rate_limiter = auth_limiter
    app.state.event_broadcaster = broadcaster
    if cfg.eval_results_dir is not None:
        app.state.eval_results_dir = cfg.eval_results_dir
    app.include_router(
        create_dashboard_router(
            runtime=runtime,
            broadcaster=broadcaster,
            bearer_token=token,
            human_bearer_token=human_token if has_distinct_human else None,
            verify_bearer=_verify_bearer,
            auth_rate_limiter=auth_limiter,
            max_stream_seconds=effective_sse_secs,
        )
    )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return HealthResponse(
            service="deskguard-mcp",
            status="healthy",
            version=VERSION,
            telemetry_mode="read_only",
            sandbox_backend=runtime.sandbox.backend,
        ).model_dump()

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> JSONResponse:
        client_ip = request.client.host if request.client else "unknown"
        retry_after = auth_limiter.check_limited(client_ip)
        if retry_after is not None:
            return JSONResponse(
                status_code=429,
                content=ErrorEnvelope.make(
                    "RATE_LIMITED", "Too many authentication failures"
                ).model_dump(),
                headers={"Retry-After": str(max(1, int(retry_after)))},
            )

        auth_header = request.headers.get("authorization")
        if has_distinct_human and human_token and _verify_bearer(auth_header, human_token):
            actor = "human:operator"
            is_human_auth = True
        elif _verify_bearer(auth_header, token):
            actor = "agent:mcp"
            is_human_auth = False
        else:
            auth_limiter.record_failure(client_ip)
            return JSONResponse(
                status_code=401,
                content=ErrorEnvelope.make(
                    "UNAUTHORIZED", "Missing or invalid Bearer token"
                ).model_dump(),
            )
        auth_limiter.reset(client_ip)

        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                },
            )

        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
            return JSONResponse(
                status_code=400,
                content={
                    "jsonrpc": "2.0",
                    "id": body.get("id") if isinstance(body, dict) else None,
                    "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
                },
            )

        status_code, response_body, meta_headers = _handle_jsonrpc_message(
            runtime,
            body,
            actor=actor,
            is_human_auth=is_human_auth,
            raw_forbidden=True,
        )
        # Mirror gateway protocol headers on responses for 2026-07-28 compatibility
        resp_headers = {
            "MCP-Protocol-Version": request.headers.get("mcp-protocol-version", MCP_PROTOCOL_VERSION),
            **meta_headers,
        }
        return JSONResponse(
            status_code=status_code,
            content={} if response_body is None else response_body,
            headers=resp_headers,
        )

    return app


def server_main(argv: list[str] | None = None) -> None:
    load_dotenv_file()
    parser = argparse.ArgumentParser(description="Run the DeskGuard-MCP server (Streamable HTTP or stdio)")
    parser.add_argument(
        "--transport",
        choices=("http", "stdio"),
        default="http",
        help="Transport mode: 'http' (Streamable HTTP /mcp) or 'stdio' (default: http)",
    )
    parser.add_argument("--host", default=None, help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default: 8800)")
    args = parser.parse_args(argv)

    overrides: dict[str, Any] = {}
    if args.host is not None:
        overrides["host"] = args.host
    if args.port is not None:
        overrides["port"] = args.port
    cfg = load_settings(**overrides)

    if args.transport == "stdio":
        runtime = DeskGuardRuntime(cfg)
        if runtime.sandbox.backend == "unavailable":
            detail = runtime.sandbox.probe_error or "no isolated backend found"
            print(
                f"Warning: sandbox backend unavailable ({detail}); py_analyze will fail closed.",
                file=sys.stderr,
            )
        run_stdio_server(runtime, max_line_bytes=cfg.max_body_bytes)
        return

    try:
        cfg.validate_bind_security()
        token = cfg.resolve_bearer_token(auto_create_for_loopback=True)
    except (ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None

    app = create_app(cfg, bearer_token=token)
    scheme = "https" if (cfg.tls_certfile and cfg.tls_keyfile) else "http"
    sandbox = app.state.runtime.sandbox
    print(f"DeskGuard-MCP listening on {scheme}://{cfg.host}:{cfg.port}/mcp (sandbox={sandbox.backend})")
    if sandbox.backend == "unavailable":
        detail = sandbox.probe_error or "no isolated backend found"
        print(
            f"Warning: sandbox backend unavailable ({detail}); py_analyze will fail closed.",
            file=sys.stderr,
        )
    try:
        uvicorn.run(
            app,
            host=cfg.host,
            port=cfg.port,
            ssl_certfile=cfg.tls_certfile,
            ssl_keyfile=cfg.tls_keyfile,
        )
    except OSError as exc:
        print(
            f"Error: failed to bind {cfg.host}:{cfg.port} ({exc}). "
            "Check if the port is busy or pass --port / DESKGUARD_PORT.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
