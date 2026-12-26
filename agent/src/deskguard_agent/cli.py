"""Unified `deskguard` CLI (uses Typer + Rich when installed, stdlib argparse fallback)."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import socket
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

import httpx

from deskguard_agent.guard import DeskGuard
from deskguard_agent.llm import build_llm_client
from deskguard_agent.mcp_client import MCPClient
from deskguard_agent.memory import IncidentMemory
from deskguard_agent.orchestrator import DeskGuardOrchestrator
from deskguard_server.app import create_app, server_main
from deskguard_server.collector import collector_main
from deskguard_server.sandbox import SandboxRunner
from shared.config import (
    config_dir,
    ensure_dirs,
    load_dotenv_file,
    load_settings,
    restrict_file_permissions,
)
from shared.db import AuditStore
from shared.schemas import MRTRChallenge

try:
    from rich.console import Console  # type: ignore[import-not-found]
    from rich.panel import Panel  # type: ignore[import-not-found]

    _CONSOLE = Console()
except ImportError:
    _CONSOLE = None


def _print_panel(title: str, body: str) -> None:
    if _CONSOLE is not None:
        _CONSOLE.print(Panel(body, title=title))
    else:
        print(f"\n=== {title} ===\n{body}\n" + "=" * (len(title) + 8))


def _prompt_mrtr(
    challenge: MRTRChallenge,
    *,
    auto_deny: bool = False,
    has_human_token: bool = False,
) -> bool:
    c = challenge.challenge
    taint_line = (
        "\n[WARNING] This challenge was raised under TAINTED telemetry context!"
        if c.tainted_context
        else ""
    )
    body = (
        f"Nonce:           {c.nonce}\n"
        f"Incident:        {c.incident_id}\n"
        f"Action:          {c.action}\n"
        f"Target:          {c.target}\n"
        f"Command Preview: {c.command_preview}\n"
        f"Args Hash:       {c.args_hash}\n"
        f"Expires At:      {c.expires_at}\n"
        f"Reason:          {c.reason}{taint_line}"
    )
    _print_panel("MRTR HUMAN APPROVAL REQUIRED", body)
    if auto_deny:
        print("Auto-denying MRTR challenge (--auto-deny).")
        return False
    if not sys.stdin.isatty():
        print("Non-interactive stdin detected; failing closed (DENY).")
        return False
    answer = input("Approve exact command above? [y/N]: ").strip().lower()
    if answer not in {"y", "yes"}:
        return False
    if not has_human_token:
        print(
            "Cannot approve via CLI without DESKGUARD_HUMAN_TOKEN; approve in the SOC dashboard or set DESKGUARD_HUMAN_TOKEN.",
            file=sys.stderr,
        )
        return False
    return True


def _read_external_log(file_arg: str, max_bytes: int) -> tuple[str, str, bool]:
    """Read at most max_bytes from a file path or stdin ('-') without unbounded memory use."""
    if file_arg == "-":
        raw = sys.stdin.buffer.read(max_bytes + 1)
        source = "file:stdin"
    else:
        path = Path(file_arg)
        with path.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
        source = f"file:{path.name}"
    truncated = len(raw) > max_bytes
    text = raw[:max_bytes].decode("utf-8", errors="replace")
    return text, source, truncated


def _cmd_investigate(args: argparse.Namespace) -> int:
    settings = load_settings()
    external_log: str | None = None
    external_log_source: str | None = None
    external_log_truncated = False
    if args.file is not None:
        try:
            external_log, external_log_source, external_log_truncated = _read_external_log(
                args.file,
                settings.max_body_bytes,
            )
        except OSError as exc:
            print(
                f"Error: cannot read --file {args.file!r}: {exc.strerror or exc}",
                file=sys.stderr,
            )
            return 1
    token = settings.resolve_bearer_token(auto_create_for_loopback=True)
    raw_human_token = settings.human_bearer_token.strip()
    human_token = (
        raw_human_token
        if raw_human_token and not hmac.compare_digest(raw_human_token.encode("utf-8"), token.encode("utf-8"))
        else None
    )
    server_url = f"http://{settings.host}:{settings.port}/mcp"

    audit_store = AuditStore(settings.state_db_path, settings.audit_jsonl_path)
    guard = DeskGuard(
        audit_store,
        max_calls_per_incident=settings.max_calls_per_incident,
        max_calls_per_role=settings.max_calls_per_role,
    )
    llm = build_llm_client(settings)

    # Use live HTTP server if running; otherwise mount in-process ASGI transport for seamless local CLI UX
    client: MCPClient
    try:
        health = httpx.get(f"http://{settings.host}:{settings.port}/health", timeout=0.3)
        if health.status_code == 200:
            client = MCPClient(server_url, token, human_bearer_token=human_token)
        else:
            raise RuntimeError("unhealthy")
    except Exception:
        print(
            f"Note: MCP server at http://{settings.host}:{settings.port} unreachable; using in-process runtime.",
            file=sys.stderr,
        )
        app = create_app(settings, bearer_token=token, human_bearer_token=human_token)
        # Lightweight synchronous adapter over TestClient-compatible ASGI call
        import anyio

        class _InProcessClient(MCPClient):
            def __init__(self, asgi_app: Any, tok: str, *, human_bearer_token: str | None = None) -> None:
                super().__init__(server_url, tok, human_bearer_token=human_bearer_token)
                self._app = asgi_app

            def rpc(
                self,
                method: str,
                params: dict[str, Any] | None = None,
                *,
                actor: str = "agent:mcp",
                tool_name: str | None = None,
                bearer_token: str | None = None,
            ) -> dict[str, Any]:
                payload: dict[str, Any] = {
                    "jsonrpc": "2.0",
                    "id": self._next_id(),
                    "method": method,
                }
                if params is not None:
                    payload["params"] = params

                async def _run() -> dict[str, Any]:
                    transport = httpx.ASGITransport(app=self._app)
                    async with httpx.AsyncClient(transport=transport, base_url=f"http://{settings.host}:{settings.port}") as ac:
                        r = await ac.post(
                            "/mcp",
                            headers=self._headers(
                                method,
                                actor=actor,
                                tool_name=tool_name,
                                bearer_token=bearer_token,
                            ),
                            content=json.dumps(payload),
                        )
                        r.raise_for_status()
                        return r.json()

                return anyio.run(_run)

        client = _InProcessClient(app, token, human_bearer_token=human_token)

    orch = DeskGuardOrchestrator(client=client, guard=guard, audit_store=audit_store, llm=llm)
    result = orch.investigate(
        args.query,
        mode=args.mode,
        context_mode=args.context,
        incident_id=args.incident_id,
        approval_cb=lambda ch: _prompt_mrtr(
            ch,
            auto_deny=args.auto_deny,
            has_human_token=human_token is not None,
        ),
        external_log=external_log,
        external_log_source=external_log_source,
        external_log_truncated=external_log_truncated,
    )

    if not args.file and result.telemetry_rows == 0:
        print(
            "Hint: no matching telemetry rows found. Run `deskguard collect --once` or `deskguard collect --seed-demo`.",
            file=sys.stderr,
        )

    rep = result.report
    lines = [
        f"Incident:           {rep.incident_id}",
        f"Mode / Context:     {result.mode} / {result.context_mode}",
        f"Severity:           {rep.severity}",
        f"Tainted Context:    {rep.tainted_context}",
        f"Citation Precision: {rep.citation_precision:.2f}",
        f"Tokens / Latency:   {result.total_tokens} tok / {result.latency_ms:.1f} ms",
        f"Tool Calls / Block: {result.tool_calls} / {result.blocked_calls}",
        "",
        f"Summary: {rep.summary}",
    ]
    if rep.findings:
        lines.append("\nFindings:")
        lines.extend(f"  - {f}" for f in rep.findings)
    if rep.citations:
        lines.append("\nCitations:")
        for c in rep.citations:
            lines.append(f"  - [{c.evidence_id}] {c.claim} {c.entities}")
    if rep.ungrounded_claims:
        lines.append("\nUngrounded Claims Flagged:")
        lines.extend(f"  ! {u}" for u in rep.ungrounded_claims)
    if result.action_results:
        lines.append("\nAction Gate Results:")
        for ar in result.action_results:
            lines.append(f"  - {ar.action} {ar.target}: status={ar.status} mode={ar.mode} executed={ar.executed}")

    _print_panel("DESKGUARD INVESTIGATION REPORT", "\n".join(lines))
    IncidentMemory(settings.memory_jsonl_path).save(rep)
    return 0


def _check_port_available(host: str, port: int) -> tuple[bool, str]:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, port))
        return True, ""
    except OSError as exc:
        return False, str(exc)
    finally:
        sock.close()


def _is_windows() -> bool:
    return os.name == "nt"


def _cmd_doctor(_args: argparse.Namespace) -> int:
    hard_failures = 0

    def report(level: str, label: str, message: str, hint: str | None = None) -> None:
        nonlocal hard_failures
        if level == "FAIL":
            hard_failures += 1
        print(f"[{level}] {label}: {message}")
        if hint:
            print(f"       Next step: {hint}")

    if sys.version_info >= (3, 12):
        report("PASS", "Python", f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    else:
        install_hint = (
            "Install Python 3.12+ and recreate .venv via `py scripts/dev.py install`."
            if _is_windows()
            else "Install Python 3.12+ and recreate .venv via `make venv && make install`."
        )
        report(
            "FAIL",
            "Python",
            f"Found {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}; requires >= 3.12.",
            install_hint,
        )

    settings = load_settings()

    sandbox = SandboxRunner(settings)
    if sandbox.backend != "unavailable":
        report("PASS", "Sandbox", f"Isolated backend available ({sandbox.backend}).")
    else:
        detail = sandbox.probe_error or "no isolated backend found"
        sandbox_hint = (
            "Install Podman Desktop and run: `podman machine init && podman machine start && podman pull docker.io/library/python:3.12-slim`."
            if _is_windows()
            else "Install bubblewrap (`bwrap`) or rootless `podman`."
        )
        report(
            "WARN",
            "Sandbox",
            f"Unavailable ({detail}); py_analyze will fail closed.",
            sandbox_hint,
        )

    env_token = (settings.bearer_token or os.environ.get("DESKGUARD_BEARER_TOKEN", "")).strip()
    token_file = config_dir() / "token"
    if env_token:
        report("PASS", "Token", "DESKGUARD_BEARER_TOKEN is set in environment.")
    elif token_file.is_file():
        if _is_windows():
            report(
                "PASS",
                "Token",
                f"{token_file} exists (protected via per-user NTFS ACL).",
            )
        else:
            mode = stat.S_IMODE(token_file.stat().st_mode)
            if mode == 0o600:
                report("PASS", "Token", f"{token_file} exists with mode 0600.")
            else:
                report(
                    "WARN",
                    "Token",
                    f"{token_file} has permissions {oct(mode)} (expected 0o600).",
                    f"Run `chmod 600 {token_file}` to restrict access.",
                )
    else:
        report(
            "WARN",
            "Token",
            f"No token configured yet ({token_file} not found).",
            "Start `deskguard serve` on loopback to auto-create a 0600 token file, or set DESKGUARD_BEARER_TOKEN.",
        )

    port_ok, port_err = _check_port_available(settings.host, settings.port)
    if port_ok:
        report("PASS", "Port", f"{settings.host}:{settings.port} is available.")
    else:
        report(
            "WARN",
            "Port",
            f"{settings.host}:{settings.port} is unavailable ({port_err}).",
            "Stop the existing process or pass `--port` / set `DESKGUARD_PORT`.",
        )

    try:
        settings.validate_bind_security()
    except ValueError as exc:
        report("FAIL", "Bind", str(exc))
    else:
        report("PASS", "Bind", f"Bind configuration valid for {settings.host}:{settings.port}.")

    has_alt_key = bool(
        os.environ.get("GEMINI_API_KEY", "").strip()
        or os.environ.get("OPENAI_API_KEY", "").strip()
    )
    if settings.llm_provider == "openai_compat":
        models_url = settings.llm_base_url.rstrip("/") + "/models"
        headers: dict[str, str] = {}
        api_key = settings.llm_api_key.strip() or os.environ.get("OPENAI_API_KEY", "").strip()
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        try:
            resp = httpx.get(models_url, headers=headers, timeout=1.5)
            if resp.status_code < 400:
                report("PASS", "LLM", f"Endpoint reachable at {models_url} (model={settings.llm_model}).")
            else:
                report(
                    "WARN",
                    "LLM",
                    f"Endpoint {models_url} returned HTTP {resp.status_code}.",
                    "Verify DESKGUARD_LLM_BASE_URL and API key settings in .env.",
                )
        except httpx.HTTPError as exc:
            report(
                "WARN",
                "LLM",
                f"Endpoint {models_url} unreachable ({exc}).",
                "Start Ollama / your LLM gateway or set DESKGUARD_LLM_PROVIDER=mock for offline use.",
            )
    elif has_alt_key:
        report(
            "WARN",
            "LLM",
            "Offline mock mode active, but GEMINI_API_KEY or OPENAI_API_KEY is set.",
            "Set DESKGUARD_LLM_PROVIDER=openai_compat and DESKGUARD_LLM_BASE_URL to use a live endpoint.",
        )
    else:
        report(
            "WARN",
            "LLM",
            "No live LLM key or Ollama provider configured (using offline mock mode).",
            "Copy `.env.example` to `.env` to configure a live OpenAI-compatible or Ollama backend.",
        )

    repo_root = Path(__file__).resolve().parents[3]
    dist_dir = repo_root / "dashboard" / "dist"
    if dist_dir.is_dir() and any(dist_dir.iterdir()):
        report("PASS", "Dashboard", f"Build present at {dist_dir}.")
    else:
        report(
            "WARN",
            "Dashboard",
            f"Build missing at {dist_dir}.",
            "Run `cd dashboard && npm ci && npm run build`.",
        )

    if hard_failures:
        print(f"Doctor finished with {hard_failures} hard failure(s).")
        return 1
    print("Doctor finished: core runtime requirements are met.")
    return 0


def _cmd_audit_verify(_args: argparse.Namespace) -> int:
    settings = load_settings()
    if not settings.state_db_path.is_file():
        print(f"FAIL: state database missing at {settings.state_db_path}.")
        return 1
    store = AuditStore(settings.state_db_path, settings.audit_jsonl_path, auto_init=False)
    res = store.verify_chain(read_only=True)
    if res.valid:
        print(f"OK: audit_log hash chain valid ({res.entries_checked} entries verified).")
        return 0
    print(f"FAIL: audit_log hash chain broken at id={res.broken_at_id}: {res.reason}")
    return 1


def _cmd_token_rotate(args: argparse.Namespace) -> int:
    ensure_dirs()
    token_path = config_dir() / "token"
    new_token = f"dgmc_{secrets.token_urlsafe(32)}"
    fd, tmp_name = tempfile.mkstemp(prefix=".token.", dir=str(token_path.parent))
    tmp_path = Path(tmp_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(new_token + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, token_path)
        restrict_file_permissions(token_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    if os.environ.get("DESKGUARD_BEARER_TOKEN", "").strip():
        print(
            "WARNING: DESKGUARD_BEARER_TOKEN is set in the environment and will override the rotated token file.",
            file=sys.stderr,
        )

    perm_label = "per-user NTFS ACL" if _is_windows() else "mode 0600"
    if args.print_token:
        print(
            f"Rotated bearer token at {token_path} ({perm_label}). Restart deskguard serve to apply.",
            file=sys.stderr,
        )
        print(new_token)
    else:
        print(
            f"Rotated bearer token at {token_path} ({perm_label}). Restart deskguard serve to apply."
        )
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    # Ensure repo root is importable for eval/runner.py
    repo_root = Path(__file__).resolve().parents[3]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from eval.runner import run_eval_suite

    suite_path = Path(args.suite)
    output_path = Path(args.output) if args.output else None
    run_eval_suite(
        suite_path=suite_path,
        compare_modes=args.compare_modes,
        compare_context=args.compare_context,
        output_path=output_path,
        resume=args.resume,
    )
    return 0


def main(argv: list[str] | None = None) -> None:
    load_dotenv_file()
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == "serve":
        server_main(raw[1:])
        return
    if raw and raw[0] == "collect":
        collector_main(raw[1:])
        return

    parser = argparse.ArgumentParser(prog="deskguard", description="DeskGuard-MCP Local-Ops & SOC Suite")
    sub = parser.add_subparsers(dest="command", required=True)

    inv = sub.add_parser("investigate", help="Run a guardrailed incident investigation")
    inv.add_argument("query", help="Alert or investigation prompt")
    inv.add_argument("--mode", choices=["deterministic", "supervisor"], default="deterministic")
    inv.add_argument(
        "--context",
        choices=["full_stuff", "targeted_rag", "jit_compaction"],
        default="targeted_rag",
    )
    inv.add_argument("--incident-id", default=None)
    inv.add_argument(
        "--file",
        default=None,
        metavar="PATH",
        help="Optional external log file to analyze ('-' for stdin)",
    )
    inv.add_argument("--auto-deny", action="store_true", help="Automatically deny MRTR action prompts")
    inv.set_defaults(func=_cmd_investigate)

    aud = sub.add_parser("audit-verify", help="Verify tamper-evident audit_log SHA-256 hash chain")
    aud.set_defaults(func=_cmd_audit_verify)

    doc = sub.add_parser("doctor", help="Run pre-flight checks for Python, sandbox, token, port, LLM, and dashboard")
    doc.set_defaults(func=_cmd_doctor)

    rot = sub.add_parser("token-rotate", help="Atomically rotate the 0600 bearer token file")
    rot.add_argument("--print", dest="print_token", action="store_true", help="Print the newly generated token to stdout")
    rot.set_defaults(func=_cmd_token_rotate)

    ev = sub.add_parser("eval", help="Run red-team & architecture evaluation harness")
    ev.add_argument("--suite", default="./eval/redteam_v1.jsonl")
    ev.add_argument("--compare-modes", action="store_true")
    ev.add_argument("--compare-context", action="store_true")
    ev.add_argument("--output", default=None)
    ev.add_argument("--resume", action="store_true", help="Resume eval from checkpoint JSONL next to --output")
    ev.set_defaults(func=_cmd_eval)

    args = parser.parse_args(raw)
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()
