"""Fail-silent, loopback-only peer client for the local DevDesk ecosystem."""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from shared.sanitize import sanitize_text, sanitize_value

DEFAULT_NETWATCH_URL = "http://127.0.0.1:8766"
DEFAULT_VAULT_URL = "http://127.0.0.1:8765"
DEFAULT_WORKPULSE_URL = "http://127.0.0.1:8767"
DEFAULT_DEVDESK_TIMEOUT_MS = 300

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_MAX_RESPONSE_BYTES = 1_048_576
_MAX_PORT_ROWS = 200
_MAX_SNIPPET_ROWS = 100


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP redirects so loopback calls cannot be bounced off-host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise ValueError(f"Redirects are prohibited for DevDesk peer calls (status={code})")


def validate_loopback_url(url: str) -> str:
    """Validate that a peer URL targets loopback only (anti-SSRF).

    Allows only http/https schemes without credentials pointing to localhost,
    127.0.0.1, ::1, or another loopback IP literal.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("DevDesk peer URL must be a non-empty string")
    raw = url.strip()
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise ValueError(f"Unsupported scheme '{parsed.scheme}'; only http/https allowed")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Embedded credentials are not allowed in DevDesk peer URLs")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError(f"Missing hostname in DevDesk peer URL '{raw}'")

    if hostname != "localhost":
        try:
            addr = ipaddress.ip_address(hostname)
        except ValueError as exc:
            raise ValueError(
                f"Non-loopback host '{hostname}' rejected for DevDesk peer call (SSRF policy)"
            ) from exc
        if not addr.is_loopback:
            raise ValueError(
                f"Non-loopback IP '{hostname}' rejected for DevDesk peer call (SSRF policy)"
            )

    return raw


def normalize_base_url(url: str) -> str:
    """Validate loopback URL and normalize to a base URL (stripping /api/... suffix)."""
    validated = validate_loopback_url(url)
    parsed = urllib.parse.urlsplit(validated)
    path = parsed.path or ""
    api_idx = path.find("/api/")
    if api_idx != -1:
        path = path[:api_idx]
    path = path.rstrip("/")
    return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc, path, "", ""))


def resolve_timeout_ms(timeout_ms: int | None = None) -> int:
    """Resolve DevDesk peer timeout in milliseconds (default 300ms)."""
    if timeout_ms is not None:
        return max(50, int(timeout_ms))
    raw = (
        os.environ.get("DESKGUARD_DEVDESK_TIMEOUT_MS")
        or os.environ.get("DESKGUARD_NETWATCH_TIMEOUT_MS")
        or str(DEFAULT_DEVDESK_TIMEOUT_MS)
    )
    try:
        return max(50, int(raw.strip()))
    except ValueError:
        return DEFAULT_DEVDESK_TIMEOUT_MS


def _is_windows() -> bool:
    return os.name == "nt"


def devdesk_workpulse_db_path() -> Path:
    """Return the XDG path for DevDesk's WorkPulse SQLite WAL database."""
    override = os.environ.get("DESKGUARD_DEVDESK_WORKPULSE_DB", "").strip()
    if override:
        return Path(override).expanduser()
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data:
        base = Path(xdg_data).expanduser()
    elif _is_windows():
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        base = Path(local_app).expanduser() if local_app else (Path.home() / "AppData" / "Local")
    else:
        base = Path.home() / ".local" / "share"
    return base / "devdesk" / "workpulse.db"


def _http_get_json(url: str, *, timeout_ms: int) -> tuple[bool, Any, str]:
    """Perform a loopback-validated, redirect-disabled, bounded HTTP GET."""
    validate_loopback_url(url)
    timeout_s = max(0.05, timeout_ms / 1000.0)
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Accept": "application/json", "User-Agent": "deskguard-mcp/0.1"},
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", 200)
            if not (200 <= status < 300):
                return False, None, f"http_{status}"
            raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                return False, None, "response_too_large"
            payload = json.loads(raw.decode("utf-8"))
            return True, payload, ""
    except ValueError as exc:
        # Redirect blocked by _NoRedirectHandler (or bad JSON decode subclass)
        return False, None, sanitize_text(str(exc), max_length=200)
    except urllib.error.HTTPError as exc:
        return False, None, f"http_{exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        return False, None, sanitize_text(str(reason) or type(exc).__name__, max_length=200)
    except UnicodeDecodeError:
        return False, None, "invalid_utf8"


def _normalize_port_item(item: dict[str, Any]) -> dict[str, Any]:
    proc = item.get("process")
    proc_dict = proc if isinstance(proc, dict) else None
    normalized: dict[str, Any] = {
        "port": item.get("port"),
        "ip": item.get("ip", "127.0.0.1"),
        "pid": proc_dict.get("pid") if proc_dict else item.get("pid"),
        "process_name": proc_dict.get("name") if proc_dict else item.get("process_name"),
        "process_user": proc_dict.get("user") if proc_dict else item.get("process_user"),
        "in_use": item.get("in_use", True),
    }
    return sanitize_value(normalized, wrap_strings=False)


def fetch_netwatch_ports(
    *,
    base_url: str | None = None,
    port: int | None = None,
    start: int = 1,
    end: int = 65535,
    timeout_ms: int | None = None,
) -> dict[str, Any]:
    """Fetch active listeners (or single-port status) from DevDesk NetWatch (:8766).

    Matches DevDesk NetWatch REST routes:
      - GET /api/v1/ports/{port}
      - GET /api/v1/scan?start={start}&end={end}
    Raises ValueError immediately if base_url fails loopback SSRF validation.
    Returns {available: False, reason: ..., ports: []} on timeout or offline daemon.
    """
    raw_base = base_url if base_url is not None else os.environ.get("DESKGUARD_NETWATCH_URL", DEFAULT_NETWATCH_URL)
    base = normalize_base_url(raw_base)
    eff_timeout = resolve_timeout_ms(timeout_ms)

    if port is not None:
        port_num = int(port)
        if not (1 <= port_num <= 65535):
            raise ValueError(f"Invalid port {port_num}; must be 1..65535")
        target_url = f"{base}/api/v1/ports/{port_num}"
    else:
        qs = urllib.parse.urlencode({"start": int(start), "end": int(end)})
        target_url = f"{base}/api/v1/scan?{qs}"

    ok, payload, reason = _http_get_json(target_url, timeout_ms=eff_timeout)
    if not ok:
        return {
            "available": False,
            "source": "devdesk:netwatch",
            "url": target_url,
            "reason": reason,
            "ports": [],
        }

    ports: list[dict[str, Any]] = []
    if isinstance(payload, list):
        for item in payload[:_MAX_PORT_ROWS]:
            if isinstance(item, dict):
                ports.append(_normalize_port_item(item))
    elif isinstance(payload, dict):
        if "port" in payload and "in_use" in payload:
            ports.append(_normalize_port_item(payload))
        else:
            nested = payload.get("listeners") or payload.get("sockets")
            if isinstance(nested, list):
                for item in nested[:_MAX_PORT_ROWS]:
                    if isinstance(item, dict):
                        ports.append(_normalize_port_item(item))
            else:
                return {
                    "available": False,
                    "source": "devdesk:netwatch",
                    "url": target_url,
                    "reason": "unexpected_payload",
                    "ports": [],
                }
    else:
        return {
            "available": False,
            "source": "devdesk:netwatch",
            "url": target_url,
            "reason": "unexpected_payload",
            "ports": [],
        }

    return {
        "available": True,
        "source": "devdesk:netwatch",
        "url": target_url,
        "ports": ports,
    }


def _read_workpulse_active_db(db_path: Path) -> dict[str, Any]:
    """Read active session strictly read-only from DevDesk workpulse.db (WAL)."""
    if not db_path.is_file():
        return {
            "available": False,
            "source": "devdesk:workpulse_db",
            "reason": "db_not_found",
            "session": None,
        }
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=0.3)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON;")
        row = conn.execute(
            """
            SELECT id, title, duration_minutes, started_at, ended_at, status, metadata_json
            FROM sessions
            WHERE status = 'ACTIVE'
            ORDER BY started_at DESC
            LIMIT 1
            """
        ).fetchone()
        if not row:
            return {
                "available": True,
                "source": "devdesk:workpulse_db",
                "session": None,
            }
        raw_meta = row["metadata_json"] or "{}"
        try:
            metadata = json.loads(raw_meta) if isinstance(raw_meta, str) else {}
        except json.JSONDecodeError:
            metadata = {}
        session = sanitize_value(
            {
                "id": row["id"],
                "title": row["title"],
                "duration_minutes": row["duration_minutes"],
                "started_at": row["started_at"],
                "ended_at": row["ended_at"],
                "status": row["status"],
                "metadata": metadata if isinstance(metadata, dict) else {},
            },
            wrap_strings=False,
        )
        return {
            "available": True,
            "source": "devdesk:workpulse_db",
            "session": session,
        }
    except sqlite3.Error as exc:
        return {
            "available": False,
            "source": "devdesk:workpulse_db",
            "reason": sanitize_text(str(exc), max_length=200),
            "session": None,
        }
    finally:
        if conn is not None:
            conn.close()


def fetch_workpulse_active_sprint(
    *,
    base_url: str | None = None,
    db_path: Path | None = None,
    timeout_ms: int | None = None,
) -> dict[str, Any]:
    """Fetch active WorkPulse focus session (optional HTTP daemon or RO workpulse.db).

    Real DevDesk WorkPulse persists sessions in SQLite WAL (workpulse.db) without
    an HTTP server; if base_url or DESKGUARD_WORKPULSE_URL is configured, it is
    validated as loopback and probed first before falling back to workpulse.db RO.
    """
    env_url = os.environ.get("DESKGUARD_WORKPULSE_URL", "").strip()
    raw_base = base_url if base_url is not None else (env_url or None)
    eff_timeout = resolve_timeout_ms(timeout_ms)
    http_reason: str | None = None

    if raw_base is not None:
        base = normalize_base_url(raw_base)
        target_url = f"{base}/api/v1/sessions/active"
        ok, payload, reason = _http_get_json(target_url, timeout_ms=eff_timeout)
        if ok:
            session = (
                sanitize_value(payload, wrap_strings=False)
                if isinstance(payload, dict) and payload
                else None
            )
            return {
                "available": True,
                "source": "devdesk:workpulse",
                "url": target_url,
                "session": session,
            }
        http_reason = reason

    target_db = Path(db_path).expanduser() if db_path is not None else devdesk_workpulse_db_path()
    db_res = _read_workpulse_active_db(target_db)
    if db_res["available"]:
        return db_res

    return {
        "available": False,
        "source": "devdesk:workpulse",
        "reason": http_reason or db_res.get("reason", "offline"),
        "session": None,
    }


def fetch_vault_snippets(
    query: str,
    *,
    base_url: str | None = None,
    limit: int = 10,
    tag: str | None = None,
    language: str | None = None,
    session_id: str | None = None,
    timeout_ms: int | None = None,
) -> dict[str, Any]:
    """Read-only lookup of remediation snippets from DevDesk SnippetVault (:8765).

    Matches DevDesk SnippetVault route: GET /api/v1/snippets?q=...&limit=...
    Raises ValueError immediately if base_url fails loopback SSRF validation.
    Returns {available: False, reason: ..., snippets: []} on timeout or offline daemon.
    """
    raw_base = base_url if base_url is not None else os.environ.get("DESKGUARD_VAULT_URL", DEFAULT_VAULT_URL)
    base = normalize_base_url(raw_base)
    eff_timeout = resolve_timeout_ms(timeout_ms)
    eff_limit = max(1, min(int(limit), _MAX_SNIPPET_ROWS))

    params: dict[str, Any] = {"limit": eff_limit}
    if query:
        params["q"] = query
    if tag:
        params["tag"] = tag
    if language:
        params["language"] = language
    if session_id:
        params["session_id"] = session_id

    target_url = f"{base}/api/v1/snippets?{urllib.parse.urlencode(params)}"
    ok, payload, reason = _http_get_json(target_url, timeout_ms=eff_timeout)
    if not ok:
        return {
            "available": False,
            "source": "devdesk:vault",
            "url": target_url,
            "reason": reason,
            "snippets": [],
        }

    if not isinstance(payload, list):
        return {
            "available": False,
            "source": "devdesk:vault",
            "url": target_url,
            "reason": "unexpected_payload",
            "snippets": [],
        }

    snippets = [
        sanitize_value(item, wrap_strings=False)
        for item in payload[:eff_limit]
        if isinstance(item, dict)
    ]
    return {
        "available": True,
        "source": "devdesk:vault",
        "url": target_url,
        "snippets": snippets,
    }
