from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENV_DIR = ROOT / ".venv"
BIN_DIR = VENV_DIR / ("Scripts" if os.name == "nt" else "bin")
EXE_SUFFIX = ".exe" if os.name == "nt" else ""
DEMO_DIR = ROOT / ".demo"
DASHBOARD_DIR = ROOT / "dashboard"


def _venv_exe(name: str, fallback: str | None = None) -> str:
    candidate = BIN_DIR / f"{name}{EXE_SUFFIX}"
    if candidate.is_file():
        return str(candidate)
    if fallback is not None:
        return fallback
    found = shutil.which(name)
    return found if found else str(candidate)


def _run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> int:
    proc = subprocess.run(cmd, cwd=str(cwd or ROOT), env=env, check=False)
    return proc.returncode


def _demo_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "DESKGUARD_TELEMETRY_DB": str(DEMO_DIR / "telemetry.db"),
            "DESKGUARD_STATE_DB": str(DEMO_DIR / "state.db"),
            "DESKGUARD_AUDIT_JSONL": str(DEMO_DIR / "audit.jsonl"),
            "DESKGUARD_LLM_PROVIDER": "mock",
        }
    )
    return env


def cmd_install(_args: list[str]) -> int:
    if not VENV_DIR.exists():
        venv_cmd = [sys.executable, "-m", "venv"]
        if os.name != "nt":
            venv_cmd.append("--system-site-packages")
        venv_cmd.append(str(VENV_DIR))
        rc = _run(venv_cmd)
        if rc != 0:
            return rc

    pip_exe = _venv_exe("pip")
    packages = [
        "-e",
        "./shared",
        "-e",
        "./server[mcp,sqlglot]",
        "-e",
        "./agent[cli]",
        "pytest",
        "pytest-asyncio",
    ]
    rc = _run([pip_exe, "install", "--no-build-isolation", *packages])
    if rc != 0:
        rc = _run([pip_exe, "install", *packages])
        if rc != 0:
            return rc

    npm = shutil.which("npm")
    if npm and DASHBOARD_DIR.is_dir():
        return _run([npm, "ci"], cwd=DASHBOARD_DIR)
    print("npm not found; skipping dashboard dependencies (install Node.js 20+ to build dashboard).")
    return 0


def cmd_demo(args: list[str]) -> int:
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    env = _demo_env()
    py_exe = _venv_exe("python", fallback=sys.executable)
    deskguard_exe = _venv_exe("deskguard")
    seed_code = (
        "from shared.config import load_dotenv_file, load_settings; "
        "from deskguard_server.collector import seed_demo_telemetry; "
        "from deskguard_server.app import DeskGuardRuntime; "
        "load_dotenv_file(); "
        "cfg = load_settings(); "
        "seed_demo_telemetry(cfg.telemetry_db_path) if not cfg.telemetry_db_path.is_file() else None; "
        "rt = DeskGuardRuntime(cfg); "
        "entries = rt.audit_store.list_entries(); "
        "(rt.dispatch_tool('sql_query', {'incident_id': 'inc_demo_001', 'sql': 'SELECT id, pid, dst_port, severity FROM events LIMIT 5'}), "
        "rt.dispatch_tool('propose_action', {'incident_id': 'inc_demo_001', 'action': 'kill_pid', 'target': '24190', 'reason': 'Demo outbound C2 alert on port 4444'})) "
        "if not entries else None; "
        "tok = cfg.resolve_bearer_token(auto_create_for_loopback=True); "
        "print('Demo DB ready in .demo/ (offline mock mode).'); "
        "print('Bearer token:', tok); "
        "print('Start dashboard in another shell: cd dashboard && npm run dev')"
    )
    rc = _run([py_exe, "-c", seed_code], env=env)
    if rc != 0:
        return rc
    return _run([deskguard_exe, "serve", *args], env=env)


def cmd_serve(args: list[str]) -> int:
    return _run([_venv_exe("deskguard"), "serve", *args])


def cmd_doctor(args: list[str]) -> int:
    return _run([_venv_exe("deskguard"), "doctor", *args])


def cmd_audit_verify(args: list[str]) -> int:
    return _run([_venv_exe("deskguard"), "audit-verify", *args])


def cmd_test(args: list[str]) -> int:
    pytest_args = args if args else ["-v"]
    rc = _run([_venv_exe("pytest"), *pytest_args])
    if rc != 0:
        return rc
    npm = shutil.which("npm")
    npx = shutil.which("npx")
    if npm and npx and DASHBOARD_DIR.is_dir():
        rc = _run([npx, "tsc", "--noEmit"], cwd=DASHBOARD_DIR)
        if rc != 0:
            return rc
        return _run([npm, "run", "build"], cwd=DASHBOARD_DIR)
    print("npm/npx not found; skipping dashboard typecheck & build.")
    return 0


def cmd_clean(_args: list[str]) -> int:
    for target in (ROOT / ".pytest_cache", DASHBOARD_DIR / "dist", DEMO_DIR):
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
    for pattern in ("__pycache__", "*.egg-info"):
        for path in list(ROOT.rglob(pattern)):
            if path.is_dir() and VENV_DIR not in path.parents and (DASHBOARD_DIR / "node_modules") not in path.parents:
                shutil.rmtree(path, ignore_errors=True)
    return 0


def cmd_install_dir(_args: list[str]) -> int:
    print(ROOT.resolve())
    return 0


MODEL_PRESETS: tuple[dict[str, object], ...] = (
    {
        "id": "gemini",
        "label": "Google Gemini",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "requires_key": True,
        "fallback_env_keys": ("DESKGUARD_LLM_API_KEY", "GEMINI_API_KEY"),
    },
    {
        "id": "ollama",
        "label": "Ollama (local)",
        "base_url": "http://127.0.0.1:11434/v1",
        "requires_key": False,
        "fallback_env_keys": (),
    },
    {
        "id": "openrouter",
        "label": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "requires_key": True,
        "fallback_env_keys": ("DESKGUARD_LLM_API_KEY",),
    },
    {
        "id": "groq",
        "label": "Groq",
        "base_url": "https://api.groq.com/openai/v1",
        "requires_key": True,
        "fallback_env_keys": ("DESKGUARD_LLM_API_KEY",),
    },
    {
        "id": "deepseek",
        "label": "DeepSeek",
        "base_url": "https://api.deepseek.com/v1",
        "requires_key": True,
        "fallback_env_keys": ("DESKGUARD_LLM_API_KEY",),
    },
    {
        "id": "openai",
        "label": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "requires_key": True,
        "fallback_env_keys": ("DESKGUARD_LLM_API_KEY", "OPENAI_API_KEY"),
    },
    {
        "id": "custom",
        "label": "Custom OpenAI-compatible URL",
        "base_url": None,
        "requires_key": True,
        "fallback_env_keys": ("DESKGUARD_LLM_API_KEY",),
    },
)


def _parse_env_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        inner = value[1:-1]
        if value[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
        return inner
    for idx, ch in enumerate(value):
        if ch == "#" and idx > 0 and value[idx - 1].isspace():
            return value[:idx].rstrip()
    return value


def _read_env_map(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not env_path.is_file():
        return values
    try:
        text = env_path.read_text(encoding="utf-8")
    except OSError:
        return values
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].strip()
        if "=" not in stripped:
            continue
        key, raw_val = stripped.split("=", 1)
        key = key.strip()
        if key:
            values[key] = _parse_env_value(raw_val)
    return values


def _format_env_value(value: str) -> str:
    if not value:
        return ""
    needs_quotes = any(ch.isspace() or ch in {'"', "'", "#"} for ch in value)
    if not needs_quotes:
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{escaped}"'


def _write_env_updates_atomic(env_path: Path, updates: dict[str, str]) -> None:
    if env_path.is_file():
        existing_lines = env_path.read_text(encoding="utf-8").splitlines()
    elif (ROOT / ".env.example").is_file() and env_path.resolve() == (ROOT / ".env").resolve():
        existing_lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    else:
        existing_lines = []

    written: set[str] = set()
    out_lines: list[str] = []
    for line in existing_lines:
        stripped = line.strip()
        matched_key: str | None = None
        if stripped and not stripped.startswith("#"):
            candidate = stripped[7:].strip() if stripped.startswith("export ") else stripped
            if "=" in candidate:
                key = candidate.split("=", 1)[0].strip()
                if key in updates:
                    matched_key = key
        if matched_key is not None:
            if matched_key not in written:
                out_lines.append(f"{matched_key}={_format_env_value(updates[matched_key])}")
                written.add(matched_key)
        else:
            out_lines.append(line)

    missing = [k for k in updates if k not in written]
    if missing:
        if out_lines and out_lines[-1].strip():
            out_lines.append("")
        for key in missing:
            out_lines.append(f"{key}={_format_env_value(updates[key])}")

    content = "\n".join(out_lines) + "\n"
    env_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".env.tmp.", dir=str(env_path.parent))
    tmp_path = Path(tmp_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, env_path)
        if os.name != "nt":
            os.chmod(env_path, 0o600)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _sanitize_error_text(text: str, secret: str) -> str:
    cleaned = text.strip().replace("\r", " ").replace("\n", " ")
    if secret:
        cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned[:240]


def _normalize_base_url(raw: str) -> str | None:
    cleaned = raw.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return cleaned


def _http_json_request(
    url: str,
    *,
    method: str = "GET",
    api_key: str = "",
    payload: dict[str, object] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, object] | list[object] | None, str]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "deskguard-mcp/dev",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace")
            status = getattr(resp, "status", 200)
            try:
                parsed = json.loads(raw_body)
            except json.JSONDecodeError:
                return status, None, _sanitize_error_text(raw_body, api_key)
            return status, parsed, ""
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        return exc.code, None, _sanitize_error_text(err_body, api_key)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, None, _sanitize_error_text(str(exc), api_key)


def _discover_models(base_url: str, api_key: str, *, timeout: float = 10.0) -> tuple[list[str], str]:
    models_url = f"{base_url}/models"
    status, body, err = _http_json_request(models_url, method="GET", api_key=api_key, timeout=timeout)
    if status == 0:
        return [], f"Could not reach {models_url} ({err})."
    if status >= 400:
        detail = f": {err}" if err else ""
        return [], f"{models_url} returned HTTP {status}{detail}"
    if not isinstance(body, dict) or not isinstance(body.get("data"), list):
        return [], f"{models_url} returned an unexpected JSON shape."

    seen: set[str] = set()
    models: list[str] = []
    for item in body["data"]:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            mid = item["id"].strip()
            if mid and mid not in seen:
                seen.add(mid)
                models.append(mid)
    models.sort()
    if not models:
        return [], f"{models_url} returned an empty model list."
    return models, ""


def _check_chat_completion(
    base_url: str,
    api_key: str,
    model: str,
    *,
    timeout: float = 20.0,
) -> tuple[bool, str]:
    chat_url = f"{base_url}/chat/completions"
    payload: dict[str, object] = {
        "model": model,
        "messages": [{"role": "user", "content": "ping"}],
        "max_tokens": 16,
        "temperature": 0,
    }
    t0 = time.perf_counter()
    status, body, err = _http_json_request(
        chat_url,
        method="POST",
        api_key=api_key,
        payload=payload,
        timeout=timeout,
    )
    if status == 400 and "max_tokens" in err.lower():
        fallback_payload = {
            "model": model,
            "messages": [{"role": "user", "content": "ping"}],
            "temperature": 0,
        }
        t0 = time.perf_counter()
        status, body, err = _http_json_request(
            chat_url,
            method="POST",
            api_key=api_key,
            payload=fallback_payload,
            timeout=timeout,
        )
    latency_ms = (time.perf_counter() - t0) * 1000.0

    if status == 0:
        return False, f"Could not reach {chat_url} ({err})."
    if status >= 400:
        detail = f": {err}" if err else ""
        return False, f"{chat_url} returned HTTP {status}{detail}"
    if not isinstance(body, dict) or not isinstance(body.get("choices"), list) or not body["choices"]:
        return False, f"{chat_url} returned HTTP {status} with unexpected JSON payload."
    return True, f"HTTP {status} from {chat_url} ({latency_ms:.0f} ms)"


def _select_model(models: list[str]) -> str:
    if not models:
        while True:
            manual = input("Enter model ID manually: ").strip()
            if manual:
                return manual
            print("Model ID cannot be empty.")

    view = models
    page_limit = 25
    while True:
        shown = view[:page_limit]
        print(f"\nAvailable models ({len(view)} matching):")
        for idx, model_id in enumerate(shown, start=1):
            print(f"  {idx:>2}. {model_id}")
        if len(view) > page_limit:
            print(f"  ... {len(view) - page_limit} more (type a filter keyword to narrow down)")

        choice = input(
            "\nSelect number, type a model ID directly, or type a filter keyword ('/all' to reset): "
        ).strip()
        if not choice:
            print("Please enter a selection or model ID.")
            continue
        if choice == "/all":
            view = models
            continue
        if choice.isdigit():
            num = int(choice)
            if 1 <= num <= len(shown):
                return shown[num - 1]
            print(f"Enter a number between 1 and {len(shown)}.")
            continue
        if choice in models:
            return choice
        filtered = [m for m in models if choice.lower() in m.lower()]
        if filtered:
            if len(filtered) == 1:
                print(f"Selected matching model: {filtered[0]}")
                return filtered[0]
            view = filtered
            continue
        confirm = input(f"'{choice}' is not in the discovered list. Use it anyway? [y/N]: ").strip().lower()
        if confirm in {"y", "yes"}:
            return choice


def cmd_model(args: list[str]) -> int:
    preset_names = ", ".join(str(p["label"]) for p in MODEL_PRESETS)
    parser = argparse.ArgumentParser(
        prog="scripts/dev.py model",
        description=(
            "Interactively select an OpenAI-compatible LLM provider/model, discover live models "
            "via GET /models, run a 1-call /chat/completions check, and atomically update .env (0600)."
        ),
        epilog=(
            f"Presets: {preset_names}. "
            "Writes: DESKGUARD_LLM_PROVIDER, DESKGUARD_LLM_BASE_URL, "
            "DESKGUARD_LLM_MODEL, DESKGUARD_LLM_API_KEY."
        ),
    )
    parser.add_argument(
        "--env-file",
        default=str(ROOT / ".env"),
        help="Path to the .env file to update (default: <repo>/.env).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Timeout in seconds for GET /models discovery (default: 10.0).",
    )
    parsed = parser.parse_args(args)
    env_path = Path(parsed.env_file).expanduser()

    try:
        print("Select LLM provider preset:")
        for idx, preset in enumerate(MODEL_PRESETS, start=1):
            base = preset["base_url"] or "prompt for URL"
            print(f"  {idx}. {preset['label']} ({base})")

        selected_preset: dict[str, object] | None = None
        while selected_preset is None:
            raw_choice = input(f"Provider [1-{len(MODEL_PRESETS)}]: ").strip()
            if raw_choice.isdigit():
                num = int(raw_choice)
                if 1 <= num <= len(MODEL_PRESETS):
                    selected_preset = MODEL_PRESETS[num - 1]
                    continue
            print(f"Enter a number between 1 and {len(MODEL_PRESETS)}.")

        preset_id = str(selected_preset["id"])
        preset_label = str(selected_preset["label"])
        base_url_obj = selected_preset["base_url"]
        if isinstance(base_url_obj, str):
            base_url = base_url_obj.rstrip("/")
        else:
            base_url = ""
            while not base_url:
                raw_url = input("OpenAI-compatible base URL (e.g. http://127.0.0.1:8000/v1): ")
                normalized = _normalize_base_url(raw_url)
                if normalized is not None:
                    base_url = normalized
                else:
                    print("Please enter a valid http:// or https:// base URL.")

        env_map = _read_env_map(env_path)
        api_key = ""
        if preset_id != "ollama":
            existing_key = ""
            existing_source = ""
            for key_name in selected_preset["fallback_env_keys"]:  # type: ignore[union-attr]
                val = env_map.get(str(key_name), "").strip()
                if val:
                    existing_key = val
                    existing_source = str(key_name)
                    break

            if preset_id == "custom":
                prompt = (
                    f"API key (masked, press Enter to reuse {existing_source}): "
                    if existing_key
                    else "API key (masked, press Enter if not required): "
                )
            elif existing_key:
                prompt = f"{preset_label} API key (masked, press Enter to reuse {existing_source}): "
            else:
                prompt = f"{preset_label} API key (masked): "

            entered_key = getpass.getpass(prompt).strip().replace("\r", "")
            if entered_key:
                api_key = entered_key
            elif existing_key:
                api_key = existing_key
                print(f"Reusing existing key from {existing_source} (hidden).")

        print(f"\nQuerying {base_url}/models ...")
        models, discovery_err = _discover_models(base_url, api_key, timeout=max(1.0, parsed.timeout))
        if discovery_err:
            print(f"Model discovery unavailable: {discovery_err}")
            print("Falling back to manual model ID entry.")
        model = _select_model(models)

        print(f"\nTesting connectivity with {model} via POST {base_url}/chat/completions ...")
        ok, check_msg = _check_chat_completion(
            base_url,
            api_key,
            model,
            timeout=max(10.0, parsed.timeout * 2.0),
        )
        if ok:
            print(f"[PASS] {check_msg}")
        else:
            print(f"[FAIL] {check_msg}")
            save_anyway = input("Save these settings to .env anyway? [y/N]: ").strip().lower()
            if save_anyway not in {"y", "yes"}:
                print("Aborted; .env was not modified.")
                return 1

        updates = {
            "DESKGUARD_LLM_PROVIDER": "openai_compat",
            "DESKGUARD_LLM_BASE_URL": base_url,
            "DESKGUARD_LLM_MODEL": model,
            "DESKGUARD_LLM_API_KEY": api_key,
        }
        _write_env_updates_atomic(env_path, updates)

        print(f"\nSaved LLM configuration to {env_path} (permissions 0600 on POSIX):")
        print("  DESKGUARD_LLM_PROVIDER=openai_compat")
        print(f"  DESKGUARD_LLM_BASE_URL={base_url}")
        print(f"  DESKGUARD_LLM_MODEL={model}")
        print(f"  DESKGUARD_LLM_API_KEY={'[set, hidden]' if api_key else '[empty]'}")
        if preset_id == "ollama":
            fallback_present = [k for k in ("OPENAI_API_KEY", "GEMINI_API_KEY") if env_map.get(k, "").strip()]
            if fallback_present:
                print(
                    f"Note: {', '.join(fallback_present)} is set in {env_path}; "
                    "DeskGuard falls back to it when DESKGUARD_LLM_API_KEY is blank."
                )
        print("Restart `deskguard serve` to apply, and run `scripts/dev.py doctor` to verify.")
        return 0
    except (KeyboardInterrupt, EOFError):
        print("\nAborted; .env was not modified.")
        return 130


def _config_dir() -> Path:
    raw = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if raw:
        return Path(raw).expanduser() / "deskguard"
    if os.name == "nt":
        win_raw = os.environ.get("APPDATA", "").strip()
        if win_raw:
            return Path(win_raw).expanduser() / "deskguard"
        return Path.home() / "AppData/Roaming" / "deskguard"
    return Path.home() / ".config" / "deskguard"


def _resolve_mcp_bearer_token() -> tuple[str | None, Path]:
    env_tok = os.environ.get("DESKGUARD_BEARER_TOKEN", "").strip()
    if env_tok:
        return env_tok, _config_dir() / "token"

    seen: set[Path] = set()
    for candidate in (Path.cwd() / ".env", ROOT / ".env"):
        resolved = candidate.resolve()
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        dotenv_tok = _read_env_map(resolved).get("DESKGUARD_BEARER_TOKEN", "").strip()
        if dotenv_tok:
            return dotenv_tok, _config_dir() / "token"

    token_file = _config_dir() / "token"
    if token_file.is_file():
        try:
            file_tok = token_file.read_text(encoding="utf-8").strip()
        except OSError:
            file_tok = ""
        if file_tok:
            return file_tok, token_file

    return None, token_file


def cmd_mcp_config(args: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="scripts/dev.py mcp-config",
        description=(
            "Print ready-to-use MCP registration config for Claude Code or JSON-based "
            "harnesses (Cursor, Cline, Roo Code, and other MCP clients) over HTTP or stdio."
        ),
    )
    parser.add_argument(
        "--transport",
        choices=("http", "stdio"),
        default="http",
        help="MCP transport mode: 'http' (Streamable HTTP, requires token) or 'stdio' (default: http).",
    )
    parser.add_argument(
        "--client",
        choices=("claude", "json"),
        default="claude",
        help="Output format: 'claude' for `claude mcp add`, or 'json' for mcpServers snippet (default: claude).",
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8800/mcp",
        help="MCP HTTP endpoint URL (used when --transport http; default: http://127.0.0.1:8800/mcp).",
    )
    parsed = parser.parse_args(args)

    if parsed.transport == "stdio":
        venv_python = _venv_exe("python", fallback=sys.executable)
        stdio_args = ["-m", "deskguard_agent.cli", "serve", "--transport", "stdio"]
        if parsed.client == "claude":
            py_disp = f'"{venv_python}"' if any(ch.isspace() for ch in venv_python) else venv_python
            print(f"claude mcp add --transport stdio deskguard -- {py_disp} {' '.join(stdio_args)}")
            return 0
        payload = {
            "mcpServers": {
                "deskguard-mcp": {
                    "command": venv_python,
                    "args": stdio_args,
                }
            }
        }
        print(json.dumps(payload, indent=2))
        return 0

    url = parsed.url.strip()
    split = urllib.parse.urlsplit(url)
    if split.scheme not in {"http", "https"} or not split.netloc:
        print(f"Error: invalid --url '{url}'. Expected an http:// or https:// URL.", file=sys.stderr)
        return 2

    token, token_file = _resolve_mcp_bearer_token()
    if not token:
        print(
            f"Warning: bearer token not found (checked DESKGUARD_BEARER_TOKEN and {token_file}). "
            "Run 'scripts/dev.py serve' once first to generate it, then re-run 'scripts/dev.py mcp-config'.",
            file=sys.stderr,
        )
        return 1

    if parsed.client == "claude":
        print(f'claude mcp add --transport http deskguard {url} --header "Authorization: Bearer {token}"')
        return 0

    payload = {
        "mcpServers": {
            "deskguard-mcp": {
                "type": "http",
                "url": url,
                "headers": {
                    "Authorization": f"Bearer {token}",
                },
            }
        }
    }
    print(json.dumps(payload, indent=2))
    return 0


COMMANDS = {
    "install": cmd_install,
    "install-dir": cmd_install_dir,
    "model": cmd_model,
    "mcp-config": cmd_mcp_config,
    "demo": cmd_demo,
    "serve": cmd_serve,
    "doctor": cmd_doctor,
    "test": cmd_test,
    "audit-verify": cmd_audit_verify,
    "clean": cmd_clean,
}


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == "--install-dir":
        return cmd_install_dir(raw[1:])
    if not raw or raw[0] in {"-h", "--help"}:
        names = ", ".join(COMMANDS)
        print(f"Usage: {Path(sys.executable).name} scripts/dev.py <command> [args...]")
        print(f"Commands: {names}")
        return 0 if raw else 2
    name = raw[0]
    handler = COMMANDS.get(name)
    if handler is None:
        names = ", ".join(COMMANDS)
        print(f"Unknown command '{name}'. Expected one of: {names}", file=sys.stderr)
        return 2
    return handler(raw[1:])


if __name__ == "__main__":
    raise SystemExit(main())
