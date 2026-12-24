"""XDG-compliant configuration and policy loader for DeskGuard-MCP."""

from __future__ import annotations

import getpass
import ipaddress
import os
import secrets
import shutil
import subprocess
import warnings
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

APP_NAME = "deskguard"
VERSION = "0.1.0"
MCP_PROTOCOL_VERSION = "2026-07-28"


def _is_windows() -> bool:
    return os.name == "nt"


def _xdg_path(
    env_var: str,
    fallback_rel: str,
    *,
    win_env_var: str | None = None,
    win_fallback_rel: str | None = None,
) -> Path:
    raw = os.environ.get(env_var, "").strip()
    if raw:
        return Path(raw).expanduser() / APP_NAME
    if _is_windows() and win_env_var and win_fallback_rel:
        win_raw = os.environ.get(win_env_var, "").strip()
        if win_raw:
            return Path(win_raw).expanduser() / APP_NAME
        return Path.home() / win_fallback_rel / APP_NAME
    return Path.home() / fallback_rel / APP_NAME


def data_dir() -> Path:
    return _xdg_path(
        "XDG_DATA_HOME",
        ".local/share",
        win_env_var="LOCALAPPDATA",
        win_fallback_rel="AppData/Local",
    )


def config_dir() -> Path:
    return _xdg_path(
        "XDG_CONFIG_HOME",
        ".config",
        win_env_var="APPDATA",
        win_fallback_rel="AppData/Roaming",
    )


def state_dir() -> Path:
    return _xdg_path(
        "XDG_STATE_HOME",
        ".local/state",
        win_env_var="LOCALAPPDATA",
        win_fallback_rel="AppData/Local",
    )


def restrict_file_permissions(path: Path) -> None:
    target = Path(path)
    if _is_windows():
        icacls = shutil.which("icacls")
        if not icacls:
            return
        user = os.environ.get("USERNAME", "").strip() or getpass.getuser()
        if not user:
            return
        domain = os.environ.get("USERDOMAIN", "").strip()
        principal = f"{domain}\\{user}" if domain else user
        grant = f"{principal}:(OI)(CI)F" if target.is_dir() else f"{principal}:F"
        try:
            subprocess.run(
                [icacls, str(target), "/inheritance:r", "/grant:r", grant],
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        return
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass


def ensure_dirs(
    data_path: Path | None = None,
    config_path: Path | None = None,
    state_path: Path | None = None,
) -> tuple[Path, Path, Path]:
    d = data_path or data_dir()
    c = config_path or config_dir()
    s = state_path or state_dir()
    for p in (d, c, s):
        p.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(p, 0o700)
        except OSError:
            pass
    return d, c, s


def is_loopback_host(host: str) -> bool:
    normalized = host.strip().lower()
    if normalized in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _parse_dotenv_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        quote_char = value[0]
        inner = value[1:-1]
        if quote_char == '"':
            inner = inner.replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
        return inner
    for idx, ch in enumerate(value):
        if ch == "#" and idx > 0 and value[idx - 1].isspace():
            return value[:idx].rstrip()
    return value


def load_dotenv_file(path: Path | None = None) -> list[Path]:
    if path is not None:
        candidates = [Path(path)]
    else:
        candidates = [Path.cwd() / ".env", _repo_root() / ".env"]

    loaded: list[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        try:
            text = resolved.read_text(encoding="utf-8")
        except OSError:
            continue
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
            if not key or key in os.environ:
                continue
            os.environ[key] = _parse_dotenv_value(raw_val)
        loaded.append(resolved)
    return loaded


def _default_runbooks_dir() -> Path:
    repo_candidate = _repo_root() / "data" / "runbooks"
    if repo_candidate.exists():
        return repo_candidate
    return data_dir() / "runbooks"


def _load_policy_file(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        return {}


class DeskGuardSettings(BaseModel):
    """Runtime settings for server, collector, agent, and eval harness."""

    # Network & Auth
    host: str = "127.0.0.1"
    port: int = 8800
    allow_non_loopback: bool = False
    tls_certfile: str | None = None
    tls_keyfile: str | None = None
    bearer_token: str | None = None
    human_bearer_token: str = ""

    # Storage (split DB architecture: telemetry.db strictly RO for sql_query)
    telemetry_db_path: Path = Field(default_factory=lambda: data_dir() / "telemetry.db")
    state_db_path: Path = Field(default_factory=lambda: data_dir() / "state.db")
    audit_jsonl_path: Path = Field(default_factory=lambda: state_dir() / "audit.jsonl")
    memory_jsonl_path: Path = Field(default_factory=lambda: state_dir() / "memory.jsonl")
    runbooks_dir: Path = Field(default_factory=_default_runbooks_dir)
    policy_path: Path = Field(default_factory=lambda: config_dir() / "policy.yaml")
    eval_results_dir: Path | None = None

    # Sandbox & SQL safety
    sandbox_backend: Literal["bwrap", "podman", "auto"] = "auto"
    podman_image: str = "docker.io/library/python:3.12-slim"
    sandbox_timeout_seconds: float = 3.0
    sandbox_cpu_seconds: int = 2
    sandbox_memory_mb: int = 256
    sandbox_cpus: int = 1
    sandbox_pids_limit: int = 32
    sql_timeout_ms: int = 500
    sql_max_opcodes: int = 500_000
    sql_default_limit: int = 100
    sql_max_limit: int = 500

    # Server DoS / SSE / Auth limits
    max_body_bytes: int = 1_048_576
    max_sse_subscribers: int = 32
    max_sse_seconds: float = 3600.0
    auth_max_failures: int = 20
    auth_window_seconds: float = 60.0

    # Collector thresholds
    collector_suspicious_ports: list[int] = Field(
        default_factory=lambda: [4444, 5555, 1337, 31337, 6667, 9001]
    )
    collector_cpu_alert_threshold: float = 80.0

    # Action Plane (MRTR)
    allow_exec: bool = False
    mrtr_ttl_seconds: int = 300
    service_allowlist: list[str] = Field(default_factory=list)

    # Guardrail limits
    max_calls_per_incident: int = 12
    max_calls_per_role: int = 6

    # Optional DevDesk integration
    netwatch_url: str = "http://127.0.0.1:8766"
    vault_url: str = "http://127.0.0.1:8765"
    workpulse_url: str | None = None
    devdesk_timeout_ms: int = 300
    netwatch_timeout_ms: int = 300
    devdesk_workpulse_db: Path | None = None

    # LLM & Embedding backends
    llm_provider: Literal["mock", "openai_compat"] = "mock"
    llm_base_url: str = "http://127.0.0.1:11434/v1"
    llm_model: str = "llama3.2"
    llm_api_key: str = ""
    llm_timeout_seconds: float = 30.0
    llm_max_retries: int = 6
    llm_max_retry_delay_seconds: float = 30.0

    embedding_backend: Literal["tfidf_lsa", "openai_compat"] = "tfidf_lsa"
    embedding_base_url: str = "http://127.0.0.1:11434/v1"
    embedding_model: str = "nomic-embed-text"
    embedding_api_key: str = ""
    embedding_timeout_seconds: float = 10.0

    experimental_overrides_enabled: bool = False

    model_config = {"arbitrary_types_allowed": True}

    def resolve_bearer_token(self, *, auto_create_for_loopback: bool = False) -> str:
        """Return configured token, or read/create a 0o600 token file for loopback."""
        if self.bearer_token and self.bearer_token.strip():
            return self.bearer_token.strip()

        env_tok = os.environ.get("DESKGUARD_BEARER_TOKEN", "").strip()
        if env_tok:
            return env_tok

        token_file = config_dir() / "token"
        if token_file.is_file():
            existing = token_file.read_text(encoding="utf-8").strip()
            if existing:
                return existing

        if auto_create_for_loopback and is_loopback_host(self.host):
            ensure_dirs()
            tok = f"dgmc_{secrets.token_urlsafe(32)}"
            token_file.write_text(tok + "\n", encoding="utf-8")
            restrict_file_permissions(token_file)
            return tok

        raise RuntimeError(
            f"Bearer token missing. Set DESKGUARD_BEARER_TOKEN or create {token_file}."
        )

    def validate_bind_security(self) -> None:
        """Refuse non-loopback binds without explicit opt-in, TLS, and token."""
        if is_loopback_host(self.host):
            return
        if not self.allow_non_loopback:
            raise ValueError(
                f"Refusing non-loopback bind '{self.host}'. "
                "Set DESKGUARD_ALLOW_NON_LOOPBACK=1 with TLS cert/key and DESKGUARD_BEARER_TOKEN."
            )
        if not (self.tls_certfile and self.tls_keyfile):
            raise ValueError("Non-loopback bind requires tls_certfile and tls_keyfile.")
        tok = self.bearer_token or os.environ.get("DESKGUARD_BEARER_TOKEN", "").strip()
        if not tok:
            raise ValueError("Non-loopback bind requires an explicit DESKGUARD_BEARER_TOKEN.")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _clamp_int(raw: Any, default: int, lo: int, hi: int) -> int:
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, val))


def _clamp_float(raw: Any, default: float, lo: float, hi: float) -> float:
    try:
        val = float(str(raw).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, val))


_EXPERIMENTAL_ENV_KEYS = (
    "DESKGUARD_MAX_BODY_BYTES",
    "DESKGUARD_MAX_SSE_SUBSCRIBERS",
    "DESKGUARD_MAX_SSE_SECONDS",
    "DESKGUARD_AUTH_MAX_FAILURES",
    "DESKGUARD_AUTH_WINDOW_SECONDS",
    "DESKGUARD_LLM_MAX_RETRIES",
    "DESKGUARD_LLM_MAX_RETRY_DELAY_S",
    "DESKGUARD_EVAL_RESULTS_DIR",
)


def load_settings(**overrides) -> DeskGuardSettings:
    """Load settings from environment variables, optional policy.yaml, and overrides."""
    policy_path = Path(
        overrides.get("policy_path")
        or os.environ.get("DESKGUARD_POLICY_PATH")
        or (config_dir() / "policy.yaml")
    ).expanduser()
    policy = _load_policy_file(policy_path)

    svc_allow = policy.get("service_allowlist", [])
    if not isinstance(svc_allow, list):
        svc_allow = []

    exp_policy = policy.get("experimental") if isinstance(policy.get("experimental"), dict) else {}
    experimental_enabled = _env_bool(
        "DESKGUARD_EXPERIMENTAL_OVERRIDES",
        bool(exp_policy.get("enabled", False)),
    )
    if "experimental_overrides_enabled" in overrides:
        experimental_enabled = bool(overrides["experimental_overrides_enabled"])

    sandbox_policy = policy.get("sandbox") if isinstance(policy.get("sandbox"), dict) else {}
    collector_policy = policy.get("collector") if isinstance(policy.get("collector"), dict) else {}

    present_exp_keys = [k for k in _EXPERIMENTAL_ENV_KEYS if os.environ.get(k, "").strip()]
    for section, keys in (
        (sandbox_policy, ("memory_mb", "cpus", "pids_limit")),
        (collector_policy, ("suspicious_ports", "cpu_alert_threshold")),
    ):
        for key in keys:
            if key in section:
                present_exp_keys.append(key)

    if present_exp_keys and not experimental_enabled:
        warnings.warn(
            "Experimental overrides ignored (set DESKGUARD_EXPERIMENTAL_OVERRIDES=true or experimental.enabled: true): "
            + ", ".join(present_exp_keys),
            UserWarning,
            stacklevel=2,
        )

    workpulse_raw = os.environ.get("DESKGUARD_DEVDESK_WORKPULSE_DB", "").strip()
    timeout_raw = (
        os.environ.get("DESKGUARD_DEVDESK_TIMEOUT_MS")
        or os.environ.get("DESKGUARD_NETWATCH_TIMEOUT_MS")
        or "300"
    )
    timeout_ms = max(50, int(timeout_raw.strip()))
    workpulse_url_raw = os.environ.get("DESKGUARD_WORKPULSE_URL", "").strip()

    kwargs: dict = {
        "host": os.environ.get("DESKGUARD_HOST", "127.0.0.1"),
        "port": int(os.environ.get("DESKGUARD_PORT", "8800")),
        "allow_non_loopback": _env_bool("DESKGUARD_ALLOW_NON_LOOPBACK", False),
        "tls_certfile": os.environ.get("DESKGUARD_TLS_CERTFILE") or None,
        "tls_keyfile": os.environ.get("DESKGUARD_TLS_KEYFILE") or None,
        "bearer_token": os.environ.get("DESKGUARD_BEARER_TOKEN") or None,
        "human_bearer_token": os.environ.get("DESKGUARD_HUMAN_TOKEN", "").strip(),
        "policy_path": policy_path,
        "sandbox_backend": os.environ.get("DESKGUARD_SANDBOX_BACKEND", "auto"),
        "podman_image": os.environ.get("DESKGUARD_PODMAN_IMAGE", "docker.io/library/python:3.12-slim"),
        "allow_exec": _env_bool("DESKGUARD_ALLOW_EXEC", False),
        "mrtr_ttl_seconds": int(os.environ.get("DESKGUARD_MRTR_TTL_SECONDS", "300")),
        "sql_timeout_ms": int(os.environ.get("DESKGUARD_SQL_TIMEOUT_MS", "500")),
        "service_allowlist": [str(s) for s in svc_allow],
        "netwatch_url": os.environ.get("DESKGUARD_NETWATCH_URL", "http://127.0.0.1:8766"),
        "vault_url": os.environ.get("DESKGUARD_VAULT_URL", "http://127.0.0.1:8765"),
        "workpulse_url": workpulse_url_raw or None,
        "devdesk_timeout_ms": timeout_ms,
        "netwatch_timeout_ms": timeout_ms,
        "devdesk_workpulse_db": Path(workpulse_raw).expanduser() if workpulse_raw else None,
        "llm_provider": os.environ.get("DESKGUARD_LLM_PROVIDER", "mock"),
        "llm_base_url": (
            os.environ.get("DESKGUARD_LLM_BASE_URL", "").strip()
            or os.environ.get("OPENAI_BASE_URL", "").strip()
            or "http://127.0.0.1:11434/v1"
        ),
        "llm_model": os.environ.get("DESKGUARD_LLM_MODEL", "llama3.2"),
        "llm_api_key": (
            os.environ.get("DESKGUARD_LLM_API_KEY", "").strip()
            or os.environ.get("OPENAI_API_KEY", "").strip()
            or os.environ.get("GEMINI_API_KEY", "").strip()
        ),
        "llm_timeout_seconds": _clamp_float(
            os.environ.get("DESKGUARD_LLM_TIMEOUT_S"), 30.0, 1.0, 300.0
        ),
        "embedding_backend": os.environ.get("DESKGUARD_EMBEDDING_BACKEND", "tfidf_lsa"),
        "embedding_base_url": os.environ.get("DESKGUARD_EMBEDDING_BASE_URL", "http://127.0.0.1:11434/v1"),
        "embedding_model": os.environ.get("DESKGUARD_EMBEDDING_MODEL", "nomic-embed-text"),
        "embedding_api_key": os.environ.get("DESKGUARD_EMBEDDING_API_KEY", "").strip(),
        "embedding_timeout_seconds": _clamp_float(
            os.environ.get("DESKGUARD_EMBEDDING_TIMEOUT_S"), 10.0, 1.0, 120.0
        ),
        "experimental_overrides_enabled": experimental_enabled,
    }

    if experimental_enabled:
        kwargs["max_body_bytes"] = _clamp_int(
            os.environ.get("DESKGUARD_MAX_BODY_BYTES"), 1_048_576, 16_384, 16_777_216
        )
        kwargs["max_sse_subscribers"] = _clamp_int(
            os.environ.get("DESKGUARD_MAX_SSE_SUBSCRIBERS"), 32, 1, 256
        )
        kwargs["max_sse_seconds"] = _clamp_float(
            os.environ.get("DESKGUARD_MAX_SSE_SECONDS"), 3600.0, 30.0, 86_400.0
        )
        kwargs["auth_max_failures"] = _clamp_int(
            os.environ.get("DESKGUARD_AUTH_MAX_FAILURES"), 20, 3, 200
        )
        kwargs["auth_window_seconds"] = _clamp_float(
            os.environ.get("DESKGUARD_AUTH_WINDOW_SECONDS"), 60.0, 5.0, 3600.0
        )
        kwargs["llm_max_retries"] = _clamp_int(
            os.environ.get("DESKGUARD_LLM_MAX_RETRIES"), 6, 0, 12
        )
        kwargs["llm_max_retry_delay_seconds"] = _clamp_float(
            os.environ.get("DESKGUARD_LLM_MAX_RETRY_DELAY_S"), 30.0, 1.0, 120.0
        )
        eval_dir_raw = os.environ.get("DESKGUARD_EVAL_RESULTS_DIR", "").strip()
        if eval_dir_raw:
            kwargs["eval_results_dir"] = Path(eval_dir_raw).expanduser()
        if "memory_mb" in sandbox_policy:
            kwargs["sandbox_memory_mb"] = _clamp_int(sandbox_policy.get("memory_mb"), 256, 64, 4096)
        if "cpus" in sandbox_policy:
            kwargs["sandbox_cpus"] = _clamp_int(sandbox_policy.get("cpus"), 1, 1, 8)
        if "pids_limit" in sandbox_policy:
            kwargs["sandbox_pids_limit"] = _clamp_int(sandbox_policy.get("pids_limit"), 32, 8, 256)
        if "suspicious_ports" in collector_policy and isinstance(collector_policy["suspicious_ports"], list):
            parsed_ports: list[int] = []
            for p in collector_policy["suspicious_ports"]:
                try:
                    pi = int(p)
                except (TypeError, ValueError):
                    continue
                if 1 <= pi <= 65535:
                    parsed_ports.append(pi)
            if parsed_ports:
                kwargs["collector_suspicious_ports"] = sorted(set(parsed_ports))
        if "cpu_alert_threshold" in collector_policy:
            kwargs["collector_cpu_alert_threshold"] = _clamp_float(
                collector_policy.get("cpu_alert_threshold"), 80.0, 10.0, 100.0
            )

    if "DESKGUARD_TELEMETRY_DB" in os.environ:
        kwargs["telemetry_db_path"] = Path(os.environ["DESKGUARD_TELEMETRY_DB"]).expanduser()
    if "DESKGUARD_STATE_DB" in os.environ:
        kwargs["state_db_path"] = Path(os.environ["DESKGUARD_STATE_DB"]).expanduser()
    if "DESKGUARD_AUDIT_JSONL" in os.environ:
        kwargs["audit_jsonl_path"] = Path(os.environ["DESKGUARD_AUDIT_JSONL"]).expanduser()
    if "DESKGUARD_RUNBOOKS_DIR" in os.environ:
        kwargs["runbooks_dir"] = Path(os.environ["DESKGUARD_RUNBOOKS_DIR"]).expanduser()

    kwargs.update(overrides)
    return DeskGuardSettings(**kwargs)
