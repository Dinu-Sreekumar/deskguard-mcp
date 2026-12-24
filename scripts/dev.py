from __future__ import annotations

import os
import shutil
import subprocess
import sys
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


COMMANDS = {
    "install": cmd_install,
    "install-dir": cmd_install_dir,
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
