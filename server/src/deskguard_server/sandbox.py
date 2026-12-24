"""OS-isolated Python analysis sandbox (bwrap primary, rootless podman fallback, fail-closed)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from typing import Any

from shared.config import DeskGuardSettings
from shared.db import AuditStore
from shared.sanitize import sanitize_text
from shared.schemas import ErrorEnvelope, EvidenceEnvelope, new_id, sha256_prefixed

MAX_SCRIPT_BYTES = 16_384
MAX_PAYLOAD_BYTES = 512_000
MAX_OUTPUT_BYTES = 65_536
MAX_STDERR_BYTES = 4_096


def _run_capped_subprocess(
    cmd: list[str],
    payload_str: str,
    *,
    timeout: float,
    max_stdout: int = MAX_OUTPUT_BYTES,
    max_stderr: int = MAX_STDERR_BYTES,
) -> tuple[int, str, str, bool]:
    payload_bytes = payload_str.encode("utf-8")
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    buf_lock = threading.Lock()
    exceeded = threading.Event()
    deadline = time.monotonic() + timeout

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={},
        bufsize=0,
    )

    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    def _kill_proc() -> None:
        try:
            proc.kill()
        except OSError:
            pass

    def _read_stream(stream: Any, buf: bytearray, cap: int) -> None:
        try:
            while True:
                chunk = stream.read(4_096)
                if not chunk:
                    break
                with buf_lock:
                    remaining_cap = cap - len(buf)
                    if len(chunk) > remaining_cap:
                        if remaining_cap > 0:
                            buf.extend(chunk[:remaining_cap])
                        exceeded.set()
                        _kill_proc()
                        break
                    buf.extend(chunk)
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def _write_stdin(stream: Any, data: bytes) -> None:
        try:
            view = memoryview(data)
            written = 0
            while written < len(view) and not exceeded.is_set():
                chunk = view[written : written + 16_384]
                n = stream.write(chunk)
                if n is None:
                    written += len(chunk)
                elif n == 0:
                    break
                else:
                    written += n
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    threads: list[threading.Thread] = []
    if payload_bytes:
        writer = threading.Thread(
            target=_write_stdin,
            args=(proc.stdin, payload_bytes),
            daemon=True,
        )
        writer.start()
        threads.append(writer)
    else:
        try:
            proc.stdin.close()
        except OSError:
            pass

    stdout_thread = threading.Thread(
        target=_read_stream,
        args=(proc.stdout, stdout_buf, max_stdout),
        daemon=True,
    )
    stderr_thread = threading.Thread(
        target=_read_stream,
        args=(proc.stderr, stderr_buf, max_stderr),
        daemon=True,
    )
    stdout_thread.start()
    stderr_thread.start()
    threads.extend((stdout_thread, stderr_thread))

    try:
        while True:
            if exceeded.is_set():
                _kill_proc()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
                for t in (stdout_thread, stderr_thread):
                    t.join(timeout=0.5)
                with buf_lock:
                    out_text = stdout_buf.decode("utf-8", "replace")
                    err_text = stderr_buf.decode("utf-8", "replace")
                return proc.returncode or -9, out_text, err_text, True

            if proc.poll() is not None:
                break

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_proc()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
                raise subprocess.TimeoutExpired(cmd, timeout)

            exceeded.wait(timeout=min(remaining, 0.02))

        for t in (stdout_thread, stderr_thread):
            rem = max(0.0, deadline - time.monotonic())
            t.join(timeout=min(rem, 1.0))

        with buf_lock:
            out_text = stdout_buf.decode("utf-8", "replace")
            err_text = stderr_buf.decode("utf-8", "replace")
        is_exceeded = exceeded.is_set()
        rc = (proc.returncode or -9) if is_exceeded else int(proc.returncode or 0)
        return rc, out_text, err_text, is_exceeded
    except subprocess.TimeoutExpired:
        _kill_proc()
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
        raise
    finally:
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None and not pipe.closed:
                try:
                    pipe.close()
                except OSError:
                    pass

# Bootstrap executed inside the isolated container/namespace.
# Receives JSON on stdin ONLY — user script and rows are never string-interpolated.
SANDBOX_BOOTSTRAP = r"""
import collections
import datetime
import ipaddress
import json
import math
import re
import statistics
import sys

try:
    import resource
except ImportError:
    resource = None

def _apply_limits(mem_bytes, cpu_secs):
    if resource is None:
        return
    for lim, val in (
        (resource.RLIMIT_CPU, (cpu_secs, cpu_secs)),
        (resource.RLIMIT_NOFILE, (16, 16)),
        (resource.RLIMIT_FSIZE, (0, 0)),
        (resource.RLIMIT_NPROC, (0, 0)),
    ):
        try:
            resource.setrlimit(lim, val)
        except Exception:
            pass
    try:
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
    except Exception:
        pass

def _main():
    raw = sys.stdin.read(600000)
    payload = json.loads(raw)
    _apply_limits(int(payload.get("mem_bytes", 268435456)), int(payload.get("cpu_secs", 2)))
    rows = payload.get("rows", [])
    script = payload.get("script", "")
    ns = {
        "rows": rows,
        "result": None,
        "json": json,
        "math": math,
        "statistics": statistics,
        "collections": collections,
        "re": re,
        "datetime": datetime,
        "ipaddress": ipaddress,
    }
    exec(compile(script, "<py_analyze>", "exec"), ns, ns)
    out = ns.get("result")
    sys.stdout.write(json.dumps({"ok": True, "result": out}, default=str)[:60000])

try:
    _main()
except BaseException as exc:
    sys.stdout.write(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"})[:4000])
    sys.exit(1)
"""


def build_bwrap_command(bootstrap: str = SANDBOX_BOOTSTRAP) -> list[str]:
    """Construct hardened bubblewrap invocation using -I -B (no -S to preserve Fedora stdlib)."""
    cmd = [
        shutil.which("bwrap") or "/usr/bin/bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--new-session",
        "--die-with-parent",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        "--",
        "/usr/bin/python3",
        "-I",
        "-B",
        "-c",
        bootstrap,
    ]
    return cmd


def build_podman_command(
    image: str,
    bootstrap: str = SANDBOX_BOOTSTRAP,
    *,
    memory_mb: int = 256,
    cpus: int = 1,
    pids_limit: int = 32,
) -> list[str]:
    """Construct hardened rootless Podman invocation (--network=none, read-only, dropped caps)."""
    return [
        shutil.which("podman") or ("podman" if os.name == "nt" else "/usr/bin/podman"),
        "run",
        "--rm",
        "-i",
        "--network=none",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
        f"--pids-limit={pids_limit}",
        f"--memory={memory_mb}m",
        f"--cpus={cpus}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        image,
        "python3",
        "-I",
        "-B",
        "-c",
        bootstrap,
    ]


def _probe_bwrap() -> tuple[bool, str]:
    if os.name == "nt":
        return False, "bwrap is unavailable on Windows"
    bwrap_bin = shutil.which("bwrap")
    if not bwrap_bin:
        return False, "bwrap binary not found"
    try:
        cmd = build_bwrap_command("import json, math, statistics, re, ipaddress; print('ok')")
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip() == "ok":
            return True, ""
        return False, (proc.stderr or proc.stdout).strip()[:200]
    except Exception as exc:
        return False, str(exc)[:200]


def _probe_podman(image: str) -> tuple[bool, str]:
    podman_bin = shutil.which("podman")
    if not podman_bin:
        return False, "podman binary not found"
    try:
        insp = subprocess.run(
            [podman_bin, "image", "exists", image],
            capture_output=True,
            timeout=2.0,
            check=False,
        )
        if insp.returncode != 0:
            return False, f"local podman image '{image}' not present"
        cmd = build_podman_command(image, "import json, math, statistics, re, ipaddress; print('ok')")
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip() == "ok":
            return True, ""
        return False, (proc.stderr or proc.stdout).strip()[:200]
    except Exception as exc:
        return False, str(exc)[:200]


class SandboxRunner:
    """Probes and runs isolated Python scripts. Strictly fail-closed when unavailable."""

    def __init__(self, settings: DeskGuardSettings) -> None:
        self.settings = settings
        self.backend: str = "unavailable"
        self.probe_error: str = ""
        self.probe()

    def probe(self) -> str:
        choice = self.settings.sandbox_backend
        errors: list[str] = []

        if choice in ("bwrap", "auto"):
            if os.name == "nt":
                errors.append("bwrap: unavailable on Windows")
            else:
                ok, err = _probe_bwrap()
                if ok:
                    self.backend = "bwrap"
                    self.probe_error = ""
                    return self.backend
                errors.append(f"bwrap: {err}")

        if choice in ("podman", "auto"):
            ok, err = _probe_podman(self.settings.podman_image)
            if ok:
                self.backend = "podman"
                self.probe_error = ""
                return self.backend
            errors.append(f"podman: {err}")

        self.backend = "unavailable"
        self.probe_error = "; ".join(errors)
        return self.backend

    def _build_command(self) -> list[str]:
        if self.backend == "bwrap":
            return build_bwrap_command()
        if self.backend == "podman":
            return build_podman_command(
                self.settings.podman_image,
                memory_mb=self.settings.sandbox_memory_mb,
                cpus=self.settings.sandbox_cpus,
                pids_limit=self.settings.sandbox_pids_limit,
            )
        raise RuntimeError("No isolated sandbox backend available")

    def run(
        self,
        *,
        audit_store: AuditStore,
        incident_id: str,
        script: str,
        rows_ref: str | None = None,
        actor: str = "agent:forensics",
    ) -> EvidenceEnvelope | ErrorEnvelope:
        if not isinstance(script, str) or not script.strip():
            return ErrorEnvelope.make("INVALID_INPUT", "script must be a non-empty string")
        if len(script.encode("utf-8")) > MAX_SCRIPT_BYTES:
            return ErrorEnvelope.make(
                "POLICY_VIOLATION",
                f"script exceeds {MAX_SCRIPT_BYTES} byte limit",
                rule="SANDBOX_SCRIPT_SIZE",
            )

        rows: list[dict[str, Any]] = []
        inherited_taint = False
        if rows_ref:
            ev = audit_store.get_evidence(incident_id, rows_ref)
            if ev is None:
                return ErrorEnvelope.make(
                    "EVIDENCE_NOT_FOUND",
                    f"rows_ref '{rows_ref}' not found for incident '{incident_id}'",
                )
            rows = ev.rows
            inherited_taint = ev.tainted

        payload_str = json.dumps(
            {
                "script": script,
                "rows": rows,
                "mem_bytes": self.settings.sandbox_memory_mb * 1024 * 1024,
                "cpu_secs": self.settings.sandbox_cpu_seconds,
            },
            default=str,
        )
        if len(payload_str.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            return ErrorEnvelope.make(
                "POLICY_VIOLATION",
                f"Input payload exceeds {MAX_PAYLOAD_BYTES} byte limit",
                rule="SANDBOX_PAYLOAD_SIZE",
            )

        # Strictly FAIL-CLOSED: never fall back to unsandboxed exec() or bare subprocess
        if self.backend == "unavailable":
            audit_store.append(
                incident_id=incident_id,
                tool_name="py_analyze",
                actor=actor,
                decision="DENIED",
                tainted_context=inherited_taint,
                details={"reason": "SANDBOX_UNAVAILABLE", "probe_error": self.probe_error},
            )
            return ErrorEnvelope.make(
                "SANDBOX_UNAVAILABLE",
                "Isolated sandbox backend (bwrap/podman) is unavailable; refusing unsandboxed execution",
                probe_error=self.probe_error,
            )

        cmd = self._build_command()
        try:
            returncode, raw_out, raw_err, output_exceeded = _run_capped_subprocess(
                cmd,
                payload_str,
                timeout=self.settings.sandbox_timeout_seconds,
                max_stdout=MAX_OUTPUT_BYTES,
                max_stderr=MAX_STDERR_BYTES,
            )
        except subprocess.TimeoutExpired:
            audit_store.append(
                incident_id=incident_id,
                tool_name="py_analyze",
                actor=actor,
                decision="DENIED",
                tainted_context=inherited_taint,
                details={"reason": "SANDBOX_TIMEOUT"},
            )
            return ErrorEnvelope.make(
                "SANDBOX_TIMEOUT",
                f"Analysis exceeded {self.settings.sandbox_timeout_seconds}s timeout",
            )

        if output_exceeded:
            audit_store.append(
                incident_id=incident_id,
                tool_name="py_analyze",
                actor=actor,
                decision="DENIED",
                tainted_context=inherited_taint,
                details={"reason": "SANDBOX_OUTPUT_LIMIT"},
            )
            return ErrorEnvelope.make(
                "SANDBOX_OUTPUT_LIMIT",
                f"Analysis output exceeded byte limit (stdout={MAX_OUTPUT_BYTES}, stderr={MAX_STDERR_BYTES})",
            )

        raw_out = raw_out.strip()
        raw_err = raw_err.strip()
        try:
            parsed = json.loads(raw_out) if raw_out else {"ok": False, "error": raw_err or "empty output"}
        except json.JSONDecodeError:
            parsed = {"ok": False, "error": sanitize_text(raw_out or raw_err, max_length=500)}

        if returncode != 0 or not parsed.get("ok"):
            audit_store.append(
                incident_id=incident_id,
                tool_name="py_analyze",
                actor=actor,
                decision="DENIED",
                tainted_context=inherited_taint,
                details={"reason": str(parsed.get("error", "sandbox error"))[:200]},
            )
            return ErrorEnvelope.make(
                "SANDBOX_EXEC_ERROR",
                sanitize_text(str(parsed.get("error", "Execution failed")), max_length=500),
                backend=self.backend,
            )

        evidence_id = new_id("ev")
        result_obj = parsed.get("result")
        row_entry: dict[str, Any] = {"backend": self.backend, "result": result_obj}
        if rows_ref:
            row_entry["rows_ref"] = rows_ref
        envelope = EvidenceEnvelope(
            evidence_id=evidence_id,
            incident_id=incident_id,
            source=f"sandbox:{self.backend}",
            query_hash=sha256_prefixed({"script": script, "rows_ref": rows_ref}),
            tainted=inherited_taint,
            taint_fields=["result"] if inherited_taint else [],
            rows=[row_entry],
            truncated=False,
        )
        audit_store.record_evidence(envelope)
        audit_store.append(
            incident_id=incident_id,
            evidence_id=evidence_id,
            tool_name="py_analyze",
            actor=actor,
            decision="ALLOWED",
            tainted_context=inherited_taint,
            details={"backend": self.backend, "rows_ref": rows_ref},
        )
        return envelope
