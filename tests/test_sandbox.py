"""Tests for bwrap/podman sandbox command construction and fail-closed execution."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from deskguard_server.sandbox import SandboxRunner, build_bwrap_command, build_podman_command
from shared.config import load_settings
from shared.db import AuditStore
from shared.schemas import ErrorEnvelope, EvidenceEnvelope


class TestSandbox(unittest.TestCase):
    def test_bwrap_flags_hardened_and_uses_I_B_not_S(self) -> None:
        cmd = build_bwrap_command()
        for required in (
            "--ro-bind",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--new-session",
            "--die-with-parent",
            "--clearenv",
            "-I",
            "-B",
        ):
            self.assertIn(required, cmd)
        self.assertNotIn("-S", cmd)
        self.assertNotIn("/etc", cmd)
        self.assertNotIn(str(Path.home()), cmd)

    def test_podman_flags_hardened(self) -> None:
        cmd = build_podman_command("docker.io/library/python:3.12-slim")
        for required in ("--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "-I", "-B"):
            self.assertIn(required, cmd)
        self.assertNotIn("-S", cmd)

    def test_fail_closed_when_sandbox_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = load_settings(
                telemetry_db_path=root / "telemetry.db",
                state_db_path=root / "state.db",
                sandbox_backend="auto",
            )
            audit = AuditStore(settings.state_db_path)
            with (
                mock.patch("deskguard_server.sandbox._probe_bwrap", return_value=(False, "nested ns blocked")),
                mock.patch("deskguard_server.sandbox._probe_podman", return_value=(False, "no local image")),
            ):
                runner = SandboxRunner(settings)
                self.assertEqual(runner.backend, "unavailable")
                res = runner.run(audit_store=audit, incident_id="inc_sbx", script="result = 2 + 2")
                self.assertIsInstance(res, ErrorEnvelope)
                self.assertEqual(res.error.code, "SANDBOX_UNAVAILABLE")

    def test_live_sandbox_if_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = load_settings(
                telemetry_db_path=root / "telemetry.db",
                state_db_path=root / "state.db",
                sandbox_backend="auto",
            )
            audit = AuditStore(settings.state_db_path)
            runner = SandboxRunner(settings)
            if runner.backend == "unavailable":
                self.skipTest(f"Live sandbox unavailable in current environment: {runner.probe_error}")
            res = runner.run(
                audit_store=audit,
                incident_id="inc_live_sbx",
                script="result = {'mean': statistics.mean([1, 2, 3]), 'ip_ok': bool(ipaddress.ip_address('198.51.100.1'))}",
            )
            self.assertIsInstance(res, EvidenceEnvelope)
            self.assertEqual(res.rows[0]["result"]["mean"], 2)
            # Network must be blocked
            net_res = runner.run(
                audit_store=audit,
                incident_id="inc_live_sbx",
                script="import socket; s=socket.socket(); s.connect(('1.1.1.1', 53)); result='FAIL'",
            )
            self.assertIsInstance(net_res, ErrorEnvelope)

    def test_capped_stdout_and_stderr_terminates_child(self) -> None:
        import sys
        from deskguard_server.sandbox import _run_capped_subprocess

        rc, out, err, exceeded = _run_capped_subprocess(
            [sys.executable, "-c", "import sys; sys.stdout.write('A' * 200000); sys.stdout.flush()"],
            "",
            timeout=3.0,
            max_stdout=8192,
            max_stderr=1024,
        )
        self.assertTrue(exceeded)
        self.assertLessEqual(len(out), 8192)
        self.assertNotEqual(rc, 0)

        rc_err, _, err_out, exceeded_err = _run_capped_subprocess(
            [sys.executable, "-c", "import sys; sys.stderr.write('E' * 50000); sys.stderr.flush()"],
            "",
            timeout=3.0,
            max_stdout=8192,
            max_stderr=1024,
        )
        self.assertTrue(exceeded_err)
        self.assertLessEqual(len(err_out), 1024)
        self.assertNotEqual(rc_err, 0)

    def test_windows_skips_bwrap_and_avoids_unix_podman_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = load_settings(
                telemetry_db_path=root / "telemetry.db",
                state_db_path=root / "state.db",
                sandbox_backend="auto",
            )
            with (
                mock.patch("deskguard_server.sandbox.os.name", "nt"),
                mock.patch("deskguard_server.sandbox.shutil.which", return_value=None),
                mock.patch("deskguard_server.sandbox._probe_bwrap") as mock_bwrap,
            ):
                cmd = build_podman_command("docker.io/library/python:3.12-slim")
                self.assertEqual(cmd[0], "podman")
                self.assertNotEqual(cmd[0], "/usr/bin/podman")
                runner = SandboxRunner(settings)
                mock_bwrap.assert_not_called()
                self.assertEqual(runner.backend, "unavailable")
