from __future__ import annotations

import argparse
import os
import stat
import sys
from pathlib import Path
from unittest import mock

import pytest

from deskguard_agent.cli import _cmd_doctor, _cmd_token_rotate
from shared.config import load_dotenv_file, load_settings


def test_load_dotenv_file_parses_formats_and_preserves_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "",
                "# full line comment",
                "DESKGUARD_TEST_PLAIN=hello",
                "export DESKGUARD_TEST_EXPORT=world",
                'DESKGUARD_TEST_DOUBLE="line1\\n\\"quoted\\""',
                "DESKGUARD_TEST_SINGLE='keep # literal'",
                "DESKGUARD_TEST_INLINE=value # trailing comment",
                "DESKGUARD_TEST_HASH_NO_SPACE=abc#def",
                "DESKGUARD_TEST_EXISTING=from_file",
                "MALFORMED_LINE_WITHOUT_EQUALS",
                "=missing_key",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    for key in (
        "DESKGUARD_TEST_PLAIN",
        "DESKGUARD_TEST_EXPORT",
        "DESKGUARD_TEST_DOUBLE",
        "DESKGUARD_TEST_SINGLE",
        "DESKGUARD_TEST_INLINE",
        "DESKGUARD_TEST_HASH_NO_SPACE",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("DESKGUARD_TEST_EXISTING", "from_os")

    loaded = load_dotenv_file(env_file)
    assert loaded == [env_file.resolve()]
    assert os.environ["DESKGUARD_TEST_PLAIN"] == "hello"
    assert os.environ["DESKGUARD_TEST_EXPORT"] == "world"
    assert os.environ["DESKGUARD_TEST_DOUBLE"] == 'line1\n"quoted"'
    assert os.environ["DESKGUARD_TEST_SINGLE"] == "keep # literal"
    assert os.environ["DESKGUARD_TEST_INLINE"] == "value"
    assert os.environ["DESKGUARD_TEST_HASH_NO_SPACE"] == "abc#def"
    assert os.environ["DESKGUARD_TEST_EXISTING"] == "from_os"


def test_load_dotenv_file_missing_returns_empty(tmp_path: Path) -> None:
    assert load_dotenv_file(tmp_path / "does_not_exist.env") == []


def test_doctor_warns_and_exits_zero_when_optional_deps_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.delenv("DESKGUARD_BEARER_TOKEN", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("DESKGUARD_LLM_PROVIDER", "mock")

    fake_sandbox = mock.Mock(backend="unavailable", probe_error="bwrap missing")
    with (
        mock.patch("deskguard_agent.cli.SandboxRunner", return_value=fake_sandbox),
        mock.patch("deskguard_agent.cli._check_port_available", return_value=(True, "")),
    ):
        code = _cmd_doctor(argparse.Namespace())

    out = capsys.readouterr().out
    assert code == 0
    assert "[PASS] Python:" in out
    assert "[WARN] Sandbox:" in out
    assert "[WARN] Token:" in out
    assert "[PASS] Port:" in out
    assert "[WARN] LLM:" in out
    assert "Dashboard:" in out


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits and chmod 600 hint only")
def test_doctor_checks_token_permissions_and_port_in_use(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_dir = tmp_path / "cfg" / "deskguard"
    cfg_dir.mkdir(parents=True)
    token_file = cfg_dir / "token"
    token_file.write_text("dgmc_test_token\n", encoding="utf-8")
    os.chmod(token_file, 0o644)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.delenv("DESKGUARD_BEARER_TOKEN", raising=False)
    monkeypatch.setenv("DESKGUARD_LLM_PROVIDER", "mock")

    fake_sandbox = mock.Mock(backend="bwrap", probe_error="")
    with (
        mock.patch("deskguard_agent.cli.SandboxRunner", return_value=fake_sandbox),
        mock.patch("deskguard_agent.cli._check_port_available", return_value=(False, "address already in use")),
    ):
        code = _cmd_doctor(argparse.Namespace())

    out = capsys.readouterr().out
    assert code == 0
    assert "[PASS] Sandbox:" in out
    assert "chmod 600" in out
    assert "[WARN] Port:" in out

    os.chmod(token_file, 0o600)
    with (
        mock.patch("deskguard_agent.cli.SandboxRunner", return_value=fake_sandbox),
        mock.patch("deskguard_agent.cli._check_port_available", return_value=(True, "")),
    ):
        code_ok = _cmd_doctor(argparse.Namespace())
    out_ok = capsys.readouterr().out
    assert code_ok == 0
    assert "[PASS] Token:" in out_ok
    assert "[PASS] Port:" in out_ok


def test_doctor_fails_on_old_python(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("DESKGUARD_LLM_PROVIDER", "mock")
    fake_sandbox = mock.Mock(backend="bwrap", probe_error="")
    fake_ver = type("V", (), {"major": 3, "minor": 11, "micro": 9, "__ge__": lambda self, other: (3, 11, 9) >= other})()
    with (
        mock.patch.object(sys, "version_info", fake_ver),
        mock.patch("deskguard_agent.cli.SandboxRunner", return_value=fake_sandbox),
        mock.patch("deskguard_agent.cli._check_port_available", return_value=(True, "")),
    ):
        code = _cmd_doctor(argparse.Namespace())

    out = capsys.readouterr().out
    assert code == 1
    assert "[FAIL] Python:" in out


def test_load_settings_llm_env_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "DESKGUARD_LLM_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "DESKGUARD_LLM_BASE_URL",
        "OPENAI_BASE_URL",
    ):
        monkeypatch.delenv(key, raising=False)

    cfg_default = load_settings()
    assert cfg_default.llm_api_key == ""
    assert cfg_default.llm_base_url == "http://127.0.0.1:11434/v1"

    monkeypatch.setenv("GEMINI_API_KEY", "gem-key")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://alt.example/v1")
    cfg_gemini = load_settings()
    assert cfg_gemini.llm_api_key == "gem-key"
    assert cfg_gemini.llm_base_url == "https://alt.example/v1"

    monkeypatch.setenv("OPENAI_API_KEY", "oa-key")
    cfg_openai = load_settings()
    assert cfg_openai.llm_api_key == "oa-key"

    monkeypatch.setenv("DESKGUARD_LLM_API_KEY", "dg-key")
    monkeypatch.setenv("DESKGUARD_LLM_BASE_URL", "https://dg.example/v1")
    cfg_explicit = load_settings()
    assert cfg_explicit.llm_api_key == "dg-key"
    assert cfg_explicit.llm_base_url == "https://dg.example/v1"


def test_doctor_fails_on_insecure_non_loopback_bind(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("DESKGUARD_HOST", "0.0.0.0")
    monkeypatch.delenv("DESKGUARD_ALLOW_NON_LOOPBACK", raising=False)
    monkeypatch.setenv("DESKGUARD_LLM_PROVIDER", "mock")

    fake_sandbox = mock.Mock(backend="bwrap", probe_error="")
    with (
        mock.patch("deskguard_agent.cli.SandboxRunner", return_value=fake_sandbox),
        mock.patch("deskguard_agent.cli._check_port_available", return_value=(True, "")),
    ):
        code = _cmd_doctor(argparse.Namespace())

    out = capsys.readouterr().out
    assert code == 1
    assert "[FAIL] Bind:" in out
    assert "Refusing non-loopback bind" in out


def test_doctor_windows_hints_avoid_chmod_and_bwrap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_dir = tmp_path / "cfg" / "deskguard"
    cfg_dir.mkdir(parents=True)
    token_file = cfg_dir / "token"
    token_file.write_text("dgmc_test_token\n", encoding="utf-8")

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.delenv("DESKGUARD_BEARER_TOKEN", raising=False)
    monkeypatch.setenv("DESKGUARD_LLM_PROVIDER", "mock")

    fake_sandbox = mock.Mock(backend="unavailable", probe_error="bwrap: unavailable on Windows")
    with (
        mock.patch("deskguard_agent.cli._is_windows", return_value=True),
        mock.patch("deskguard_agent.cli.SandboxRunner", return_value=fake_sandbox),
        mock.patch("deskguard_agent.cli._check_port_available", return_value=(True, "")),
    ):
        code = _cmd_doctor(argparse.Namespace())

    out = capsys.readouterr().out
    assert code == 0
    assert "chmod 600" not in out
    assert "Podman Desktop" in out


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_token_rotate_atomic_0600_and_print_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_dir = tmp_path / "cfg" / "deskguard"
    cfg_dir.mkdir(parents=True)
    token_file = cfg_dir / "token"
    token_file.write_text("dgmc_old_token_value\n", encoding="utf-8")
    os.chmod(token_file, 0o644)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.delenv("DESKGUARD_BEARER_TOKEN", raising=False)

    code = _cmd_token_rotate(argparse.Namespace(print_token=False))
    captured = capsys.readouterr()
    assert code == 0
    first_tok = token_file.read_text(encoding="utf-8").strip()
    assert first_tok.startswith("dgmc_")
    assert first_tok != "dgmc_old_token_value"
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert first_tok not in captured.out
    assert first_tok not in captured.err
    assert "WARNING" not in captured.err
    assert not list(cfg_dir.glob(".token.*"))

    monkeypatch.setenv("DESKGUARD_BEARER_TOKEN", "env-override-token")
    code2 = _cmd_token_rotate(argparse.Namespace(print_token=True))
    captured2 = capsys.readouterr()
    assert code2 == 0
    second_tok = token_file.read_text(encoding="utf-8").strip()
    assert second_tok.startswith("dgmc_")
    assert second_tok != first_tok
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert captured2.out.strip() == second_tok
    assert "DESKGUARD_BEARER_TOKEN" in captured2.err
    assert not list(cfg_dir.glob(".token.*"))

