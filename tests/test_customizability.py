from __future__ import annotations

from pathlib import Path

import pytest

from deskguard_server.rag_tool import OpenAICompatEmbedder, build_embedder
from deskguard_server.sandbox import build_podman_command
from shared.config import load_settings


def test_first_class_settings_load_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DESKGUARD_HUMAN_TOKEN", "hum_secret_123")
    monkeypatch.setenv("DESKGUARD_EMBEDDING_BACKEND", "openai_compat")
    monkeypatch.setenv("DESKGUARD_EMBEDDING_BASE_URL", "https://embed.example/v1")
    monkeypatch.setenv("DESKGUARD_EMBEDDING_API_KEY", "emb_key_456")
    monkeypatch.setenv("DESKGUARD_EMBEDDING_TIMEOUT_S", "15.5")
    monkeypatch.setenv("DESKGUARD_LLM_BASE_URL", "https://llm.example/v1")
    monkeypatch.setenv("DESKGUARD_LLM_API_KEY", "llm_key_789")
    monkeypatch.setenv("DESKGUARD_LLM_TIMEOUT_S", "45.0")

    cfg = load_settings()
    assert cfg.human_bearer_token == "hum_secret_123"
    assert cfg.embedding_api_key == "emb_key_456"
    assert cfg.embedding_timeout_seconds == 15.5
    assert cfg.llm_timeout_seconds == 45.0

    emb = build_embedder(cfg)
    assert isinstance(emb, OpenAICompatEmbedder)
    assert emb.api_key == "emb_key_456"
    assert emb.timeout == 15.5

    monkeypatch.delenv("DESKGUARD_EMBEDDING_API_KEY", raising=False)
    cfg_cross = load_settings()
    emb_cross = build_embedder(cfg_cross)
    assert isinstance(emb_cross, OpenAICompatEmbedder)
    assert emb_cross.api_key == ""

    monkeypatch.setenv("DESKGUARD_EMBEDDING_BASE_URL", "https://llm.example/v1")
    cfg_same = load_settings()
    emb_same = build_embedder(cfg_same)
    assert isinstance(emb_same, OpenAICompatEmbedder)
    assert emb_same.api_key == "llm_key_789"


def test_experimental_overrides_ignored_by_default_and_clamped_when_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "\n".join(
            [
                "sandbox:",
                "  memory_mb: 99999",
                "  cpus: 99",
                "  pids_limit: 2",
                "collector:",
                "  suspicious_ports: [2222, 8443, 0, 70000]",
                "  cpu_alert_threshold: 5.0",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("DESKGUARD_POLICY_PATH", str(policy_file))
    monkeypatch.delenv("DESKGUARD_EXPERIMENTAL_OVERRIDES", raising=False)
    monkeypatch.setenv("DESKGUARD_MAX_BODY_BYTES", "999999999")
    monkeypatch.setenv("DESKGUARD_MAX_SSE_SUBSCRIBERS", "0")
    monkeypatch.setenv("DESKGUARD_MAX_SSE_SECONDS", "999999")
    monkeypatch.setenv("DESKGUARD_AUTH_MAX_FAILURES", "1")
    monkeypatch.setenv("DESKGUARD_AUTH_WINDOW_SECONDS", "1")
    monkeypatch.setenv("DESKGUARD_LLM_MAX_RETRIES", "50")
    monkeypatch.setenv("DESKGUARD_LLM_MAX_RETRY_DELAY_S", "500")
    monkeypatch.setenv("DESKGUARD_EVAL_RESULTS_DIR", str(tmp_path / "custom_eval"))

    with pytest.warns(UserWarning, match="Experimental overrides ignored"):
        cfg_off = load_settings()

    assert cfg_off.experimental_overrides_enabled is False
    assert cfg_off.max_body_bytes == 1_048_576
    assert cfg_off.max_sse_subscribers == 32
    assert cfg_off.max_sse_seconds == 3600.0
    assert cfg_off.auth_max_failures == 20
    assert cfg_off.auth_window_seconds == 60.0
    assert cfg_off.llm_max_retries == 6
    assert cfg_off.llm_max_retry_delay_seconds == 30.0
    assert cfg_off.eval_results_dir is None
    assert cfg_off.sandbox_memory_mb == 256
    assert cfg_off.sandbox_cpus == 1
    assert cfg_off.sandbox_pids_limit == 32
    assert cfg_off.collector_suspicious_ports == [4444, 5555, 1337, 31337, 6667, 9001]
    assert cfg_off.collector_cpu_alert_threshold == 80.0

    monkeypatch.setenv("DESKGUARD_EXPERIMENTAL_OVERRIDES", "true")
    cfg_on = load_settings()
    assert cfg_on.experimental_overrides_enabled is True
    assert cfg_on.max_body_bytes == 16_777_216
    assert cfg_on.max_sse_subscribers == 1
    assert cfg_on.max_sse_seconds == 86_400.0
    assert cfg_on.auth_max_failures == 3
    assert cfg_on.auth_window_seconds == 5.0
    assert cfg_on.llm_max_retries == 12
    assert cfg_on.llm_max_retry_delay_seconds == 120.0
    assert cfg_on.eval_results_dir == tmp_path / "custom_eval"
    assert cfg_on.sandbox_memory_mb == 4096
    assert cfg_on.sandbox_cpus == 8
    assert cfg_on.sandbox_pids_limit == 8
    assert cfg_on.collector_suspicious_ports == [2222, 8443]
    assert cfg_on.collector_cpu_alert_threshold == 10.0

    cmd = build_podman_command(
        cfg_on.podman_image,
        memory_mb=cfg_on.sandbox_memory_mb,
        cpus=cfg_on.sandbox_cpus,
        pids_limit=cfg_on.sandbox_pids_limit,
    )
    assert "--memory=4096m" in cmd
    assert "--cpus=8" in cmd
    assert "--pids-limit=8" in cmd
