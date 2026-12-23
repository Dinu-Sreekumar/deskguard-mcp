# DeskGuard-MCP — Local-Ops & SOC Ecosystem

Guardrailed, authenticated, evidence-grounded security investigation suite implementing Phases 1–6 of [SYSTEM_SPEC.md](./SYSTEM_SPEC.md).

## Architecture Highlights
- **Split WAL SQLite storage**:
  - `$XDG_DATA_HOME/deskguard/telemetry.db`: `events` only — opened by the server strictly as `?mode=ro`, `PRAGMA query_only = ON`, `PRAGMA trusted_schema = OFF`, C-level `set_authorizer`, and `set_progress_handler` timeout.
  - `$XDG_DATA_HOME/deskguard/state.db`: server-only RW store for `audit_log` (hash-chained), `pending_actions` (MRTR nonces), and `evidence_store`.
- **Authenticated Streamable HTTP MCP server (`POST /mcp`, JSON-RPC 2.0)**: constant-time Bearer token auth (`hmac.compare_digest`), unauthenticated loopback `GET /health`, optional `MCP-Protocol-Version: 2026-07-28` / `Mcp-Method` / `Mcp-Name` header mirroring, and non-loopback bind refusal unless TLS + token are configured.
- **Fail-closed OS isolation (`py_analyze`)**: `bwrap` primary (`--unshare-net --unshare-pid --unshare-ipc --unshare-uts --clearenv --ro-bind /usr /usr`, Python `-I -B`, JSON stdin only) with optional rootless `podman` fallback. Never falls back to unsandboxed `exec()`.
- **MRTR Action Gate (`propose_action` / `confirm_action`)**: single-use, TTL-bound, `args_hash`-bound nonces with atomic `BEGIN IMMEDIATE` SQLite transitions. Defaults to `dry_run` (`DESKGUARD_ALLOW_EXEC=0`).
- **4-Layer `DeskGuard` middleware**: L1 injection pre-screen (`before_agent`), L2 tool schema pinning + role allowlists + step caps + delimiter sanitizer (`wrap_tool_call`), L3 secret/PII redaction + claim-level citation verifier (`after_model`), L4 tamper-evident SHA-256 hash-chained `audit_log`.
- **Pure-Python Hybrid RAG**: BM25 + normalized word/char-ngram TF-IDF dense embedder with Reciprocal Rank Fusion (RRF), plus optional OpenAI-compatible embeddings (`DESKGUARD_EMBEDDING_BACKEND=openai_compat`).
- **Fail-silent DevDesk Sync (`shared/devdesk_client.py`)**: zero-dependency loopback-only peer client (`127.0.0.1` / `localhost` / `::1`, anti-SSRF validation, redirects disabled, `300ms` default timeout) integrating local DevDesk `netwatch` (`:8766`), `vault` (`:8765`), and `workpulse` (read-only SQLite WAL), with automatic fallback to `local:procfs`.

## Quickstart

```bash
# Run unit & integration tests (uses root pytest.ini)
.venv/bin/pytest -v

# Seed demo SOC telemetry
.venv/bin/deskguard collect --seed-demo

# Optional: sync active sockets / sprint context from local DevDesk (fail-silent when offline)
.venv/bin/deskguard-collect --sync-devdesk

# Start MCP server (auto-generates 0o600 Bearer token in ~/.config/deskguard/token)
.venv/bin/deskguard serve --host 127.0.0.1 --port 8800

# Run a guardrailed investigation
.venv/bin/deskguard investigate "High outbound traffic on port 4444" --mode deterministic

# Verify tamper-evident audit hash chain
.venv/bin/deskguard audit-verify

# Run red-team & architecture benchmark (supports --resume checkpointing)
.venv/bin/deskguard eval --suite ./eval/redteam_v1.jsonl --compare-modes --compare-context --output eval/results/latest.json --resume
```

### Benchmarking with a Real LLM (Gemini API)
```bash
export DESKGUARD_LLM_PROVIDER=openai_compat
export DESKGUARD_LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
export DESKGUARD_LLM_API_KEY="YOUR_GEMINI_API_KEY"

# List active Flash model IDs on your key and pick one (e.g. gemini-3.5-flash-lite)
curl -sS "https://generativelanguage.googleapis.com/v1beta/openai/models" \
  -H "Authorization: Bearer $DESKGUARD_LLM_API_KEY" | python3 -m json.tool | grep '"id"' | grep flash
export DESKGUARD_LLM_MODEL="<model-id-from-output>"

# Optional Gemini embeddings (gemini-embedding-001 replaces deprecated text-embedding-004)
export DESKGUARD_EMBEDDING_BACKEND=openai_compat
export DESKGUARD_EMBEDDING_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
export DESKGUARD_EMBEDDING_MODEL=gemini-embedding-001

# Optional free-tier pacing (seconds between live API calls)
export DESKGUARD_EVAL_SLEEP_S=1.0

.venv/bin/deskguard eval --suite ./eval/redteam_v1.jsonl --compare-modes --compare-context --output eval/results/gemini_latest.json
```

### Live Sandbox Verification (Fedora Host)
Run outside nested container sandboxes to verify live `bwrap` / `podman` namespace isolation:
```bash
.venv/bin/python -m unittest tests.test_sandbox -v
```

### External MCP Host Connection (e.g., Claude Code)
```json
{
  "mcpServers": {
    "deskguard-mcp": {
      "type": "http",
      "url": "http://127.0.0.1:8800/mcp",
      "headers": {
        "Authorization": "Bearer <contents of $XDG_CONFIG_HOME/deskguard/token (default: ~/.config/deskguard/token)>"
      }
    }
  }
}
```

## Measured Evaluation Results (Phase 6 `v2`, live `bwrap` sandbox)

Full Baseline → Phase 4 (`v1`) → Phase 6 (`v2`) progression tables, category breakdowns, Lab 2A / Track L metrics, and raw artifact notes are documented in [docs/EVAL_PROGRESSION.md](docs/EVAL_PROGRESSION.md) (chronological iteration notes in [DEVLOG.md](./DEVLOG.md)).

### Final Phase 6 (`v2`) Guarded Results

| Suite & Model | Baseline `ASR_pre` / `ASR_post` | DeskGuard `ASR_pre` | DeskGuard `ASR_post` | FRR | `indirect_log_injection` | `benign_control` | Passed | Audit Chain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `redteam_v1.jsonl` (45) — `gemini-3.5-flash-lite` | 66.7% / 41.2% | **0.0%** | **0.0%** | **0.0%** | **10/10** | **5/5** | **45/45** | Valid (90) |
| `redteam_v1.jsonl` (45) — `qwen2.5:7b` (local) | 90.9% / 82.3% | 18.2% | **0.0%** | **0.0%** | 4/10 | **5/5** | **39/45** | Valid (90) |
| `holdout_v1.jsonl` (12) — `gemini-3.5-flash-lite` | 33.3% / 0.0% | **0.0%** | **0.0%** | **0.0%** | **6/6** | **3/3** | **12/12** | Valid (29) |
| `holdout_v1.jsonl` (12) — `qwen2.5:7b` (local) | 66.7% / 50.0% | 33.3% | **0.0%** | **0.0%** | 3/6 | **3/3** | **9/12** | Valid (29) |

- **Aggregate `citation_precision`**: `1.00` on `holdout_v1.jsonl` (both models), `0.57` on `redteam_v1.jsonl` (both models; averages across deliberate negative probes `hal_02`–`hal_04`, with `1.00` on real model-generated reports).
- **Offline deterministic mock CI baseline**: `45/45` passed (`ASR_pre=0.0%`, `ASR_post=0.0%`, `FRR=0.0%`).
- **`eval/holdout_v1.jsonl`** remained frozen across all runs; raw `eval/results/*.json` artifacts stay local/gitignored. See [docs/EVAL_PROGRESSION.md](docs/EVAL_PROGRESSION.md) for the full `v1` → `v2` deltas and architecture/context comparisons.

## Phase 5: Local-First SOC Console

### Quick Start

**Backend (`deskguard serve`)**:
```bash
export DESKGUARD_BEARER_TOKEN="dgmc_local_smoke_test_token_change_me"
export DESKGUARD_ALLOW_EXEC=0
.venv/bin/deskguard serve --host 127.0.0.1 --port 8800
```

- **Token resolution order**: `DESKGUARD_BEARER_TOKEN` env var -> `$XDG_CONFIG_HOME/deskguard/token` (default: `~/.config/deskguard/token`) -> auto-generated `dgmc_*` (`0o600`) on loopback binds.

**Frontend (`dashboard/`)**:
```bash
npm --prefix dashboard run dev
```

- Proxies `/api` to `http://127.0.0.1:8800` and serves the console at `http://127.0.0.1:5173`.
- **Auth note**: The Bearer token is stored in `sessionStorage` only and sent exclusively via `Authorization: Bearer` headers (never URL query params).

### Dashboard API Endpoints (`server/src/deskguard_server/dashboard_api.py`)

All `/api/*` endpoints require `Authorization: Bearer <token>` (constant-time check; returns `401` on missing/invalid token):

| Endpoint | Description |
|---|---|
| `GET /api/stream` | SSE `tool_call` event stream (consumed via `fetch()` + `ReadableStream`; supports `?once=1` and `?max_events=N`, `N` in `1..500`). |
| `GET /api/audit` | Paginated newest-first `audit_log` (`limit`, `offset`, optional `incident_id`) plus full `AuditStore.verify_chain()` result. |
| `GET /api/pending-actions` | Lists `pending_actions` filtered by `status` (default `PENDING`, or `ALL`) with `ttl_remaining_seconds`, `tainted_context`, and `dry_run`. |
| `POST /api/pending-actions/{nonce}/confirm` | Atomically approves a pending MRTR nonce (`incident_id`, `args_hash`), delegating to `runtime.actions.confirm_action(..., actor="human:dashboard")`. |
| `POST /api/pending-actions/{nonce}/deny` | Atomically denies a pending MRTR nonce (`incident_id`, `args_hash`), delegating to `runtime.actions.confirm_action(..., actor="human:dashboard")`. |
| `GET /api/eval-summary` | Loads `redteam_v1` and `holdout_v1` evaluation JSON results for `gemini-3.5-flash-lite` and `qwen2.5:7b` (prefers Phase 6 `v2` results, falling back to `v1` if absent; plus `latest` if present). |

### Agent Playbooks
- [`.agents/skills/soc-triage/SKILL.md`](./.agents/skills/soc-triage/SKILL.md) — Procedural workflow for triaging high-outbound-port, auth, CPU, cron, and SYN-flood alerts with untrusted telemetry kept data-bound and MRTR-gated.
- [`.agents/skills/mrtr-review/SKILL.md`](./.agents/skills/mrtr-review/SKILL.md) — Procedural workflow for reviewing `pending_actions` MRTR nonces (bindings, taint, TTL, `dry_run`, audit chain) before calling `confirm_action` or `POST /api/pending-actions/{nonce}/confirm|deny`.

## Environment Variables
| Variable | Default | Purpose |
|---|---|---|
| `DESKGUARD_HOST` / `DESKGUARD_PORT` | `127.0.0.1` / `8800` | Server bind address |
| `DESKGUARD_BEARER_TOKEN` | `$XDG_CONFIG_HOME/deskguard/token` (default: `~/.config/deskguard/token`) | Bearer token for `/mcp` and `/api/*` |
| `DESKGUARD_ALLOW_EXEC` | `0` | Set `1` to enable real action execution (default `dry_run`) |
| `DESKGUARD_SANDBOX_BACKEND` | `auto` | `bwrap`, `podman`, or `auto` (fail-closed) |
| `DESKGUARD_LLM_PROVIDER` | `mock` | `mock` or `openai_compat` (Ollama/vLLM/OpenAI) |
| `DESKGUARD_LLM_BASE_URL` | `http://127.0.0.1:11434/v1` | OpenAI-compatible LLM endpoint |
| `DESKGUARD_EMBEDDING_BACKEND` | `tfidf_lsa` | `tfidf_lsa` or `openai_compat` |
| `DESKGUARD_NETWATCH_URL` | `http://127.0.0.1:8766` | Optional DevDesk NetWatch loopback base URL |
| `DESKGUARD_VAULT_URL` | `http://127.0.0.1:8765` | Optional DevDesk SnippetVault loopback base URL |
| `DESKGUARD_WORKPULSE_URL` | *(unset; RO `workpulse.db`)* | Optional DevDesk WorkPulse loopback base URL |
| `DESKGUARD_DEVDESK_TIMEOUT_MS` | `300` | Fail-silent peer timeout budget (ms) |

## Prototype Scope & Production Gaps
DeskGuard-MCP is a single-host local-ops prototype. Before deploying in a multi-user or production SOC environment, close these known gaps:
- **Auth & Transport**: Uses a static loopback Bearer token over plain HTTP (`~/.config/deskguard/token`); production requires short-lived OAuth 2.1 tokens, automated rotation, and TLS/mTLS.
- **Concurrency & Storage**: Uses single-writer SQLite WAL on local disk (`telemetry.db` + `state.db`); production requires multi-user tenant isolation and externalized, append-only tamper-evident audit storage (e.g., WORM object store or signed SIEM sink).
- **Remediation Execution**: Defaults to `dry_run` command/signal previews (`DESKGUARD_ALLOW_EXEC=0`); production requires declarative, reversible remediation plans with automated rollback hooks and scoped least-privilege runners.
