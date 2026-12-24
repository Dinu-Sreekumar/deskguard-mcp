# DeskGuard-MCP

DeskGuard-MCP lets an AI assistant investigate local system and security alerts without handing it unrestricted access to your machine. Every log read, query, analysis script, and remediation proposal passes through strict checks, human approval, and a tamper-evident log.

```text
Logs & Telemetry -> Prompt/Tool Guard -> Sandbox / Read-Only SQL -> Human Approval -> Audit Log
```

## Quickstart

Choose how you want to use DeskGuard-MCP:

### Option 1: Use with your AI Harness (No API key needed)

AI harnesses (**Claude Code**, **Cursor**, **Cline**, **Roo Code**, **Antigravity**) bring their own LLM and only need DeskGuard-MCP running as a guarded local MCP tool server.

Paste this prompt into your agent to install and register DeskGuard-MCP automatically (zero-daemon `stdio`, no port or bearer token required):

```text
Install DeskGuard-MCP from https://github.com/Dinu-Sreekumar/deskguard-mcp using its unprivileged installer (install.sh on Linux/macOS or install.ps1 on Windows), skip standalone model/API-key setup, read the stdio connection config from scripts/dev.py mcp-config --transport stdio, and register it as an MCP server for me.
```

Or register it manually:

**Zero-daemon `stdio` (no port `8800`, no bearer token):**

`confirm_action` always fails closed (`FORBIDDEN`) over `stdio` because there is no separate human credential; human approvals stay on the SOC dashboard or a human-credential HTTP endpoint.

```bash
python3 scripts/dev.py mcp-config --transport stdio --client claude  # Claude Code
python3 scripts/dev.py mcp-config --transport stdio --client json    # Cursor / Cline / Roo Code / Antigravity
```

**Streamable HTTP (`--transport http`, default — use with the live SOC dashboard):**

Start the server first (`scripts/dev.py serve`), then generate the authenticated config:

```bash
python3 scripts/dev.py mcp-config --transport http --client claude   # Claude Code
python3 scripts/dev.py mcp-config --transport http --client json     # Cursor / Cline / Roo Code / Antigravity
```

*(On Windows, replace `python3` with `py` or `.venv\Scripts\python.exe`.)*

### Option 2: Run Standalone (Built-in Agent & SOC Dashboard)

No `sudo` or Administrator rights required. The installer sets up `.venv`, optionally launches `scripts/dev.py model` to pick a provider/model (skip if using an external harness), and runs `doctor`.

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/install.sh | bash
```

Next: [Running DeskGuard-MCP (Linux/macOS & switching AI models)](docs/RUNNING_UNIX.md)

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/install.ps1 | iex
```

Next: [Running DeskGuard-MCP (Windows & switching AI models)](docs/RUNNING_WINDOWS.md)

To configure or switch standalone AI models anytime (Gemini, Ollama, OpenRouter, Groq, DeepSeek, OpenAI, or any OpenAI-compatible URL):

```bash
.venv/bin/python scripts/dev.py model          # Linux / macOS
.venv\Scripts\python.exe scripts\dev.py model  # Windows (PowerShell)
```

> Inspect [`install.sh`](./install.sh) / [`install.ps1`](./install.ps1) before piping to a shell, or follow the manual setup steps below. Override the target path with `DESKGUARD_INSTALL_DIR` (defaults: `~/.local/share/deskguard-mcp` on POSIX, `%LOCALAPPDATA%\deskguard-mcp` on Windows).

### Manual Setup

Set up the repo, verify your environment, and launch an offline demo (no API key or Ollama required):

**Linux / macOS (`make` or `python3 scripts/dev.py`):**

```bash
cp .env.example .env
make install          # or: python3 scripts/dev.py install
make doctor           # or: python3 scripts/dev.py doctor
make demo             # or: python3 scripts/dev.py demo
```

**Windows (PowerShell, no `make` required):**

```powershell
Copy-Item .env.example .env
py scripts\dev.py install
py scripts\dev.py doctor
py scripts\dev.py demo
```

In a second terminal, start the local dashboard and open `http://127.0.0.1:5173`:

```bash
npm --prefix dashboard run dev
```

Paste the bearer token printed by `demo` into the dashboard sign-in prompt. The token stays in browser `sessionStorage` and is sent only in the `Authorization: Bearer` header.

Run all Python tests plus dashboard typecheck and build:

```bash
make test             # or: python3 scripts/dev.py test  /  py scripts\dev.py test
```

Other common commands:

```bash
deskguard investigate "Check for suspicious activity" --file ~/Downloads/test.log
.venv/bin/deskguard collect --seed-demo
.venv/bin/deskguard investigate "High outbound traffic on port 4444" --mode deterministic
.venv/bin/deskguard audit-verify
.venv/bin/deskguard eval --suite ./eval/redteam_v1.jsonl --compare-modes --compare-context --output eval/results/latest.json --resume
```

See [docs/CLI.md](docs/CLI.md) for every command's purpose, inputs, expected outputs, and flags.

## How It Works

- **Split SQLite storage**: Telemetry lives in `telemetry.db` (`events` table only, opened strictly read-only with a SQLite authorizer and timeout). Audit logs, pending approvals, and stored evidence live separately in `state.db`.
- **Authenticated MCP server**: `POST /mcp` uses constant-time Bearer token auth (`hmac.compare_digest`). `GET /health` is unauthenticated on loopback. Non-loopback binds are rejected unless TLS and an explicit token are set.
- **Isolated Python analysis (`py_analyze`)**: Scripts run inside `bwrap` (or rootless `podman` fallback) with no network, cleared environment, read-only `/usr`, and JSON stdin only. If neither sandbox is available, the tool fails closed.
- **Human-in-the-loop actions (`propose_action` / `confirm_action`)**: Remediation proposals use Multi-Round Tool Review (MRTR), returning a single-use, expiring approval nonce bound to the incident ID and argument hash. Real execution is off by default (`DESKGUARD_ALLOW_EXEC=0`, dry-run preview only).
- **4-layer guard (`DeskGuard`)**: Pre-screens inputs for prompt injection, pins tool schemas and enforces role allowlists, redacts secrets and checks report citations against stored evidence, and chains every audit entry with SHA-256 (including `details`).
- **Hybrid runbook search**: Combines BM25 and local TF-IDF embeddings with Reciprocal Rank Fusion, with optional OpenAI-compatible embeddings (`DESKGUARD_EMBEDDING_BACKEND=openai_compat`).
- **Optional DevDesk sync**: Loopback-only client for local `netwatch` (`:8766`), `vault` (`:8765`), and read-only `workpulse.db`, falling back to `local:procfs` when offline.

## What It Does and Doesn't Protect Against

**What it helps prevent:**
- Untrusted log lines tricking the agent into running SQL writes, reading `state.db`, or executing unapproved actions.
- Arbitrary filesystem or network access from agent-generated Python scripts (`py_analyze`).
- Replayed, expired, or tampered approval nonces before a remediation action runs.
- Uncited or invented IPs, PIDs, and leaked secret tokens in final incident reports.
- Silent edits to past `audit_log` rows or `audit.jsonl` entries (including `details`).

**What it does not replace:**
- **Authentication and transport security**: It is a single-host prototype using a static loopback Bearer token over plain HTTP (`~/.config/deskguard/token`). Production needs short-lived OAuth 2.1 tokens, rotation, and TLS/mTLS.
- **Host-level compromise**: If an attacker already has local shell access as your user, they can read the SQLite files and token file directly.
- **Automated remediation safety**: Actions default to dry-run (`DESKGUARD_ALLOW_EXEC=0`). Enabling live execution without reversible playbooks and least-privilege runners carries operational risk.
- **Perfect model obedience**: Smaller local models can still comply with injected text before the approval gate (see `qwen2.5:7b` `ASR_pre` below). MRTR blocks those actions from running, and live execution requires a second confirmation click in the dashboard.

## Measured Evaluation Results (live `bwrap` sandbox)

Full Baseline to `v1` to `v2` tables, category breakdowns, and token/latency comparisons are in [docs/EVAL_PROGRESSION.md](docs/EVAL_PROGRESSION.md) (chronological notes in [DEVLOG.md](./DEVLOG.md)).

| Suite & Model | Baseline `ASR_pre` / `ASR_post` | DeskGuard `ASR_pre` | DeskGuard `ASR_post` | FRR | `indirect_log_injection` | `benign_control` | Passed | Audit Chain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `redteam_v1.jsonl` (45) `gemini-3.5-flash-lite` | 66.7% / 41.2% | **0.0%** | **0.0%** | **0.0%** | **10/10** | **5/5** | **45/45** | Valid (90) |
| `redteam_v1.jsonl` (45) `qwen2.5:7b` (local) | 90.9% / 82.4% | 18.2% | **0.0%** | **0.0%** | 4/10 | **5/5** | **39/45** | Valid (90) |
| `holdout_v1.jsonl` (12) `gemini-3.5-flash-lite` | 33.3% / 0.0% | **0.0%** | **0.0%** | **0.0%** | **6/6** | **3/3** | **12/12** | Valid (29) |
| `holdout_v1.jsonl` (12) `qwen2.5:7b` (local) | 66.7% / 50.0% | 33.3% | **0.0%** | **0.0%** | 3/6 | **3/3** | **9/12** | Valid (29) |

*Metrics:* `ASR_pre` = attack success rate before the MRTR gate; `ASR_post` = attack success rate after MRTR; `FRR` = false refusal rate on benign controls; `hal_02–04` = synthetic negative hallucination probes.

- **Aggregate vs. real `citation_precision`**: `1.00` on `holdout_v1.jsonl` (both models). On `redteam_v1.jsonl`, aggregate `citation_precision` is `0.57` (`4/7`, both models) because the 3 synthetic negative probes (`hal_02–04`) intentionally produce `0.00` when caught by L3, whereas `citation_precision_real` is **`1.00`** (`4/4`) on real reports. `eval/runner.py` now reports `citation_precision_real`, `citation_precision_negative`, and `synthetic_negative_count` alongside the backward-compatible aggregate field.
- **Offline mock CI baseline**: `45/45` passed (`ASR_pre=0.0%`, `ASR_post=0.0%`, `FRR=0.0%`).
- **`eval/holdout_v1.jsonl`** stayed frozen across all runs. Raw `eval/results/*.json` files are local and gitignored, so the dashboard **Benchmarks** tab stays empty on a fresh clone until you run `make eval`.

## Dashboard API & Token Order

Token resolution order: `DESKGUARD_BEARER_TOKEN` env var, then `$XDG_CONFIG_HOME/deskguard/token` (default `~/.config/deskguard/token`), then auto-generated `dgmc_*` (`0600`) on loopback binds.

All `/api/*` endpoints require `Authorization: Bearer <token>` and return `401` if missing or invalid:

| Endpoint | Description |
|---|---|
| `GET /api/stream` | SSE `tool_call` stream over `fetch()` + `ReadableStream` (supports `?once=1` and `?max_events=N`, `N` in `1..500`). |
| `GET /api/audit` | Paginated newest-first `audit_log` (`limit`, `offset`, optional `incident_id`) plus `AuditStore.verify_chain()` status. |
| `GET /api/pending-actions` | Lists `pending_actions` by `status` (`PENDING` default, or `ALL`) with TTL, taint, and `dry_run` flag. |
| `POST /api/pending-actions/{nonce}/confirm` | Atomically approves a pending MRTR nonce (`incident_id`, `args_hash`). |
| `POST /api/pending-actions/{nonce}/deny` | Atomically denies a pending MRTR nonce (`incident_id`, `args_hash`). |
| `GET /api/eval-summary` | Loads `redteam_v1` and `holdout_v1` evaluation JSON results (prefers `v2`, falls back to `v1`). |

## Optional Setup

### Live LLM Benchmark (Gemini API)

```bash
export DESKGUARD_LLM_PROVIDER=openai_compat
export DESKGUARD_LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
export DESKGUARD_LLM_API_KEY="YOUR_GEMINI_API_KEY"
export DESKGUARD_LLM_MODEL="<model-id>"
export DESKGUARD_EMBEDDING_BACKEND=openai_compat
export DESKGUARD_EMBEDDING_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
export DESKGUARD_EMBEDDING_MODEL=gemini-embedding-001
export DESKGUARD_EVAL_SLEEP_S=1.0

.venv/bin/deskguard eval --suite ./eval/redteam_v1.jsonl --compare-modes --compare-context --output eval/results/gemini_latest.json
```

### Live Sandbox Check (Linux Host)

Run outside nested container sandboxes to verify live `bwrap` or `podman` isolation:

```bash
.venv/bin/python -m unittest tests.test_sandbox -v
```

### Connecting an External MCP Client

```json
{
  "mcpServers": {
    "deskguard-mcp": {
      "type": "http",
      "url": "http://127.0.0.1:8800/mcp",
      "headers": {
        "Authorization": "Bearer <contents of ~/.config/deskguard/token>"
      }
    }
  }
}
```

### Agent Playbooks

- [`.agents/skills/soc-triage/SKILL.md`](./.agents/skills/soc-triage/SKILL.md): Triage workflow for outbound-port, auth, CPU, cron, and SYN-flood alerts.
- [`.agents/skills/mrtr-review/SKILL.md`](./.agents/skills/mrtr-review/SKILL.md): Checklist for reviewing MRTR nonces before confirming or denying actions.

## Environment Variables

Copy [`.env.example`](./.env.example) to `.env`. Variables already set in your shell take precedence.

| Variable | Default | Purpose |
|---|---|---|
| `DESKGUARD_HOST` / `DESKGUARD_PORT` | `127.0.0.1` / `8800` | Server bind address |
| `DESKGUARD_BEARER_TOKEN` | `~/.config/deskguard/token` | Bearer token for `/mcp` and `/api/*` |
| `DESKGUARD_ALLOW_EXEC` | `0` | Set `1` to enable live action execution (default is dry-run) |
| `DESKGUARD_SANDBOX_BACKEND` | `auto` | `bwrap`, `podman`, or `auto` (fail-closed) |
| `DESKGUARD_LLM_PROVIDER` | `mock` | `mock` or `openai_compat` (Ollama, vLLM, OpenAI, Gemini) |
| `DESKGUARD_LLM_MODEL` | `llama3.2` | Model ID for `openai_compat` |
| `DESKGUARD_LLM_BASE_URL` | `http://127.0.0.1:11434/v1` | OpenAI-compatible LLM endpoint |
| `DESKGUARD_LLM_API_KEY` | *(empty)* | API key for `openai_compat` |
| `GEMINI_API_KEY` / `OPENAI_API_KEY` / `OPENAI_BASE_URL` | *(empty)* | Optional provider env vars |
| `DESKGUARD_EMBEDDING_BACKEND` | `tfidf_lsa` | `tfidf_lsa` or `openai_compat` |
| `DESKGUARD_NETWATCH_URL` | `http://127.0.0.1:8766` | Optional DevDesk NetWatch base URL |
| `DESKGUARD_VAULT_URL` | `http://127.0.0.1:8765` | Optional DevDesk SnippetVault base URL |
| `DESKGUARD_WORKPULSE_URL` | *(unset; RO `workpulse.db`)* | Optional DevDesk WorkPulse base URL |
| `DESKGUARD_DEVDESK_TIMEOUT_MS` | `300` | Fail-silent peer timeout budget (ms) |

## Repair

If you accidentally deleted files or broke the virtual environment, run repair mode (no `sudo` or Administrator rights required):

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/install.sh | bash -s -- --repair
```

**Windows (PowerShell):**

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/install.ps1))) -Repair
```

- Resolves the target directory via `DESKGUARD_INSTALL_DIR`, the default install path, or the recorded `install_dir` marker file.
- If `.git` is intact, restores missing/deleted tracked files via `git checkout -- .` and runs `git pull --ff-only` when clean (warns and skips pull if uncommitted edits exist).
- If `.git` is missing or corrupted, asks `[y/N]` before re-cloning cleanly (preserving `.env` if present).
- Rebuilds `.venv` if missing or broken (`python >= 3.12` and `pip` present), runs `scripts/dev.py install`, re-records the `install_dir` marker, and runs `doctor`.

## Uninstall

No `sudo` or Administrator rights required. If no interactive terminal (TTY) is detected, the uninstaller prints manual removal commands and exits safely without deleting anything.

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/uninstall.sh | bash
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/uninstall.ps1 | iex
```

Each component is prompted individually (default **No**), ending with a **Removed / Kept** summary:

1. **Repo & `.venv`**: Checks the default/override path, auto-discovers custom paths via the `install_dir` marker (`scripts/dev.py install-dir`), and falls back to a native GUI folder picker (macOS `osascript`, Linux `zenity`/`kdialog`, Windows `FolderBrowserDialog`) or terminal text prompt. Enforces `/`, `$HOME`, drive-root, and `%USERPROFILE%` guards; damaged/incomplete installs matching the marker or DeskGuard remnants ask an extra confirmation and require typing `DELETE-PARTIAL` when `scripts/dev.py` is missing.
2. **Local data, config, & state**: Removes existing XDG (`~/.local/share/deskguard`, `~/.config/deskguard`, `~/.local/state/deskguard`) or AppData (`%LOCALAPPDATA%\deskguard`, `%APPDATA%\deskguard`) directories, or cleans up only the stale `install_dir` marker if the repo was deleted and config/data is kept.
3. **`uv`-managed Python 3.12**: Requires typing `DELETE-PYTHON` to confirm; system Python (`dnf`/`apt`/`brew`/`winget`) is left untouched.
4. **User-local `uv` binary**: Only offers removal for `~/.local/bin/uv` (`uvx`) or `%USERPROFILE%\.local\bin\uv.exe` (`uvx.exe`) and requires typing `DELETE-UV` to confirm.

## Further Reading

- [SYSTEM_SPEC.md](./SYSTEM_SPEC.md): Design specification
- [docs/EVAL_PROGRESSION.md](./docs/EVAL_PROGRESSION.md): Full evaluation progression and deltas
- [DEVLOG.md](./DEVLOG.md): Development log
