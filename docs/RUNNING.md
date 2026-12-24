# Running DeskGuard-MCP

This guide covers running **DeskGuard-MCP** in its normal (non-`demo`) runtime after installation, switching AI models/providers via `.env`, running fully locally with Ollama, and verifying that everything is healthy.

If you just want a quick isolated sandbox preview using `.demo/` and the offline `mock` provider, see the Manual Setup section in [README.md](../README.md#manual-setup).

---

## 1. Prerequisites After Install

### Where the repo and `.env` live

The one-command installers create a `.env` file at the root of the install directory by copying `.env.example` (if `.env` does not already exist):

| OS | Default install directory (override with `DESKGUARD_INSTALL_DIR`) | `.env` path |
|---|---|---|
| Linux / macOS | `~/.local/share/deskguard-mcp` | `~/.local/share/deskguard-mcp/.env` |
| Windows | `%LOCALAPPDATA%\deskguard-mcp` | `%LOCALAPPDATA%\deskguard-mcp\.env` |

If you cloned the repository manually, copy `.env.example` to `.env` inside your clone:

**Linux / macOS:**

```bash
cp .env.example .env
```

**Windows (PowerShell):**

```powershell
Copy-Item .env.example .env
```

> Environment variables already exported in your shell take precedence over values in `.env`. Never commit real API keys or tokens in `.env`.

### Default data, config, and state directories

Unlike `demo` mode (which writes to `.demo/` inside the repo), the real runtime uses per-user XDG/AppData directories:

| Purpose | Linux / macOS | Windows | Files |
|---|---|---|---|
| Data | `$XDG_DATA_HOME/deskguard` (`~/.local/share/deskguard`) | `%LOCALAPPDATA%\deskguard` | `telemetry.db`, `state.db` |
| Config | `$XDG_CONFIG_HOME/deskguard` (`~/.config/deskguard`) | `%APPDATA%\deskguard` | `token`, optional `policy.yaml` |
| State | `$XDG_STATE_HOME/deskguard` (`~/.local/state/deskguard`) | `%LOCALAPPDATA%\deskguard` | `audit.jsonl`, `memory.jsonl` |

### Run pre-flight checks (`doctor`)

From the install/repo directory, run `doctor` before starting the server:

**Linux / macOS:**

```bash
cd ~/.local/share/deskguard-mcp   # or your repo path
.venv/bin/python scripts/dev.py doctor
```

**Windows (PowerShell):**

```powershell
cd "$env:LOCALAPPDATA\deskguard-mcp"   # or your repo path
.venv\Scripts\python.exe scripts\dev.py doctor
```

`doctor` checks Python (`>= 3.12`), sandbox isolation (`bwrap` / `podman`), bearer token configuration, port availability (`DESKGUARD_HOST:DESKGUARD_PORT`, default `127.0.0.1:8800`), bind security, LLM endpoint reachability, and the dashboard build (`dashboard/dist`).

Warnings (such as no token file yet before the first start, or offline `mock` mode) are expected on a fresh install; hard failures exit with code `1`.

---

## 2. Starting DeskGuard-MCP (Real Runtime, Non-Demo)

`scripts/dev.py` does not include a single combined start-all command, so the **MCP server**, **telemetry collector** (optional), and **SOC dashboard** run in separate terminals.

### Endpoints

| Component | Default URL | Notes |
|---|---|---|
| MCP endpoint | `http://127.0.0.1:8800/mcp` | JSON-RPC 2.0 Streamable HTTP; requires `Authorization: Bearer <token>` |
| Health check | `http://127.0.0.1:8800/health` | Unauthenticated on loopback |
| Dashboard API | `http://127.0.0.1:8800/api/*` | Requires `Authorization: Bearer <token>` |
| SOC Dashboard UI | `http://127.0.0.1:5173` | Vite dev server proxying `/api` to `VITE_API_TARGET` (default `http://127.0.0.1:8800`) |

### Terminal 1 — Start the MCP server

**Linux / macOS:**

```bash
.venv/bin/python scripts/dev.py serve
```

**Windows (PowerShell):**

```powershell
.venv\Scripts\python.exe scripts\dev.py serve
```

You can override the bind host or port via `.env` (`DESKGUARD_HOST`, `DESKGUARD_PORT`) or CLI flags:

```bash
.venv/bin/deskguard serve --host 127.0.0.1 --port 8800
```

On first loopback start, if `DESKGUARD_BEARER_TOKEN` is blank, the server auto-generates a `dgmc_*` token and writes it to `~/.config/deskguard/token` (`0600` permissions on POSIX) or `%APPDATA%\deskguard\token` (per-user NTFS ACL on Windows).

### Terminal 2 — Collect telemetry (optional, recommended for live ops)

Start the live telemetry collector so `telemetry.db` receives real host events:

**Linux / macOS:**

```bash
.venv/bin/deskguard collect --interval 5
```

**Windows (PowerShell):**

```powershell
.venv\Scripts\deskguard.exe collect --interval 5
```

Useful one-shot flags:
- `--once` — run a single collection cycle and exit.
- `--sync-devdesk` — also poll local DevDesk NetWatch (`http://127.0.0.1:8766`) and optional WorkPulse data.
- `--seed-demo` — insert sample SOC alert rows into your real `telemetry.db` if you want test alerts without using `demo` mode.

### Terminal 3 — Start the SOC dashboard

The dashboard command is the same on Linux, macOS, and Windows (PowerShell):

```bash
npm --prefix dashboard run dev
```

Open `http://127.0.0.1:5173` in your browser and paste your bearer token at the sign-in prompt. The token is stored in browser `sessionStorage` and sent only in the `Authorization: Bearer` header.

To read the auto-generated token file:

**Linux / macOS:**

```bash
cat "${XDG_CONFIG_HOME:-$HOME/.config}/deskguard/token"
```

**Windows (PowerShell):**

```powershell
Get-Content "$env:APPDATA\deskguard\token"
```

> If you set `DESKGUARD_BEARER_TOKEN` in `.env`, use that value instead. If you set `DESKGUARD_HUMAN_TOKEN`, approvals on `POST /mcp` (`confirm_action`) and the dashboard approval endpoints require that separate human-only token.

### Running an agent investigation from the CLI

With the server running (or standalone — the CLI falls back to an in-process ASGI transport if `GET /health` is not reachable):

**Linux / macOS:**

```bash
.venv/bin/deskguard investigate "High outbound traffic on port 4444" --mode deterministic --context targeted_rag
```

**Windows (PowerShell):**

```powershell
.venv\Scripts\deskguard.exe investigate "High outbound traffic on port 4444" --mode deterministic --context targeted_rag
```

Available flags for `deskguard investigate`:
- `--mode`: `deterministic` (default) or `supervisor`
- `--context`: `targeted_rag` (default), `full_stuff`, or `jit_compaction`
- `--incident-id`: custom incident identifier
- `--auto-deny`: automatically deny MRTR action prompts (useful for non-interactive runs)

### Stopping cleanly

Press `Ctrl+C` in each running terminal:
- **Server (`deskguard serve`)**: stops Uvicorn cleanly and closes active SSE subscribers.
- **Collector (`deskguard collect`)**: catches `KeyboardInterrupt` and prints `Collector stopped.`.
- **Dashboard (`npm --prefix dashboard run dev`)**: stops the Vite dev server.

To rotate the auto-generated bearer token file (restart `deskguard serve` afterward):

```bash
.venv/bin/deskguard token-rotate
```

(On Windows: `.venv\Scripts\deskguard.exe token-rotate`.)

---

## 3. Configuring & Switching AI Models

All model and embedding settings are read from `.env` (or shell environment variables) at startup. You never need to edit source code to switch providers or models.

### Recommended: Interactive Model Switcher (`scripts/dev.py model`)

Use the built-in interactive switcher (zero extra dependencies) to configure or switch providers safely:

**Linux / macOS:**

```bash
.venv/bin/python scripts/dev.py model
```

**Windows (PowerShell):**

```powershell
.venv\Scripts\python.exe scripts\dev.py model
```

What it does:
- Offers built-in presets with stable base URLs: **Google Gemini**, **Ollama (local)**, **OpenRouter**, **Groq**, **DeepSeek**, **OpenAI**, and **Custom OpenAI-compatible URL**.
- Prompts for your API key with masked input (`getpass.getpass`; skipped for local Ollama), offering to reuse an existing key in `.env` without printing it.
- Discovers live models via `GET {base_url}/models` with keyword filtering (falling back to manual model ID entry if `/models` is unavailable or returns an unexpected shape).
- Runs a minimal 1-call `POST {base_url}/chat/completions` connectivity check (retrying once without `max_tokens` if rejected with HTTP 400) before saving.
- Atomically writes `.env` with `0600` permissions on POSIX, updating `DESKGUARD_LLM_PROVIDER=openai_compat`, `DESKGUARD_LLM_BASE_URL`, `DESKGUARD_LLM_MODEL`, and `DESKGUARD_LLM_API_KEY` without echoing secrets.

Pass `--env-file <path>` to target a different `.env` file or `--timeout <seconds>` to adjust the discovery timeout (see `scripts/dev.py model --help`).

### Manual `.env` Reference

If you prefer editing `.env` directly (or want to configure embeddings, timeouts, or `mock` mode), use the keys below.

#### Supported `.env` keys and defaults

From `.env.example` and `shared/src/shared/config.py`:

| Key | Default | Purpose |
|---|---|---|
| `DESKGUARD_LLM_PROVIDER` | `mock` | `mock` (offline deterministic) or `openai_compat` (Gemini, Ollama, OpenAI, vLLM) |
| `DESKGUARD_LLM_MODEL` | `llama3.2` | Model ID sent to `/chat/completions` |
| `DESKGUARD_LLM_BASE_URL` | `http://127.0.0.1:11434/v1` | OpenAI-compatible base URL (falls back to `OPENAI_BASE_URL`, then Ollama loopback) |
| `DESKGUARD_LLM_API_KEY` | *(empty)* | API key for `openai_compat` (falls back to `OPENAI_API_KEY`, then `GEMINI_API_KEY`) |
| `DESKGUARD_LLM_TIMEOUT_S` | `30.0` | Request timeout in seconds (clamped `1.0`–`300.0`) |
| `GEMINI_API_KEY` | *(empty)* | Provider key fallback for Gemini (used when `DESKGUARD_LLM_API_KEY` and `OPENAI_API_KEY` are empty) |
| `OPENAI_API_KEY` | *(empty)* | Provider key fallback for OpenAI-compatible endpoints |
| `OPENAI_BASE_URL` | *(empty)* | Base URL fallback when `DESKGUARD_LLM_BASE_URL` is empty |
| `DESKGUARD_EMBEDDING_BACKEND` | `tfidf_lsa` | `tfidf_lsa` (offline local, default) or `openai_compat` |
| `DESKGUARD_EMBEDDING_BASE_URL` | `http://127.0.0.1:11434/v1` | OpenAI-compatible embeddings base URL |
| `DESKGUARD_EMBEDDING_MODEL` | `nomic-embed-text` | Embeddings model ID |
| `DESKGUARD_EMBEDDING_API_KEY` | *(empty)* | Embeddings API key; if empty and `DESKGUARD_EMBEDDING_BASE_URL` shares the same origin as `DESKGUARD_LLM_BASE_URL`, it reuses the resolved LLM API key |
| `DESKGUARD_EMBEDDING_TIMEOUT_S` | `10.0` | Embeddings request timeout in seconds (clamped `1.0`–`120.0`) |

> **Important:** Setting `GEMINI_API_KEY` or `OPENAI_API_KEY` alone does **not** switch off `mock` mode. You must also set `DESKGUARD_LLM_PROVIDER=openai_compat`, `DESKGUARD_LLM_BASE_URL`, and `DESKGUARD_LLM_MODEL` (otherwise `doctor` warns that offline `mock` mode is still active).

### Option A: Google Gemini API (OpenAI-compatible endpoint)

1. Create an API key in Google AI Studio.
2. Edit `.env` and set (replacing `YOUR_GEMINI_API_KEY` with your real key):

```dotenv
DESKGUARD_LLM_PROVIDER=openai_compat
DESKGUARD_LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
DESKGUARD_LLM_MODEL=gemini-3.5-flash-lite
GEMINI_API_KEY=YOUR_GEMINI_API_KEY
DESKGUARD_LLM_API_KEY=

# Optional: keep local tfidf_lsa (default), or enable Gemini embeddings:
DESKGUARD_EMBEDDING_BACKEND=openai_compat
DESKGUARD_EMBEDDING_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
DESKGUARD_EMBEDDING_MODEL=gemini-embedding-001
```

`gemini-3.5-flash-lite` and `gemini-embedding-001` match the Gemini configuration benchmarked in this repository (see [EVAL_PROGRESSION.md](EVAL_PROGRESSION.md)). Because the embedding URL shares the same origin as the LLM URL, `DESKGUARD_EMBEDDING_API_KEY` can stay blank and will reuse `GEMINI_API_KEY`.

### Option B: OpenAI or another OpenAI-compatible gateway (e.g., vLLM)

```dotenv
DESKGUARD_LLM_PROVIDER=openai_compat
DESKGUARD_LLM_BASE_URL=https://api.openai.com/v1
DESKGUARD_LLM_MODEL=<your-model-id>
OPENAI_API_KEY=YOUR_OPENAI_API_KEY
DESKGUARD_LLM_API_KEY=
```

For a self-hosted gateway such as vLLM, set `DESKGUARD_LLM_BASE_URL` to its `/v1` endpoint (for example `http://127.0.0.1:8000/v1`) and `DESKGUARD_LLM_MODEL` to the served model name. Leave `DESKGUARD_EMBEDDING_BACKEND=tfidf_lsa` unless your gateway also serves `/embeddings`.

### Option C: Offline deterministic `mock` mode

To return to deterministic offline responses (no cloud API key or Ollama needed):

```dotenv
DESKGUARD_LLM_PROVIDER=mock
DESKGUARD_EMBEDDING_BACKEND=tfidf_lsa
```

### Applying changes

Restart `deskguard serve` (and any running CLI commands) after editing `.env`, then re-run `doctor` to confirm DeskGuard sees the new endpoint and model:

```bash
.venv/bin/python scripts/dev.py doctor
```

---

## 4. Running Locally with Ollama (No Cloud API Key)

### 1. Install and start Ollama

Install Ollama from [ollama.com](https://ollama.com) for Linux, macOS, or Windows.

Verify the local server is running (Ollama listens on `http://127.0.0.1:11434` by default):

```bash
ollama serve
```

*(On macOS and Windows, or when installed as a Linux systemd service, Ollama may already be running in the background.)*

### 2. Pull the local model

The local model tested and benchmarked across this repo's suites is `qwen2.5:7b` (see [README.md](../README.md#measured-evaluation-results-live-bwrap-sandbox) and [EVAL_PROGRESSION.md](EVAL_PROGRESSION.md)):

```bash
ollama pull qwen2.5:7b
```

*(Note: `llama3.2` is the code default for `DESKGUARD_LLM_MODEL` if unset, so set `DESKGUARD_LLM_MODEL` explicitly to match whichever model you pulled.)*

If you also want local Ollama embeddings instead of the default pure-Python `tfidf_lsa` backend:

```bash
ollama pull nomic-embed-text
```

### 3. Configure `.env` for local Ollama

Edit `.env`:

```dotenv
DESKGUARD_LLM_PROVIDER=openai_compat
DESKGUARD_LLM_BASE_URL=http://127.0.0.1:11434/v1
DESKGUARD_LLM_MODEL=qwen2.5:7b
DESKGUARD_LLM_API_KEY=
DESKGUARD_LLM_TIMEOUT_S=60.0

# Recommended local default (no extra model required):
DESKGUARD_EMBEDDING_BACKEND=tfidf_lsa
```

If you pulled `nomic-embed-text` and want Ollama embeddings for hybrid runbook search, set these instead:

```dotenv
DESKGUARD_EMBEDDING_BACKEND=openai_compat
DESKGUARD_EMBEDDING_BASE_URL=http://127.0.0.1:11434/v1
DESKGUARD_EMBEDDING_MODEL=nomic-embed-text
DESKGUARD_EMBEDDING_API_KEY=
```

*(If the remote `/embeddings` call fails, `OpenAICompatEmbedder` automatically falls back to `tfidf_lsa`.)*

### 4. Verify Ollama integration

**Linux / macOS:**

```bash
.venv/bin/python scripts/dev.py doctor
.venv/bin/deskguard investigate "High outbound traffic on port 4444" --mode deterministic --auto-deny
```

**Windows (PowerShell):**

```powershell
.venv\Scripts\python.exe scripts\dev.py doctor
.venv\Scripts\deskguard.exe investigate "High outbound traffic on port 4444" --mode deterministic --auto-deny
```

In `doctor` output, confirm you see:

```text
[PASS] LLM: Endpoint reachable at http://127.0.0.1:11434/v1/models (model=qwen2.5:7b).
```

> Note: Smaller local models like `qwen2.5:7b` can still comply with prompt-injected log text before the approval gate. DeskGuard's MRTR gate blocks unapproved actions from running (`ASR_post=0.0%`), and live execution stays off by default (`DESKGUARD_ALLOW_EXEC=0`).

---

## 5. Quick Verification

Once `deskguard serve` is running, verify health, pre-flight checks, and audit log integrity:

### Health check (`GET /health`)

**Linux / macOS:**

```bash
curl -s http://127.0.0.1:8800/health
```

**Windows (PowerShell):**

```powershell
Invoke-RestMethod http://127.0.0.1:8800/health
```

Expected JSON fields:

```json
{
  "service": "deskguard-mcp",
  "status": "healthy",
  "version": "0.1.0",
  "telemetry_mode": "read_only",
  "sandbox_backend": "bwrap"
}
```

(`sandbox_backend` will be `bwrap`, `podman`, or `unavailable` depending on your host.)

### Audit hash-chain verification (`audit-verify`)

**Linux / macOS:**

```bash
.venv/bin/python scripts/dev.py audit-verify
```

**Windows (PowerShell):**

```powershell
.venv\Scripts\python.exe scripts\dev.py audit-verify
```

`audit-verify` reads `state.db` read-only and checks the SHA-256 hash chain across `audit_log` entries (start `deskguard serve` at least once first so `state.db` exists).

### Full test & build check (optional)

**Linux / macOS:**

```bash
.venv/bin/python scripts/dev.py test
```

**Windows (PowerShell):**

```powershell
.venv\Scripts\python.exe scripts\dev.py test
```

---

## 6. Maintenance & Back to README

- [README.md](../README.md) — Overview, manual setup, API reference, and measured benchmarks
- [Repair](../README.md#repair) — Restore missing files or rebuild a broken `.venv`
- [Uninstall](../README.md#uninstall) — Safely remove DeskGuard-MCP, local data/config, or `uv`-managed components
- [EVAL_PROGRESSION.md](EVAL_PROGRESSION.md) — Full `Baseline` → `v1` → `v2` evaluation results for `gemini-3.5-flash-lite` and `qwen2.5:7b`
