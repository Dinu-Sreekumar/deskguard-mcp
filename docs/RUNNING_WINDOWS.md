# Running DeskGuard-MCP (Windows PowerShell)

This guide covers running **DeskGuard-MCP** on Windows (PowerShell) after installation—both with an external AI harness (Claude Code, Cursor, Cline, Roo Code, Antigravity) and in standalone (non-`demo`) mode with the built-in agent and SOC dashboard.

For Linux and macOS, see [RUNNING_UNIX.md](RUNNING_UNIX.md). For a quick isolated preview using `.demo\` and the offline `mock` provider, see Manual Setup in [README.md](../README.md#manual-setup).

---

## 1. Prerequisites After Install

### Where the repo and `.env` live

The unprivileged installer (`install.ps1`) creates `.env` at the root of the install directory by copying `.env.example` (if `.env` does not already exist):

- Default install directory (override with `DESKGUARD_INSTALL_DIR`): `$env:LOCALAPPDATA\deskguard-mcp`
- `.env` path: `$env:LOCALAPPDATA\deskguard-mcp\.env`

If you cloned the repository manually, copy `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
```

> Environment variables already set in your PowerShell session take precedence over values in `.env`. Never commit real API keys or tokens.

### Default AppData data, config, and state directories

Unlike `demo` mode (which writes to `.demo\` inside the repo), the real runtime uses per-user AppData directories:

| Purpose | Path | Files |
|---|---|---|
| Data | `%LOCALAPPDATA%\deskguard` | `telemetry.db`, `state.db` |
| Config | `%APPDATA%\deskguard` | `token`, optional `policy.yaml` |
| State | `%LOCALAPPDATA%\deskguard` | `audit.jsonl`, `memory.jsonl` |

### Run pre-flight checks (`doctor`)

```powershell
cd "$env:LOCALAPPDATA\deskguard-mcp"   # or your repo path
.venv\Scripts\python.exe scripts\dev.py doctor
```

`doctor` checks Python (`>= 3.12`), sandbox isolation (`podman`), bearer token configuration (per-user NTFS ACL), port availability (`DESKGUARD_HOST:DESKGUARD_PORT`, default `127.0.0.1:8800`), bind security, LLM endpoint reachability, and the dashboard build (`dashboard\dist`).

Warnings (such as no token file yet before the first start, or offline `mock` mode) are expected on a fresh install; hard failures exit with code `1`.

---

## 2. AI Harness / MCP-Only Setup (No API Key Needed)

External AI harnesses (**Claude Code**, **Cursor**, **Cline**, **Roo Code**, **Antigravity**) bring their own LLM and only need DeskGuard-MCP running as a guarded local MCP server.

### Automated setup prompt (1-click copy)

Paste this prompt into your AI harness to install and register DeskGuard-MCP over zero-daemon `stdio` automatically:

```text
Install DeskGuard-MCP from https://github.com/Dinu-Sreekumar/deskguard-mcp using its unprivileged installer (install.ps1), skip standalone model/API-key setup, read the stdio connection config from .venv\Scripts\python.exe scripts\dev.py mcp-config --transport stdio, and register it as an MCP server for me.
```

### Zero-daemon `stdio` (no port `8800`, no bearer token)

No background server is required. `confirm_action` always fails closed (`FORBIDDEN`) over `stdio` because there is no separate human credential; human approvals stay on the SOC dashboard or a human-credential HTTP endpoint.

**Claude Code:**

```powershell
.venv\Scripts\python.exe scripts\dev.py mcp-config --transport stdio --client claude
# Run the printed `claude mcp add --transport stdio deskguard -- ...` command
```

**Cursor / Cline / Roo Code / Antigravity (JSON):**

```powershell
.venv\Scripts\python.exe scripts\dev.py mcp-config --transport stdio --client json
# Add the printed `mcpServers` block to your harness MCP config
```

### Streamable HTTP (manual setup — use with the live SOC dashboard)

1. Start the MCP server (auto-generates a per-user NTFS ACL bearer token at `%APPDATA%\deskguard\token` on first loopback start):

```powershell
.venv\Scripts\python.exe scripts\dev.py serve
```

2. In a second PowerShell window, generate the registration config using the exact same token resolution order as the server:

**Claude Code:**

```powershell
.venv\Scripts\python.exe scripts\dev.py mcp-config --client claude
# Run the printed `claude mcp add --transport http deskguard ...` command
```

**Cursor / Cline / Roo Code / Antigravity (JSON):**

```powershell
.venv\Scripts\python.exe scripts\dev.py mcp-config --client json
# Add the printed `mcpServers` block to your harness MCP config
```

Pass `--url <url>` if you changed `DESKGUARD_HOST` or `DESKGUARD_PORT` (default `http://127.0.0.1:8800/mcp`).

---

## 3. Starting Standalone (Real Runtime, Non-Demo)

`scripts\dev.py` does not include a single combined start-all command, so the **MCP server**, **telemetry collector** (optional), and **SOC dashboard** run in separate PowerShell windows.

### Endpoints

| Component | Default URL | Notes |
|---|---|---|
| MCP endpoint | `http://127.0.0.1:8800/mcp` | JSON-RPC 2.0 Streamable HTTP; requires `Authorization: Bearer <token>` |
| Health check | `http://127.0.0.1:8800/health` | Unauthenticated on loopback |
| Dashboard API | `http://127.0.0.1:8800/api/*` | Requires `Authorization: Bearer <token>` |
| SOC Dashboard UI | `http://127.0.0.1:5173` | Vite dev server proxying `/api` to `VITE_API_TARGET` (default `http://127.0.0.1:8800`) |

### Window 1 — Start the MCP server

```powershell
.venv\Scripts\python.exe scripts\dev.py serve
```

To override the bind host or port via CLI flags instead of `.env` (`DESKGUARD_HOST`, `DESKGUARD_PORT`):

```powershell
.venv\Scripts\deskguard.exe serve --host 127.0.0.1 --port 8800
```

On first loopback start, if `DESKGUARD_BEARER_TOKEN` is blank, the server auto-generates a `dgmc_*` token and writes it to `%APPDATA%\deskguard\token` with per-user NTFS ACL permissions.

### Window 2 — Collect telemetry (optional, recommended for live ops)

```powershell
.venv\Scripts\deskguard.exe collect --interval 5
```

Useful one-shot flags:
- `--once` — run a single collection cycle and exit.
- `--sync-devdesk` — also poll local DevDesk NetWatch (`http://127.0.0.1:8766`) and optional WorkPulse data.
- `--seed-demo` — insert sample SOC alert rows into your real `telemetry.db` without using `demo` mode.

### Window 3 — Start the SOC dashboard

```powershell
npm --prefix dashboard run dev
```

Open `http://127.0.0.1:5173` in your browser and paste your bearer token at the sign-in prompt. The token stays in browser `sessionStorage` and is sent only in the `Authorization: Bearer` header.

Read the auto-generated token file:

```powershell
Get-Content "$env:APPDATA\deskguard\token"
```

> If you set `DESKGUARD_BEARER_TOKEN` in `.env`, use that value instead. If you set `DESKGUARD_HUMAN_TOKEN`, approvals on `POST /mcp` (`confirm_action`) and the dashboard approval endpoints require that separate human-only token.

### Running an agent investigation from the CLI

With the server running (or standalone — the CLI falls back to an in-process ASGI transport if `GET /health` is not reachable):

```powershell
.venv\Scripts\deskguard.exe investigate "High outbound traffic on port 4444" --mode deterministic --context targeted_rag
```

Available flags for `deskguard investigate`:
- `--mode`: `deterministic` (default) or `supervisor`
- `--context`: `targeted_rag` (default), `full_stuff`, or `jit_compaction`
- `--incident-id`: custom incident identifier
- `--auto-deny`: automatically deny MRTR action prompts (useful for non-interactive runs)

### Stopping cleanly & rotating the token

Press `Ctrl+C` in each running PowerShell window:
- **Server (`deskguard serve`)**: stops Uvicorn cleanly and closes active SSE subscribers.
- **Collector (`deskguard collect`)**: catches `KeyboardInterrupt` and prints `Collector stopped.`.
- **Dashboard (`npm --prefix dashboard run dev`)**: stops the Vite dev server.

To rotate the bearer token file (restart `deskguard serve` afterward):

```powershell
.venv\Scripts\deskguard.exe token-rotate
```

---

## 4. Configuring & Switching AI Models

All model and embedding settings are read from `.env` (or environment variables) at startup. You never need to edit source code to switch providers or models.

### Recommended: Interactive Model Switcher (`scripts\dev.py model`)

Use the built-in interactive switcher (zero extra dependencies) to configure or switch providers safely:

```powershell
.venv\Scripts\python.exe scripts\dev.py model
```

What it does:
- Offers built-in presets with stable base URLs: **Google Gemini**, **Ollama (local)**, **OpenRouter**, **Groq**, **DeepSeek**, **OpenAI**, and **Custom OpenAI-compatible URL**.
- Prompts for your API key with masked input (`getpass.getpass`; skipped for local Ollama), offering to reuse an existing key in `.env` without printing it.
- Discovers live models via `GET {base_url}/models` with keyword filtering (falling back to manual model ID entry if `/models` is unavailable or returns an unexpected shape).
- Runs a minimal 1-call `POST {base_url}/chat/completions` connectivity check (retrying once without `max_tokens` if rejected with HTTP 400) before saving.
- Atomically writes `.env`, updating `DESKGUARD_LLM_PROVIDER=openai_compat`, `DESKGUARD_LLM_BASE_URL`, `DESKGUARD_LLM_MODEL`, and `DESKGUARD_LLM_API_KEY` without echoing secrets.

Pass `--env-file <path>` to target a different `.env` file or `--timeout <seconds>` to adjust the discovery timeout (see `.venv\Scripts\python.exe scripts\dev.py model --help`).

### Manual `.env` Reference

If you prefer editing `.env` directly (or want to configure embeddings, timeouts, or `mock` mode), use the keys below.

#### Supported `.env` keys and defaults

From `.env.example` and `shared\src\shared\config.py`:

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

#### Google Gemini API (OpenAI-compatible endpoint)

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

#### OpenAI or another OpenAI-compatible gateway (e.g., vLLM)

```dotenv
DESKGUARD_LLM_PROVIDER=openai_compat
DESKGUARD_LLM_BASE_URL=https://api.openai.com/v1
DESKGUARD_LLM_MODEL=<your-model-id>
OPENAI_API_KEY=YOUR_OPENAI_API_KEY
DESKGUARD_LLM_API_KEY=
```

#### Offline deterministic `mock` mode

```dotenv
DESKGUARD_LLM_PROVIDER=mock
DESKGUARD_EMBEDDING_BACKEND=tfidf_lsa
```

After editing `.env`, restart `deskguard serve`, and verify with:

```powershell
.venv\Scripts\python.exe scripts\dev.py doctor
```

---

## 5. Running Locally with Ollama (No Cloud API Key)

### 1. Install and start Ollama

Install Ollama from [ollama.com](https://ollama.com) for Windows. Ollama normally starts automatically in the background listening on `http://127.0.0.1:11434`. If it is not running, start it in a PowerShell window:

```powershell
ollama serve
```

### 2. Pull the local model

The local model benchmarked across this repo's suites is `qwen2.5:7b` (see [README.md](../README.md#measured-evaluation-results-live-bwrap-sandbox) and [EVAL_PROGRESSION.md](EVAL_PROGRESSION.md)):

```powershell
ollama pull qwen2.5:7b
```

*(Note: `llama3.2` is the code default for `DESKGUARD_LLM_MODEL` if unset, so set `DESKGUARD_LLM_MODEL` explicitly to match whichever model you pulled.)*

Optional local embeddings model (only needed if you switch away from the default pure-Python `tfidf_lsa` backend):

```powershell
ollama pull nomic-embed-text
```

### 3. Configure `.env` for local Ollama

You can pick **Ollama (local)** in `.venv\Scripts\python.exe scripts\dev.py model`, or set `.env` directly:

```dotenv
DESKGUARD_LLM_PROVIDER=openai_compat
DESKGUARD_LLM_BASE_URL=http://127.0.0.1:11434/v1
DESKGUARD_LLM_MODEL=qwen2.5:7b
DESKGUARD_LLM_API_KEY=
DESKGUARD_LLM_TIMEOUT_S=60.0

# Recommended local default (no extra model required):
DESKGUARD_EMBEDDING_BACKEND=tfidf_lsa
```

Optional Ollama embeddings:

```dotenv
DESKGUARD_EMBEDDING_BACKEND=openai_compat
DESKGUARD_EMBEDDING_BASE_URL=http://127.0.0.1:11434/v1
DESKGUARD_EMBEDDING_MODEL=nomic-embed-text
DESKGUARD_EMBEDDING_API_KEY=
```

*(If `/embeddings` fails, `OpenAICompatEmbedder` automatically falls back to `tfidf_lsa`.)*

### 4. Verify Ollama integration

```powershell
.venv\Scripts\python.exe scripts\dev.py doctor
.venv\Scripts\deskguard.exe investigate "High outbound traffic on port 4444" --mode deterministic --auto-deny
```

Confirm `doctor` prints:

```text
[PASS] LLM: Endpoint reachable at http://127.0.0.1:11434/v1/models (model=qwen2.5:7b).
```

> Note: Smaller local models like `qwen2.5:7b` can still comply with prompt-injected log text before the approval gate. DeskGuard's MRTR gate blocks unapproved actions from running (`ASR_post=0.0%`), and live execution stays off by default (`DESKGUARD_ALLOW_EXEC=0`).

---

## 6. Quick Verification

### Health check (`GET /health`)

```powershell
Invoke-RestMethod http://127.0.0.1:8800/health
```

Expected response fields:

```json
{
  "service": "deskguard-mcp",
  "status": "healthy",
  "version": "0.1.0",
  "telemetry_mode": "read_only",
  "sandbox_backend": "podman"
}
```

(`sandbox_backend` will be `podman` or `unavailable` depending on whether Podman Desktop is installed and running.)

### Audit hash-chain verification (`audit-verify`)

```powershell
.venv\Scripts\python.exe scripts\dev.py audit-verify
```

`audit-verify` reads `state.db` read-only and checks the SHA-256 hash chain across `audit_log` entries (start `deskguard serve` at least once first so `state.db` exists).

### Full test & build check (optional)

```powershell
.venv\Scripts\python.exe scripts\dev.py test
```

---

## 7. Maintenance & Back to README

- [README.md](../README.md) — Overview, Quickstart, API reference, and measured benchmarks
- [Repair](../README.md#repair) — Restore missing files or rebuild a broken `.venv`
- [Uninstall](../README.md#uninstall) — Safely remove DeskGuard-MCP, local data/config, or `uv`-managed components
- [RUNNING_UNIX.md](RUNNING_UNIX.md) — Linux / macOS guide
- [EVAL_PROGRESSION.md](EVAL_PROGRESSION.md) — Full `Baseline` → `v1` → `v2` evaluation results for `gemini-3.5-flash-lite` and `qwen2.5:7b`
