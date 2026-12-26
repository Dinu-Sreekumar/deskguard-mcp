# Running DeskGuard-MCP (Windows PowerShell)

Setup, standalone runtime, model switching, local Ollama, and troubleshooting for Windows PowerShell. For Linux and macOS, see [RUNNING_UNIX.md](RUNNING_UNIX.md).

---

## 1. Install Paths & Pre-Flight (`doctor`)

The installer (`install.ps1`) clones to `$env:LOCALAPPDATA\deskguard-mcp` (override with `DESKGUARD_INSTALL_DIR`) and creates `.env` from `.env.example` if missing. For manual clones, run `Copy-Item .env.example .env`.

| Purpose | Path | Files |
|---|---|---|
| Data | `%LOCALAPPDATA%\deskguard` | `telemetry.db`, `state.db` |
| Config | `%APPDATA%\deskguard` | `token`, optional `policy.yaml` |
| State | `%LOCALAPPDATA%\deskguard` | `audit.jsonl`, `memory.jsonl` |

Run pre-flight checks before starting:

```powershell
cd "$env:LOCALAPPDATA\deskguard-mcp"   # or your repo path
.venv\Scripts\python.exe scripts\dev.py doctor
```

---

## 2. Manual AI Harness Registration

For the 1-click setup prompt, see [README.md Quickstart](../README.md#option-1-use-with-your-ai-harness-no-api-key-needed).

### Zero-daemon `stdio` (no port `8800`, no bearer token)

`confirm_action` always fails closed (`FORBIDDEN`) over `stdio` because there is no separate human credential; human approvals stay on the SOC dashboard or a human-credential HTTP endpoint.

```powershell
.venv\Scripts\python.exe scripts\dev.py mcp-config --transport stdio --client claude  # Claude Code
.venv\Scripts\python.exe scripts\dev.py mcp-config --transport stdio --client json    # Cursor / Cline / Roo Code / other MCP clients
```

### Streamable HTTP (for the live SOC dashboard)

Start the server first (auto-creates `%APPDATA%\deskguard\token` with a per-user NTFS ACL), then generate the authenticated config:

```powershell
.venv\Scripts\python.exe scripts\dev.py serve
.venv\Scripts\python.exe scripts\dev.py mcp-config --transport http --client claude   # or --client json
```

Pass `--url <url>` if you changed `DESKGUARD_HOST` or `DESKGUARD_PORT` (default `http://127.0.0.1:8800/mcp`).

---

## 3. Running Standalone (3 PowerShell Windows, Non-Demo)

| Component | Default URL |
|---|---|
| MCP endpoint | `http://127.0.0.1:8800/mcp` (Bearer auth) |
| Health check | `http://127.0.0.1:8800/health` (unauthenticated on loopback) |
| Dashboard API | `http://127.0.0.1:8800/api/*` (Bearer auth) |
| SOC Dashboard UI | `http://127.0.0.1:5173` (proxies `/api` to `VITE_API_TARGET`) |

**Window 1 — MCP server:**

```powershell
.venv\Scripts\python.exe scripts\dev.py serve
```

**Window 2 — Telemetry collector (optional; feeds `telemetry.db`):**

```powershell
.venv\Scripts\deskguard.exe collect --interval 5   # or --once / --seed-demo
```

**Window 3 — SOC dashboard:**

```powershell
npm --prefix dashboard run dev
```

Open `http://127.0.0.1:5173` and paste your token from:

```powershell
Get-Content "$env:APPDATA\deskguard\token"
```

*(If `DESKGUARD_BEARER_TOKEN` is set in `.env`, use that value. For `confirm_action` approvals, set a separate `DESKGUARD_HUMAN_TOKEN`.)*

Run terminal investigations or rotate your token anytime—see [docs/CLI.md](CLI.md) for all flags, examples, and expected outputs. Press `Ctrl+C` in each window to stop cleanly.

*(For a quick offline sandbox preview in `.demo\` without touching AppData paths, run `.venv\Scripts\python.exe scripts\dev.py demo`.)*

---

## 4. Switching AI Models

### Recommended: Interactive Switcher (`scripts\dev.py model`)

```powershell
.venv\Scripts\python.exe scripts\dev.py model
```

Built-in presets cover **Google Gemini**, **Ollama (local)**, **OpenRouter**, **Groq**, **DeepSeek**, **OpenAI**, and **Custom OpenAI-compatible URL**. It uses masked key input, discovers live models via `GET {base_url}/models`, runs a 1-call `/chat/completions` check (retrying once without `max_tokens` if rejected), and updates `.env` atomically.

### Manual `.env` snippets

See [`.env.example`](../.env.example) for every key and default (PowerShell env vars override `.env`). Restart `deskguard serve` and re-run `doctor` after editing `.env`.

**Google Gemini:**

```dotenv
DESKGUARD_LLM_PROVIDER=openai_compat
DESKGUARD_LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
DESKGUARD_LLM_MODEL=gemini-3.5-flash-lite
GEMINI_API_KEY=YOUR_GEMINI_API_KEY
DESKGUARD_LLM_API_KEY=
```

*(Optional embeddings on same origin: set `DESKGUARD_EMBEDDING_BACKEND=openai_compat`, `DESKGUARD_EMBEDDING_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/`, and `DESKGUARD_EMBEDDING_MODEL=gemini-embedding-001`.)*

**OpenAI / compatible gateway (e.g., vLLM):**

```dotenv
DESKGUARD_LLM_PROVIDER=openai_compat
DESKGUARD_LLM_BASE_URL=https://api.openai.com/v1
DESKGUARD_LLM_MODEL=<your-model-id>
OPENAI_API_KEY=YOUR_OPENAI_API_KEY
DESKGUARD_LLM_API_KEY=
```

**Offline deterministic `mock` mode:**

```dotenv
DESKGUARD_LLM_PROVIDER=mock
DESKGUARD_EMBEDDING_BACKEND=tfidf_lsa
```

---

## 5. Running Locally with Ollama (No Cloud API Key)

Install Ollama from [ollama.com](https://ollama.com) for Windows (run `ollama serve` if it isn't already running in the background) and pull the benchmarked model:

```powershell
ollama pull qwen2.5:7b
# Optional (only if you want Ollama embeddings instead of local tfidf_lsa):
ollama pull nomic-embed-text
```

Select **Ollama (local)** in `.venv\Scripts\python.exe scripts\dev.py model`, or set `.env`:

```dotenv
DESKGUARD_LLM_PROVIDER=openai_compat
DESKGUARD_LLM_BASE_URL=http://127.0.0.1:11434/v1
DESKGUARD_LLM_MODEL=qwen2.5:7b
DESKGUARD_LLM_API_KEY=
DESKGUARD_LLM_TIMEOUT_S=60.0
DESKGUARD_EMBEDDING_BACKEND=tfidf_lsa
```

*(To use `nomic-embed-text`, set `DESKGUARD_EMBEDDING_BACKEND=openai_compat` and `DESKGUARD_EMBEDDING_MODEL=nomic-embed-text`; failures fall back automatically to `tfidf_lsa`.)*

Verify:

```powershell
.venv\Scripts\python.exe scripts\dev.py doctor
.venv\Scripts\deskguard.exe investigate "High outbound traffic on port 4444" --auto-deny
```

---

## 6. Quick Verification & Troubleshooting

```powershell
Invoke-RestMethod http://127.0.0.1:8800/health
.venv\Scripts\python.exe scripts\dev.py audit-verify
```

| Issue | Fix |
|---|---|
| **Port `8800` already in use** | Stop the existing process or pass `--port <N>` / set `DESKGUARD_PORT=<N>`. |
| **Missing token** | Start `deskguard serve` once on loopback to auto-create `%APPDATA%\deskguard\token`. |
| **Sandbox unavailable (`py_analyze` fails closed)** | Install Podman Desktop and run `podman machine init && podman machine start && podman pull docker.io/library/python:3.12-slim`, then re-run `doctor`. |
| **`mock` mode still active with API key set** | Setting `GEMINI_API_KEY` or `OPENAI_API_KEY` alone does not leave `mock` mode; also set `DESKGUARD_LLM_PROVIDER=openai_compat`, `DESKGUARD_LLM_BASE_URL`, and `DESKGUARD_LLM_MODEL` (or run `scripts\dev.py model`). |
| **CLI prints in-process fallback notice** | `GET /health` was unreachable within `0.3s`; start `deskguard serve` if you want live SSE events on the dashboard. |
| **CLI approval denied without human token** | Set a distinct `DESKGUARD_HUMAN_TOKEN`, or approve the nonce in the SOC dashboard. |
| **`audit-verify` reports `state.db` / `audit.jsonl` mismatch** | Move both files aside together, run one query/investigation, and re-run `audit-verify` (see [TRY_IN_HARNESS.md](TRY_IN_HARNESS.md#4-integrity--audit-verification)). |

---

## Links

- [README.md](../README.md) · [Repair](../README.md#repair) · [Uninstall](../README.md#uninstall)
- [CLI.md](CLI.md) · [RUNNING_UNIX.md](RUNNING_UNIX.md) · [EVAL_PROGRESSION.md](EVAL_PROGRESSION.md) · [`.env.example`](../.env.example)
