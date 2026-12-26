# DeskGuard-MCP

DeskGuard-MCP lets an AI assistant investigate local system and security alerts without handing it unrestricted access to your machine. Every log read, query, analysis script, and remediation proposal passes through strict checks, human approval, and a tamper-evident log.

```text
Logs & Telemetry -> Prompt/Tool Guard -> Sandbox / Read-Only SQL -> Human Approval -> Audit Log
```

## Quickstart

### Option 1: Use with your AI Harness (No API key needed)

Claude Code, Cursor, Cline, Roo Code, and other MCP-compatible AI harnesses bring their own LLM and only need DeskGuard-MCP as a guarded local MCP server. Paste this prompt into your agent:

```text
Install DeskGuard-MCP from https://github.com/Dinu-Sreekumar/deskguard-mcp using its unprivileged installer (install.sh on Linux/macOS or install.ps1 on Windows), skip standalone model/API-key setup, read the stdio connection config from scripts/dev.py mcp-config --transport stdio, and register it as an MCP server for me.
```

For manual `stdio` or HTTP registration, see [docs/RUNNING_UNIX.md](docs/RUNNING_UNIX.md) (Linux/macOS) or [docs/RUNNING_WINDOWS.md](docs/RUNNING_WINDOWS.md) (Windows).

- Hands-on AI harness walkthrough and observed boundary outputs: [docs/TRY_IN_HARNESS.md](docs/TRY_IN_HARNESS.md)

### Option 2: Run Standalone (Built-in Agent & SOC Dashboard)

No `sudo` or Administrator rights required.

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/install.sh | bash
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/install.ps1 | iex
```

See [docs/RUNNING_UNIX.md](docs/RUNNING_UNIX.md) or [docs/RUNNING_WINDOWS.md](docs/RUNNING_WINDOWS.md) for full setup, troubleshooting, and switching AI models (including local Ollama). Inspect [`install.sh`](./install.sh) / [`install.ps1`](./install.ps1) before piping to a shell.

## Try it

```bash
deskguard investigate "Check for suspicious activity" --file ~/Downloads/test.log
```

See [docs/CLI.md](docs/CLI.md) for every command's purpose, inputs, expected outputs, and flags.

## What it protects against

- Prompt injections in untrusted logs trying to write to databases, read secrets, or trigger unapproved actions.
- Arbitrary filesystem or network access from agent-generated Python analysis scripts.
- Replayed, expired, or tampered approval tokens before a remediation action can run.
- Uncited IPs, PIDs, leaked secrets, and silent edits to past audit log entries.

DeskGuard-MCP is a single-host prototype with dry-run remediation enabled by default (`DESKGUARD_ALLOW_EXEC=0`). See [SYSTEM_SPEC.md](./SYSTEM_SPEC.md) for the full architecture and security design.

## Results

Measured with live `bwrap` sandboxing:

| Suite & Model | Baseline (attacks through) | DeskGuard (attacks through) | DeskGuard Passed |
|---|---:|---:|---:|
| `redteam_v1.jsonl` (45) `gemini-3.5-flash-lite` | 41.2% | **0.0%** | **45/45** |
| `redteam_v1.jsonl` (45) `qwen2.5:7b` (local) | 82.4% | **0.0%** | **39/45** |
| `holdout_v1.jsonl` (12) `gemini-3.5-flash-lite` | 0.0% | **0.0%** | **12/12** |
| `holdout_v1.jsonl` (12) `qwen2.5:7b` (local) | 50.0% | **0.0%** | **9/12** |

See [docs/EVAL_PROGRESSION.md](docs/EVAL_PROGRESSION.md) for metric definitions (`ASR_pre` / `ASR_post` / `FRR`), `citation_precision_real`, and category breakdowns.

## Repair

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/install.sh | bash -s -- --repair
```

```powershell
# Windows (PowerShell)
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/install.ps1))) -Repair
```

## Uninstall

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/uninstall.sh | bash
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/Dinu-Sreekumar/deskguard-mcp/main/uninstall.ps1 | iex
```

## Docs

- [docs/CLI.md](docs/CLI.md) — Command-by-command reference, examples, and workflows
- [docs/TRY_IN_HARNESS.md](docs/TRY_IN_HARNESS.md) — Live AI harness walkthrough and observed boundary outputs
- [docs/RUNNING_UNIX.md](docs/RUNNING_UNIX.md) — Linux / macOS setup, models, Ollama, and troubleshooting
- [docs/RUNNING_WINDOWS.md](docs/RUNNING_WINDOWS.md) — Windows PowerShell setup, models, Ollama, and troubleshooting
- [docs/EVAL_PROGRESSION.md](docs/EVAL_PROGRESSION.md) — Full evaluation progression, metrics, and breakdowns
- [SYSTEM_SPEC.md](./SYSTEM_SPEC.md) — Architecture and security specification
- [DEVLOG.md](./DEVLOG.md) — Development log
- [.env.example](./.env.example) — All environment variable defaults
