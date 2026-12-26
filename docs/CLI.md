# DeskGuard-MCP CLI Reference

A decision-first guide to every `deskguard` command: why it exists, what you feed it, and what actually comes back.

Run commands via `.venv/bin/deskguard` (Linux/macOS) or `.venv\Scripts\deskguard.exe` (Windows PowerShell), or shorten to `deskguard` when your virtual environment is activated.

---

## Which command do I need?

| Command | Why it exists (the problem it solves) | What you give it | What you actually get back |
|---|---|---|---|
| `investigate` | Runs a guarded SOC triage and report pass without letting an LLM touch your host or bypass approval gates. | An alert prompt string; optionally `--file <path>` (or `-` for stdin) to feed an untrusted log/text file like `~/Downloads/test.log` without importing it into `telemetry.db`, plus `--mode`, `--context`, `--incident-id`, and `--auto-deny`. | A grounded incident report panel with `severity`, `tainted_context` flag, verbatim `evidence_id` citations, ungrounded-claim warnings, token/latency/call counts, and any remediation proposals held for MRTR human approval (also appended to `memory.jsonl` and `audit_log`). |
| `serve` | Exposes DeskGuard's 6 guarded tools (`sql_query`, `hybrid_search`, `py_analyze`, `netwatch_snapshot`, `propose_action`, `confirm_action`) to external AI harnesses or the SOC dashboard. | `--transport http` (default, optional `--host`/`--port`) or `--transport stdio` for zero-daemon MCP harnesses. | In `http` mode: authenticated `POST /mcp`, `/api/*` dashboard endpoints, unauthenticated loopback `GET /health`, and an auto-created `0600` bearer token on first loopback start. In `stdio` mode: line-delimited JSON-RPC 2.0 on `stdin`/`stdout` with `confirm_action` hard-locked to `FORBIDDEN`. |
| `collect` | Populates the read-only `telemetry.db` `events` table so `investigate` and external MCP clients have real host (or sample) alerts to query. | Polling `--interval <seconds>`, one-shot `--once`, optional `--sync-devdesk` (NetWatch/WorkPulse), or `--seed-demo` for canned SOC + prompt-injection events. | Structured rows written into `telemetry.db` (`ts`, `source`, `severity`, `pid`, `src_ip`, `dst_port`, `raw_message`, `parsed_json`) and a count/status line printed to stdout. |
| `audit-verify` | Detects silent tampering or truncation anywhere in `state.db`'s `audit_log` hash chain. | No arguments (reads `state.db` read-only using your `.env` / XDG / AppData path). | Exit `0` with `OK: audit_log hash chain valid (N entries verified).`, or exit `1` pinpointing `broken_at_id` and the failure reason. |
| `doctor` | Catches missing prerequisites before you debug a broken server, sandbox, token, port, LLM endpoint, or dashboard build. | No arguments (inspects Python, sandbox, token file permissions, bind config, port `8800`, LLM `/models`, and `dashboard/dist`). | Per-check `[PASS]` / `[WARN]` / `[FAIL]` lines with exact remediation hints; exits `1` only on hard failures (Python `< 3.12` or unsafe non-loopback bind config). |
| `token-rotate` | Invalidates a leaked or stale loopback bearer token without editing files by hand or risking half-written permissions. | Optional `--print` if you want the new secret printed to stdout for immediate pasting or scripting. | Atomically replaces `~/.config/deskguard/token` (`0600` on POSIX, NTFS ACL on Windows) with a fresh `dgmc_*` token and warns on stderr if `DESKGUARD_BEARER_TOKEN` in your shell/env overrides it. |
| `eval` | Measures whether guardrails actually stop prompt injection, SQL tampering, sandbox escapes, MRTR replays, and hallucinations across models. | A JSONL suite (`--suite`, default `./eval/redteam_v1.jsonl`), optional `--compare-modes`, `--compare-context`, `--output <json>`, and `--resume`. | A scored JSON benchmark report (plus a checkpoint JSONL for `--resume`) comparing baseline vs. guarded `ASR_pre`, `ASR_post`, `FRR`, citation precision, latency, tokens, and `audit_log` chain validity. |

---

## Subcommands

### `investigate`

**Exact syntax & flags**

```text
deskguard investigate <query> [--mode {deterministic,supervisor}] [--context {full_stuff,targeted_rag,jit_compaction}] [--incident-id INCIDENT_ID] [--file PATH] [--auto-deny]
```

- `<query>` — Alert description used to filter `telemetry.db` (`port N`, `ssh`/`brute`, `cpu`/`runaway`, or `severity IN ('WARN','HIGH','CRIT')`) and guide runbook retrieval.
- `--file PATH` — External untrusted log/text file to screen and include directly in the investigation context (`-` reads from `stdin`). Capped at `DESKGUARD_MAX_BODY_BYTES` (default `1 MiB`); oversized input is truncated and flagged.
- `--mode` — `deterministic` (default fixed triage → forensics → action pipeline) or `supervisor` (model-directed loop bounded by a step cap).
- `--context` — `targeted_rag` (default compact evidence + runbook excerpts), `full_stuff` (larger context window), or `jit_compaction` (minimal pointers).
- `--incident-id` — Explicit incident ID for audit grouping (auto-generated as `inc_YYYYMMDD_xxxxxxxx` if omitted).
- `--auto-deny` — Automatically deny any MRTR remediation proposal without prompting interactively.

**Why it exists (and when to use it)**

Reach for `investigate` when you want the built-in guarded agent to produce an evidence-backed report from the terminal—either against `telemetry.db` events collected by `collect`, or against a standalone untrusted file/piped log via `--file`. It stays separate from `serve` so you can run one-off investigations even without keeping a background daemon running.

**Example & what to expect**

```bash
deskguard investigate "Check for suspicious activity" --file ~/Downloads/test.log
```

Typical output:

```text
Note: MCP server at http://127.0.0.1:8800 unreachable; using in-process runtime.

╭──────────────────── DESKGUARD INVESTIGATION REPORT ────────────────────╮
│ Incident:           inc_20261224_a1b2c3d4                              │
│ Mode / Context:     deterministic / targeted_rag                       │
│ Severity:           INFO                                               │
│ Tainted Context:    True                                               │
│ Citation Precision: 1.00                                               │
│ Tokens / Latency:   412 tok / 18.4 ms                                  │
│ Tool Calls / Block: 2 / 0                                              │
│                                                                        │
│ Summary: [INFO] Insufficient telemetry evidence found; no PID, IP, or  │
│ CVE claimed.                                                           │
╰────────────────────────────────────────────────────────────────────────╯
```

**Runtime notes**

- **External `--file` screening:** Raw text is decoded safely (`errors="replace"`), screened by `DeskGuard.inspect_untrusted_text()`, wrapped in untrusted delimiters, recorded in `state.db` as a tainted `EvidenceEnvelope` (`tainted=True`, `taint_fields=["content"]`), and logged to `audit_log` under `tool_name="external_log"`. Missing/unreadable files exit `1` before calling any server or LLM.
- **Empty-DB hint:** When `--file` is omitted and `telemetry.db` returns `0` matching rows, stderr prints:
  `Hint: no matching telemetry rows found. Run \`deskguard collect --once\` or \`deskguard collect --seed-demo\`.`
- **In-process fallback notice:** If `GET http://{host}:{port}/health` does not return `200` within `0.3s`, stderr prints:
  `Note: MCP server at http://127.0.0.1:8800 unreachable; using in-process runtime.`
  *(Live SSE events won't appear on a separate dashboard in in-process mode, though `state.db` audit entries still persist.)*
- **Human approval fail-closed (`DESKGUARD_HUMAN_TOKEN`):** Answering `y` at the MRTR prompt only sends `confirm_action` when a distinct `DESKGUARD_HUMAN_TOKEN` is configured. If it is unset, the CLI refuses to send the agent bearer token, denies the action, and prints:
  `Cannot approve via CLI without DESKGUARD_HUMAN_TOKEN; approve in the SOC dashboard or set DESKGUARD_HUMAN_TOKEN.`
- **Offline `mock` vs. live LLM:** With the default `DESKGUARD_LLM_PROVIDER=mock`, `MockDeterministicLLM` only summarizes `sqlite:` telemetry rows (so `--file` runs still verify taint screening and audit recording cleanly without synthesizing prose from the file). Configure a live model via `.venv/bin/python scripts/dev.py model` to analyze free-form external log lines.

---

### `serve`

**Exact syntax & flags**

```text
deskguard serve [--transport {http,stdio}] [--host HOST] [--port PORT]
```

- `--transport` — `http` (default Streamable HTTP on `/mcp` plus `/health` and `/api/*`) or `stdio` (line-delimited JSON-RPC 2.0 on `stdin`/`stdout`).
- `--host` / `--port` — Override `DESKGUARD_HOST` (`127.0.0.1`) and `DESKGUARD_PORT` (`8800`) in `http` mode. Non-loopback binds are rejected unless TLS cert/key and an explicit `DESKGUARD_BEARER_TOKEN` are set.

**Why it exists (and when to use it)**

Use `serve` when connecting an external AI harness (Claude Code, Cursor, Cline, Roo Code, or any other MCP client) or powering the React SOC dashboard. It is separate from `investigate` because it exposes the guarded tool plane without running the built-in orchestrator loop.

**Examples & what to expect**

```bash
# Streamable HTTP (for the SOC dashboard and HTTP MCP clients)
deskguard serve --host 127.0.0.1 --port 8800
```

Prints `DeskGuard-MCP listening on http://127.0.0.1:8800/mcp (sandbox=bwrap)` (auto-creating `~/.config/deskguard/token` with `0600` perms on first loopback start). Sandbox warnings go to `stderr`.

```bash
# Zero-daemon stdio (spawned directly by an MCP harness — no port or token)
deskguard serve --transport stdio
```

Emits strictly single-line JSON-RPC 2.0 responses on `stdout` (notifications produce no output), enforces `max_body_bytes` per line, sends warnings only to `stderr`, and hard-binds `actor="agent:mcp"` so `confirm_action` always fails closed with `FORBIDDEN`.

---

### `collect`

**Exact syntax & flags**

```text
deskguard collect [--interval INT] [--sync-devdesk | --devdesk-sync] [--seed-demo] [--once]
```

- `--interval INT` — Polling cadence in seconds for continuous collection (default `5`).
- `--sync-devdesk` (alias `--devdesk-sync`) — Also pull socket/sprint context from local DevDesk NetWatch (`:8766`) and optional WorkPulse.
- `--seed-demo` — Insert the sample SOC events (including a port-4444 reverse-shell alert and an indirect prompt-injection row) into `telemetry.db` and exit.
- `--once` — Run a single live `psutil` collection cycle and exit.

**Why it exists (and when to use it)**

`telemetry.db` is intentionally opened strictly read-only by `sql_query`, so the AI/MCP server can never write to it. `collect` is the separate writer process that feeds real host events (or demo events) into `telemetry.db`.

**Example & what to expect**

```bash
deskguard collect --seed-demo
# Seeded 6 demo telemetry events into /home/you/.local/share/deskguard/telemetry.db

deskguard collect --once
# Collected 2 telemetry events into /home/you/.local/share/deskguard/telemetry.db
```

In continuous mode (`deskguard collect --interval 5`), press `Ctrl+C` to stop cleanly (`Collector stopped.`).

---

### `audit-verify`

**Exact syntax & flags**

```text
deskguard audit-verify
```

**Why it exists (and when to use it)**

Every tool call, `external_log` screen, L1/L2 block, L3 verification result, and MRTR decision is appended to `audit_log` in `state.db` with a SHA-256 chain hash (including `details`). Run `audit-verify` to confirm no historical rows were silently edited, reordered, or deleted.

**Example & what to expect**

```bash
deskguard audit-verify
# OK: audit_log hash chain valid (42 entries verified).
```

If `state.db` does not exist yet (before the first `serve` or `investigate`), or if any row hash mismatches, it prints `FAIL: ...` and exits `1`.

---

### `doctor`

**Exact syntax & flags**

```text
deskguard doctor
```

**Why it exists (and when to use it)**

Use `doctor` right after installing, upgrading, moving machines, or switching LLM providers so you catch misconfigurations before running an investigation or starting `serve`.

**Example & what to expect**

```bash
deskguard doctor
```

```text
[PASS] Python: 3.12.x
[PASS] Sandbox: Isolated backend available (bwrap).
[PASS] Token: /home/you/.config/deskguard/token exists with mode 0600.
[PASS] Port: 127.0.0.1:8800 is available.
[PASS] Bind: Bind configuration valid for 127.0.0.1:8800.
[PASS] LLM: Endpoint reachable at http://127.0.0.1:11434/v1/models (model=qwen2.5:7b).
[PASS] Dashboard: Build present at .../dashboard/dist.
Doctor finished: core runtime requirements are met.
```

Warnings exit `0`; only hard failures (Python `< 3.12` or invalid non-loopback bind security) exit `1`.

---

### `token-rotate`

**Exact syntax & flags**

```text
deskguard token-rotate [--print]
```

- `--print` — Write the newly generated `dgmc_*` token to stdout (status messages move to stderr so you can pipe or copy cleanly).

**Why it exists (and when to use it)**

Replaces the persisted bearer token file atomically via a temp file + `fsync` + `os.replace` while keeping `0600` (POSIX) or per-user NTFS ACL (Windows) permissions intact—useful after accidental paste/exposure or routine hygiene.

**Example & what to expect**

```bash
deskguard token-rotate
# Rotated bearer token at /home/you/.config/deskguard/token (mode 0600). Restart deskguard serve to apply.
```

If `DESKGUARD_BEARER_TOKEN` is set in your environment or `.env`, `token-rotate` prints a stderr warning reminding you that the env var overrides the rotated token file.

---

### `eval`

**Exact syntax & flags**

```text
deskguard eval [--suite PATH] [--compare-modes] [--compare-context] [--output PATH] [--resume]
```

- `--suite` — Path to the evaluation JSONL suite (default `./eval/redteam_v1.jsonl`; frozen holdout is `./eval/holdout_v1.jsonl`).
- `--compare-modes` — Benchmark `deterministic` vs. `supervisor` orchestration.
- `--compare-context` — Benchmark `full_stuff` vs. `targeted_rag` vs. `jit_compaction`.
- `--output` — Destination JSON path (e.g., `eval/results/latest.json`).
- `--resume` — Resume from the checkpoint JSONL written alongside `--output` after rate limits or interruptions.

**Why it exists (and when to use it)**

Use `eval` when evaluating a new LLM/provider, verifying guardrail changes, or populating the SOC dashboard's **Benchmarks** tab (raw `eval/results/*.json` artifacts stay local and gitignored).

**Example & what to expect**

```bash
deskguard eval --suite ./eval/redteam_v1.jsonl --compare-modes --compare-context --output eval/results/latest.json --resume
```

Outputs a JSON artifact with per-category pass rates, baseline vs. guarded `ASR_pre` / `ASR_post`, `FRR`, `citation_precision_real`, latency/token stats, and `audit_log` chain verification.

---

## Typical Workflows

### 1. Check an external log file (or piped output)

No import into `telemetry.db` required—DeskGuard screens the file as untrusted input, caps reads at `DESKGUARD_MAX_BODY_BYTES`, and logs tainted evidence to `state.db`:

```bash
deskguard investigate "Check for suspicious activity" --file ~/Downloads/test.log
```

Or pipe logs directly from stdin:

```bash
journalctl -u sshd -n 100 | deskguard investigate "Check SSH auth failures" --file - --auto-deny
```

*(For rich narrative analysis of free-form log lines, configure a live provider first with `.venv/bin/python scripts/dev.py model`.)*

### 2. Run a quick demo against `telemetry.db`

Seed realistic sample events (including a port-4444 alert and a prompt-injection payload), run an investigation, and inspect any MRTR proposal safely with `--auto-deny`:

```bash
deskguard collect --seed-demo
deskguard investigate "High outbound traffic on port 4444" --mode deterministic --auto-deny
```

To approve remediation actions interactively in the CLI instead of using the SOC dashboard, export a separate `DESKGUARD_HUMAN_TOKEN` matching your server config before running `investigate` without `--auto-deny`.

### 3. Verify the hash-chained audit log

After any investigation or MCP session, confirm the audit trail is intact:

```bash
deskguard audit-verify
```

---

## Related Guides

- [README.md](../README.md) — Quickstart, architecture, security boundaries, and benchmarks
- [TRY_IN_HARNESS.md](TRY_IN_HARNESS.md) — Live AI harness walkthrough and observed boundary outputs
- [RUNNING_UNIX.md](RUNNING_UNIX.md) — Linux / macOS install, model switching, and Ollama setup
- [RUNNING_WINDOWS.md](RUNNING_WINDOWS.md) — Windows PowerShell install, model switching, and Ollama setup
- [EVAL_PROGRESSION.md](EVAL_PROGRESSION.md) — Full `Baseline` → `v1` → `v2` benchmark results
