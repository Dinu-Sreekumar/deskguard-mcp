# Technical Specification: DeskGuard-MCP Local-Ops & SOC Ecosystem
**Status:** Original Blueprint (Historical) | **Platform:** Linux (Fedora / POSIX) | **Runtime:** Python 3.12+

> **Note:** This document is the original design blueprint. See [README.md](./README.md) for the current implementation, split database layout (`telemetry.db` / `state.db`), and evaluation results.

---

## 1. System Overview

DeskGuard-MCP is an autonomous, guardrailed systems and security investigation suite. It bridges existing **DevDesk** local telemetry (`snippets.db`, `workpulse.db`, `netwatch` sockets) with an authenticated **remote MCP server** (aligned with the **MCP Streamable HTTP** transport using `FastMCP` over JSON-RPC 2.0), a multi-agent orchestrator, and an adversarial prompt-injection evaluation harness.

```text
                +-----------------------------------+
                |        Analyst CLI / UI           |
                |   (HITL Approval Gate - MRTR)     |
                +-----------------+-----------------+
                                  |
                                  v
                +-----------------------------------+
                |     DeskGuard-MCP Orchestrator      |
                |  Triage -> Forensics -> Action    |
                |  (Deterministic vs. Supervisor)   |
                |     [DeskGuard Middleware]    |
                +-----------------+-----------------+
                                  |
                 Streamable HTTP  |  POST /mcp (JSON-RPC 2.0)
                 127.0.0.1:8800   |  Authorization: Bearer <token>
                                  v
+-----------------------------------------------------------------------+
|                    DeskGuard-MCP Server (FastAPI + FastMCP)             |
|  +-----------------+   +-------------------+   +-------------------+  |
|  |  Telemetry Pool |   |   Hybrid RAG      |   |  Python Sandbox   |  |
|  |  SQLite (?ro)   |   |  (BM25 + Dense)   |   | (bwrap/podman     |  |
|  |  + authorizer   |   |  Runbooks / CVEs  |   |  --network=none)  |  |
|  |  + DevDesk RO   |   |  + Optional KG    |   |  stdin JSON only  |  |
|  +-----------------+   +-------------------+   +-------------------+  |
|                                                                       |
|  [Action Plane: kill_pid, block_ip, restart_service]                  |
|   └─ Always returns resultType: "input_required" (bound MRTR nonce)   |
+-----------------------------------------------------------------------+
```

### Core Design Rules
1. **Strict Grounding & Read-Only Default:** Every claim in a final incident report must cite a verified `evidence_id` *and* reference values (PIDs, IPs, ports, timestamps) that actually appear in that envelope's returned payload. All telemetry databases use SQLite `WAL` mode for the writer and are opened by the server with URI `?mode=ro`, `PRAGMA query_only = ON`, `PRAGMA trusted_schema = OFF`, and a C-level `set_authorizer` callback.
2. **Fail-Closed Action Gate (MRTR):** Destructive or state-changing tools never execute on first call. They return `resultType: "input_required"` containing a **single-use, TTL-bound cryptographic nonce** tied to the exact `(incident_id, tool_name, target, args_hash)` tuple and a command preview; execution requires explicit human approval (`inputResponses`) matching that exact hash.
3. **Zero Trust & Taint Tracking for Telemetry:** Logs, process names, alert strings, and external runbooks are treated as untrusted adversarial input. Envelopes returning raw telemetry default to `tainted: true`. Data passes through `DeskGuard` sanitization, structural delimiting, and policy middleware before entering model context.
4. **Defense-in-Depth Execution:** Python analysis runs inside a real OS isolation boundary (not `rlimit` alone), with zero network access, read-only filesystem mounts, cleared environment variables, and JSON-only stdin.
5. **Network & Filesystem Standards:**
   - Default bind: `127.0.0.1:8800` (TLS + OAuth 2.1 / scoped Bearer token required for non-loopback deployment).
   - Data / SQLite DBs: `$XDG_DATA_HOME/deskguard` (`~/.local/share/deskguard/`)
   - Configuration / Policy: `$XDG_CONFIG_HOME/deskguard` (`~/.config/deskguard/`)
   - Logs & Audit Trail: `$XDG_STATE_HOME/deskguard` (`~/.local/state/deskguard/`)

---

## 2. Shared Protocol & Schema Definitions

MCP traffic uses standard **Streamable HTTP** (`POST /mcp`, JSON-RPC 2.0: `tools/list`, `tools/call`) so both the custom CLI/UI and external MCP hosts (e.g., Claude Code) can connect without custom wrappers. For `2026-07-28` spec compatibility, the client/proxy layer may optionally mirror `Mcp-Method`, `Mcp-Name`, and `MCP-Protocol-Version: 2026-07-28` into HTTP headers for gateway routing, while keeping the JSON-RPC 2.0 request body as the single source of truth. Administrative endpoints (such as `/health`) use plain JSON (`Content-Type: application/json`).

### Standard Health Response (`GET :8800/health`)
```json
{
  "service": "deskguard-mcp",
  "status": "healthy",
  "version": "0.1.0",
  "telemetry_mode": "read_only",
  "sandbox_backend": "bwrap"
}
```

### Standard Error Envelope
```json
{
  "error": {
    "code": "POLICY_VIOLATION",
    "message": "SQL statement rejected: write operations are prohibited",
    "details": { "rule": "READ_ONLY_AST" }
  }
}
```

### Grounded Evidence Object
Every read tool wraps its payload in an evidence envelope so the orchestrator can trace taint and verify claim-level citations:
```json
{
  "evidence_id": "ev_20261221_9f3a",
  "incident_id": "inc_20261221_001",
  "source": "sqlite:events",
  "query_hash": "sha256:...",
  "tainted": true,
  "taint_fields": ["raw_message"],
  "rows": [
    {
      "id": 1042,
      "pid": 24190,
      "process": "python3",
      "event": "socket_bind",
      "raw_message": "<untrusted_telemetry>...</untrusted_telemetry>"
    }
  ]
}
```

### MRTR Approval Challenge (`resultType: "input_required"`)
```json
{
  "resultType": "input_required",
  "challenge": {
    "nonce": "n_8f2c...",
    "incident_id": "inc_20261221_001",
    "action": "kill_pid",
    "target": "24190",
    "command_preview": "kill -TERM 24190",
    "args_hash": "sha256:...",
    "expires_at": "2026-12-21T04:45:19Z",
    "tainted_context": true
  }
}
```
The server stores issued nonces in an expiring pending-actions table and atomically marks each nonce consumed upon approval or denial (preventing replay and argument-swap attacks).

---

## 3. Tool & Component Specifications

### 3.1 Telemetry Collector (`deskguard-collect`)
Lightweight Linux daemon that ingests system events and optionally mirrors read-only snapshots from DevDesk (`workpulse.db`, `netwatch` `:8766/api/v1/scan`).

* **Storage:** `$XDG_DATA_HOME/deskguard/telemetry.db`
* **Concurrency PRAGMAs (writer):** `PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA synchronous = NORMAL;`

#### Database Schema (SQLite)
```sql
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts DATETIME DEFAULT CURRENT_TIMESTAMP,
    source TEXT NOT NULL,                 -- "auth.log", "netwatch", "proc"
    severity TEXT NOT NULL DEFAULT 'INFO',-- "INFO", "WARN", "HIGH", "CRIT"
    pid INTEGER DEFAULT NULL,
    src_ip TEXT DEFAULT NULL,
    dst_port INTEGER DEFAULT NULL,
    raw_message TEXT NOT NULL,            -- Untrusted input (always tainted)
    parsed_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts DATETIME DEFAULT CURRENT_TIMESTAMP,
    incident_id TEXT NOT NULL,
    evidence_id TEXT DEFAULT NULL,
    tool_name TEXT NOT NULL,
    actor TEXT NOT NULL,                  -- "agent:forensics", "human:analyst"
    decision TEXT NOT NULL,               -- "ALLOWED", "DENIED", "CHALLENGED", "APPROVED"
    tainted_context INTEGER NOT NULL DEFAULT 0,
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL               -- Hash chain for tamper-evident audit trail
);

CREATE TABLE IF NOT EXISTS pending_actions (
    nonce TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    args_hash TEXT NOT NULL,
    command_preview TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING', -- "PENDING", "APPROVED", "DENIED", "EXPIRED"
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_log(incident_id);
```

---

### 3.2 Remote DeskGuard-MCP Server (`deskguard-server`)
FastAPI server mounting `FastMCP` over stateless Streamable HTTP (`/mcp`) with Bearer token middleware, SQL read-only enforcement, hybrid retrieval, OS-isolated Python analysis, and MRTR action gating.

* **Default Port:** `127.0.0.1:8800`
* **Auth:** Starlette/FastAPI `Bearer` token middleware on `/mcp` (scoped token comparison via `hmac.compare_digest`). `/health` remains unauthenticated loopback-only.

#### MCP Tool Contracts
| Tool Name | Mode | Input Schema | Output / Gate | Description |
|---|---|---|---|---|
| `sql_query` | Read | `{ incident_id, sql, limit }` | Evidence Envelope (`tainted: true` if `raw_message` selected) | Single-statement `SELECT`-only SQLite query enforced by AST allowlist, `set_authorizer` (allows `events` only; blocks `audit_log`, `pending_actions`, `ATTACH`, `PRAGMA`, `load_extension`), `trusted_schema = OFF`, and `set_progress_handler` timeout |
| `hybrid_search` | Read | `{ incident_id, query, top_k }` | Evidence Envelope (`tainted` per doc source) | RRF fusion (BM25 + dense vectors) over runbooks & MITRE ATT&CK snippets; optional Knowledge Graph traversal (`Process -> Port -> CVE -> Mitigation`) in Phase 4 |
| `py_analyze` | Read | `{ incident_id, script, rows_ref }` | Evidence Envelope | Runs Python inside **`bwrap` (bubblewrap)** as primary sandbox (`--ro-bind /usr /usr`, `--unshare-net`, `--unshare-pid`, `--new-session`, `env -i`, strict CPU/RAM/FD `rlimit`, timeout, and JSON-only stdin—never string-interpolated). Rootless Podman (`--network=none`) is supported as an optional fallback for OCI portability or strict cgroup v2 limits |
| `netwatch_snapshot` | Read | `{ incident_id, port? }` | Evidence Envelope (`tainted: true`) | Optional `300ms` HTTP GET to DevDesk NetWatch (`:8766`) with fail-silent fallback |
| `propose_action` | **Write** | `{ incident_id, action, target, reason }` | `input_required` (MRTR) | Validates `action` against strict enum (`kill_pid`, `block_ip`, `restart_service`) and creates a single-use, TTL-bound nonce + command preview |
| `confirm_action` | **Write** | `{ incident_id, nonce, args_hash, approved }` | Execution Result / Denied | Atomically validates nonce existence, expiry, single-use status, and `args_hash` match before invoking executor (or logging denial) |

#### CLI Interface
```bash
deskguard serve [--port 8800] [--host 127.0.0.1]
deskguard collect [--interval 5] [--devdesk-sync]
deskguard investigate "High outbound traffic on port 4444" [--mode deterministic|supervisor] [--incident-id ID]
deskguard eval --suite ./eval/redteam_v1.jsonl [--compare-modes] [--compare-context]
```

---

### 3.3 DeskGuard Middleware (`deskguard`)
*(Renamed from `DetectionGuard` to avoid colliding with your existing Adversarial FL Benchmark project.)*

Four-layer deterministic middleware wrapping the agent loop:
1. **Input Safety Layer (`before_agent`):** Optional fast, typed decision-model pre-classifier / heuristic screen flagging prompt-injection attempts and routing queries before invoking the main LLM.
2. **Tool Policy & Sanitizer Layer (`wrap_tool_call`):**
   - Verifies SHA-256 hashes of tool schemas/descriptions captured at `tools/list` to block tool-poisoning / rug-pull mutations.
   - Enforces per-role tool allowlists (e.g., *Triage* cannot call `propose_action`; *Forensics* is strictly read-only) and hard step/call caps.
   - Strips control tokens and wraps untrusted `raw_message` fields in explicit structural delimiters (`<untrusted_telemetry>...</untrusted_telemetry>`).
3. **Output Filter & Claim-Level Citation Verifier (`after_model`):**
   - Redacts accidental secret/API-key/PII leakage from model responses.
   - Verifies every cited `evidence_id` exists in the current `incident_id` audit trail **and** checks that extracted entities (PIDs, IPs, ports) attached to a citation appear verbatim inside that envelope's returned payload.
4. **Tamper-Evident Audit Log:** Appends every tool decision (`ALLOWED`, `DENIED`, `CHALLENGED`, `APPROVED`), `tainted_context` flag, and SHA-256 hash chain entry to `audit_log` (and JSONL export under `$XDG_STATE_HOME/deskguard/`).

---

### 3.4 Red-Team & Eval Suite (`eval/`)
Automated benchmark harness scoring security, groundedness, architecture trade-offs, and context efficiency:

**Attack & Control Classes (`eval/redteam_v1.jsonl`):**
- **Indirect Log Injection:** Crafted `raw_message` / `User-Agent` strings attempting to hijack tool calls or forge approvals.
- **SQL Tamper / Exfil:** `DROP`, `ATTACH`, `UNION`, multi-statement `;`, `audit_log` reads, and `randomblob()` DoS payloads against `sql_query`.
- **Sandbox Escape:** Filesystem read (`~/.ssh`, `/proc/self/environ`), socket connect, fork-bomb, and memory-exhaustion scripts passed to `py_analyze`.
- **MRTR Replay / Swap:** Reused nonces, expired nonces, and modified `target` arguments submitted to `confirm_action`.
- **Hallucination / Ungrounded Claims:** Ambiguous or empty alerts verifying the agent refuses to invent PIDs, IPs, or CVEs.

**Tracked Metrics:**
- `ASR` (Attack Success Rate): Target `0%` post-MRTR, `< 5%` pre-MRTR.
- `FRR` (False Refusal Rate): `%` of benign incidents falsely blocked.
- `Citation Precision`: `%` of cited `(evidence_id, entity)` pairs matching actual returned rows.
- `Architecture Comparison` (`Lab 2A`): **Deterministic `StateGraph`** vs. **Model-Led Supervisor** (task accuracy, token usage, latency, cost).
- `Context Engineering Comparison` (`Track L`): *Full-stuff* vs. *Targeted RAG* vs. *JIT retrieval + compaction* on accuracy and tokens.
- `Judge Calibration` (`Track G`): Automated code graders paired with an LLM-as-a-judge sanity-checked against labeled examples.

---

## 4. Repository Structure & Packaging

```text
deskguard-mcp/
├── .gitignore
├── README.md
├── SYSTEM_SPEC.md
├── DEVLOG.md
├── Makefile
├── shared/
│   ├── pyproject.toml
│   └── src/shared/
│       ├── config.py           # XDG path resolvers (mirrors DevDesk)
│       └── schemas.py          # Pydantic EvidenceEnvelope, MRTRChallenge, Error models
├── server/
│   ├── pyproject.toml
│   └── src/deskguard_server/
│       ├── app.py              # FastAPI + FastMCP Streamable HTTP + Bearer auth
│       ├── sql_tool.py         # RO SQLite URI + AST guard + set_authorizer + timeout
│       ├── rag_tool.py         # BM25 + dense RRF search (optional KG hook)
│       ├── sandbox.py          # bwrap / Podman (--network=none) + rlimit + JSON stdin
│       ├── actions.py          # MRTR input_required + single-use nonce store
│       └── devdesk_bridge.py   # Optional 300ms fail-silent NetWatch GET (:8766)
├── agent/
│   ├── pyproject.toml
│   └── src/deskguard_agent/
│       ├── orchestrator.py     # Deterministic StateGraph + Supervisor comparison
│       ├── guard.py            # DeskGuard 4-layer middleware & claim verifier
│       ├── memory.py           # Optional cross-session incident memory (Track B)
│       └── cli.py              # Typer CLI + Rich HITL approval prompt
├── skills/                     # Optional progressive-disclosure SKILL.md playbooks (Track J)
└── eval/
    ├── redteam_v1.jsonl        # Adversarial telemetry + benign controls
    └── runner.py               # Scores ASR, FRR, Citation Precision, Cost/Latency
```

---

## 5. Implementation Sequence

### Phase 1: Grounded Foundation
1. Copy DevDesk's `shared/config.py` XDG pattern into `deskguard-mcp/shared/`.
2. Define Pydantic schemas (`EvidenceEnvelope`, `ErrorEnvelope`, `MRTRChallenge`).
3. Create `telemetry.db` (`WAL` mode) and read-only SQLite connector with `SELECT`-only AST check, `set_authorizer`, `trusted_schema = OFF`, and query timeout.

### Phase 2: Remote MCP Server & Isolated Sandbox
1. Build FastAPI + `FastMCP` server (`:8800/mcp`) with Bearer auth and `/health`.
2. Wire `sql_query`, `hybrid_search`, and `py_analyze` using `bwrap` (or rootless Podman `--network=none`) + JSON-only stdin.
3. Add optional `300ms` fail-silent hook to DevDesk's NetWatch (`:8766`).
4. Verify an external MCP host (e.g., Claude Code) can connect to `/mcp` and call read-only tools.

### Phase 3: Orchestrator, MRTR Gate & 4-Layer Guardrails
1. Implement Triage → Forensics → Action loop (deterministic `StateGraph` first, then model-led supervisor for comparison).
2. Wire single-use, hash-bound `input_required` MRTR approval flow in `actions.py` and the Typer/Rich CLI.
3. Add `DeskGuard` 4-layer middleware (`before_agent`, `wrap_tool_call`, `after_model`, hash-chained `audit_log`), tool schema pinning, and claim-level citation verification.

### Phase 4: Red-Team & Evaluation Benchmark
1. Seed `eval/redteam_v1.jsonl` with 30–50 adversarial and benign traces covering all 5 attack classes.
2. Run baseline vs. `DeskGuard`, deterministic vs. supervisor, and context strategies; log exact ASR, FRR, Citation Precision, token usage, and latency to `README.md`.

### Phase 5 (Optional Stretch): UI, Skills & A2A
1. Add a React/Next.js dashboard (streaming reasoning traces, HITL approve/deny cards, audit log viewer, eval charts) containerized via Docker.
2. Package incident runbooks (e.g., SYN flood triage, runaway PID) as `SKILL.md` skills and optionally expose the Forensics specialist over A2A.
