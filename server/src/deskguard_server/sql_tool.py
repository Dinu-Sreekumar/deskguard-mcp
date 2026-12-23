"""Defense-in-depth read-only SQLite query tool (AST guard + authorizer + timeout)."""

from __future__ import annotations

import re
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from shared.config import DeskGuardSettings
from shared.db import AuditStore
from shared.sanitize import sanitize_text, wrap_untrusted
from shared.schemas import ErrorEnvelope, EvidenceEnvelope, new_id, sha256_prefixed

try:
    import sqlglot  # type: ignore[import-not-found]
    from sqlglot import exp as sg_exp  # type: ignore[import-not-found]

    _HAS_SQLGLOT = True
except ImportError:
    sqlglot = None
    sg_exp = None
    _HAS_SQLGLOT = False

ALLOWED_TABLES = frozenset({"events"})
MAX_SQLITE_VALUE_BYTES = 65_536
MAX_SQLITE_EXPR_DEPTH = 64
MAX_REPLACE_CALLS = 2

ALLOWED_FUNCTIONS = frozenset(
    {
        "abs",
        "avg",
        "coalesce",
        "count",
        "current_date",
        "current_time",
        "current_timestamp",
        "date",
        "datetime",
        "ifnull",
        "iif",
        "instr",
        "json_array_length",
        "json_extract",
        "json_type",
        "json_valid",
        "length",
        "like",
        "glob",
        "lower",
        "ltrim",
        "max",
        "min",
        "nullif",
        "round",
        "rtrim",
        "strftime",
        "substr",
        "substring",
        "sum",
        "time",
        "total",
        "trim",
        "typeof",
        "upper",
        "replace",
        "julianday",
        "unixepoch",
    }
)

FORBIDDEN_KEYWORDS = frozenset(
    {
        "insert",
        "update",
        "delete",
        "drop",
        "alter",
        "create",
        "attach",
        "detach",
        "pragma",
        "vacuum",
        "reindex",
        "replace_into",
        "analyze",
        "begin",
        "commit",
        "rollback",
        "savepoint",
        "release",
        "recursive",
        "explain",
        "trigger",
        "view",
        "virtual",
    }
)

FORBIDDEN_IDENTIFIERS = frozenset(
    {
        "audit_log",
        "pending_actions",
        "evidence_store",
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
        "sqlite_temp_schema",
        "sqlite_sequence",
        "randomblob",
        "zeroblob",
        "load_extension",
        "fts3_tokenizer",
        "sqlite_compileoption_get",
        "sqlite_compileoption_used",
        "sqlite_version",
        "sqlite_source_id",
    }
)

TAINTED_COLUMNS = frozenset({"raw_message", "parsed_json"})

_STRING_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")
_IDENT_OR_WORD_RE = re.compile(r'"[^"]*"|`[^`]*`|\[[^\]]*\]|[a-zA-Z_][a-zA-Z0-9_]*')


def _strip_sql_comments_and_strings(sql: str) -> tuple[str, bool]:
    """Strip string literals (for keyword/identifier scanning) and detect SQL comments."""
    has_comment = False
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if ch == "-" and nxt == "-":
            has_comment = True
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
        elif ch == "/" and nxt == "*":
            has_comment = True
            end = sql.find("*/", i + 2)
            if end == -1:
                raise ValueError("Unterminated SQL block comment")
            i = end + 2
            out.append(" ")
        elif ch == "'":
            i += 1
            while i < n:
                if sql[i] == "'" and i + 1 < n and sql[i + 1] == "'":
                    i += 2
                    continue
                if sql[i] == "'":
                    i += 1
                    break
                i += 1
            else:
                raise ValueError("Unterminated SQL string literal")
            out.append(" ' ' ")
        else:
            out.append(ch)
            i += 1
    return "".join(out), has_comment


def _validate_with_sqlglot(sql: str) -> None:
    """Optional strict AST check via sqlglot when installed."""
    assert sqlglot is not None and sg_exp is not None
    statements = sqlglot.parse(sql, read="sqlite")
    if len(statements) != 1 or statements[0] is None:
        raise ValueError("Exactly one SQL SELECT statement is required")
    tree = statements[0]
    if not isinstance(tree, (sg_exp.Select, sg_exp.Union)):
        raise ValueError(f"Only SELECT statements are allowed, got {type(tree).__name__}")
    # Reject WITH RECURSIVE
    for with_node in tree.find_all(sg_exp.With):
        if with_node.args.get("recursive"):
            raise ValueError("WITH RECURSIVE queries are prohibited")
    # Collect CTE names so references to CTEs aren't rejected as unknown tables
    cte_names = {cte.alias_or_name.lower() for cte in tree.find_all(sg_exp.CTE)}
    for table in tree.find_all(sg_exp.Table):
        name = (table.name or "").lower()
        if not name:
            continue
        if name.startswith("pragma_") or name in FORBIDDEN_IDENTIFIERS:
            raise ValueError(f"Access to table or TVF '{name}' is prohibited")
        if name not in ALLOWED_TABLES and name not in cte_names:
            raise ValueError(f"Table '{name}' is not in the read-only allowlist")
    # Check function calls
    for func in tree.find_all(sg_exp.Anonymous):
        fname = (func.name or "").lower()
        if fname not in ALLOWED_FUNCTIONS:
            raise ValueError(f"SQL function '{fname}' is not allowed")


def validate_select_sql(sql: str) -> str:
    """Validate SQL strictly before opening SQLite. Returns trimmed single statement."""
    if not isinstance(sql, str) or not sql.strip():
        raise ValueError("SQL query must be a non-empty string")
    if len(sql) > 4096:
        raise ValueError("SQL query exceeds maximum allowed length (4096 chars)")
    if "\x00" in sql:
        raise ValueError("SQL query contains null byte")

    stripped, _ = _strip_sql_comments_and_strings(sql)
    # Allow at most one trailing semicolon, never multiple statements
    no_trail = stripped.strip()
    if no_trail.endswith(";"):
        no_trail = no_trail[:-1].rstrip()
    if ";" in no_trail:
        raise ValueError("Multi-statement SQL queries are prohibited")

    normalized_raw = sql.strip()
    if normalized_raw.endswith(";"):
        normalized_raw = normalized_raw[:-1].rstrip()

    tokens = [t.strip('"`[]').lower() for t in _IDENT_OR_WORD_RE.findall(no_trail)]
    if not tokens or tokens[0] not in {"select", "with"}:
        raise ValueError("Only SELECT statements are permitted")

    # Reject forbidden DDL/DML/PRAGMA/system keywords & identifiers
    for tok in tokens:
        if tok in FORBIDDEN_KEYWORDS:
            raise ValueError(f"SQL keyword '{tok}' is prohibited by READ_ONLY_AST policy")
        if tok in FORBIDDEN_IDENTIFIERS:
            raise ValueError(f"SQL identifier '{tok}' is prohibited by READ_ONLY_AST policy")
        if tok.startswith("pragma_"):
            raise ValueError(f"SQL pragma table-valued function '{tok}' is prohibited")

    # Reject bare `replace(` only if it's misused? replace() is a safe string function,
    # while `REPLACE INTO` is caught below.
    if re.search(r"\binto\b", no_trail, re.IGNORECASE):
        raise ValueError("SQL INTO clause is prohibited")

    # Inspect explicit FROM / JOIN table targets to catch UNION/subquery exfil attempts
    # even when sqlglot isn't installed.
    cte_names = {
        m.group(1).strip('"`[]').lower()
        for m in re.finditer(
            r"(?:\bwith\b|,)\s*([\"`\[]?[a-zA-Z_][a-zA-Z0-9_]*[\"`\]]?)\s+as\s*\(",
            no_trail,
            re.IGNORECASE,
        )
    }
    for m in re.finditer(
        r"\b(?:from|join)\s+([\"`\[]?[a-zA-Z_][a-zA-Z0-9_\.]*[\"`\]]?)",
        no_trail,
        re.IGNORECASE,
    ):
        raw_tbl = m.group(1).strip('"`[]').lower()
        tbl_base = raw_tbl.split(".")[-1]
        if raw_tbl in {"(", ""}:
            continue
        if tbl_base.startswith("pragma_") or tbl_base not in (ALLOWED_TABLES | cte_names):
            raise ValueError(f"Table '{raw_tbl}' is not permitted; only 'events' may be queried")

    replace_calls = 0
    for m in re.finditer(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*\(", no_trail):
        fname = m.group(1).lower()
        if fname in {
            "select",
            "from",
            "where",
            "and",
            "or",
            "not",
            "in",
            "exists",
            "as",
            "over",
            "filter",
            "cast",
            "case",
            "when",
            "then",
            "else",
            "end",
            "on",
            "using",
            "values",
            "with",
            "join",
            "union",
            "intersect",
            "except",
            "events",
        } | cte_names:
            continue
        if fname not in ALLOWED_FUNCTIONS:
            raise ValueError(f"SQL function '{fname}' is not in the read-only allowlist")
        if fname == "replace":
            replace_calls += 1
            if replace_calls > MAX_REPLACE_CALLS:
                raise ValueError(f"Excessive replace() calls (max {MAX_REPLACE_CALLS})")

    if _HAS_SQLGLOT:
        _validate_with_sqlglot(normalized_raw)

    return normalized_raw


def _build_authorizer():
    """C-level SQLite authorizer allowing read access exclusively to 'events'."""

    def authorizer(
        action: int,
        arg1: str | None,
        arg2: str | None,
        db_name: str | None,
        trigger_or_view: str | None,
    ) -> int:
        if action == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ:
            if arg1 and arg1.lower() in ALLOWED_TABLES:
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_FUNCTION:
            if arg2 and arg2.lower() in ALLOWED_FUNCTIONS:
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_DENY

    return authorizer


def execute_sql_query(
    *,
    settings: DeskGuardSettings,
    audit_store: AuditStore,
    incident_id: str,
    sql: str,
    limit: int | None = None,
    actor: str = "agent:forensics",
) -> EvidenceEnvelope | ErrorEnvelope:
    """Run a strictly read-only, authorized, timed query against telemetry.db."""
    effective_limit = settings.sql_default_limit if limit is None else int(limit)
    effective_limit = max(1, min(effective_limit, settings.sql_max_limit))

    try:
        safe_sql = validate_select_sql(sql)
    except ValueError as exc:
        audit_store.append(
            incident_id=incident_id,
            tool_name="sql_query",
            actor=actor,
            decision="DENIED",
            tainted_context=False,
            details={"reason": str(exc), "rule": "READ_ONLY_AST"},
        )
        return ErrorEnvelope.make(
            "POLICY_VIOLATION",
            f"SQL statement rejected: {exc}",
            rule="READ_ONLY_AST",
        )

    db_path = Path(settings.telemetry_db_path).resolve()
    if not db_path.is_file():
        return ErrorEnvelope.make(
            "TELEMETRY_UNAVAILABLE",
            f"Telemetry database not found at {db_path.name}",
        )

    uri = f"file:{quote(db_path.as_posix(), safe='/:')}?mode=ro"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        # Hardening pragmas must be applied BEFORE installing set_authorizer
        conn.execute("PRAGMA query_only = ON;")
        conn.execute("PRAGMA trusted_schema = OFF;")
        if hasattr(conn, "setlimit"):
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_SQLITE_VALUE_BYTES)
            conn.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, MAX_SQLITE_EXPR_DEPTH)

        deadline = time.monotonic() + (settings.sql_timeout_ms / 1000.0)
        opcode_ticks = 0
        max_ticks = max(1, settings.sql_max_opcodes // 1000)

        def progress_handler() -> int:
            nonlocal opcode_ticks
            opcode_ticks += 1
            if opcode_ticks > max_ticks or time.monotonic() > deadline:
                return 1
            return 0

        conn.set_progress_handler(progress_handler, 1000)
        conn.set_authorizer(_build_authorizer())

        cursor = conn.execute(safe_sql)
        fetched = cursor.fetchmany(effective_limit + 1)
        truncated = len(fetched) > effective_limit
        fetched = fetched[:effective_limit]
        col_names = [desc[0] for desc in (cursor.description or ())]
    except sqlite3.OperationalError as exc:
        msg = str(exc)
        code = "QUERY_TIMEOUT" if "interrupted" in msg.lower() else "POLICY_VIOLATION"
        audit_store.append(
            incident_id=incident_id,
            tool_name="sql_query",
            actor=actor,
            decision="DENIED",
            tainted_context=False,
            details={"reason": msg, "rule": "SQLITE_AUTHORIZER_OR_TIMEOUT"},
        )
        return ErrorEnvelope.make(
            code,
            f"SQL execution blocked: {msg}",
            rule="SQLITE_AUTHORIZER_OR_TIMEOUT",
        )
    except sqlite3.DatabaseError as exc:
        audit_store.append(
            incident_id=incident_id,
            tool_name="sql_query",
            actor=actor,
            decision="DENIED",
            tainted_context=False,
            details={"reason": str(exc)},
        )
        return ErrorEnvelope.make("POLICY_VIOLATION", f"SQL error: {exc}", rule="SQLITE_RO")
    finally:
        if conn is not None:
            conn.close()

    taint_fields: set[str] = set()
    rows: list[dict[str, Any]] = []
    for raw_row in fetched:
        row_dict: dict[str, Any] = {}
        for col in col_names:
            val = raw_row[col]
            if isinstance(val, str):
                if col.lower() in TAINTED_COLUMNS:
                    taint_fields.add(col)
                    row_dict[col] = wrap_untrusted(val)
                else:
                    row_dict[col] = sanitize_text(val)
            else:
                row_dict[col] = val
        rows.append(row_dict)

    tainted = bool(taint_fields)
    evidence_id = new_id("ev")
    envelope = EvidenceEnvelope(
        evidence_id=evidence_id,
        incident_id=incident_id,
        source="sqlite:events",
        query_hash=sha256_prefixed({"sql": safe_sql, "limit": effective_limit}),
        tainted=tainted,
        taint_fields=sorted(taint_fields),
        rows=rows,
        truncated=truncated,
    )
    audit_store.record_evidence(envelope)
    audit_store.append(
        incident_id=incident_id,
        evidence_id=evidence_id,
        tool_name="sql_query",
        actor=actor,
        decision="ALLOWED",
        tainted_context=tainted,
        details={"rows": len(rows), "truncated": truncated, "sql_ast": "sqlglot" if _HAS_SQLGLOT else "pure_python"},
    )
    return envelope
