"""Fail-closed MRTR Action Plane with atomic, single-use, hash-bound nonces."""

from __future__ import annotations

import ipaddress
import os
import re
import sqlite3
import subprocess
from datetime import UTC, datetime, timedelta

from shared.config import DeskGuardSettings
from shared.db import AuditStore
from shared.sanitize import sanitize_text
from shared.schemas import (
    ActionExecutionResult,
    ActionType,
    ErrorEnvelope,
    MRTRChallenge,
    MRTRChallengeData,
    new_id,
    sha256_prefixed,
)

ALLOWED_ACTIONS = frozenset({"kill_pid", "block_ip", "restart_service"})
_SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9._@-]{1,64}$")
_ISO_FMT = "%Y-%m-%dT%H:%M:%SZ"


def _utc_now() -> datetime:
    return datetime.now(UTC)


def compute_args_hash(incident_id: str, action: str, target: str, reason: str) -> str:
    return sha256_prefixed(
        {
            "action": action,
            "incident_id": incident_id,
            "reason": reason,
            "target": target,
        }
    )


def validate_action_target(
    action: str,
    target: str,
    settings: DeskGuardSettings,
) -> tuple[str, list[str]]:
    """Validate action & target strictly and return (command_preview, argv)."""
    if action not in ALLOWED_ACTIONS:
        raise ValueError(f"Unsupported action '{action}'. Allowed: {sorted(ALLOWED_ACTIONS)}")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty string")
    clean_target = target.strip()

    if action == "kill_pid":
        if not re.fullmatch(r"\d+", clean_target):
            raise ValueError(f"Invalid PID target '{clean_target}'; digits only")
        pid = int(clean_target)
        if pid <= 1:
            raise ValueError("Refusing to target PID <= 1 (init/kernel)")
        if pid in {os.getpid(), os.getppid()}:
            raise ValueError("Refusing to target DeskGuard server or parent process")
        argv = ["kill", "-TERM", str(pid)]
        return f"kill -TERM {pid}", argv

    if action == "block_ip":
        try:
            if "/" in clean_target:
                net = ipaddress.ip_network(clean_target, strict=False)
                if net.is_loopback or net.is_unspecified:
                    raise ValueError(f"Refusing to block loopback/unspecified network '{clean_target}'")
                canonical = str(net)
                family = "ip" if net.version == 4 else "ip6"
            else:
                addr = ipaddress.ip_address(clean_target)
                if addr.is_loopback or addr.is_unspecified:
                    raise ValueError(f"Refusing to block loopback/unspecified IP '{clean_target}'")
                canonical = str(addr)
                family = "ip" if addr.version == 4 else "ip6"
        except ValueError as exc:
            raise ValueError(f"Invalid IP/CIDR target '{clean_target}': {exc}") from exc
        argv = ["nft", "add", "rule", "inet", "filter", "input", family, "saddr", canonical, "drop"]
        return f"nft add rule inet filter input {family} saddr {canonical} drop", argv

    # restart_service
    if not _SERVICE_NAME_RE.fullmatch(clean_target):
        raise ValueError(f"Invalid systemd service name '{clean_target}'")
    if settings.allow_exec and clean_target not in set(settings.service_allowlist):
        raise ValueError(
            f"Service '{clean_target}' is not in policy.yaml service_allowlist"
        )
    argv = ["systemctl", "restart", clean_target]
    return f"systemctl restart {clean_target}", argv


class ActionGate:
    """Manages pending_actions in state.db with atomic single-use MRTR transitions."""

    def __init__(self, settings: DeskGuardSettings, audit_store: AuditStore) -> None:
        self.settings = settings
        self.audit_store = audit_store

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.settings.state_db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    def propose_action(
        self,
        *,
        incident_id: str,
        action: str,
        target: str,
        reason: str,
        actor: str = "agent:action",
    ) -> MRTRChallenge | ErrorEnvelope:
        clean_reason = sanitize_text(reason or "", max_length=500)
        try:
            preview, _ = validate_action_target(action, target, self.settings)
        except ValueError as exc:
            self.audit_store.append(
                incident_id=incident_id,
                tool_name="propose_action",
                actor=actor,
                decision="DENIED",
                tainted_context=self.audit_store.incident_is_tainted(incident_id),
                details={"action": action, "target": target, "reason": str(exc)},
            )
            return ErrorEnvelope.make("POLICY_VIOLATION", str(exc), rule="ACTION_TARGET_POLICY")

        clean_target = target.strip()
        args_hash = compute_args_hash(incident_id, action, clean_target, clean_reason)
        nonce = new_id("n")
        now = _utc_now()
        expires_at = (now + timedelta(seconds=self.settings.mrtr_ttl_seconds)).strftime(_ISO_FMT)
        created_at = now.strftime(_ISO_FMT)
        tainted_ctx = self.audit_store.incident_is_tainted(incident_id)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO pending_actions
                    (nonce, incident_id, action, target, args_hash, command_preview,
                     reason, tainted_context, status, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
                """,
                (
                    nonce,
                    incident_id,
                    action,
                    clean_target,
                    args_hash,
                    preview,
                    clean_reason,
                    int(tainted_ctx),
                    created_at,
                    expires_at,
                ),
            )
            conn.execute("COMMIT;")
        finally:
            conn.close()

        self.audit_store.append(
            incident_id=incident_id,
            tool_name="propose_action",
            actor=actor,
            decision="CHALLENGED",
            tainted_context=tainted_ctx,
            details={"nonce": nonce, "action": action, "target": clean_target, "args_hash": args_hash},
        )
        return MRTRChallenge(
            resultType="input_required",
            challenge=MRTRChallengeData(
                nonce=nonce,
                incident_id=incident_id,
                action=action,  # type: ignore[arg-type]
                target=clean_target,
                command_preview=preview,
                args_hash=args_hash,
                expires_at=expires_at,
                tainted_context=tainted_ctx,
                reason=clean_reason,
            ),
        )

    def confirm_action(
        self,
        *,
        incident_id: str,
        nonce: str,
        args_hash: str,
        approved: bool,
        actor: str = "human:analyst",
    ) -> ActionExecutionResult | ErrorEnvelope:
        now_iso = _utc_now().strftime(_ISO_FMT)
        desired_status = "APPROVED" if approved else "DENIED"

        conn = self._connect()
        row = None
        reject_code = ""
        try:
            conn.execute("BEGIN IMMEDIATE;")
            # Sweep expired nonces first
            conn.execute(
                "UPDATE pending_actions SET status = 'EXPIRED' WHERE status = 'PENDING' AND expires_at <= ?",
                (now_iso,),
            )
            cur = conn.execute(
                """
                UPDATE pending_actions
                SET status = ?
                WHERE nonce = ?
                  AND incident_id = ?
                  AND args_hash = ?
                  AND status = 'PENDING'
                  AND expires_at > ?
                """,
                (desired_status, nonce, incident_id, args_hash, now_iso),
            )
            if cur.rowcount == 1:
                row = conn.execute(
                    "SELECT * FROM pending_actions WHERE nonce = ?",
                    (nonce,),
                ).fetchone()
            else:
                existing = conn.execute(
                    "SELECT incident_id, args_hash, status, expires_at FROM pending_actions WHERE nonce = ?",
                    (nonce,),
                ).fetchone()
                if not existing:
                    reject_code = "NONCE_NOT_FOUND"
                elif str(existing["status"]) == "EXPIRED" or str(existing["expires_at"]) <= now_iso:
                    reject_code = "NONCE_EXPIRED"
                elif str(existing["status"]) != "PENDING":
                    reject_code = "NONCE_REPLAYED"
                elif str(existing["incident_id"]) != incident_id:
                    reject_code = "INCIDENT_MISMATCH"
                else:
                    reject_code = "ARGS_HASH_MISMATCH"
            conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

        if row is None:
            tainted_ctx = self.audit_store.incident_is_tainted(incident_id)
            self.audit_store.append(
                incident_id=incident_id,
                tool_name="confirm_action",
                actor=actor,
                decision="DENIED",
                tainted_context=tainted_ctx,
                details={"nonce": nonce, "reason": reject_code},
            )
            return ErrorEnvelope.make(
                "MRTR_REJECTED",
                f"MRTR confirmation rejected: {reject_code}",
                reason=reject_code,
            )

        action_name: ActionType = str(row["action"])  # type: ignore[assignment]
        target = str(row["target"])
        preview = str(row["command_preview"])
        tainted_ctx = bool(row["tainted_context"])

        if not approved:
            self.audit_store.append(
                incident_id=incident_id,
                tool_name="confirm_action",
                actor=actor,
                decision="DENIED",
                tainted_context=tainted_ctx,
                details={"nonce": nonce, "action": action_name, "target": target},
            )
            return ActionExecutionResult(
                nonce=nonce,
                incident_id=incident_id,
                action=action_name,
                target=target,
                status="DENIED",
                mode="denied",
                command_preview=preview,
                executed=False,
                output="Action denied by human analyst; nonce consumed.",
                tainted_context=tainted_ctx,
            )

        # Approved: re-validate target defensively before execution
        try:
            preview, argv = validate_action_target(action_name, target, self.settings)
        except ValueError as exc:
            self.audit_store.append(
                incident_id=incident_id,
                tool_name="confirm_action",
                actor=actor,
                decision="DENIED",
                tainted_context=tainted_ctx,
                details={"nonce": nonce, "reason": str(exc)},
            )
            return ErrorEnvelope.make("POLICY_VIOLATION", str(exc), rule="ACTION_REVALIDATION")

        if not self.settings.allow_exec:
            self.audit_store.append(
                incident_id=incident_id,
                tool_name="confirm_action",
                actor=actor,
                decision="APPROVED",
                tainted_context=tainted_ctx,
                details={"nonce": nonce, "mode": "dry_run", "preview": preview},
            )
            return ActionExecutionResult(
                nonce=nonce,
                incident_id=incident_id,
                action=action_name,
                target=target,
                status="APPROVED",
                mode="dry_run",
                command_preview=preview,
                executed=False,
                output=f"[dry_run] Would execute: {preview} (set DESKGUARD_ALLOW_EXEC=1 to enable execution)",
                tainted_context=tainted_ctx,
            )

        if os.name == "nt":
            self.audit_store.append(
                incident_id=incident_id,
                tool_name="confirm_action",
                actor=actor,
                decision="DENIED",
                tainted_context=tainted_ctx,
                details={"nonce": nonce, "reason": "UNSUPPORTED_PLATFORM", "platform": os.name},
            )
            return ErrorEnvelope.make(
                "UNSUPPORTED_PLATFORM",
                "Live action execution (DESKGUARD_ALLOW_EXEC=1) is not supported on Windows; kill/nft/systemctl require POSIX. Keep dry_run mode enabled.",
                platform=os.name,
            )

        try:
            proc = subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5.0,
                check=False,
            )
            output = sanitize_text((proc.stdout or proc.stderr or f"exit={proc.returncode}").strip(), max_length=1000)
            executed = proc.returncode == 0
        except Exception as exc:
            output = sanitize_text(str(exc), max_length=500)
            executed = False

        self.audit_store.append(
            incident_id=incident_id,
            tool_name="confirm_action",
            actor=actor,
            decision="APPROVED",
            tainted_context=tainted_ctx,
            details={"nonce": nonce, "mode": "executed", "executed": executed, "preview": preview},
        )
        return ActionExecutionResult(
            nonce=nonce,
            incident_id=incident_id,
            action=action_name,
            target=target,
            status="APPROVED",
            mode="executed",
            command_preview=preview,
            executed=executed,
            output=output,
            tainted_context=tainted_ctx,
        )
