"""Carrying out approved actions.

`SimulatedEnforcer` records the effect in a table instead of calling a cloud API. A production
enforcer would implement the same interface with calls to IAM, EC2 and S3, and would run outside
the database transaction. Execution is idempotent: running the same action twice has no extra effect.
"""

from __future__ import annotations

from typing import Any, Protocol

from psycopg.types.json import Jsonb

from . import audit
from .db import Conn, Database, Row, one
from .errors import ConflictError, NotFoundError
from .store import add_change

_EFFECTS: dict[str, tuple[str, str]] = {
    "lock_account": ("account", "locked"),
    "revoke_access_key": ("access_key", "revoked"),
    "remove_policy": ("principal", "policy_removed"),
    "block_ip": ("ip", "blocked"),
    "isolate_host": ("host", "isolated"),
    "restrict_bucket": ("bucket", "public_access_blocked"),
    "restore_logging": ("trail", "logging_restored"),
    "notify_owner": ("owner_notice", "notified"),
}


class Enforcer(Protocol):
    def execute(self, conn: Conn, action: Row) -> dict[str, Any]: ...


class SimulatedEnforcer:
    def execute(self, conn: Conn, action: Row) -> dict[str, Any]:
        kind, target = action["kind"], action["target"]
        if kind == "no_action":
            return {
                "effect": "closed",
                "simulated": False,
                "detail": "Alert closed without action.",
            }
        if kind not in _EFFECTS or not target:
            raise ValueError(f"cannot execute {kind!r} on {target!r}")
        target_type, state = _EFFECTS[kind]
        detail = f"{target_type} {target} is now {state.replace('_', ' ')}."
        if kind == "notify_owner":
            owner = conn.execute(
                "SELECT owner FROM assets WHERE resource = %s", (target,)
            ).fetchone()
            who = owner["owner"] if owner and owner["owner"] else "the security team"
            detail = f"{who} was notified about {target}."
        conn.execute(
            "INSERT INTO enforcement_state (target_type, target, state, action_id) VALUES (%s, %s, %s, %s)"
            " ON CONFLICT (target_type, target, state) DO UPDATE SET updated_at = now()",
            (target_type, target, state, action["id"]),
        )
        return {"effect": state, "simulated": True, "detail": detail}


def run_action(db: Database, action_id: int, enforcer: Enforcer) -> dict[str, Any]:
    """Execute an approved action. Safe to call again after a crash or a duplicate job."""
    with db.connection() as conn:
        action = conn.execute(
            "SELECT id, alert_id, kind, target, params, state FROM actions WHERE id = %s FOR UPDATE",
            (action_id,),
        ).fetchone()
        if action is None:
            raise NotFoundError(f"action {action_id} not found")
        if action["state"] == "executed":
            return {"action_id": action_id, "skipped": "already executed"}
        if action["state"] != "approved":
            raise ConflictError(f"action {action_id} is {action['state']}, not approved")
        result = enforcer.execute(conn, action)
        conn.execute(
            "UPDATE actions SET state = 'executed', result = %s, executed_at = now() WHERE id = %s",
            (Jsonb(result), action_id),
        )
        conn.execute("UPDATE alerts SET updated_at = now() WHERE id = %s", (action["alert_id"],))
        add_change(conn, "alert", {"alert_id": action["alert_id"], "event": "executed"})
        audit.append(
            conn, "system:enforcer", "action.executed", f"alert:{action['alert_id']}",
            {"kind": action["kind"], "target": action["target"], "effect": result["effect"], "simulated": result["simulated"]},
        )  # fmt: skip
    return {"action_id": action_id, **result}


def mark_action_failed(db: Database, action_id: int, error: str) -> None:
    with db.connection() as conn:
        row = conn.execute(
            "UPDATE actions SET state = 'failed', result = %s WHERE id = %s AND state = 'approved'"
            " RETURNING alert_id",
            (Jsonb({"error": "execution failed"}), action_id),
        ).fetchone()
        if row is None:
            return
        add_change(conn, "alert", {"alert_id": row["alert_id"], "event": "execution_failed"})
        audit.append(
            conn,
            "system:enforcer",
            "action.failed",
            f"alert:{row['alert_id']}",
            {"error": error[:300]},
        )


def pending_count(db: Database) -> int:
    with db.connection() as conn:
        return int(
            one(
                conn.execute(
                    "SELECT count(*) AS n FROM actions WHERE state = 'approved'"
                ).fetchone()
            )["n"]
        )
