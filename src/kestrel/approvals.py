"""The human decision on a triaged alert."""

from __future__ import annotations

from typing import Any

from . import audit, queue
from .alerts import get_summary
from .db import Database, one
from .errors import ConflictError, InvalidRequestError, NotFoundError
from .store import add_change
from .textutil import clean_text


def decide(
    db: Database, alert_id: int, username: str, decision: str, note: str, max_attempts: int = 5
) -> dict[str, Any]:
    """Approve or reject the proposed action. Exactly one decision is ever recorded per alert."""
    if decision not in {"approve", "reject"}:
        raise InvalidRequestError("decision must be approve or reject")
    note = clean_text(note or "", 500).strip()
    with db.connection() as conn:
        alert = conn.execute(
            "SELECT status FROM alerts WHERE id = %s FOR UPDATE", (alert_id,)
        ).fetchone()
        if alert is None:
            raise NotFoundError(f"alert {alert_id} not found")
        if alert["status"] in ("approved", "rejected"):
            raise ConflictError(f"alert {alert_id} was already {alert['status']}")
        if alert["status"] != "triaged":
            raise ConflictError("analysis has not finished for this alert")
        action = one(
            conn.execute(
                "SELECT id, kind, target FROM actions WHERE alert_id = %s FOR UPDATE", (alert_id,)
            ).fetchone()
        )
        approved = decision == "approve"
        conn.execute(
            "UPDATE actions SET state = %s, decided_by = %s, decided_at = now(), decision_note = %s"
            " WHERE id = %s",
            ("approved" if approved else "rejected", username, note, action["id"]),
        )
        conn.execute(
            "UPDATE alerts SET status = %s, updated_at = now() WHERE id = %s",
            ("approved" if approved else "rejected", alert_id),
        )
        if approved:
            # Outbox: the job commits with the decision, so an approval is never lost or doubled.
            queue.enqueue(
                conn, "execute_action", f"action:{action['id']}", {"action_id": action["id"]},
                max_attempts=max_attempts,
            )  # fmt: skip
        add_change(conn, "alert", {"alert_id": alert_id, "event": "decided"})
        audit.append(
            conn, f"user:{username}", f"alert.{decision}", f"alert:{alert_id}",
            {"action": action["kind"], "target": action["target"], "note": note},
        )  # fmt: skip
    with db.connection() as conn:
        summary = get_summary(conn, alert_id)
    assert summary is not None  # noqa: S101
    return summary
