"""Alert persistence and queries."""

from __future__ import annotations

from typing import Any

from psycopg.types.json import Jsonb

from . import audit, queue
from .db import Conn, Row, one
from .detect.base import Finding
from .errors import ConflictError, NotFoundError
from .store import EVENT_COLS, add_change

_SUMMARY = (
    "SELECT a.id, a.rule_id, a.title, a.severity, a.status, a.triage_state, a.entities,"
    " a.first_event_ts, a.last_event_ts, a.created_at, a.updated_at,"
    " v.verdict AS v_verdict, v.severity AS v_severity, v.confidence AS v_confidence,"
    " v.provider AS v_provider, v.fallback_reason IS NOT NULL AS v_fallback,"
    " x.kind AS x_kind, x.state AS x_state, x.target AS x_target"
    " FROM alerts a LEFT JOIN verdicts v ON v.alert_id = a.id"
    " LEFT JOIN actions x ON x.alert_id = a.id"
)

STATUS_FILTERS = {
    "needs_decision": "a.status = 'triaged'",
    "pending": "a.status = 'new'",
    "decided": "a.status IN ('approved', 'rejected')",
    "all": "true",
}


def _refresh(conn: Conn, f: Finding) -> None:
    """A finding seen again with more data updates its open alert instead of duplicating it."""
    row = conn.execute(
        "UPDATE alerts SET context = %s, last_event_ts = GREATEST(last_event_ts, %s),"
        " updated_at = now() WHERE dedupe_key = %s AND status IN ('new', 'triaged')"
        " AND context IS DISTINCT FROM %s::jsonb RETURNING id",
        (Jsonb(f.context), f.last_ts, f.dedupe_key, Jsonb(f.context)),
    ).fetchone()
    if row is None:
        return
    conn.execute(
        "INSERT INTO alert_events (alert_id, event_pk) SELECT %s, id FROM events"
        " WHERE id = ANY(%s) ON CONFLICT DO NOTHING",
        (row["id"], f.evidence),
    )
    add_change(conn, "alert", {"alert_id": row["id"], "event": "refreshed"})


def create_alert(conn: Conn, f: Finding, max_attempts: int = 3) -> int | None:
    """Insert an alert for a finding and queue its triage.

    Returns None if an alert with the same dedupe key exists; in that case an open alert has
    its context refreshed.
    """
    row = conn.execute(
        "INSERT INTO alerts (rule_id, dedupe_key, title, severity, entities, context,"
        " first_event_ts, last_event_ts) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
        " ON CONFLICT (dedupe_key) DO NOTHING RETURNING id",
        (
            f.rule_id, f.dedupe_key, f.title[:300], f.severity, Jsonb(f.entities),
            Jsonb(f.context), f.first_ts, f.last_ts,
        ),
    ).fetchone()  # fmt: skip
    if row is None:
        _refresh(conn, f)
        return None
    alert_id = int(row["id"])
    conn.execute(
        "INSERT INTO alert_events (alert_id, event_pk) SELECT %s, id FROM events"
        " WHERE id = ANY(%s) ON CONFLICT DO NOTHING",
        (alert_id, f.evidence),
    )
    queue.enqueue(
        conn, "triage", f"alert:{alert_id}", {"alert_id": alert_id}, max_attempts=max_attempts
    )
    add_change(conn, "alert", {"alert_id": alert_id, "event": "created"})
    audit.append(
        conn,
        "system:detector",
        "alert.created",
        f"alert:{alert_id}",
        {"rule": f.rule_id, "severity": f.severity},
    )
    return alert_id


def _shape(r: Row) -> dict[str, Any]:
    verdict = (
        {
            "verdict": r["v_verdict"],
            "severity": r["v_severity"],
            "confidence": r["v_confidence"],
            "provider": r["v_provider"],
            "fallback": r["v_fallback"],
        }
        if r["v_verdict"]
        else None
    )
    action = (
        {"kind": r["x_kind"], "state": r["x_state"], "target": r["x_target"]}
        if r["x_kind"]
        else None
    )
    out = {k: r[k] for k in r if not k.startswith(("v_", "x_"))}
    out["verdict"] = verdict
    out["action"] = action
    return out


def _like(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def list_alerts(
    conn: Conn,
    status: str = "all",
    severity: str | None = None,
    q: str | None = None,
    before: int | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    where = [STATUS_FILTERS[status]]
    args: list[Any] = []
    if severity:
        where.append("a.severity = %s")
        args.append(severity)
    if q:
        where.append("(a.title ILIKE %s OR a.entities::text ILIKE %s OR a.rule_id ILIKE %s)")
        pattern = _like(q[:100])
        args += [pattern, pattern, pattern]
    if before:
        where.append("a.id < %s")
        args.append(before)
    args.append(limit)
    sql = f"{_SUMMARY} WHERE {' AND '.join(where)} ORDER BY a.id DESC LIMIT %s"
    return [_shape(r) for r in conn.execute(sql, args).fetchall()]


def get_summary(conn: Conn, alert_id: int) -> dict[str, Any] | None:
    row = conn.execute(f"{_SUMMARY} WHERE a.id = %s", (alert_id,)).fetchone()
    return _shape(row) if row else None


def get_detail(conn: Conn, alert_id: int) -> dict[str, Any] | None:
    base = get_summary(conn, alert_id)
    if base is None:
        return None
    alert = one(
        conn.execute("SELECT context, entities FROM alerts WHERE id = %s", (alert_id,)).fetchone()
    )
    base["context"] = alert["context"]
    ents = alert["entities"]
    base["evidence"] = conn.execute(
        f"SELECT {EVENT_COLS} FROM events e JOIN alert_events ae ON ae.event_pk = e.id"
        " WHERE ae.alert_id = %s ORDER BY e.ts, e.id",
        (alert_id,),
    ).fetchall()
    base["verdict_detail"] = conn.execute(
        "SELECT verdict, severity, confidence, summary, reasons, evidence_event_ids, provider, model,"
        " fallback_reason, steps, duration_ms, injection_markers, created_at"
        " FROM verdicts WHERE alert_id = %s",
        (alert_id,),
    ).fetchone()
    base["action_detail"] = conn.execute(
        "SELECT id, kind, target_type, target, params, state, decided_by, decided_at,"
        " decision_note, result, executed_at FROM actions WHERE alert_id = %s",
        (alert_id,),
    ).fetchone()
    base["related"] = conn.execute(
        "SELECT id, rule_id, title, severity, status FROM alerts WHERE id <> %s AND ("
        " entities->>'actor' = %s OR entities->>'src_ip' = %s OR entities->>'target' = %s)"
        " AND last_event_ts BETWEEN %s - interval '24 hours' AND %s + interval '24 hours'"
        " ORDER BY last_event_ts LIMIT 10",
        (
            alert_id,
            ents.get("actor"),
            ents.get("src_ip"),
            ents.get("target"),
            base["last_event_ts"],
            base["last_event_ts"],
        ),
    ).fetchall()
    base["audit"] = audit.entries(conn, subject=f"alert:{alert_id}", limit=50)
    return base


def retry_triage(conn: Conn, alert_id: int, username: str, max_attempts: int = 3) -> None:
    """Queue triage again for an alert whose earlier attempts all failed."""
    row = conn.execute(
        "SELECT status, triage_state FROM alerts WHERE id = %s FOR UPDATE", (alert_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError(f"alert {alert_id} not found")
    if row["status"] != "new" or row["triage_state"] != "failed":
        raise ConflictError("only an alert whose analysis failed can be retried")
    n = one(
        conn.execute(
            "SELECT count(*) AS n FROM jobs WHERE kind = 'triage' AND dedupe_key LIKE %s",
            (f"alert:{alert_id}:retry:%",),
        ).fetchone()
    )["n"]
    queue.enqueue(
        conn, "triage", f"alert:{alert_id}:retry:{n + 1}", {"alert_id": alert_id},
        max_attempts=max_attempts,
    )  # fmt: skip
    conn.execute(
        "UPDATE alerts SET triage_state = 'pending', updated_at = now() WHERE id = %s", (alert_id,)
    )
    add_change(conn, "alert", {"alert_id": alert_id, "event": "retry"})
    audit.append(conn, f"user:{username}", "alert.retry_triage", f"alert:{alert_id}", {})


def set_triage_state(conn: Conn, alert_id: int, state: str) -> None:
    conn.execute(
        "UPDATE alerts SET triage_state = %s, updated_at = now() WHERE id = %s", (state, alert_id)
    )
    add_change(conn, "alert", {"alert_id": alert_id, "event": f"triage_{state}"})
