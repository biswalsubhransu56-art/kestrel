"""Event and change-feed persistence."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from psycopg.types.json import Jsonb

from .db import Conn, Row, one
from .models import CanonicalEvent

EVENT_COLS = (
    "id, source, event_id, ts, kind, actor, host(src_ip) AS src_ip, host(dst_ip) AS dst_ip, "
    "action, outcome, resource, region, attrs"
)


def insert_event(conn: Conn, e: CanonicalEvent) -> int | None:
    """Insert one event. Returns its id, or None if (source, event_id) already exists."""
    row = conn.execute(
        "INSERT INTO events (source, event_id, ts, kind, actor, src_ip, dst_ip, action, outcome,"
        " resource, region, attrs, raw) VALUES (%s, %s, %s, %s, %s, %s::inet, %s::inet, %s, %s,"
        " %s, %s, %s, %s) ON CONFLICT (source, event_id) DO NOTHING RETURNING id",
        (
            e.source, e.event_id, e.ts, e.kind, e.actor, e.src_ip, e.dst_ip, e.action,
            e.outcome, e.resource, e.region, Jsonb(e.attrs), Jsonb(e.raw),
        ),
    ).fetchone()  # fmt: skip
    return int(row["id"]) if row else None


def events_by_ids(conn: Conn, ids: Sequence[int]) -> list[Row]:
    if not ids:
        return []
    return conn.execute(
        f"SELECT {EVENT_COLS} FROM events WHERE id = ANY(%s) ORDER BY ts, id", (list(ids),)
    ).fetchall()


def event_raw(conn: Conn, event_id: int) -> Row | None:
    return conn.execute(
        f"SELECT {EVENT_COLS}, raw FROM events WHERE id = %s", (event_id,)
    ).fetchone()


def add_change(conn: Conn, topic: str, payload: dict[str, Any]) -> int:
    row = one(
        conn.execute(
            "INSERT INTO changes (topic, payload) VALUES (%s, %s) RETURNING seq",
            (topic, Jsonb(payload)),
        ).fetchone()
    )
    return int(row["seq"])


def changes_after(conn: Conn, seq: int, limit: int = 200) -> list[Row]:
    return conn.execute(
        "SELECT seq, topic, payload, ts FROM changes WHERE seq > %s ORDER BY seq LIMIT %s",
        (seq, limit),
    ).fetchall()


def latest_change_seq(conn: Conn) -> int:
    row = one(conn.execute("SELECT COALESCE(max(seq), 0) AS s FROM changes").fetchone())
    return int(row["s"])


def prune(conn: Conn, retention_days: int) -> dict[str, int]:
    """Delete old data. Events that serve as alert evidence are kept."""
    events = conn.execute(
        "DELETE FROM events e WHERE e.ts < now() - make_interval(days => %s)"
        " AND NOT EXISTS (SELECT 1 FROM alert_events ae WHERE ae.event_pk = e.id)",
        (retention_days,),
    ).rowcount
    changes = conn.execute("DELETE FROM changes WHERE ts < now() - interval '1 day'").rowcount
    rejects = conn.execute(
        "DELETE FROM ingest_rejects WHERE received_at < now() - make_interval(days => %s)",
        (retention_days,),
    ).rowcount
    sessions = conn.execute("DELETE FROM sessions WHERE expires_at < now()").rowcount
    attempts = conn.execute(
        "DELETE FROM login_attempts WHERE ts < now() - interval '1 day'"
    ).rowcount
    jobs = conn.execute(
        "DELETE FROM jobs WHERE state IN ('done', 'dead') AND finished_at < now() - interval '7 days'"
    ).rowcount
    return {
        "events": events, "changes": changes, "ingest_rejects": rejects,
        "sessions": sessions, "login_attempts": attempts, "jobs": jobs,
    }  # fmt: skip
