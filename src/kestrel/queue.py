"""PostgreSQL-backed job queue.

Workers claim jobs with `FOR UPDATE SKIP LOCKED` and hold a lease. A job whose lease runs out is
claimed again, so a crashed worker never strands work. Enqueueing with the same
(kind, dedupe_key) twice creates one job.
"""

from __future__ import annotations

from typing import Any

from psycopg.types.json import Jsonb

from .db import Conn, Row

MAX_BACKOFF_S = 300


def backoff_seconds(attempts: int) -> int:
    return min(MAX_BACKOFF_S, 5 * (1 << max(0, attempts - 1)))


def enqueue(
    conn: Conn,
    kind: str,
    dedupe_key: str,
    payload: dict[str, Any] | None = None,
    max_attempts: int = 3,
    delay_s: int = 0,
) -> int | None:
    row = conn.execute(
        "INSERT INTO jobs (kind, dedupe_key, payload, max_attempts, run_after)"
        " VALUES (%s, %s, %s, %s, now() + make_interval(secs => %s))"
        " ON CONFLICT (kind, dedupe_key) DO NOTHING RETURNING id",
        (kind, dedupe_key, Jsonb(payload or {}), max_attempts, delay_s),
    ).fetchone()
    return int(row["id"]) if row else None


def claim(conn: Conn, kinds: list[str], worker_id: str, lease_s: int, limit: int = 1) -> list[Row]:
    return conn.execute(
        "UPDATE jobs SET state = 'running', attempts = attempts + 1, locked_by = %s,"
        " locked_until = now() + make_interval(secs => %s)"
        " WHERE id IN ("
        "   SELECT id FROM jobs WHERE kind = ANY(%s) AND attempts < max_attempts AND ("
        "     (state = 'queued' AND run_after <= now()) OR (state = 'running' AND locked_until < now()))"
        "   ORDER BY run_after, id LIMIT %s FOR UPDATE SKIP LOCKED)"
        " RETURNING id, kind, dedupe_key, payload, attempts, max_attempts",
        (worker_id, lease_s, kinds, limit),
    ).fetchall()


def extend_lease(conn: Conn, job_id: int, worker_id: str, lease_s: int) -> bool:
    return (
        conn.execute(
            "UPDATE jobs SET locked_until = now() + make_interval(secs => %s)"
            " WHERE id = %s AND locked_by = %s AND state = 'running'",
            (lease_s, job_id, worker_id),
        ).rowcount
        == 1
    )


def complete(conn: Conn, job_id: int, worker_id: str) -> bool:
    """Mark done. Returns False if the lease was lost to another worker."""
    return (
        conn.execute(
            "UPDATE jobs SET state = 'done', finished_at = now(), locked_by = NULL,"
            " locked_until = NULL WHERE id = %s AND locked_by = %s AND state = 'running'",
            (job_id, worker_id),
        ).rowcount
        == 1
    )


def fail(conn: Conn, job: Row, worker_id: str, error: str) -> str:
    """Record a failure. Returns the new state: 'queued' (will retry), 'dead', or 'lost'."""
    final = job["attempts"] >= job["max_attempts"]
    if final:
        sql = (
            "UPDATE jobs SET state = 'dead', finished_at = now(), locked_by = NULL,"
            " locked_until = NULL, last_error = %s WHERE id = %s AND locked_by = %s"
            " AND state = 'running'"
        )
        args: tuple[Any, ...] = (error[:2000], job["id"], worker_id)
    else:
        sql = (
            "UPDATE jobs SET state = 'queued', locked_by = NULL, locked_until = NULL,"
            " last_error = %s, run_after = now() + make_interval(secs => %s)"
            " WHERE id = %s AND locked_by = %s AND state = 'running'"
        )
        args = (error[:2000], backoff_seconds(job["attempts"]), job["id"], worker_id)
    if conn.execute(sql, args).rowcount != 1:
        return "lost"
    return "dead" if final else "queued"


def reap_exhausted(conn: Conn) -> list[Row]:
    """Mark jobs dead whose lease expired after their last allowed attempt."""
    return conn.execute(
        "UPDATE jobs SET state = 'dead', finished_at = now(), locked_by = NULL, locked_until = NULL,"
        " last_error = COALESCE(last_error, 'lease expired on final attempt')"
        " WHERE state = 'running' AND locked_until < now() AND attempts >= max_attempts"
        " RETURNING id, kind, payload"
    ).fetchall()


def counts(conn: Conn) -> dict[str, int]:
    rows = conn.execute("SELECT state, count(*) AS n FROM jobs GROUP BY state").fetchall()
    out = {"queued": 0, "running": 0, "done": 0, "dead": 0}
    out.update({r["state"]: int(r["n"]) for r in rows})
    return out
