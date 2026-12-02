"""Append-only, hash-chained audit log.

Each entry stores the hash of the previous entry. The database also refuses UPDATE, DELETE and
TRUNCATE on the table, so tampering needs a superuser, and even then `verify` finds it because
every later hash stops matching.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from .db import Conn, Row, one

GENESIS = "0" * 64
_LOCK = 7_243_002


def canonical(obj: Any) -> str:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def _digest(prev: str, ts: datetime, actor: str, action: str, subject: str, details: str) -> str:
    body = canonical(
        {
            "ts": ts.astimezone(UTC).isoformat(timespec="microseconds"),
            "actor": actor,
            "action": action,
            "subject": subject,
            "details": details,
        }
    )
    return hashlib.sha256(f"{prev}|{body}".encode()).hexdigest()


def append(
    conn: Conn, actor: str, action: str, subject: str, details: dict[str, Any] | None = None
) -> int:
    """Add an entry. Call near the end of a transaction: the chain lock is held until commit."""
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK,))
    last = conn.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    prev = last["hash"] if last else GENESIS
    ts = datetime.now(UTC)
    text = canonical(details or {})
    row = one(
        conn.execute(
            "INSERT INTO audit_log (ts, actor, action, subject, details, prev_hash, hash)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING seq",
            (
                ts,
                actor,
                action,
                subject,
                text,
                prev,
                _digest(prev, ts, actor, action, subject, text),
            ),
        ).fetchone()
    )
    return int(row["seq"])


def verify(conn: Conn) -> dict[str, Any]:
    """Recompute the whole chain. Returns {ok, checked, first_bad_seq, reason}."""
    prev = GENESIS
    checked = 0
    with conn.cursor(name="audit_verify") as cur:
        cur.execute(
            "SELECT seq, ts, actor, action, subject, details, prev_hash, hash"
            " FROM audit_log ORDER BY seq"
        )
        for row in cur:
            checked += 1
            if row["prev_hash"] != prev:
                return {"ok": False, "checked": checked, "first_bad_seq": row["seq"],
                        "reason": "previous hash does not match"}  # fmt: skip
            expected = _digest(
                prev, row["ts"], row["actor"], row["action"], row["subject"], row["details"]
            )
            if row["hash"] != expected:
                return {"ok": False, "checked": checked, "first_bad_seq": row["seq"],
                        "reason": "entry contents do not match its hash"}  # fmt: skip
            prev = row["hash"]
    return {"ok": True, "checked": checked, "first_bad_seq": None, "reason": None}


def entries(conn: Conn, subject: str | None = None, limit: int = 100) -> list[Row]:
    sql = "SELECT seq, ts, actor, action, subject, details, hash FROM audit_log"
    args: list[Any] = []
    if subject is not None:
        sql += " WHERE subject = %s"
        args.append(subject)
    sql += " ORDER BY seq DESC LIMIT %s"
    args.append(limit)
    rows = conn.execute(sql, args).fetchall()
    for r in rows:
        r["details"] = json.loads(r["details"])
    return rows
