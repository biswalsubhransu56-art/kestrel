"""Numbers for the overview and operations screens."""

from __future__ import annotations

from typing import Any

from . import queue
from .db import Conn, one

SEVERITIES = ("critical", "high", "medium", "low")


def collect(conn: Conn) -> dict[str, Any]:
    by_status = {
        r["status"]: int(r["n"])
        for r in conn.execute("SELECT status, count(*) AS n FROM alerts GROUP BY status")
    }
    open_by_sev = dict.fromkeys(SEVERITIES, 0)
    for r in conn.execute(
        "SELECT severity, count(*) AS n FROM alerts WHERE status IN ('new', 'triaged') GROUP BY severity"
    ):
        open_by_sev[r["severity"]] = int(r["n"])
    by_rule = {
        r["rule_id"]: int(r["n"])
        for r in conn.execute(
            "SELECT rule_id, count(*) AS n FROM alerts GROUP BY rule_id ORDER BY rule_id"
        )
    }
    hourly = conn.execute(
        "SELECT h AS hour, count(e.id) AS n FROM generate_series("
        " date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), interval '1 hour') h"
        " LEFT JOIN events e ON e.ts >= h AND e.ts < h + interval '1 hour' GROUP BY h ORDER BY h"
    ).fetchall()
    ev = one(
        conn.execute(
            "SELECT count(*) AS total, COALESCE(max(id), 0) AS max_id,"
            " count(*) FILTER (WHERE ingested_at > now() - interval '24 hours') AS ingested_24h FROM events"
        ).fetchone()
    )
    rejects = one(
        conn.execute(
            "SELECT count(*) AS n FROM ingest_rejects WHERE received_at > now() - interval '24 hours'"
        ).fetchone()
    )["n"]
    mark = conn.execute(
        "SELECT last_event_id, updated_at FROM detector_state WHERE name = 'main'"
    ).fetchone()
    beat = conn.execute(
        "SELECT EXTRACT(EPOCH FROM (now() - updated_at)) AS age FROM detector_state WHERE name = 'worker'"
    ).fetchone()
    last = int(mark["last_event_id"]) if mark else 0
    lag = int(
        one(conn.execute("SELECT count(*) AS n FROM events WHERE id > %s", (last,)).fetchone())["n"]
    )
    tri = conn.execute(
        "SELECT provider, count(*) AS n, count(*) FILTER (WHERE fallback_reason IS NOT NULL) AS fb,"
        " percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms) AS median_ms FROM verdicts"
        " GROUP BY provider"
    ).fetchall()
    verdicts = {
        r["verdict"]: int(r["n"])
        for r in conn.execute("SELECT verdict, count(*) AS n FROM verdicts GROUP BY verdict")
    }
    audit_n = one(conn.execute("SELECT count(*) AS n FROM audit_log").fetchone())["n"]
    return {
        "alerts": {
            "needs_decision": by_status.get("triaged", 0),
            "pending": by_status.get("new", 0),
            "approved": by_status.get("approved", 0),
            "rejected": by_status.get("rejected", 0),
            "total": sum(by_status.values()),
            "open_by_severity": open_by_sev,
            "by_rule": by_rule,
        },
        "events": {
            "total": int(ev["total"]),
            "ingested_24h": int(ev["ingested_24h"]),
            "rejected_24h": int(rejects),
            "hourly": [{"hour": r["hour"], "n": int(r["n"])} for r in hourly],
        },
        "pipeline": {
            "detector_lag": lag,
            "detector_updated": mark["updated_at"] if mark else None,
            "worker_seen_s": float(beat["age"]) if beat else None,
            "jobs": queue.counts(conn),
        },
        "triage": {
            "verdicts": verdicts,
            "by_provider": [
                {
                    "provider": r["provider"],
                    "count": int(r["n"]),
                    "fallbacks": int(r["fb"]),
                    "median_ms": int(r["median_ms"]) if r["median_ms"] is not None else None,
                }
                for r in tri
            ],
        },
        "audit_entries": int(audit_n),
    }
