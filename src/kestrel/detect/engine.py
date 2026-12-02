"""The detector: reads new events in id order, runs every rule, creates alerts atomically."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from .. import audit
from ..alerts import create_alert
from ..db import DETECTOR_LOCK, INGEST_LOCK, Database, one
from ..geo import GeoResolver
from ..store import EVENT_COLS, add_change
from .base import Rule, RuleContext, Thresholds

log = logging.getLogger("kestrel.detector")


@dataclass
class TickResult:
    skipped: bool = False
    events: int = 0
    alerts: list[int] = field(default_factory=list)
    rule_errors: dict[str, str] = field(default_factory=dict)


class Detector:
    def __init__(
        self,
        rules: list[Rule],
        geo: GeoResolver,
        thresholds: Thresholds | None = None,
        batch: int = 500,
        max_attempts: int = 3,
    ) -> None:
        self.rules = rules
        self.geo = geo
        self.t = thresholds or Thresholds()
        self.batch = batch
        self.max_attempts = max_attempts

    def _upper_bound(self, db: Database) -> int:
        """Highest event id such that every lower id is committed or will never exist.

        Ids are handed out before commit, so a later id can commit before an earlier one. Ingest
        batches hold a shared advisory lock; taking the exclusive lock here waits for every batch
        in flight, so the maximum committed id is then a safe upper bound.
        """
        with db.connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (INGEST_LOCK,))
            row = one(conn.execute("SELECT COALESCE(max(id), 0) AS m FROM events").fetchone())
            return int(row["m"])

    def tick(self, db: Database) -> TickResult:
        result = TickResult()
        upper = self._upper_bound(db)
        with db.connection() as conn:
            locked = one(
                conn.execute(
                    "SELECT pg_try_advisory_xact_lock(%s) AS ok", (DETECTOR_LOCK,)
                ).fetchone()
            )
            if not locked["ok"]:
                result.skipped = True
                return result
            conn.execute("INSERT INTO detector_state (name) VALUES ('main') ON CONFLICT DO NOTHING")
            mark = one(
                conn.execute(
                    "SELECT last_event_id FROM detector_state WHERE name = 'main'"
                ).fetchone()
            )["last_event_id"]
            if upper <= mark:
                return result
            events = conn.execute(
                f"SELECT {EVENT_COLS} FROM events WHERE id > %s AND id <= %s ORDER BY id LIMIT %s",
                (mark, upper, self.batch),
            ).fetchall()
            ctx = RuleContext(conn=conn, geo=self.geo, t=self.t)
            for rule in self.rules:
                batch = [e for e in events if e["kind"] in rule.meta.kinds]
                if not batch:
                    continue
                created: list[int] = []
                try:
                    with conn.transaction():  # savepoint: a failing rule must not block the rest
                        for finding in rule.evaluate(ctx, batch):
                            alert_id = create_alert(conn, finding, self.max_attempts)
                            if alert_id is not None:
                                created.append(alert_id)
                except Exception as exc:
                    log.exception("rule %s failed", rule.meta.id)
                    result.rule_errors[rule.meta.id] = f"{type(exc).__name__}: {exc}"[:300]
                    continue
                result.alerts.extend(created)
            for rule_id, message in result.rule_errors.items():
                audit.append(
                    conn, "system:detector", "rule.error", f"rule:{rule_id}", {"error": message}
                )
                add_change(conn, "rule_error", {"rule_id": rule_id})
            result.events = len(events)
            conn.execute(
                "UPDATE detector_state SET last_event_id = %s, updated_at = now() WHERE name = 'main'",
                (events[-1]["id"],),
            )
        return result
