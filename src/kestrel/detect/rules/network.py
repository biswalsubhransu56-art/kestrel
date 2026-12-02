"""Network rule: outbound volume far above a host's own baseline."""

from __future__ import annotations

import statistics
from datetime import UTC, datetime, timedelta

from ...db import Row
from ..base import Finding, Rule, RuleContext, RuleMeta, entities

_OUT = (
    "kind = 'net.flow' AND resource = %s AND attrs->>'direction' = 'outbound'"
    " AND attrs->>'flow_action' = 'ACCEPT'"
)


def _hour(ts: datetime) -> datetime:
    return ts.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


class OutboundSpike(Rule):
    meta = RuleMeta(
        id="R006",
        name="Outbound traffic spike",
        description=(
            "Outbound bytes from one network interface in an hour are far above its own recent "
            "hourly median and above an absolute floor."
        ),
        severity="high",
        attack=("T1048", "T1567"),
        kinds=("net.flow",),
    )

    def evaluate(self, ctx: RuleContext, events: list[Row]) -> list[Finding]:
        groups: set[tuple[str, datetime]] = set()
        for e in events:
            a = e["attrs"]
            if (
                e["resource"]
                and a.get("direction") == "outbound"
                and a.get("flow_action") == "ACCEPT"
            ):
                groups.add((e["resource"], _hour(e["ts"])))
        best: dict[str, Finding] = {}  # one finding per interface per UTC day: the biggest hour
        for eni, start in sorted(groups, key=lambda g: (g[1], g[0])):
            f = self._check(ctx, eni, start)
            if f and (
                f.dedupe_key not in best or f.context["bytes"] > best[f.dedupe_key].context["bytes"]
            ):
                best[f.dedupe_key] = f
        return list(best.values())

    def _check(self, ctx: RuleContext, eni: str, start: datetime) -> Finding | None:
        end = start + timedelta(hours=1)
        cur = ctx.conn.execute(
            f"SELECT COALESCE(sum((attrs->>'bytes')::bigint), 0) AS b FROM events WHERE {_OUT}"
            " AND ts >= %s AND ts < %s",
            (eni, start, end),
        ).fetchone()
        total = int(cur["b"]) if cur else 0
        if total < ctx.t.exfil_min_bytes:
            return None
        hist = ctx.conn.execute(
            f"SELECT sum((attrs->>'bytes')::bigint) AS b FROM events WHERE {_OUT}"
            " AND ts >= %s AND ts < %s GROUP BY floor(extract(epoch FROM ts) / 3600)",
            (eni, start - timedelta(hours=ctx.t.exfil_baseline_hours), start),
        ).fetchall()
        sums = [int(r["b"]) for r in hist]
        if len(sums) < ctx.t.exfil_min_baseline_hours:
            return None
        baseline = statistics.median(sums)
        if total < ctx.t.exfil_ratio * max(baseline, 1):
            return None
        dests = ctx.conn.execute(
            f"SELECT host(dst_ip) AS dst, sum((attrs->>'bytes')::bigint) AS b FROM events WHERE {_OUT}"
            " AND ts >= %s AND ts < %s GROUP BY dst_ip ORDER BY b DESC LIMIT 3",
            (eni, start, end),
        ).fetchall()
        top = ctx.conn.execute(
            f"SELECT id, host(src_ip) AS src FROM events WHERE {_OUT} AND ts >= %s AND ts < %s"
            " ORDER BY (attrs->>'bytes')::bigint DESC, id LIMIT %s",
            (eni, start, end, ctx.t.max_evidence),
        ).fetchall()
        first = ctx.conn.execute(
            f"SELECT min(ts) AS lo, max(ts) AS hi FROM events WHERE {_OUT} AND ts >= %s AND ts < %s",
            (eni, start, end),
        ).fetchone()
        assert first is not None  # noqa: S101
        return Finding(
            rule_id=self.meta.id,
            dedupe_key=f"R006:{eni}:{start.date().isoformat()}",
            title=f"Outbound traffic spike from {eni}",
            severity="high",
            entities=entities(
                resource=eni,
                src_ip=top[0]["src"] if top else None,
                dst_ip=dests[0]["dst"] if dests else None,
            ),
            evidence=[r["id"] for r in top],
            first_ts=first["lo"],
            last_ts=first["hi"],
            context={
                "hour_start": start.isoformat(),
                "bytes": total,
                "baseline_median_bytes": int(baseline),
                "baseline_hours": len(sums),
                "ratio": round(total / max(baseline, 1), 1),
                "top_destinations": [{"ip": d["dst"], "bytes": int(d["b"])} for d in dests],
            },
        )
