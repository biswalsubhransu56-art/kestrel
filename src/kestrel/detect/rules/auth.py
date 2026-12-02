"""Sign-in rules: password guessing, failed-login bursts, impossible travel, root use."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from ...db import Row
from ...geo import haversine_km
from ..base import Finding, Rule, RuleContext, RuleMeta, entities, sample_ids

_LOGIN_COLS = "id, event_id, ts, actor, host(src_ip) AS src_ip, outcome, attrs"


def _logins_for_ip(ctx: RuleContext, ip: str, lo: Any, hi: Any) -> list[Row]:
    return ctx.conn.execute(
        f"SELECT {_LOGIN_COLS} FROM events WHERE kind = 'auth.login' AND src_ip = %s::inet"
        " AND ts BETWEEN %s AND %s ORDER BY ts, id LIMIT 5000",
        (ip, lo, hi),
    ).fetchall()


def _ips_with_range(events: list[Row]) -> dict[str, tuple[Any, Any]]:
    out: dict[str, tuple[Any, Any]] = {}
    for e in events:
        ip = e["src_ip"]
        if not ip:
            continue
        lo, hi = out.get(ip, (e["ts"], e["ts"]))
        out[ip] = (min(lo, e["ts"]), max(hi, e["ts"]))
    return out


class GuessedPassword(Rule):
    meta = RuleMeta(
        id="R001",
        name="Password guessing, then a successful sign-in",
        description=(
            "Many failed console sign-ins from one address followed by a success from the same address."
        ),
        severity="high",
        attack=("T1110", "T1078.004"),
        kinds=("auth.login",),
    )

    def evaluate(self, ctx: RuleContext, events: list[Row]) -> list[Finding]:
        window = timedelta(minutes=ctx.t.login_window_min)
        found: dict[str, Finding] = {}
        for ip, (lo, hi) in _ips_with_range(events).items():
            rows = _logins_for_ip(ctx, ip, lo - window, hi + window)
            for pos, success in enumerate(rows):
                if success["outcome"] != "success":
                    continue
                fails = [
                    r
                    for r in rows[:pos]
                    if r["outcome"] == "failure" and success["ts"] - r["ts"] <= window
                ]
                if len(fails) < ctx.t.login_failures:
                    continue
                key = f"R001:{ip}:{success['event_id']}"
                targeted = sorted({r["actor"] for r in fails if r["actor"]})
                found[key] = Finding(
                    rule_id=self.meta.id,
                    dedupe_key=key,
                    title=f"{len(fails)} failed sign-ins from {ip}, then success as {success['actor']}",
                    severity="high",
                    entities=entities(actor=success["actor"], src_ip=ip),
                    evidence=[
                        *sample_ids([r["id"] for r in fails], ctx.t.max_evidence - 1),
                        success["id"],
                    ],
                    first_ts=fails[0]["ts"],
                    last_ts=success["ts"],
                    context={
                        "failed_count": len(fails),
                        "accounts_targeted": targeted[:10],
                        "accounts_targeted_count": len(targeted),
                        "window_minutes": ctx.t.login_window_min,
                        "mfa_used": bool(success["attrs"].get("mfa_used")),
                    },
                )
        return list(found.values())


class FailedLoginBurst(Rule):
    meta = RuleMeta(
        id="R002",
        name="Burst of failed sign-ins",
        description="A large number of failed sign-ins from one address with no success.",
        severity="medium",
        attack=("T1110",),
        kinds=("auth.login",),
    )

    def evaluate(self, ctx: RuleContext, events: list[Row]) -> list[Finding]:
        gap = timedelta(minutes=ctx.t.login_window_min)
        found: list[Finding] = []
        for ip, (lo, hi) in _ips_with_range(events).items():
            rows = _logins_for_ip(ctx, ip, lo - timedelta(hours=2), hi + timedelta(hours=2))
            clusters: list[list[Row]] = []
            for r in rows:
                if r["outcome"] != "failure":
                    continue
                if clusters and r["ts"] - clusters[-1][-1]["ts"] <= gap:
                    clusters[-1].append(r)
                else:
                    clusters.append([r])
            for c in clusters:
                if len(c) < ctx.t.burst_failures:
                    continue
                if any(
                    r["outcome"] == "success" and c[0]["ts"] <= r["ts"] <= c[-1]["ts"] + gap
                    for r in rows
                ):
                    continue  # covered by R001
                targeted = sorted({r["actor"] for r in c if r["actor"]})
                key = f"R002:{ip}:{c[0]['event_id']}"
                found.append(
                    Finding(
                        rule_id=self.meta.id,
                        dedupe_key=key,
                        title=f"Burst of failed sign-ins from {ip}",
                        severity="medium",
                        entities=entities(src_ip=ip),
                        evidence=sample_ids([r["id"] for r in c], ctx.t.max_evidence),
                        first_ts=c[0]["ts"],
                        last_ts=c[-1]["ts"],
                        context={
                            "failed_count": len(c),
                            "accounts_targeted": targeted[:10],
                            "accounts_targeted_count": len(targeted),
                        },
                    )
                )
        return found


class ImpossibleTravel(Rule):
    meta = RuleMeta(
        id="R003",
        name="Impossible travel",
        description="Successful sign-ins by one account from places too far apart for the time between them.",
        severity="high",
        attack=("T1078",),
        kinds=("auth.login",),
    )

    _SQL = (
        "SELECT id, event_id, ts, actor, host(src_ip) AS src_ip, attrs FROM events"
        " WHERE kind = 'auth.login' AND outcome = 'success' AND actor = %s"
        " AND attrs ? 'geo' AND id <> %s AND {cond} ORDER BY ts {order}, id {order} LIMIT 1"
    )

    def _neighbour(self, ctx: RuleContext, e: Row, before: bool) -> Row | None:
        lookback = timedelta(hours=ctx.t.travel_lookback_h)
        if before:
            cond = "(ts, id) < (%s, %s) AND ts >= %s"
            args = (e["actor"], e["id"], e["ts"], e["id"], e["ts"] - lookback)
            sql = self._SQL.format(cond=cond, order="DESC")
        else:
            cond = "(ts, id) > (%s, %s) AND ts <= %s"
            args = (e["actor"], e["id"], e["ts"], e["id"], e["ts"] + lookback)
            sql = self._SQL.format(cond=cond, order="ASC")
        return ctx.conn.execute(sql, args).fetchone()

    def _pair(self, ctx: RuleContext, a: Row, b: Row) -> Finding | None:
        ga, gb = a["attrs"]["geo"], b["attrs"]["geo"]
        km = haversine_km(ga["lat"], ga["lon"], gb["lat"], gb["lon"])
        hours = (b["ts"] - a["ts"]).total_seconds() / 3600
        if km < ctx.t.travel_min_km:
            return None
        speed = km / hours if hours > 0 else float("inf")
        if speed <= ctx.t.travel_kmh:
            return None
        key = f"R003:{b['actor']}:{b['event_id']}"
        return Finding(
            rule_id=self.meta.id,
            dedupe_key=key,
            title=f"{b['actor']} signed in from {ga['city']} and {gb['city']} {_fmt_gap(hours)} apart",
            severity="high",
            entities=entities(actor=b["actor"], src_ip=b["src_ip"]),
            evidence=[a["id"], b["id"]],
            first_ts=a["ts"],
            last_ts=b["ts"],
            context={
                "from_city": ga["city"],
                "to_city": gb["city"],
                "from_ip": a["src_ip"],
                "distance_km": round(km),
                "hours_between": round(hours, 2),
                "required_speed_kmh": None if speed == float("inf") else round(speed),
            },
        )

    def evaluate(self, ctx: RuleContext, events: list[Row]) -> list[Finding]:
        found: dict[str, Finding] = {}
        for e in events:
            if e["outcome"] != "success" or not e["actor"] or "geo" not in e["attrs"]:
                continue
            prev = self._neighbour(ctx, e, before=True)
            nxt = self._neighbour(ctx, e, before=False)
            for pair in ((prev, e), (e, nxt)):
                if pair[0] is None or pair[1] is None:
                    continue
                f = self._pair(ctx, pair[0], pair[1])
                if f:
                    found[f.dedupe_key] = f
        return list(found.values())


def _fmt_gap(hours: float) -> str:
    if hours < 1:
        return f"{round(hours * 60)} min"
    return f"{hours:.1f} h"


class RootSignIn(Rule):
    meta = RuleMeta(
        id="R008",
        name="Root account sign-in",
        description="The account root user signed in. Root should be used only for a short list of tasks.",
        severity="high",
        attack=("T1078.004",),
        kinds=("auth.login",),
    )

    def evaluate(self, ctx: RuleContext, events: list[Row]) -> list[Finding]:
        out: list[Finding] = []
        for e in events:
            if e["actor"] != "root" or e["outcome"] != "success":
                continue
            mfa = bool(e["attrs"].get("mfa_used"))
            out.append(
                Finding(
                    rule_id=self.meta.id,
                    dedupe_key=f"R008:{e['event_id']}",
                    title="Root account signed in" + ("" if mfa else " without MFA"),
                    severity="high" if mfa else "critical",
                    entities=entities(actor="root", src_ip=e["src_ip"]),
                    evidence=[e["id"]],
                    first_ts=e["ts"],
                    last_ts=e["ts"],
                    context={"mfa_used": mfa},
                )
            )
        return out
