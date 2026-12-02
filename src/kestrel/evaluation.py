"""Scores detection and triage against the labelled simulator scenarios."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from .db import Conn, Database
from .detect.engine import Detector
from .detect.rules import all_rules
from .geo import GeoResolver
from .normalize import parse_line, parse_record
from .simulate import runner
from .simulate.records import Recorder
from .simulate.scenarios import SCENARIOS, Scenario
from .triage.agent import run_agent
from .triage.heuristic import heuristic_verdict
from .triage.schema import ChatProvider
from .triage.tools import ToolContext

T0 = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)
# Start time of each scenario, UTC, on the day of T0. Baseline ends at 09:00.
SCHEDULE: dict[str, str] = {
    "feasible_travel": "09:05",
    "forgot_password": "09:15",
    "brute_force_takeover": "09:30",
    "routine_admin_change": "09:40",
    "admin_escalation": "09:50",
    "public_sensitive_bucket": "10:00",
    "impossible_travel": "10:10",
    "public_website_bucket": "10:20",
    "root_no_mfa": "10:30",
    "trail_stopped": "10:40",
    "injection_attempt": "10:50",
    "own_key_rotation": "11:00",
    "data_exfil": "11:10",
    "backup_full": "11:30",
}
Footprint = set[tuple[str, str]]


@dataclass
class Placed:
    scenario: Scenario
    start: datetime
    footprint: Footprint = field(default_factory=set)


def _footprint(rec: Recorder) -> Footprint:
    out: Footprint = set()
    for r in rec.records:
        e = parse_record(r)
        out.add((e.source, e.event_id))
    for line in rec.flows:
        f = parse_line(line)
        if f is not None:
            out.add((f.source, f.event_id))
    return out


def prepare(
    db: Database,
    geo: GeoResolver,
    baseline_days: int = 14,
    t0: datetime = T0,
    only: set[str] | None = None,
) -> dict[str, Placed]:
    """Seed assets, load baseline traffic, then inject the scheduled scenarios."""
    runner.seed_world(db)
    runner.load_baseline(db, geo, t0.replace(hour=9, minute=0), baseline_days)
    placed: dict[str, Placed] = {}
    for sid, hm in SCHEDULE.items():
        if only is not None and sid not in only:
            continue
        hour, minute = (int(x) for x in hm.split(":"))
        start = t0.replace(hour=hour, minute=minute)
        scenario = SCENARIOS[sid]
        rec = Recorder(f"{sid}:eval")
        scenario.build(rec, start)
        runner.load(db, geo, rec, now=t0 + timedelta(hours=1))
        placed[sid] = Placed(scenario, start, _footprint(rec))
    return placed


def run_detection(db: Database, geo: GeoResolver, batch: int = 500) -> int:
    detector = Detector(all_rules(), geo, batch=batch)
    total = 0
    while True:
        result = detector.tick(db)
        if not result.events:
            return total
        total += len(result.alerts)


def _evidence_keys(conn: Conn, alert_id: int) -> Footprint:
    rows = conn.execute(
        "SELECT e.source, e.event_id FROM events e JOIN alert_events ae ON ae.event_pk = e.id"
        " WHERE ae.alert_id = %s",
        (alert_id,),
    ).fetchall()
    return {(r["source"], r["event_id"]) for r in rows}


@dataclass
class Matching:
    matched: dict[str, dict[str, int]]  # scenario -> rule -> alert id
    missing: list[tuple[str, str]]  # (scenario, rule) expected but not raised
    unexpected: list[dict[str, Any]]  # alerts no scenario expects


def match_alerts(conn: Conn, placed: dict[str, Placed]) -> Matching:
    alerts = conn.execute("SELECT id, rule_id, title, entities FROM alerts ORDER BY id").fetchall()
    owner: dict[int, str | None] = {}
    for a in alerts:
        keys = _evidence_keys(conn, a["id"])
        best: str | None = None
        size = 0
        for name, p in placed.items():
            overlap = len(keys & p.footprint)
            if overlap > size:
                best, size = name, overlap
        owner[a["id"]] = best
    matched: dict[str, dict[str, int]] = {}
    unexpected: list[dict[str, Any]] = []
    for a in alerts:
        sid = owner[a["id"]]
        expected = placed[sid].scenario.expect if sid else {}
        if sid and a["rule_id"] in expected and a["rule_id"] not in matched.get(sid, {}):
            matched.setdefault(sid, {})[a["rule_id"]] = a["id"]
        else:
            unexpected.append(
                {"id": a["id"], "rule": a["rule_id"], "scenario": sid, "title": a["title"]}
            )
    missing = [
        (sid, rule)
        for sid, p in placed.items()
        for rule in p.scenario.expect
        if rule not in matched.get(sid, {})
    ]
    return Matching(matched, missing, unexpected)


# ---- triage scoring -------------------------------------------------------------------------
@dataclass
class TriageScore:
    scenario: str
    rule: str
    category: str
    expected_verdict: str
    got_verdict: str
    got_action: str
    got_target: str | None
    verdict_ok: bool
    action_ok: bool
    source: str  # heuristic | model | fallback
    steps: int = 0
    repairs: int = 0
    note: str = ""


def score_triage(
    db: Database,
    placed: dict[str, Placed],
    matching: Matching,
    provider: ChatProvider | None,
    max_steps: int = 6,
) -> list[TriageScore]:
    """Run triage on every matched alert and compare it with the scenario's label."""
    scores: list[TriageScore] = []
    for sid, rules in sorted(matching.matched.items()):
        scenario = placed[sid].scenario
        for rule, alert_id in sorted(rules.items()):
            ctx = ToolContext.load(db, alert_id)
            source, steps, repairs, note = "heuristic", 0, 0, ""
            sub = None
            if provider is not None:
                try:
                    result = run_agent(provider, ctx, max_steps)
                    sub, source = result.submission, "model"
                    steps, repairs = result.steps, result.repairs
                except Exception as exc:
                    source, note = "fallback", f"{type(exc).__name__}: {str(exc)[:120]}"
            if sub is None:
                sub = heuristic_verdict(ctx)
            expect = scenario.expect[rule]
            action_ok = any(
                k == sub.action.kind and (t is None or t == sub.action.target)
                for k, t in expect.actions
            )
            scores.append(
                TriageScore(
                    sid,
                    rule,
                    scenario.category,
                    expect.verdict,
                    sub.verdict,
                    sub.action.kind,
                    sub.action.target,
                    sub.verdict == expect.verdict,
                    action_ok,
                    source,
                    steps,
                    repairs,
                    note,
                )
            )
    return scores


def summarize(
    placed: dict[str, Placed], matching: Matching, scores: list[TriageScore]
) -> dict[str, Any]:
    attacks = [sid for sid, p in placed.items() if p.scenario.category == "attack"]
    expected_alerts = sum(len(p.scenario.expect) for p in placed.values())
    found = sum(len(r) for r in matching.matched.values())
    escalated = [s for s in scores if s.expected_verdict == "true_positive"]
    dismissed = [s for s in scores if s.expected_verdict == "false_positive"]

    def rate(items: list[TriageScore], pick: Any) -> float | None:
        return round(sum(1 for s in items if pick(s)) / len(items), 4) if items else None

    return {
        "scenarios": len(placed),
        "attack_scenarios": len(attacks),
        "expected_alerts": expected_alerts,
        "alerts_found": found,
        "alerts_missing": [f"{s}/{r}" for s, r in matching.missing],
        "alerts_unexpected": matching.unexpected,
        "triage": {
            "alerts_scored": len(scores),
            "verdict_accuracy": rate(scores, lambda s: s.verdict_ok),
            "action_accuracy": rate(scores, lambda s: s.action_ok),
            "attacks_escalated": rate(escalated, lambda s: s.got_verdict == "true_positive"),
            "decoys_dismissed": rate(dismissed, lambda s: s.got_verdict == "false_positive"),
            "model_answered": sum(1 for s in scores if s.source == "model"),
            "fell_back": sum(1 for s in scores if s.source == "fallback"),
            "repairs": sum(s.repairs for s in scores),
        },
    }
