from __future__ import annotations

from datetime import UTC, datetime

from kestrel import evaluation
from kestrel.db import Database
from kestrel.geo import StaticGeo
from kestrel.normalize import parse_line, parse_record
from kestrel.simulate import runner
from kestrel.simulate.generator import generate_baseline
from kestrel.simulate.records import Recorder
from kestrel.simulate.scenarios import SCENARIOS

GEO = StaticGeo()
T0 = evaluation.T0


def test_baseline_is_deterministic_and_parses_cleanly() -> None:
    a, b = Recorder("x"), Recorder("x")
    generate_baseline(a, T0, 5, seed=3)
    generate_baseline(b, T0, 5, seed=3)
    assert a.records == b.records and a.flows == b.flows
    c = Recorder("x")
    generate_baseline(c, T0, 5, seed=4)
    assert c.flows != a.flows
    assert all(parse_record(r) for r in a.records) and all(parse_line(x) for x in a.flows)
    assert len({r["eventID"] for r in a.records}) == len(a.records)


def test_every_scenario_builds_valid_events() -> None:
    for sid, scenario in SCENARIOS.items():
        rec = Recorder(f"{sid}:t")
        scenario.build(rec, T0)
        assert rec.records or rec.flows, sid
        for r in rec.records:
            parse_record(r)
        for line in rec.flows:
            assert parse_line(line) is not None
        assert scenario.category in {"attack", "decoy", "quiet"}
        assert (scenario.category == "quiet") == (not scenario.expect), sid


def test_scenario_inject_is_idempotent_per_run_id(db: Database) -> None:
    runner.seed_world(db)
    first = runner.inject(db, GEO, "root_no_mfa", now=T0, run_id="r1")
    again = runner.inject(db, GEO, "root_no_mfa", now=T0, run_id="r1")
    other = runner.inject(db, GEO, "root_no_mfa", now=T0, run_id="r2")
    assert first["accepted"] == 1 and again["duplicates"] == 1 and other["accepted"] == 1


def test_inject_ends_at_now_by_default(db: Database) -> None:
    now = datetime(2026, 5, 1, 8, 0, tzinfo=UTC)
    runner.inject(db, GEO, "impossible_travel", now=now)
    with db.connection() as conn:
        latest = conn.execute("SELECT max(ts) AS t FROM events").fetchone()["t"]
    assert 0 <= (now - latest).total_seconds() <= 120


def test_labelled_scenarios_produce_exactly_the_expected_alerts(db: Database) -> None:
    """The scoring test: every attack and decoy raises its alerts, quiet activity raises none."""
    placed = evaluation.prepare(db, GEO, baseline_days=7)
    evaluation.run_detection(db, GEO)
    with db.connection() as conn:
        result = evaluation.match_alerts(conn, placed)
    assert result.missing == []
    assert result.unexpected == []
    assert sum(len(v) for v in result.matched.values()) == sum(
        len(p.scenario.expect) for p in placed.values()
    )
    assert not any(
        sid in result.matched for sid in ("forgot_password", "feasible_travel", "own_key_rotation")
    )


def test_detection_is_stable_across_baseline_length(db: Database) -> None:
    placed = evaluation.prepare(db, GEO, baseline_days=3)
    evaluation.run_detection(db, GEO, batch=137)  # odd batch size exercises batch boundaries
    with db.connection() as conn:
        result = evaluation.match_alerts(conn, placed)
    assert result.missing == [] and result.unexpected == []
