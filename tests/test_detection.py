from __future__ import annotations

import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from kestrel import audit
from kestrel.db import Database
from kestrel.detect.base import Finding, Rule, RuleMeta
from kestrel.detect.engine import Detector, TickResult
from kestrel.detect.rules import all_rules
from kestrel.geo import StaticGeo, haversine_km
from kestrel.ingest import ingest_cloudtrail, ingest_vpcflow

from .helpers import ct, flow, login

T = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)
GEO = StaticGeo()
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
MIN = timedelta(minutes=1)


def feed(db: Database, records: list[Any] | None = None, flows: list[str] | None = None) -> None:
    with db.connection() as conn:
        if records:
            ingest_cloudtrail(conn, records, GEO, now=T + timedelta(days=1))
        if flows:
            ingest_vpcflow(conn, flows, GEO, now=T + timedelta(days=1))


def detect(db: Database, rules: list[Rule] | None = None) -> list[dict[str, Any]]:
    det = Detector(rules or all_rules(), GEO)
    while det.tick(db).events:
        pass
    with db.connection() as conn:
        return conn.execute("SELECT * FROM alerts ORDER BY id").fetchall()


def by_rule(alerts: list[dict[str, Any]], rule: str) -> list[dict[str, Any]]:
    return [a for a in alerts if a["rule_id"] == rule]


def fails(
    n: int,
    ip: str = "192.0.2.201",
    start: datetime = T,
    step_s: int = 5,
    user: str = "gita",
    prefix: str = "f",
) -> list[Any]:
    return [
        login(f"{prefix}{i}", start + timedelta(seconds=i * step_s), user, ip, ok=False, mfa=False)
        for i in range(n)
    ]


# ---- R001 ---------------------------------------------------------------------------------
def test_r001_threshold_boundary(db: Database) -> None:
    feed(db, [*fails(9), login("s", T + MIN, "gita", "192.0.2.201", mfa=False)])
    assert by_rule(detect(db), "R001") == []
    feed(db, [*fails(10, prefix="g", start=T + 5 * MIN, ip="192.0.2.202"),
              login("s2", T + 6 * MIN, "gita", "192.0.2.202", mfa=False)])  # fmt: skip
    alerts = by_rule(detect(db), "R001")
    assert len(alerts) == 1 and alerts[0]["entities"]["src_ip"] == "192.0.2.202"
    assert alerts[0]["context"]["failed_count"] == 10


def test_r001_failures_outside_window_do_not_count(db: Database) -> None:
    spread = [login(f"f{i}", T + i * 3 * MIN, "gita", "192.0.2.201", ok=False) for i in range(12)]
    feed(db, [*spread, login("s", T + 40 * MIN, "gita", "192.0.2.201")])
    assert by_rule(detect(db), "R001") == []


def test_r001_late_arriving_failures_still_alert_once(db: Database) -> None:
    feed(db, [login("s", T + 2 * MIN, "gita", "192.0.2.201", mfa=False)])
    assert detect(db) == []
    feed(db, fails(15))  # older events arrive after the success was already processed
    alerts = by_rule(detect(db), "R001")
    assert len(alerts) == 1
    feed(db, fails(15, prefix="again"))  # more late data must not duplicate the alert
    assert len(by_rule(detect(db), "R001")) == 1


def test_r001_records_spray_breadth_and_evidence_cap(db: Database) -> None:
    recs = [
        login(f"f{i}", T + timedelta(seconds=i), f"user{i % 7}", "192.0.2.201", ok=False)
        for i in range(300)
    ]
    feed(db, [*recs, login("s", T + 6 * MIN, "user1", "192.0.2.201")])
    (a,) = by_rule(detect(db), "R001")
    assert a["context"]["accounts_targeted_count"] == 7 and a["context"]["failed_count"] == 300
    with db.connection() as conn:
        assert (
            conn.execute(
                "SELECT count(*) AS n FROM alert_events WHERE alert_id = %s", (a["id"],)
            ).fetchone()["n"]
            <= 30
        )


# ---- R002 ---------------------------------------------------------------------------------
def test_r002_burst_without_success_and_refresh(db: Database) -> None:
    feed(db, fails(30, step_s=10))
    (a,) = by_rule(detect(db), "R002")
    assert a["severity"] == "medium" and a["context"]["failed_count"] == 30
    feed(db, fails(10, prefix="more", start=T + 6 * MIN, step_s=10))
    (b,) = by_rule(detect(db), "R002")
    assert b["id"] == a["id"] and b["context"]["failed_count"] == 40


def test_r002_not_raised_when_a_success_follows(db: Database) -> None:
    feed(db, [*fails(30, step_s=10), login("s", T + 6 * MIN, "gita", "192.0.2.201")])
    alerts = detect(db)
    assert by_rule(alerts, "R002") == [] and len(by_rule(alerts, "R001")) == 1


def test_r002_below_threshold(db: Database) -> None:
    feed(db, fails(24))
    assert detect(db) == []


# ---- R003 ---------------------------------------------------------------------------------
def test_r003_impossible_and_feasible(db: Database) -> None:
    feed(db, [login("a", T, "carol", "203.0.113.12"), login("b", T + 40 * MIN, "carol", "203.0.113.130"),
              login("c", T, "june", "203.0.113.80"), login("d", T + timedelta(hours=10), "june", "203.0.113.20")])  # fmt: skip
    alerts = by_rule(detect(db), "R003")
    assert [a["entities"]["actor"] for a in alerts] == ["carol"]
    assert (
        alerts[0]["context"]["distance_km"] > 5000 and alerts[0]["context"]["from_city"] == "Mumbai"
    )


def test_r003_order_independent_and_idempotent(db: Database) -> None:
    feed(db, [login("b", T + 40 * MIN, "carol", "203.0.113.130")])
    assert detect(db) == []
    feed(db, [login("a", T, "carol", "203.0.113.12")])  # the earlier login arrives second
    assert len(by_rule(detect(db), "R003")) == 1
    feed(db, [login("x", T + 41 * MIN, "carol", "203.0.113.130")])  # same city again: no new alert
    assert len(by_rule(detect(db), "R003")) == 1


def test_r003_ignores_failures_unknown_geo_and_short_hops(db: Database) -> None:
    feed(db, [login("a", T, "u1", "203.0.113.12"), login("b", T + MIN, "u1", "203.0.113.130", ok=False),
              login("c", T, "u2", "203.0.113.12"), login("d", T + MIN, "u2", "192.0.2.201"),
              login("e", T, "u3", "203.0.113.12"), login("f", T + MIN, "u3", "203.0.113.14")])  # fmt: skip
    assert by_rule(detect(db), "R003") == []


def test_haversine_sanity() -> None:
    assert 6400 < haversine_km(19.076, 72.8777, 50.1109, 8.6821) < 6700
    assert haversine_km(1, 1, 1, 1) == 0


# ---- R004 / R005 --------------------------------------------------------------------------
def test_r004_privileged_attach_with_creation_context(db: Database) -> None:
    feed(db, [ct("c", T, "CreateUser", user="hari", params={"userName": "svc"}),
              ct("a", T + 2 * MIN, "AttachUserPolicy", user="hari", params={"userName": "svc", "policyArn": ADMIN}),
              ct("n", T + 3 * MIN, "AttachUserPolicy", user="hari", params={"userName": "svc", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})])  # fmt: skip
    (a,) = by_rule(detect(db), "R004")
    assert a["context"]["target_created_by"] == "hari" and a["context"]["target_age_minutes"] == 2
    assert a["entities"] == {"actor": "hari", "target": "svc", "src_ip": "203.0.113.10"}


def test_r004_failed_attempt_is_medium(db: Database) -> None:
    feed(
        db,
        [
            ct(
                "a",
                T,
                "AttachUserPolicy",
                user="x",
                params={"userName": "y", "policyArn": ADMIN},
                error="AccessDenied",
            )
        ],
    )
    (a,) = by_rule(detect(db), "R004")
    assert a["severity"] == "medium" and a["context"]["attempt_failed"] is True


def test_r005_only_for_other_principals(db: Database) -> None:
    feed(db, [ct("a", T, "CreateAccessKey", user="bob", params={"userName": "bob"}, response={"accessKey": {"accessKeyId": "AKIA1"}}),
              ct("b", T, "CreateAccessKey", user="bob", params={"userName": "alice"}, response={"accessKey": {"accessKeyId": "AKIA2"}}),
              ct("c", T, "CreateAccessKey", user="bob", params={"userName": "carol"}, error="AccessDenied")])  # fmt: skip
    (a,) = by_rule(detect(db), "R005")
    assert a["entities"]["access_key"] == "AKIA2" and a["entities"]["target"] == "alice"


# ---- R006 ---------------------------------------------------------------------------------
GIB = 1 << 30


def baseline_flows(hours: int = 12, per_hour: int = 50_000_000) -> list[str]:
    start = int((T - timedelta(hours=hours + 1)).timestamp())
    return [flow(start + h * 3600 + 60, nbytes=per_hour, dst="198.51.100.50") for h in range(hours)]


def test_r006_spike_alert_with_context(db: Database) -> None:
    feed(
        db,
        flows=[
            *baseline_flows(),
            *[
                flow(int(T.timestamp()) + i * 60, nbytes=GIB // 2, dst="192.0.2.99")
                for i in range(8)
            ],
        ],
    )
    (a,) = by_rule(detect(db), "R006")
    assert (
        a["context"]["bytes"] == 4 * GIB
        and a["context"]["top_destinations"][0]["ip"] == "192.0.2.99"
    )
    assert a["entities"]["dst_ip"] == "192.0.2.99" and a["context"]["ratio"] > 10


def test_r006_needs_a_baseline(db: Database) -> None:
    feed(
        db,
        flows=[flow(int(T.timestamp()) + i * 60, nbytes=GIB, dst="192.0.2.99") for i in range(3)],
    )
    assert by_rule(detect(db), "R006") == []


def test_r006_needs_the_absolute_floor(db: Database) -> None:
    feed(db, flows=[*baseline_flows(), flow(int(T.timestamp()), nbytes=GIB // 4, dst="192.0.2.99")])
    assert by_rule(detect(db), "R006") == []


def test_r006_ignores_internal_destinations_and_rejected_flows(db: Database) -> None:
    ts = int(T.timestamp())
    feed(db, flows=[*baseline_flows(), flow(ts + 5, nbytes=5 * GIB, dst="10.0.9.9"),
                    flow(ts + 6, nbytes=5 * GIB, dst="192.0.2.99", action="REJECT")])  # fmt: skip
    assert by_rule(detect(db), "R006") == []


def test_r006_one_alert_per_interface_per_day_and_refresh(db: Database) -> None:
    ts = int(T.timestamp())
    feed(db, flows=[*baseline_flows(), flow(ts, nbytes=2 * GIB, dst="192.0.2.99")])
    (a,) = by_rule(detect(db), "R006")
    feed(db, flows=[flow(ts + 120, nbytes=3 * GIB, dst="192.0.2.99")])
    (b,) = by_rule(detect(db), "R006")
    assert b["id"] == a["id"] and b["context"]["bytes"] == 5 * GIB
    # a second spike an hour later on the same day does not open another alert
    feed(db, flows=[flow(ts + 3600 + 30, nbytes=6 * GIB, dst="192.0.2.77")])
    alerts = by_rule(detect(db), "R006")
    assert len(alerts) == 1 and alerts[0]["context"]["bytes"] == 6 * GIB


# ---- R007 / R008 / R009 -------------------------------------------------------------------
def test_r007_variants(db: Database) -> None:
    pol = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}
    feed(db, [ct("a", T, "PutBucketPolicy", params={"bucketName": "b1", "bucketPolicy": pol}),
              ct("b", T, "DeleteBucketPublicAccessBlock", params={"bucketName": "b2"}),
              ct("c", T, "PutBucketPolicy", params={"bucketName": "b3", "bucketPolicy": pol}, error="AccessDenied"),
              ct("d", T, "PutBucketPolicy", params={"bucketName": "b4", "bucketPolicy": {"Statement": []}})])  # fmt: skip
    sev = {a["entities"]["resource"]: a["severity"] for a in by_rule(detect(db), "R007")}
    assert sev == {"b1": "high", "b2": "medium", "b3": "low"}


def test_r008_root_and_r009_trail(db: Database) -> None:
    feed(db, [login("r1", T, utype="Root", mfa=False), login("r2", T + MIN, utype="Root", mfa=True),
              login("r3", T + 2 * MIN, utype="Root", ok=False),
              ct("t1", T, "StopLogging", params={"name": "main"}), ct("t2", T, "DeleteTrail", params={"name": "x"}, error="AccessDenied")])  # fmt: skip
    alerts = detect(db)
    assert sorted(a["severity"] for a in by_rule(alerts, "R008")) == ["critical", "high"]
    assert sorted(a["severity"] for a in by_rule(alerts, "R009")) == ["critical", "high"]


# ---- engine -------------------------------------------------------------------------------
def test_alert_creation_queues_triage_audits_and_publishes(db: Database) -> None:
    feed(db, [login("r1", T, utype="Root", mfa=False)])
    (a,) = detect(db)
    with db.connection() as conn:
        job = conn.execute("SELECT kind, payload FROM jobs").fetchone()
        assert job == {"kind": "triage", "payload": {"alert_id": a["id"]}}
        assert conn.execute("SELECT topic FROM changes").fetchone()["topic"] == "alert"
        assert audit.entries(conn, subject=f"alert:{a['id']}")[0]["action"] == "alert.created"
        assert audit.verify(conn)["ok"]


def test_reprocessing_all_events_creates_no_duplicates(db: Database) -> None:
    feed(
        db,
        [
            login("r1", T, utype="Root", mfa=False),
            ct("t1", T, "StopLogging", params={"name": "main"}),
        ],
    )
    assert len(detect(db)) == 2
    with db.connection() as conn:
        conn.execute("UPDATE detector_state SET last_event_id = 0")
    assert len(detect(db)) == 2
    with db.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM jobs").fetchone()["n"] == 2


class Exploding(Rule):
    meta = RuleMeta("RX", "boom", "always fails", "low", (), ("auth.login",))

    def evaluate(self, ctx: Any, events: list[dict[str, Any]]) -> list[Finding]:
        raise RuntimeError("rule bug")


def test_failing_rule_does_not_block_others_and_is_recorded(db: Database) -> None:
    feed(db, [login("r1", T, utype="Root", mfa=False)])
    det = Detector([Exploding(), *all_rules()], GEO)
    result: TickResult = det.tick(db)
    assert "RX" in result.rule_errors and len(result.alerts) == 1
    with db.connection() as conn:
        assert (
            conn.execute("SELECT last_event_id FROM detector_state").fetchone()["last_event_id"]
            == 1
        )
        assert audit.entries(conn, subject="rule:RX")[0]["action"] == "rule.error"
        assert conn.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"] == 1


def test_database_error_in_rule_rolls_back_only_that_rule(db: Database) -> None:
    class SqlBug(Exploding):
        meta = RuleMeta("RY", "sql", "bad sql", "low", (), ("auth.login",))

        def evaluate(self, ctx: Any, events: list[dict[str, Any]]) -> list[Finding]:
            ctx.conn.execute("SELECT * FROM table_that_does_not_exist")
            return []

    feed(db, [login("r1", T, utype="Root", mfa=False)])
    result = Detector([SqlBug(), *all_rules()], GEO).tick(db)
    assert "RY" in result.rule_errors and len(result.alerts) == 1


def test_detector_waits_for_in_flight_ingest(db: Database) -> None:
    """An event whose id was allocated before another's must not be skipped if it commits later."""
    slow = db.pool.getconn()
    try:
        ingest_cloudtrail(slow, [login("slow", T, utype="Root", mfa=False)], GEO, now=T)  # open tx
        with db.connection() as conn:
            ingest_cloudtrail(conn, [login("fast", T + MIN, utype="Root", mfa=False)], GEO, now=T)
        # 'fast' above blocked until... it must not: shared locks do not conflict. Now run the detector.
        done: dict[str, float] = {}

        def run() -> None:
            start = time.monotonic()
            Detector(all_rules(), GEO).tick(db)
            done["elapsed"] = time.monotonic() - start

        worker = threading.Thread(target=run)
        worker.start()
        time.sleep(0.6)
        assert "elapsed" not in done  # waiting on the in-flight batch
        slow.commit()
        worker.join(10)
        assert done["elapsed"] >= 0.6
    finally:
        db.pool.putconn(slow)
    with db.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"] == 2


def test_only_one_detector_runs_at_a_time(db: Database) -> None:
    feed(db, [login("r1", T, utype="Root", mfa=False)])
    from kestrel.db import DETECTOR_LOCK

    with db.connection() as holder:
        holder.execute("SELECT pg_advisory_xact_lock(%s)", (DETECTOR_LOCK,))
        assert Detector(all_rules(), GEO).tick(db).skipped is True
    assert Detector(all_rules(), GEO).tick(db).skipped is False


def test_batch_limit_is_respected(db: Database) -> None:
    feed(db, [login(f"e{i}", T + timedelta(seconds=i), "x", "203.0.113.12") for i in range(25)])
    det = Detector(all_rules(), GEO, batch=10)
    assert [det.tick(db).events for _ in range(4)] == [10, 10, 5, 0]


def test_rule_catalogue_is_consistent() -> None:
    rules = all_rules()
    assert len({r.meta.id for r in rules}) == len(rules) == 9
    from kestrel.actions import RULE_ACTIONS

    assert {r.meta.id for r in rules} == set(RULE_ACTIONS)
    assert all(r.meta.attack and r.meta.kinds for r in rules)


@pytest.mark.parametrize("n", [0, 1])
def test_empty_database_tick_is_a_no_op(db: Database, n: int) -> None:
    r = Detector(all_rules(), GEO).tick(db)
    assert (r.events, r.alerts, r.skipped) == (0, [], False)
