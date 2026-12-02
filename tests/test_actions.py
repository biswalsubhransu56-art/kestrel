from __future__ import annotations

import threading
from datetime import UTC, datetime
from typing import Any

import pytest

from kestrel import approvals, audit, enforce, queue
from kestrel.config import Settings
from kestrel.db import Database
from kestrel.errors import ConflictError, InvalidRequestError, NotFoundError
from kestrel.simulate.world import seed_assets
from kestrel.triage import service

from .helpers import login
from .test_detection import detect, feed

T = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)


def triaged(db: Database, settings: Settings, mfa: bool = False) -> int:
    feed(db, [login("r1", T, utype="Root", ip="192.0.2.150", mfa=mfa)])
    aid = int(detect(db)[0]["id"])
    service.triage_alert(db, aid, settings, None)
    return aid


def test_approve_enqueues_execution_and_audits(db: Database, settings: Settings) -> None:
    aid = triaged(db, settings)
    out = approvals.decide(db, aid, "mina", "approve", "  looks real\x07 ")
    assert out["status"] == "approved" and out["action"]["state"] == "approved"
    with db.connection() as conn:
        act = conn.execute("SELECT * FROM actions").fetchone()
        assert (act["decided_by"], act["decision_note"], act["state"]) == (
            "mina",
            "looks real",
            "approved",
        )
        job = conn.execute(
            "SELECT kind, payload FROM jobs WHERE kind = 'execute_action'"
        ).fetchone()
        assert job["payload"] == {"action_id": act["id"]}
        last = audit.entries(conn, subject=f"alert:{aid}")[0]
        assert (last["actor"], last["action"]) == ("user:mina", "alert.approve")


def test_reject_records_and_does_not_execute(db: Database, settings: Settings) -> None:
    aid = triaged(db, settings)
    out = approvals.decide(db, aid, "mina", "reject", "known test")
    assert out["status"] == "rejected" and out["action"]["state"] == "rejected"
    with db.connection() as conn:
        assert (
            conn.execute("SELECT count(*) AS n FROM jobs WHERE kind = 'execute_action'").fetchone()[
                "n"
            ]
            == 0
        )
        assert conn.execute("SELECT count(*) AS n FROM enforcement_state").fetchone()["n"] == 0


def test_decision_preconditions(db: Database, settings: Settings) -> None:
    feed(db, [login("r1", T, utype="Root", mfa=False)])
    aid = int(detect(db)[0]["id"])
    with pytest.raises(ConflictError, match="not finished"):
        approvals.decide(db, aid, "mina", "approve", "")  # not triaged yet
    service.triage_alert(db, aid, settings, None)
    with pytest.raises(InvalidRequestError):
        approvals.decide(db, aid, "mina", "maybe", "")
    with pytest.raises(NotFoundError):
        approvals.decide(db, 999, "mina", "approve", "")
    approvals.decide(db, aid, "mina", "approve", "")
    with pytest.raises(ConflictError, match="already approved"):
        approvals.decide(db, aid, "lee", "reject", "")


def test_concurrent_decisions_record_exactly_one(db: Database, settings: Settings) -> None:
    aid = triaged(db, settings)
    results: list[str] = []
    lock = threading.Lock()

    def attempt(who: str, decision: str) -> None:
        try:
            approvals.decide(db, aid, who, decision, "")
            outcome = "ok"
        except ConflictError:
            outcome = "conflict"
        with lock:
            results.append(outcome)

    threads = [
        threading.Thread(target=attempt, args=(f"u{i}", "approve" if i % 2 else "reject"))
        for i in range(6)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == ["conflict"] * 5 + ["ok"]
    with db.connection() as conn:
        assert (
            conn.execute(
                "SELECT count(*) AS n FROM audit_log WHERE action LIKE 'alert.a%' OR action LIKE 'alert.r%'"
            ).fetchone()["n"]
            == 1
        )
        assert audit.verify(conn)["ok"]


def test_enforcement_is_idempotent_and_recorded(db: Database, settings: Settings) -> None:
    with db.connection() as conn:
        seed_assets(conn)
    aid = triaged(db, settings)
    approvals.decide(db, aid, "mina", "approve", "")
    with db.connection() as conn:
        action_id = conn.execute("SELECT id FROM actions").fetchone()["id"]
    out = enforce.run_action(db, action_id, enforce.SimulatedEnforcer())
    assert (
        out["effect"] == "notified"
        and "Alice" not in out["detail"]
        and "alice was notified" in out["detail"]
    )
    again = enforce.run_action(db, action_id, enforce.SimulatedEnforcer())
    assert again["skipped"] == "already executed"
    with db.connection() as conn:
        act = conn.execute("SELECT state, result, executed_at FROM actions").fetchone()
        assert (
            act["state"] == "executed" and act["result"]["simulated"] is True and act["executed_at"]
        )
        assert conn.execute("SELECT count(*) AS n FROM enforcement_state").fetchone()["n"] == 1
        assert [e["action"] for e in audit.entries(conn, subject=f"alert:{aid}")][:2] == [
            "action.executed",
            "alert.approve",
        ]


def test_execution_requires_an_approved_action(db: Database, settings: Settings) -> None:
    aid = triaged(db, settings)
    with db.connection() as conn:
        action_id = conn.execute("SELECT id FROM actions").fetchone()["id"]
    with pytest.raises(ConflictError, match="proposed"):
        enforce.run_action(db, action_id, enforce.SimulatedEnforcer())
    with pytest.raises(NotFoundError):
        enforce.run_action(db, 404, enforce.SimulatedEnforcer())
    assert aid


def test_no_action_closes_without_touching_state(db: Database, settings: Settings) -> None:
    aid = triaged(db, settings)
    with db.connection() as conn:
        conn.execute("UPDATE actions SET kind = 'no_action', target = NULL, target_type = NULL")
    approvals.decide(db, aid, "mina", "approve", "")
    with db.connection() as conn:
        action_id = conn.execute("SELECT id FROM actions").fetchone()["id"]
    out = enforce.run_action(db, action_id, enforce.SimulatedEnforcer())
    assert out["effect"] == "closed" and out["simulated"] is False
    with db.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM enforcement_state").fetchone()["n"] == 0


def test_failed_execution_is_marked_and_audited(db: Database, settings: Settings) -> None:
    class Broken:
        def execute(self, conn: Any, action: Any) -> dict[str, Any]:
            raise RuntimeError("cloud API down")

    aid = triaged(db, settings)
    approvals.decide(db, aid, "mina", "approve", "")
    with db.connection() as conn:
        action_id = conn.execute("SELECT id FROM actions").fetchone()["id"]
    with pytest.raises(RuntimeError):
        enforce.run_action(db, action_id, Broken())
    with db.connection() as conn:
        assert (
            conn.execute("SELECT state FROM actions").fetchone()["state"] == "approved"
        )  # rolled back, retryable
    enforce.mark_action_failed(db, action_id, "RuntimeError: cloud API down")
    with db.connection() as conn:
        assert conn.execute("SELECT state FROM actions").fetchone()["state"] == "failed"
        assert audit.entries(conn, subject=f"alert:{aid}")[0]["action"] == "action.failed"
    enforce.mark_action_failed(db, action_id, "again")  # second call is a no-op
    with db.connection() as conn:
        assert audit.verify(conn)["ok"]


def test_job_lifecycle_for_an_approval(db: Database, settings: Settings) -> None:
    aid = triaged(db, settings)
    approvals.decide(db, aid, "mina", "approve", "")
    with db.connection() as conn:
        (job,) = queue.claim(conn, ["execute_action"], "w1", 60)
    enforce.run_action(db, job["payload"]["action_id"], enforce.SimulatedEnforcer())
    with db.connection() as conn:
        assert queue.complete(conn, job["id"], "w1")
    assert enforce.pending_count(db) == 0
