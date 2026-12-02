from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from kestrel import audit, auth, stats, store
from kestrel.api import app as app_module
from kestrel.api.app import create_app
from kestrel.config import Settings
from kestrel.db import Database
from kestrel.geo import StaticGeo
from kestrel.simulate.world import seed_assets
from kestrel.worker import Worker

from .helpers import flow, login

PASSWORD = "correct horse battery staple"


def now() -> datetime:
    return datetime.now(UTC)


def make_user(db: Database, name: str = "mina", role: str = "analyst") -> None:
    with db.connection() as conn:
        auth.create_user(conn, name, PASSWORD, role)


def sign_in(client: TestClient, name: str = "mina") -> dict[str, str]:
    r = client.post("/api/auth/login", json={"username": name, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"x-csrf-token": r.json()["csrf"]}


@pytest.fixture
def client(db: Database, settings: Settings) -> TestClient:
    make_user(db)
    make_user(db, "root-admin", "admin")
    return TestClient(create_app(settings, db=db))


@pytest.fixture
def worker(db: Database, settings: Settings) -> Worker:
    return Worker(db, settings, provider=None, geo=StaticGeo(), worker_id="test")


def new_key(db: Database, name: str = "agent-1") -> dict[str, str]:
    with db.connection() as conn:
        return {"authorization": f"Bearer {auth.create_ingest_key(conn, name)}"}


# ---- health and static --------------------------------------------------------------------
def test_health_endpoints(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/readyz").json() == {"status": "ready", "database": True}


def test_security_headers_on_every_kind_of_response(client: TestClient) -> None:
    for r in (
        client.get("/healthz"),
        client.get("/api/nope"),
        client.get("/api/alerts"),
        client.get("/"),
    ):
        assert "default-src 'none'" in r.headers["content-security-policy"], r.url
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["referrer-policy"] == "no-referrer"
        assert r.headers["x-frame-options"] == "DENY"
    assert client.get("/api/alerts").headers["cache-control"] == "no-store"
    assert "unsafe" not in client.get("/healthz").headers["content-security-policy"]


def test_unknown_api_paths_and_methods_are_json(client: TestClient) -> None:
    r = client.get("/api/nothing/here")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    headers = sign_in(client)
    r = client.delete("/api/stats", headers=headers)
    assert r.status_code in (404, 405) and r.json()["error"]["message"]


def test_unexpected_errors_are_generic(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(conn: Any) -> None:
        raise RuntimeError("secret internal detail /etc/passwd")

    monkeypatch.setattr(stats, "collect", boom)
    sign_in(client)
    quiet = TestClient(client.app, raise_server_exceptions=False)
    quiet.cookies.update(client.cookies)
    r = quiet.get("/api/stats")
    assert r.status_code == 500 and "secret" not in r.text and "passwd" not in r.text
    assert r.json()["error"]["code"] == "internal_error" and "ref " in r.json()["error"]["message"]
    assert "content-security-policy" in r.headers


# ---- sign-in --------------------------------------------------------------------------------
def test_login_cookie_flags_and_me(client: TestClient) -> None:
    r = client.post("/api/auth/login", json={"username": " MINA ", "password": PASSWORD})
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie
    me = client.get("/api/auth/me").json()
    assert me["username"] == "mina" and me["role"] == "analyst" and len(me["csrf"]) >= 24
    assert "password" not in json.dumps(me)


def test_session_endpoint_answers_for_both_states(client: TestClient) -> None:
    assert client.get("/api/auth/session").json() == {"authenticated": False}
    sign_in(client)
    out = client.get("/api/auth/session").json()
    assert out["authenticated"] is True and out["username"] == "mina" and out["csrf"]
    client.post("/api/auth/logout", headers={"x-csrf-token": out["csrf"]})
    assert client.get("/api/auth/session").json() == {"authenticated": False}


def test_secure_cookie_uses_host_prefix(db: Database, settings: Settings) -> None:
    make_user(db)
    c = TestClient(
        create_app(replace(settings, cookie_secure=True), db=db), base_url="https://testserver"
    )
    r = c.post("/api/auth/login", json={"username": "mina", "password": PASSWORD})
    assert (
        r.headers["set-cookie"].startswith("__Host-kestrel=")
        and "Secure" in r.headers["set-cookie"]
    )


def test_bad_credentials_look_identical_for_known_and_unknown_users(client: TestClient) -> None:
    a = client.post("/api/auth/login", json={"username": "mina", "password": "wrong password here"})
    b = client.post(
        "/api/auth/login", json={"username": "ghost", "password": "wrong password here"}
    )
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


def test_failed_logins_are_counted_and_lock_out(client: TestClient, db: Database) -> None:
    for _ in range(3):  # settings fixture: login_max_failures = 3
        assert (
            client.post(
                "/api/auth/login", json={"username": "mina", "password": "nope nope nope"}
            ).status_code
            == 401
        )
    r = client.post("/api/auth/login", json={"username": "mina", "password": PASSWORD})
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    with db.connection() as conn:
        n = conn.execute("SELECT count(*) AS n FROM login_attempts WHERE NOT success").fetchone()[
            "n"
        ]
        assert n == 3 and audit.verify(conn)["ok"]


def test_lockout_is_per_address_not_global_per_user(client: TestClient, db: Database) -> None:
    for _ in range(3):
        client.post("/api/auth/login", json={"username": "mina", "password": "nope nope nope"})
    with db.connection() as conn:
        conn.execute("UPDATE login_attempts SET ip = '198.51.100.9'")  # attacker elsewhere
    assert (
        client.post("/api/auth/login", json={"username": "mina", "password": PASSWORD}).status_code
        == 200
    )


def test_login_validation(client: TestClient) -> None:
    assert client.post("/api/auth/login", json={"username": "mina"}).status_code == 422
    assert (
        client.post(
            "/api/auth/login", json={"username": "mina", "password": "x", "admin": True}
        ).status_code
        == 422
    )
    r = client.post("/api/auth/login", json={"username": "m", "password": "p" * 300})
    assert r.status_code == 422 and "ppp" not in r.text  # input is not echoed back


def test_session_lifecycle(client: TestClient, db: Database) -> None:
    h = sign_in(client)
    assert client.get("/api/alerts").status_code == 200
    assert client.post("/api/auth/logout", headers=h).status_code == 200
    assert client.get("/api/alerts").status_code == 401
    h = sign_in(client)
    with db.connection() as conn:
        conn.execute("UPDATE sessions SET last_seen = now() - interval '3 hours'")
    assert client.get("/api/alerts").status_code == 401  # idle timeout
    h = sign_in(client)
    with db.connection() as conn:
        auth.set_disabled(conn, "mina", True)
    assert client.get("/api/alerts").status_code == 401  # disabled users lose sessions at once
    assert (
        client.post("/api/auth/login", json={"username": "mina", "password": PASSWORD}).status_code
        == 401
    )
    assert h


def test_tokens_are_stored_hashed(client: TestClient, db: Database) -> None:
    sign_in(client)
    token = client.cookies.get("kestrel_session")
    with db.connection() as conn:
        stored = conn.execute("SELECT token_hash FROM sessions").fetchone()["token_hash"]
    assert token and stored != token and token not in stored


def test_endpoints_need_a_session(client: TestClient) -> None:
    for path in ("/api/alerts", "/api/alerts/1", "/api/stats", "/api/rules", "/api/audit", "/api/audit/verify",
                 "/api/auth/me", "/api/events/1", "/api/sim/scenarios", "/api/stream"):  # fmt: skip
        assert client.get(path).status_code == 401, path


# ---- request guard ----------------------------------------------------------------------------
def test_csrf_token_required_for_changes(client: TestClient) -> None:
    h = sign_in(client)
    assert client.post("/api/alerts/1/decision", json={"decision": "approve"}).status_code == 403
    assert (
        client.post(
            "/api/alerts/1/decision",
            json={"decision": "approve"},
            headers={"x-csrf-token": "wrong"},
        ).status_code
        == 403
    )
    assert (
        client.post("/api/alerts/1/decision", json={"decision": "approve"}, headers=h).status_code
        == 404
    )  # reached the handler


def test_content_type_and_origin_checks(client: TestClient) -> None:
    h = sign_in(client)
    r = client.post(
        "/api/auth/login",
        content='{"username":"a","password":"b"}',
        headers={"content-type": "text/plain"},
    )
    assert r.status_code == 415
    r = client.post(
        "/api/alerts/1/decision",
        json={"decision": "reject"},
        headers={**h, "origin": "https://evil.example"},
    )
    assert r.status_code == 403 and "cross-origin" in r.json()["error"]["message"]
    ok = client.post(
        "/api/alerts/1/decision",
        json={"decision": "reject"},
        headers={**h, "origin": "http://testserver"},
    )
    assert ok.status_code == 404


def test_body_limits(db: Database, settings: Settings) -> None:
    c = TestClient(create_app(replace(settings, max_ingest_bytes=2048), db=db))
    big = {"username": "a", "password": "b" * 70_000}
    assert c.post("/api/auth/login", json=big).status_code == 413

    def chunks() -> Iterator[bytes]:  # no content-length: counted while streaming
        for _ in range(80):
            yield b"x" * 1024

    assert (
        c.post(
            "/api/auth/login", content=chunks(), headers={"content-type": "application/json"}
        ).status_code
        == 413
    )
    key = new_key(db)
    r = c.post(
        "/api/ingest/cloudtrail",
        content=b"[" + b"1," * 2000 + b"1]",
        headers={**key, "content-type": "application/json"},
    )
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"


# ---- ingest ---------------------------------------------------------------------------------------
def test_ingest_requires_a_valid_key(client: TestClient, db: Database) -> None:
    body = {"records": []}
    assert client.post("/api/ingest/cloudtrail", json=body).status_code == 401
    assert (
        client.post(
            "/api/ingest/cloudtrail", json=body, headers={"authorization": "Bearer ksk_nope"}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/ingest/cloudtrail", json=body, headers={"authorization": "Basic abc"}
        ).status_code
        == 401
    )
    key = new_key(db)
    assert client.post("/api/ingest/cloudtrail", json=body, headers=key).status_code == 200
    with db.connection() as conn:
        auth.revoke_ingest_key(conn, "agent-1")
    assert client.post("/api/ingest/cloudtrail", json=body, headers=key).status_code == 401
    with db.connection() as conn:
        assert (
            conn.execute("SELECT key_hash FROM ingest_keys").fetchone()["key_hash"]
            != key["authorization"][7:]
        )


def test_a_user_session_cannot_ingest(client: TestClient) -> None:
    sign_in(client)
    assert client.post("/api/ingest/cloudtrail", json={"records": []}).status_code == 401


def test_cloudtrail_ingest_counts(client: TestClient, db: Database) -> None:
    key = new_key(db)
    good = login("e1", now() - timedelta(minutes=5), "alice")
    payload = {
        "Records": [
            good,
            good,
            {"eventName": "Nope"},
            "text",
            5,
            login("e2", now() - timedelta(minutes=4), "bob"),
        ]
    }
    r = client.post("/api/ingest/cloudtrail", json=payload, headers=key)
    out = r.json()
    assert r.status_code == 202 and (out["accepted"], out["duplicates"], out["rejected"]) == (
        2,
        1,
        3,
    )
    assert {e["index"] for e in out["errors"]} == {2, 3, 4}
    assert (
        client.post("/api/ingest/cloudtrail", json=[good], headers=key).json()["duplicates"] == 1
    )  # bare list works


@pytest.mark.parametrize(
    "body", [b"not json", b'{"records": "x"}', b'{"other": []}', b"42", b'"s"']
)
def test_ingest_rejects_malformed_bodies(client: TestClient, db: Database, body: bytes) -> None:
    r = client.post(
        "/api/ingest/cloudtrail",
        content=body,
        headers={**new_key(db), "content-type": "application/json"},
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_request"


def test_ingest_record_cap(db: Database, settings: Settings) -> None:
    c = TestClient(create_app(replace(settings, max_ingest_records=3), db=db))
    key = new_key(db)
    recs = [login(f"e{i}", now() - timedelta(minutes=i)) for i in range(4)]
    assert c.post("/api/ingest/cloudtrail", json={"records": recs}, headers=key).status_code == 400
    assert (
        c.post("/api/ingest/cloudtrail", json={"records": recs[:3]}, headers=key).status_code == 202
    )


def test_vpcflow_ingest_json_and_plain_text(client: TestClient, db: Database) -> None:
    key = new_key(db)
    t = int((now() - timedelta(minutes=10)).timestamp())
    lines = [
        flow(t, nbytes=9000, eni="eni-0a1b2c3d4e5f60001"),
        flow(t + 60, nbytes=9500, eni="eni-0a1b2c3d4e5f60001"),
    ]
    r = client.post("/api/ingest/vpcflow", json={"lines": [*lines, 7]}, headers=key)
    assert r.json()["accepted"] == 2 and r.json()["rejected"] == 1
    text = "\n".join(lines)
    r = client.post(
        "/api/ingest/vpcflow", content=text, headers={**key, "content-type": "text/plain"}
    )
    assert r.status_code == 200 and r.json()["duplicates"] == 2


def test_ingest_publishes_a_change(client: TestClient, db: Database) -> None:
    key = new_key(db)
    with db.connection() as conn:
        before = store.latest_change_seq(conn)
    client.post(
        "/api/ingest/cloudtrail", json={"records": [login("c1", now(), "alice")]}, headers=key
    )
    with db.connection() as conn:
        rows = store.changes_after(conn, before)
    assert [r["topic"] for r in rows] == ["ingest"]


# ---- the whole path, through the API ------------------------------------------------------------
def test_alert_from_ingest_to_executed_action(
    client: TestClient, db: Database, worker: Worker
) -> None:
    with db.connection() as conn:
        seed_assets(conn)
    key = new_key(db)
    rec = login("root1", now() - timedelta(minutes=3), utype="Root", ip="192.0.2.150", mfa=False)
    assert (
        client.post("/api/ingest/cloudtrail", json={"records": [rec]}, headers=key).status_code
        == 202
    )
    h = sign_in(client)

    tick = worker.run_once()
    assert tick.alerts == 1 and tick.jobs_done == 1 and not tick.errors

    queue = client.get("/api/alerts", params={"status": "needs_decision"}).json()
    assert [a["rule_id"] for a in queue["alerts"]] == ["R008"] and queue["next_before"] is None
    alert = queue["alerts"][0]
    assert alert["verdict"]["verdict"] == "true_positive" and alert["action"]["state"] == "proposed"

    detail = client.get(f"/api/alerts/{alert['id']}").json()
    assert len(detail["evidence"]) == 1 and detail["evidence"][0]["src_ip"] == "192.0.2.150"
    assert (
        detail["verdict_detail"]["model"] == "rules-v1"
        and detail["action_detail"]["kind"] == "notify_owner"
    )
    assert [e["action"] for e in detail["audit"]] == ["alert.triaged", "alert.created"]
    raw = client.get(f"/api/events/{detail['evidence'][0]['id']}").json()
    assert raw["raw"]["eventName"] == "ConsoleLogin"

    r = client.post(
        f"/api/alerts/{alert['id']}/decision",
        json={"decision": "approve", "note": "confirmed"},
        headers=h,
    )
    assert r.status_code == 200 and r.json()["status"] == "approved"
    again = client.post(
        f"/api/alerts/{alert['id']}/decision", json={"decision": "reject"}, headers=h
    )
    assert again.status_code == 409 and again.json()["error"]["code"] == "conflict"

    assert worker.run_once().jobs_done == 1
    final = client.get(f"/api/alerts/{alert['id']}").json()
    assert (
        final["action_detail"]["state"] == "executed"
        and final["action_detail"]["decided_by"] == "mina"
    )
    assert final["action_detail"]["result"]["simulated"] is True
    assert client.get("/api/audit/verify").json() == {
        "ok": True,
        "checked": client.get("/api/stats").json()["audit_entries"],
        "first_bad_seq": None,
        "reason": None,
    }
    assert (
        client.get("/api/alerts", params={"status": "decided"}).json()["alerts"][0]["id"]
        == alert["id"]
    )


def test_alert_listing_filters_and_paging(client: TestClient, db: Database, worker: Worker) -> None:
    recs = [
        login(
            f"r{i}",
            now() - timedelta(minutes=10 - i),
            utype="Root",
            ip=f"192.0.2.{150 + i}",
            mfa=False,
        )
        for i in range(5)
    ]
    client.post("/api/ingest/cloudtrail", json={"records": recs}, headers=new_key(db))
    sign_in(client)
    worker.run_once()
    page1 = client.get("/api/alerts", params={"limit": 2}).json()
    assert len(page1["alerts"]) == 2 and page1["next_before"] == page1["alerts"][-1]["id"]
    page2 = client.get("/api/alerts", params={"limit": 2, "before": page1["next_before"]}).json()
    assert {a["id"] for a in page1["alerts"]}.isdisjoint(a["id"] for a in page2["alerts"])
    ids = [a["id"] for a in client.get("/api/alerts", params={"limit": 100}).json()["alerts"]]
    assert ids == sorted(ids, reverse=True) and len(ids) == 5
    assert client.get("/api/alerts", params={"q": "R008"}).json()["alerts"]
    assert (
        client.get("/api/alerts", params={"q": "%"}).json()["alerts"] == []
    )  # wildcard is literal
    assert client.get("/api/alerts", params={"severity": "low"}).json()["alerts"] == []
    for bad in ({"status": "x"}, {"severity": "x"}, {"limit": 0}, {"limit": 101}, {"before": 0}):
        assert client.get("/api/alerts", params=bad).status_code in (400, 422), bad


def test_alert_not_found_and_bad_ids(client: TestClient) -> None:
    sign_in(client)
    assert client.get("/api/alerts/999").status_code == 404
    assert client.get("/api/alerts/abc").status_code == 422
    assert client.get("/api/events/999").status_code == 404


def test_decision_validation_and_early_decision(client: TestClient, db: Database) -> None:
    h = sign_in(client)
    assert (
        client.post("/api/alerts/1/decision", json={"decision": "maybe"}, headers=h).status_code
        == 422
    )
    assert (
        client.post(
            "/api/alerts/1/decision", json={"decision": "approve", "note": "x" * 501}, headers=h
        ).status_code
        == 422
    )
    rec = login("root1", now(), utype="Root", mfa=False)
    client.post("/api/ingest/cloudtrail", json={"records": [rec]}, headers=new_key(db))
    Worker(db, client.app.state.settings, geo=StaticGeo()).detector.tick(db)  # type: ignore[attr-defined]
    r = client.post("/api/alerts/1/decision", json={"decision": "approve"}, headers=h)
    assert r.status_code == 409 and "not finished" in r.json()["error"]["message"]


def test_retry_triage_only_for_failed_alerts(
    client: TestClient, db: Database, worker: Worker
) -> None:
    h = sign_in(client)
    client.post(
        "/api/ingest/cloudtrail",
        json={"records": [login("r1", now(), utype="Root", mfa=False)]},
        headers=new_key(db),
    )
    worker.detector.tick(db)
    assert client.post("/api/alerts/1/retry-triage", headers=h).status_code == 409
    with db.connection() as conn:
        conn.execute("UPDATE alerts SET triage_state = 'failed'; UPDATE jobs SET state = 'dead'")
    assert client.post("/api/alerts/1/retry-triage", headers=h).status_code == 200
    assert worker.run_once().jobs_done == 1
    assert client.get("/api/alerts/1").json()["status"] == "triaged"
    assert client.post("/api/alerts/1/retry-triage", headers=h).status_code == 409


def test_stats_and_rules(client: TestClient, db: Database, worker: Worker) -> None:
    client.post(
        "/api/ingest/cloudtrail",
        json={"records": [login("r1", now() - timedelta(minutes=2), utype="Root", mfa=False)]},
        headers=new_key(db),
    )
    sign_in(client)
    worker.run_once()
    s = client.get("/api/stats").json()
    assert s["alerts"]["needs_decision"] == 1 and s["alerts"]["open_by_severity"]["critical"] == 1
    assert len(s["events"]["hourly"]) == 24 and sum(h["n"] for h in s["events"]["hourly"]) == 1
    assert s["pipeline"]["detector_lag"] == 0 and s["pipeline"]["worker_seen_s"] < 30
    assert s["triage"]["by_provider"][0]["provider"] == "heuristic"
    rules = client.get("/api/rules").json()["rules"]
    assert [r["id"] for r in rules] == [f"R00{i}" for i in range(1, 10)] and all(
        r["attack"] for r in rules
    )


# ---- scenario lab -----------------------------------------------------------------------------------
def test_scenario_lab_permissions(client: TestClient, db: Database, settings: Settings) -> None:
    h = sign_in(client)
    assert client.get("/api/sim/scenarios").json()["enabled"] is True
    assert len(client.get("/api/sim/scenarios").json()["scenarios"]) == 14
    assert (
        client.post("/api/sim/inject", json={"scenario": "root_no_mfa"}, headers=h).status_code
        == 403
    )
    admin = sign_in(client, "root-admin")
    assert (
        client.post("/api/sim/inject", json={"scenario": "nope"}, headers=admin).status_code == 400
    )
    r = client.post("/api/sim/inject", json={"scenario": "root_no_mfa"}, headers=admin)
    assert r.status_code == 202 and r.json()["accepted"] >= 1
    r2 = client.post("/api/sim/inject", json={"scenario": "root_no_mfa"}, headers=admin)
    assert r2.json()["accepted"] >= 1 and r2.json()["duplicates"] == 0  # each click is a fresh run
    off = TestClient(create_app(replace(settings, enable_sim=False), db=db))
    admin = sign_in(off, "root-admin")
    assert (
        off.post("/api/sim/inject", json={"scenario": "root_no_mfa"}, headers=admin).status_code
        == 404
    )


def test_injected_scenarios_produce_triaged_alerts(
    client: TestClient, db: Database, worker: Worker
) -> None:
    admin = sign_in(client, "root-admin")
    with db.connection() as conn:
        seed_assets(conn)
    client.post("/api/sim/inject", json={"scenario": "trail_stopped"}, headers=admin)
    worker.run_once()
    alerts = client.get("/api/alerts").json()["alerts"]
    assert [a["rule_id"] for a in alerts] == ["R009"] and alerts[0]["status"] == "triaged"


# ---- worker ---------------------------------------------------------------------------------------------
def test_worker_marks_dead_jobs_and_survives_a_bad_one(
    client: TestClient, db: Database, worker: Worker, monkeypatch: pytest.MonkeyPatch
) -> None:
    client.post(
        "/api/ingest/cloudtrail",
        json={"records": [login("r1", now(), utype="Root", mfa=False)]},
        headers=new_key(db),
    )
    with db.connection() as conn:
        conn.execute("UPDATE jobs SET max_attempts = 1")
    worker.detector.tick(db)
    with db.connection() as conn:
        conn.execute("UPDATE jobs SET max_attempts = 1")
    import kestrel.worker as w

    monkeypatch.setattr(
        w,
        "triage_alert",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("model host exploded")),
    )
    tick = worker.run_once()
    assert tick.jobs_failed == 1 and "model host exploded" in tick.errors[0]
    with db.connection() as conn:
        a = conn.execute("SELECT status, triage_state FROM alerts").fetchone()
        assert a == {"status": "new", "triage_state": "failed"}
        assert conn.execute("SELECT state FROM jobs").fetchone()["state"] == "dead"
        assert audit.verify(conn)["ok"]


def test_worker_retries_with_backoff_before_giving_up(
    client: TestClient, db: Database, worker: Worker, monkeypatch: pytest.MonkeyPatch
) -> None:
    client.post(
        "/api/ingest/cloudtrail",
        json={"records": [login("r1", now(), utype="Root", mfa=False)]},
        headers=new_key(db),
    )
    worker.detector.tick(db)
    import kestrel.worker as w

    monkeypatch.setattr(
        w, "triage_alert", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("flaky"))
    )
    assert worker.run_once().jobs_failed == 1
    with db.connection() as conn:
        job = conn.execute(
            "SELECT state, attempts, run_after > now() AS later FROM jobs"
        ).fetchone()
    assert job == {"state": "queued", "attempts": 1, "later": True}
    assert worker.run_once().jobs_failed == 0  # waiting out the backoff


def test_worker_stops_on_event(db: Database, settings: Settings) -> None:
    w = Worker(db, settings, geo=StaticGeo())
    stop = threading.Event()
    t = threading.Thread(target=w.run_forever, args=(stop,))
    t.start()
    time.sleep(0.6)
    stop.set()
    t.join(5)
    assert not t.is_alive()
    with db.connection() as conn:
        assert conn.execute("SELECT 1 FROM detector_state WHERE name = 'worker'").fetchone()


def test_maintenance_prunes_and_audits(db: Database, settings: Settings) -> None:
    w = Worker(db, settings, geo=StaticGeo())
    w.maintain(0.0, force=True)
    with db.connection() as conn:
        assert [e["action"] for e in audit.entries(conn)] == ["maintenance.prune"]


# ---- live stream (a real server, since SSE needs a real socket) -------------------------------
@pytest.fixture
def live_app(
    db: Database, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[str, Any]]:
    monkeypatch.setattr(app_module, "POLL_S", 0.1)
    monkeypatch.setattr(app_module, "HEARTBEAT_S", 0.4)
    monkeypatch.setattr(app_module, "SESSION_RECHECK_S", 0.5)
    make_user(db)
    app = create_app(settings, db=db)
    server = uvicorn.Server(
        uvicorn.Config(
            app, host="127.0.0.1", port=0, log_level="warning", timeout_graceful_shutdown=1
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}", app
    server.should_exit = True
    thread.join(10)


@pytest.fixture
def live(live_app: tuple[str, Any]) -> str:
    return live_app[0]


def _cookies(base: str) -> httpx.Cookies:
    r = httpx.post(f"{base}/api/auth/login", json={"username": "mina", "password": PASSWORD})
    return r.cookies


def read_events(
    base: str,
    cookies: httpx.Cookies,
    want: int,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    between: Any = None,
) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    with httpx.stream(
        "GET",
        f"{base}/api/stream",
        cookies=cookies,
        headers=headers,
        params=params,
        timeout=httpx.Timeout(10.0),
    ) as r:
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
        fired = False
        for line in r.iter_lines():
            if line.startswith(":"):
                cur.setdefault("comment", line)
                out.append(cur)
                cur = {}
            elif line == "":
                if cur:
                    out.append(cur)
                    if cur.get("event") == "ready" and between and not fired:
                        fired = True
                        between()
                cur = {}
            elif ":" in line:
                k, _, v = line.partition(":")
                cur[k] = v.strip()
            if len([e for e in out if "event" in e]) >= want:
                break
    return out


def push(db: Database, n: int = 1) -> list[int]:
    seqs = []
    with db.connection() as conn:
        for i in range(n):
            seqs.append(store.add_change(conn, "alert", {"alert_id": 100 + i, "event": "created"}))
    return seqs


def test_stream_requires_a_session(live: str) -> None:
    assert httpx.get(f"{live}/api/stream").status_code == 401


def test_stream_delivers_new_changes_with_ids(live: str, db: Database) -> None:
    cookies = _cookies(live)
    seqs: list[int] = []
    events = read_events(live, cookies, want=3, between=lambda: seqs.extend(push(db, 2)))
    named = [e for e in events if "event" in e]
    assert [e["event"] for e in named] == ["ready", "change", "change"]
    assert [int(e["id"]) for e in named[1:]] == seqs
    payload = json.loads(named[1]["data"])
    assert (
        payload["topic"] == "alert" and payload["alert_id"] == 100 and payload["event"] == "created"
    )


def test_stream_starts_at_now_without_a_cursor(live: str, db: Database) -> None:
    push(db, 3)
    ready = next(e for e in read_events(live, _cookies(live), want=1) if "event" in e)
    assert ready["event"] == "ready" and int(ready["id"]) == 3


def test_stream_resumes_from_last_event_id(live: str, db: Database) -> None:
    first, second, third = push(db, 3)
    events = read_events(live, _cookies(live), want=3, headers={"Last-Event-ID": str(first)})
    named = [e for e in events if "event" in e]
    assert [e["event"] for e in named] == ["ready", "change", "change"]
    assert [int(e["id"]) for e in named[1:]] == [second, third]
    via_query = read_events(live, _cookies(live), want=2, params={"last": second})
    assert [e["event"] for e in via_query if "event" in e] == ["ready", "change"]


def test_stream_asks_for_a_reload_when_history_is_gone(live: str, db: Database) -> None:
    push(db, 2)
    ahead = read_events(live, _cookies(live), want=2, headers={"Last-Event-ID": "9999"})
    assert [e["event"] for e in ahead if "event" in e] == ["resync", "ready"]
    with db.connection() as conn:
        conn.execute("DELETE FROM changes WHERE seq = 1")
    behind = read_events(live, _cookies(live), want=2, headers={"Last-Event-ID": "0"})
    assert next(e["event"] for e in behind if "event" in e) == "resync"


def test_stream_sends_keep_alives(live: str) -> None:
    with httpx.stream(
        "GET", f"{live}/api/stream", cookies=_cookies(live), timeout=httpx.Timeout(5.0)
    ) as r:
        assert any(line.startswith(":") for line in r.iter_lines())


def test_stream_ends_after_sign_out(live: str, db: Database) -> None:
    cookies = _cookies(live)

    def sign_out() -> None:
        time.sleep(0.8)
        with db.connection() as conn:
            conn.execute("DELETE FROM sessions")

    threading.Thread(target=sign_out).start()
    events = read_events(live, cookies, want=2)
    assert [e["event"] for e in events if "event" in e][-1] == "signed_out"


def wait_for(predicate: Any, seconds: float = 5.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_stream_slots_are_released_and_capped(
    live_app: tuple[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    base, app = live_app
    for _ in range(3):
        read_events(base, _cookies(base), want=1)
    assert wait_for(lambda: app.state.streams == 0)
    monkeypatch.setattr(app_module, "MAX_STREAMS", 1)
    cookies = _cookies(base)
    with httpx.stream(
        "GET", f"{base}/api/stream", cookies=cookies, timeout=httpx.Timeout(5.0)
    ) as first:
        assert first.status_code == 200
        assert wait_for(lambda: app.state.streams == 1)
        second = httpx.get(f"{base}/api/stream", cookies=cookies, timeout=5.0)
        assert second.status_code == 429 and second.headers["retry-after"] == "5"
    assert wait_for(lambda: app.state.streams == 0)
