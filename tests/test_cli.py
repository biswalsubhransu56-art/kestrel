from __future__ import annotations

import io
import json
from collections.abc import Iterator

import psycopg
import pytest

from kestrel import auth
from kestrel.cli import main
from kestrel.db import Database
from kestrel.errors import UnauthorizedError

from .conftest import TEST_URL

SCHEMA = "kestrel_cli"


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with psycopg.connect(TEST_URL, autocommit=True) as c:
        c.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")
    monkeypatch.setenv("KESTREL_DATABASE_URL", TEST_URL)
    monkeypatch.setenv("KESTREL_DB_SCHEMA", SCHEMA)
    monkeypatch.setenv("KESTREL_PROVIDER", "heuristic")
    monkeypatch.setenv("KESTREL_COOKIE_SECURE", "false")
    yield
    with psycopg.connect(TEST_URL, autocommit=True) as c:
        c.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_migrate_is_repeatable(cli_env: None, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["migrate"], capsys)[1].strip() == "applied: 0001_init.sql"
    assert run(["migrate"], capsys)[1].strip() == "applied: nothing to do"


def test_user_and_key_lifecycle(
    cli_env: None, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("a long enough passphrase\n"))
    code, out, _ = run(["create-user", "Ana", "--role", "admin", "--password-stdin"], capsys)
    assert code == 0 and "created admin ana" in out
    monkeypatch.setattr("sys.stdin", io.StringIO("another long passphrase\n"))
    assert run(["create-user", "ana", "--password-stdin"], capsys)[0] == 1  # duplicate
    monkeypatch.setattr("sys.stdin", io.StringIO("never used at all\n"))
    code, out, _ = run(["create-user", "ana", "--if-missing", "--password-stdin"], capsys)
    assert code == 0 and "already exists" in out
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    code, _, err = run(["create-user", "bob", "--password-stdin"], capsys)
    assert code == 1 and "at least 12" in err
    users = json.loads(run(["users"], capsys)[1])
    assert [(u["username"], u["role"], u["disabled"]) for u in users] == [("ana", "admin", False)]
    assert "password" not in json.dumps(users)
    assert run(["set-user", "ana", "--disable"], capsys)[0] == 0
    assert json.loads(run(["users"], capsys)[1])[0]["disabled"] is True
    assert run(["set-user", "ghost", "--disable"], capsys)[0] == 1

    code, out, err = run(["create-ingest-key", "agent-1"], capsys)
    token = out.strip()
    assert code == 0 and token.startswith("ksk_") and "once" in err
    assert run(["create-ingest-key", "agent-1"], capsys)[0] == 1
    assert run(["revoke-ingest-key", "agent-1"], capsys)[0] == 0
    db = Database(TEST_URL, schema=SCHEMA, max_size=2)
    db.open()
    with db.connection() as conn, pytest.raises(UnauthorizedError, match="invalid ingest key"):
        auth.verify_ingest_key(conn, token)
    db.close()


def test_doctor_reports_each_problem(cli_env: None, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["doctor"], capsys)
    assert code == 1
    assert (
        "[ok] database" in out
        and "[FAIL] users" in out
        and "[FAIL] ingest keys" in out
        and "[FAIL] worker" in out
    )
    assert "[ok] audit chain" in out


def test_doctor_without_configuration(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("KESTREL_DATABASE_URL", raising=False)
    code, out, _ = run(["doctor"], capsys)
    assert code == 1 and "KESTREL_DATABASE_URL is required" in out


def test_doctor_with_an_unreachable_database(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(
        "KESTREL_DATABASE_URL", "postgresql://postgres@127.0.0.1:1/none?connect_timeout=1"
    )
    code, out, _ = run(["doctor"], capsys)
    assert code == 1 and "[FAIL] database" in out


def test_commands_report_database_outage_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(
        "KESTREL_DATABASE_URL", "postgresql://postgres@127.0.0.1:1/none?connect_timeout=1"
    )
    code, _, err = run(["migrate"], capsys)
    assert code == 1 and err.startswith("error:") and "Traceback" not in err


def test_simulate_then_worker_once_then_audit_check(
    cli_env: None, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(
        ["simulate", "--days", "3", "--scenarios", "root_no_mfa", "trail_stopped"], capsys
    )
    assert code == 0 and "root_no_mfa: 1 events" in out and "trail_stopped: 2 events" in out
    code, out, _ = run(["worker", "--once"], capsys)
    tick = json.loads(out)
    assert code == 0 and tick["alerts"] == 2 and tick["jobs_done"] == 2
    code, out, _ = run(["verify-audit"], capsys)
    assert code == 0 and json.loads(out)["ok"] is True
    assert run(["simulate", "--no-baseline", "--scenarios", "nope"], capsys)[0] == 1
    assert run(["prune"], capsys)[0] == 0


def test_verify_audit_exits_nonzero_on_tampering(
    cli_env: None, capsys: pytest.CaptureFixture[str]
) -> None:
    run(["simulate", "--days", "2", "--scenarios", "root_no_mfa"], capsys)
    run(["worker", "--once"], capsys)
    with psycopg.connect(TEST_URL, autocommit=True) as c:
        c.execute(f"SET search_path = {SCHEMA}")
        c.execute("ALTER TABLE audit_log DISABLE TRIGGER USER")
        c.execute("UPDATE audit_log SET details = '{\"x\": 1}' WHERE seq = 2")
    code, out, _ = run(["verify-audit"], capsys)
    assert code == 2 and json.loads(out)["first_bad_seq"] == 2


def test_eval_reports_clean_scores_and_leaves_no_schema(
    cli_env: None, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(["eval", "--days", "7"], capsys)
    report = json.loads(out)
    assert code == 0 and report["alerts_found"] == report["expected_alerts"] == 13
    assert report["triage"]["verdict_accuracy"] == 1.0 and report["model"] == "rules-v1"
    with psycopg.connect(TEST_URL) as c:
        assert (
            c.execute("SELECT 1 FROM pg_namespace WHERE nspname = 'kestrel_eval'").fetchone()
            is None
        )


def test_parser_rejects_bad_input(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["create-user"])
    with pytest.raises(SystemExit):
        main(["eval", "--provider", "gpt"])
    with pytest.raises(SystemExit):
        main([])
