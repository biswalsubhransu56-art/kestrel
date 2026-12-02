from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from kestrel.config import Settings
from kestrel.db import Database, migrate
from kestrel.geo import StaticGeo

TEST_URL = os.environ.get(
    "KESTREL_TEST_DATABASE_URL", "postgresql://postgres@127.0.0.1:5433/kestrel_test"
)
TABLES = (
    "events, ingest_rejects, assets, alerts, alert_events, verdicts, actions, jobs,"
    " detector_state, changes, audit_log, enforcement_state, users, sessions, login_attempts,"
    " ingest_keys"
)
T0 = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)


def _ensure_database(url: str) -> None:
    info = conninfo_to_dict(url)
    name = info["dbname"]
    admin = make_conninfo(url, dbname="postgres")
    with psycopg.connect(admin, autocommit=True) as conn:
        exists = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone()
        if not exists:
            conn.execute(f'CREATE DATABASE "{name}"')


@pytest.fixture(scope="session")
def db() -> Iterator[Database]:
    _ensure_database(TEST_URL)
    database = Database(TEST_URL, schema="kestrel_test", max_size=12)
    database.open()
    with database.connection() as conn:
        conn.execute("DROP SCHEMA IF EXISTS kestrel_test CASCADE")
        conn.execute("CREATE SCHEMA kestrel_test")
    migrate(database)
    yield database
    database.close()


@pytest.fixture(autouse=True)
def clean(request: pytest.FixtureRequest) -> None:
    if "db" not in request.fixturenames:
        return
    database: Database = request.getfixturevalue("db")
    with database.connection() as conn:
        conn.execute("SET LOCAL session_replication_role = replica")
        conn.execute(f"TRUNCATE {TABLES} RESTART IDENTITY CASCADE")  # type: ignore[call-overload]


@pytest.fixture
def conn(db: Database) -> Iterator[Any]:
    with db.connection() as c:
        yield c


@pytest.fixture
def geo() -> StaticGeo:
    return StaticGeo()


@pytest.fixture
def settings() -> Settings:
    return Settings(
        database_url=TEST_URL,
        db_schema="kestrel_test",
        provider="heuristic",
        cookie_secure=False,
        enable_sim=True,
        login_max_failures=3,
    )
