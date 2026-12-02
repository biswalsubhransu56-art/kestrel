"""PostgreSQL access: one connection pool, and a checksummed, locked migration runner."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from contextlib import contextmanager
from importlib import resources
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg.sql import SQL, Identifier
from psycopg_pool import ConnectionPool

from .errors import ConfigError

Conn = psycopg.Connection[dict[str, Any]]
Row = dict[str, Any]


def one(row: Row | None) -> Row:
    """Narrow the result of fetchone() for statements that always return a row."""
    if row is None:
        raise RuntimeError("statement returned no row")
    return row


_SCHEMA_RE = re.compile(r"^[a-z_][a-z0-9_]{0,40}$")
_MIGRATION_LOCK = 7_243_001
INGEST_LOCK = 7_243_003
DETECTOR_LOCK = 7_243_004


class Database:
    """Thin wrapper over a psycopg pool. `connection()` commits on success, rolls back on error."""

    def __init__(
        self, url: str, schema: str | None = None, max_size: int = 10, name: str = "kestrel"
    ) -> None:
        if schema is not None and not _SCHEMA_RE.match(schema):
            raise ConfigError(f"invalid schema name {schema!r}")
        self.url = url
        self.schema = schema
        options = "-c timezone=UTC -c statement_timeout=60000 -c idle_in_transaction_session_timeout=120000"
        if schema:
            options += f" -c search_path={schema},public"
        self.pool: ConnectionPool[Conn] = ConnectionPool(
            url,
            min_size=1,
            max_size=max_size,
            kwargs={"row_factory": dict_row, "options": options, "application_name": name},
            check=ConnectionPool.check_connection,
            open=False,
            timeout=15,
        )

    def open(self) -> None:
        if self.schema:
            with psycopg.connect(self.url, autocommit=True) as conn:
                conn.execute(SQL("CREATE SCHEMA IF NOT EXISTS {}").format(Identifier(self.schema)))
        self.pool.open(wait=True, timeout=15)

    def close(self) -> None:
        self.pool.close()

    @contextmanager
    def connection(self) -> Iterator[Conn]:
        with self.pool.connection() as conn:
            yield conn

    def ping(self) -> bool:
        try:
            with self.connection() as conn:
                conn.execute("SELECT 1")
        except psycopg.Error:
            return False
        return True


def _migration_files() -> list[tuple[str, str]]:
    root = resources.files("kestrel").joinpath("migrations")
    items = [
        (p.name, p.read_text(encoding="utf-8")) for p in root.iterdir() if p.name.endswith(".sql")
    ]
    return sorted(items)


def migrate(db: Database) -> list[str]:
    """Apply pending migrations in one transaction. Fails if an applied file was edited."""
    applied_now: list[str] = []
    with db.connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK,))
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version TEXT PRIMARY KEY, checksum TEXT NOT NULL, "
            "applied_at TIMESTAMPTZ NOT NULL DEFAULT now())"
        )
        done = {
            r["version"]: r["checksum"]
            for r in conn.execute("SELECT version, checksum FROM schema_migrations")
        }
        for name, text in _migration_files():
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            if name in done:
                if done[name] != digest:
                    raise ConfigError(f"migration {name} was modified after it was applied")
                continue
            conn.execute(text)
            conn.execute(
                "INSERT INTO schema_migrations (version, checksum) VALUES (%s, %s)", (name, digest)
            )
            applied_now.append(name)
    return applied_now
