"""Command line entry point: `kestrel <command>`."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import signal
import sys
import threading
from collections.abc import Sequence
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import psycopg
import uvicorn
from psycopg.sql import SQL, Identifier

from . import audit, auth, evaluation, store
from .api.app import create_app
from .config import Settings
from .db import Database, migrate
from .errors import ConfigError, KestrelError
from .geo import StaticGeo
from .simulate import runner
from .simulate.scenarios import SCENARIOS
from .triage.providers import make_provider
from .worker import build_worker

log = logging.getLogger("kestrel")


def _settings() -> Settings:
    return Settings.from_env()


def _open(settings: Settings, migrate_first: bool = True) -> Database:
    db = Database(settings.database_url, schema=settings.db_schema, max_size=settings.pool_max)
    db.open()
    if migrate_first:
        migrate(db)
    return db


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _password(args: argparse.Namespace) -> str:
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\n")
    env = os.environ.get("KESTREL_NEW_PASSWORD")
    if env:
        return env
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise KestrelError("passwords do not match")
    return first


# ---- commands -------------------------------------------------------------------------------
def cmd_serve(args: argparse.Namespace) -> int:
    settings = _settings()
    if not settings.cookie_secure and args.host not in {"127.0.0.1", "localhost", "::1"}:
        log.warning(
            "KESTREL_COOKIE_SECURE is off and the server listens on %s; "
            "sessions will travel unencrypted unless TLS ends in front of it",
            args.host,
        )
    uvicorn.run(
        create_app(settings), host=args.host, port=args.port, log_level=settings.log_level.lower(),
        proxy_headers=args.proxy_headers, forwarded_allow_ips=args.forwarded_allow_ips,
        timeout_graceful_shutdown=5,
    )  # fmt: skip
    return 0


def cmd_worker(args: argparse.Namespace) -> int:
    settings = _settings()
    db = _open(settings)
    worker = build_worker(db, settings)
    if args.once:
        tick = worker.run_once(max_jobs=args.max_jobs)
        _print(tick.__dict__)
        db.close()
        return 1 if tick.errors else 0
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    try:
        worker.run_forever(stop)
    finally:
        db.close()
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    settings = _settings()
    db = _open(settings, migrate_first=False)
    applied = migrate(db)
    db.close()
    print("applied: " + (", ".join(applied) if applied else "nothing to do"))
    return 0


def cmd_create_user(args: argparse.Namespace) -> int:
    db = _open(_settings())
    name = auth.normalize_username(args.username)
    try:
        with db.connection() as conn:
            if (
                args.if_missing
                and conn.execute("SELECT 1 FROM users WHERE username = %s", (name,)).fetchone()
            ):
                print(f"{name} already exists, left unchanged")
                return 0
            auth.create_user(conn, args.username, _password(args), args.role)
    finally:
        db.close()
    print(f"created {args.role} {name}")
    return 0


def cmd_set_user(args: argparse.Namespace) -> int:
    db = _open(_settings())
    try:
        with db.connection() as conn:
            auth.set_disabled(conn, args.username, args.disable)
    finally:
        db.close()
    print(f"{'disabled' if args.disable else 'enabled'} {args.username}")
    return 0


def cmd_users(args: argparse.Namespace) -> int:
    db = _open(_settings())
    try:
        with db.connection() as conn:
            _print(auth.list_users(conn))
    finally:
        db.close()
    return 0


def cmd_create_ingest_key(args: argparse.Namespace) -> int:
    db = _open(_settings())
    try:
        with db.connection() as conn:
            token = auth.create_ingest_key(conn, args.name)
    finally:
        db.close()
    print(token)
    print("Shown once. Send it as 'Authorization: Bearer <key>'.", file=sys.stderr)
    return 0


def cmd_revoke_ingest_key(args: argparse.Namespace) -> int:
    db = _open(_settings())
    try:
        with db.connection() as conn:
            auth.revoke_ingest_key(conn, args.name)
    finally:
        db.close()
    print(f"revoked {args.name}")
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    settings = _settings()
    db = _open(settings)
    geo = StaticGeo()
    try:
        runner.seed_world(db)
        now = datetime.now(UTC)
        if not args.no_baseline:
            info = runner.load_baseline(db, geo, now - timedelta(minutes=1), args.days)
            print(f"baseline: {info['accepted']} events accepted over {args.days} days")
        chosen = list(SCENARIOS) if args.scenarios == ["all"] else args.scenarios
        unknown = [s for s in chosen if s not in SCENARIOS]
        if unknown:
            raise KestrelError(f"unknown scenario(s): {', '.join(unknown)}")
        for sid in [] if args.no_scenarios else chosen:
            out = runner.inject(db, geo, sid, run_id=f"cli-{now:%Y%m%d%H%M%S}")
            print(f"{sid}: {out['accepted']} events")
    finally:
        db.close()
    print("Done. The worker picks the new events up on its next pass.")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    base = _settings()
    schema = args.schema
    settings = replace(base, db_schema=schema)
    admin = Database(base.database_url, schema=None, max_size=2)
    admin.open()
    try:
        with admin.connection() as conn:
            conn.execute(SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(Identifier(schema)))
    finally:
        admin.close()
    db = _open(settings)
    try:
        provider = (
            None
            if args.provider == "heuristic"
            else make_provider(replace(settings, provider=args.provider))
        )
        geo = StaticGeo()
        placed = evaluation.prepare(db, geo, baseline_days=args.days)
        evaluation.run_detection(db, geo)
        with db.connection() as conn:
            matching = evaluation.match_alerts(conn, placed)
        scores = evaluation.score_triage(db, placed, matching, provider, settings.triage_max_steps)
        report = evaluation.summarize(placed, matching, scores)
        report["provider"] = args.provider
        report["model"] = (
            "rules-v1" if provider is None else getattr(provider, "model", args.provider)
        )
        if args.details:
            report["alerts"] = [asdict(s) for s in scores]
        _print(report)
    finally:
        db.close()
        admin = Database(base.database_url, schema=None, max_size=2)
        admin.open()
        with admin.connection() as conn:
            conn.execute(SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(Identifier(schema)))
        admin.close()
    clean = not report["alerts_missing"] and not report["alerts_unexpected"]
    return 0 if clean else 1


def cmd_prune(args: argparse.Namespace) -> int:
    settings = _settings()
    db = _open(settings)
    try:
        with db.connection() as conn:
            removed = store.prune(conn, args.days or settings.retention_days)
            audit.append(conn, "system:cli", "maintenance.prune", "system", removed)
    finally:
        db.close()
    _print(removed)
    return 0


def cmd_verify_audit(args: argparse.Namespace) -> int:
    db = _open(_settings())
    try:
        with db.connection() as conn:
            result = audit.verify(conn)
    finally:
        db.close()
    _print(result)
    return 0 if result["ok"] else 2


def cmd_doctor(args: argparse.Namespace) -> int:
    """Check the setup piece by piece and say what to fix."""
    problems = 0

    def report(ok: bool, label: str, detail: str = "") -> None:
        nonlocal problems
        problems += not ok
        print(f"[{'ok' if ok else 'FAIL'}] {label}" + (f": {detail}" if detail else ""))

    try:
        settings = _settings()
    except ConfigError as exc:
        report(False, "configuration", exc.message)
        return 1
    report(True, "configuration", f"provider={settings.provider}")
    try:
        db = _open(settings)
    except (psycopg.Error, KestrelError) as exc:
        report(False, "database", f"{type(exc).__name__}: {str(exc).splitlines()[0][:150]}")
        return 1
    with db.connection() as conn:
        version = conn.execute("SHOW server_version").fetchone()
        users = conn.execute("SELECT count(*) AS n FROM users").fetchone()
        keys = conn.execute("SELECT count(*) AS n FROM ingest_keys WHERE NOT revoked").fetchone()
        chain = audit.verify(conn)
        beat = conn.execute(
            "SELECT EXTRACT(EPOCH FROM (now() - updated_at)) AS age FROM detector_state WHERE name = 'worker'"
        ).fetchone()
    db.close()
    report(
        True,
        "database",
        f"PostgreSQL {version['server_version'] if version else '?'}, migrations applied",
    )
    report(
        bool(users and users["n"]),
        "users",
        f"{users['n'] if users else 0} (create one with `kestrel create-user`)",
    )
    report(bool(keys and keys["n"]), "ingest keys", f"{keys['n'] if keys else 0} active")
    report(
        chain["ok"],
        "audit chain",
        f"{chain['checked']} entries verified" if chain["ok"] else str(chain["reason"]),
    )
    if beat is None:
        report(False, "worker", "has never run (start `kestrel worker`)")
    else:
        report(beat["age"] < 30, "worker", f"last seen {int(beat['age'])} s ago")
    if settings.provider == "ollama":
        try:
            tags = httpx.get(f"{settings.ollama_url}/api/tags", timeout=5).json()
            names = {m.get("name", "") for m in tags.get("models", [])}
            have = any(
                n == settings.ollama_model or n.split(":")[0] == settings.ollama_model
                for n in names
            )
            report(
                have,
                f"ollama model {settings.ollama_model}",
                "present" if have else f"missing; run `ollama pull {settings.ollama_model}`",
            )
        except (httpx.HTTPError, ValueError) as exc:
            report(
                False,
                "ollama",
                f"cannot reach {settings.ollama_url} ({type(exc).__name__}); triage will use the rules analyst",
            )
    elif settings.provider == "anthropic":
        report(
            bool(settings.anthropic_api_key),
            "anthropic key",
            "set" if settings.anthropic_api_key else "missing",
        )
    else:
        report(True, "triage provider", "rules analyst only")
    return 1 if problems else 0


# ---- parser -----------------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kestrel", description="Security operations triage with human approval."
    )
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="run the web server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument(
        "--proxy-headers",
        action="store_true",
        help="trust X-Forwarded-For from --forwarded-allow-ips",
    )
    s.add_argument("--forwarded-allow-ips", default="127.0.0.1")
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("worker", help="run detection, triage and enforcement jobs")
    s.add_argument("--once", action="store_true", help="do one pass and exit")
    s.add_argument("--max-jobs", type=int, default=100)
    s.set_defaults(func=cmd_worker)

    sub.add_parser("migrate", help="apply database migrations").set_defaults(func=cmd_migrate)

    s = sub.add_parser("create-user", help="add a user")
    s.add_argument("username")
    s.add_argument("--role", choices=auth.ROLES, default="analyst")
    s.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    s.add_argument(
        "--if-missing", action="store_true", help="succeed without changes when the user exists"
    )
    s.set_defaults(func=cmd_create_user)

    s = sub.add_parser("set-user", help="disable or enable a user")
    s.add_argument("username")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--disable", action="store_true")
    g.add_argument("--enable", dest="disable", action="store_false")
    s.set_defaults(func=cmd_set_user)

    sub.add_parser("users", help="list users").set_defaults(func=cmd_users)

    s = sub.add_parser("create-ingest-key", help="create a key for a log shipper")
    s.add_argument("name")
    s.set_defaults(func=cmd_create_ingest_key)

    s = sub.add_parser("revoke-ingest-key", help="revoke a log shipper key")
    s.add_argument("name")
    s.set_defaults(func=cmd_revoke_ingest_key)

    s = sub.add_parser("simulate", help="load the fictional company and attack scenarios")
    s.add_argument("--days", type=int, default=14, help="days of normal activity before now")
    s.add_argument("--scenarios", nargs="+", default=["all"], metavar="ID")
    s.add_argument("--no-baseline", action="store_true")
    s.add_argument("--no-scenarios", action="store_true")
    s.set_defaults(func=cmd_simulate)

    s = sub.add_parser("eval", help="score detection and triage on the labelled scenarios")
    s.add_argument("--provider", choices=("heuristic", "ollama", "anthropic"), default="heuristic")
    s.add_argument("--days", type=int, default=14)
    s.add_argument("--details", action="store_true", help="include a row per alert")
    s.add_argument(
        "--schema", default="kestrel_eval", help="scratch schema, dropped before and after"
    )
    s.set_defaults(func=cmd_eval)

    s = sub.add_parser("prune", help="delete data past the retention period")
    s.add_argument("--days", type=int)
    s.set_defaults(func=cmd_prune)

    sub.add_parser("verify-audit", help="check the audit log hash chain").set_defaults(
        func=cmd_verify_audit
    )
    sub.add_parser("doctor", help="check the setup").set_defaults(func=cmd_doctor)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        level = os.environ.get("KESTREL_LOG_LEVEL", "INFO").upper()
        logging.basicConfig(
            level=getattr(logging, level, logging.INFO),
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )
        code: int = args.func(args)
        return code
    except KestrelError as exc:
        print(f"error: {exc.message}", file=sys.stderr)
        return 1
    except psycopg.OperationalError as exc:
        print(f"error: cannot reach the database: {str(exc).splitlines()[0]}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
