"""HTTP API and static frontend."""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

import psycopg
import psycopg_pool
from fastapi import Depends, FastAPI, Query, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from .. import alerts, approvals, audit, auth, ingest, stats, store
from ..config import Settings
from ..db import Database, migrate
from ..detect.rules import all_rules
from ..errors import (
    ForbiddenError,
    InvalidRequestError,
    KestrelError,
    NotFoundError,
    RateLimitedError,
    UnauthorizedError,
)
from ..geo import GeoResolver, StaticGeo
from ..simulate import runner
from ..simulate.scenarios import SCENARIOS
from .security import Guard, security_headers

log = logging.getLogger("kestrel.api")
WEB_DIR = Path(__file__).resolve().parent.parent / "web"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
SEVERITIES = {"low", "medium", "high", "critical"}
MAX_STREAMS = 100
POLL_S = 1.0
HEARTBEAT_S = 15.0
SESSION_RECHECK_S = 30.0


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginBody(Body):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class DecisionBody(Body):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=500)


class InjectBody(Body):
    scenario: str = Field(min_length=1, max_length=64)


def _json(data: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(jsonable_encoder(data), status_code=status)


def _error(status: int, code: str, message: str, path: str, **extra: Any) -> JSONResponse:
    headers = {k.decode(): v.decode() for k, v in security_headers(path)}
    return JSONResponse(
        {"error": {"code": code, "message": message, **extra}}, status_code=status, headers=headers
    )


class _State:
    """Typed access to what `create_app` puts on `app.state`."""

    def __init__(self, request: Request) -> None:
        st = request.app.state
        self.settings: Settings = st.settings
        self.db: Database = st.db
        self.geo: GeoResolver = st.geo

    @property
    def cookie(self) -> str:
        return "__Host-kestrel" if self.settings.cookie_secure else "kestrel_session"


def _principal(request: Request) -> auth.Principal:
    st = _State(request)
    token = request.cookies.get(st.cookie)
    if not token:
        raise UnauthorizedError("sign in required")
    with st.db.connection() as conn:
        who = auth.resolve_session(conn, token, st.settings.session_idle_minutes)
    if who is None:
        raise UnauthorizedError("session expired")
    if request.method not in SAFE_METHODS and not auth.csrf_ok(
        who.csrf, request.headers.get("x-csrf-token")
    ):
        raise ForbiddenError("missing or invalid CSRF token")
    return who


def _admin(who: Annotated[auth.Principal, Depends(_principal)]) -> auth.Principal:
    if who.role != "admin":
        raise ForbiddenError("administrator role required")
    return who


Who = Annotated[auth.Principal, Depends(_principal)]
Admin = Annotated[auth.Principal, Depends(_admin)]


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def create_app(
    settings: Settings, db: Database | None = None, geo: GeoResolver | None = None
) -> FastAPI:
    owns_db = db is None

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if owns_db:
            app.state.db = Database(
                settings.database_url, schema=settings.db_schema, max_size=settings.pool_max
            )
            app.state.db.open()
            migrate(app.state.db)
        try:
            yield
        finally:
            if owns_db:
                app.state.db.close()

    app = FastAPI(
        title="Kestrel", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )
    app.state.settings = settings
    app.state.db = db
    app.state.geo = geo or StaticGeo()
    app.state.streams = 0
    app.add_middleware(Guard, ingest_limit=settings.max_ingest_bytes)

    # ---- errors ---------------------------------------------------------------------------
    @app.exception_handler(KestrelError)
    async def on_kestrel(request: Request, exc: KestrelError) -> JSONResponse:
        resp = _error(exc.status, exc.code, exc.message, request.url.path)
        if isinstance(exc, RateLimitedError):
            resp.headers["Retry-After"] = str(exc.retry_after)
        if exc.status >= 500:
            log.error("request failed: %s", exc.message)
        return resp

    @app.exception_handler(RequestValidationError)
    async def on_validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        fields = [
            {"field": ".".join(str(p) for p in e["loc"] if p != "body"), "problem": e["msg"]}
            for e in exc.errors()[:10]
        ]
        return _error(
            422, "invalid_request", "request is not valid", request.url.path, fields=fields
        )

    @app.exception_handler(StarletteHTTPException)
    async def on_http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "error")
        return _error(exc.status_code, code, str(exc.detail), request.url.path)

    @app.exception_handler(psycopg.OperationalError)
    @app.exception_handler(psycopg_pool.PoolTimeout)
    async def on_db_down(request: Request, exc: Exception) -> JSONResponse:
        log.error("database unavailable: %s", exc)
        return _error(503, "unavailable", "the database is not reachable", request.url.path)

    @app.exception_handler(Exception)
    async def on_unexpected(request: Request, exc: Exception) -> JSONResponse:
        ref = secrets.token_hex(4)
        log.error("unhandled error ref=%s on %s", ref, request.url.path, exc_info=exc)
        return _error(500, "internal_error", f"unexpected error (ref {ref})", request.url.path)

    # ---- health ---------------------------------------------------------------------------
    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz(request: Request) -> JSONResponse:
        st = _State(request)
        if not st.db.ping():
            return _json({"status": "unavailable", "database": False}, 503)
        return _json({"status": "ready", "database": True})

    # ---- auth -----------------------------------------------------------------------------
    @app.post("/api/auth/login")
    def login(body: LoginBody, request: Request, response: Response) -> dict[str, Any]:
        st = _State(request)
        s = st.settings
        with st.db.connection() as conn:
            result = auth.login(
                conn, body.username, body.password, _client_ip(request),
                s.login_max_failures, s.login_window_minutes, s.session_ttl_hours,
            )  # fmt: skip
        if result is None:
            raise UnauthorizedError("invalid username or password")
        token, who = result
        response.set_cookie(
            st.cookie, token, max_age=s.session_ttl_hours * 3600, httponly=True,
            secure=s.cookie_secure, samesite="strict", path="/",
        )  # fmt: skip
        return _me(who, s)

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response, who: Who) -> dict[str, bool]:
        st = _State(request)
        token = request.cookies.get(st.cookie, "")
        with st.db.connection() as conn:
            auth.logout(conn, token, who)
        response.delete_cookie(st.cookie, path="/")
        return {"ok": True}

    @app.get("/api/auth/session")
    def session(request: Request) -> dict[str, Any]:
        """Like `me`, but answers 200 either way so a signed-out page load is not an error."""
        st = _State(request)
        token = request.cookies.get(st.cookie)
        who = None
        if token:
            with st.db.connection() as conn:
                who = auth.resolve_session(conn, token, st.settings.session_idle_minutes)
        return (
            {"authenticated": False}
            if who is None
            else {"authenticated": True, **_me(who, st.settings)}
        )

    @app.get("/api/auth/me")
    def me(request: Request, who: Who) -> dict[str, Any]:
        return _me(who, _State(request).settings)

    # ---- alerts ---------------------------------------------------------------------------
    @app.get("/api/alerts")
    def list_alerts(
        request: Request,
        who: Who,
        status: str = "all",
        severity: str | None = None,
        q: Annotated[str | None, Query(max_length=100)] = None,
        before: Annotated[int | None, Query(ge=1)] = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
    ) -> JSONResponse:
        if status not in alerts.STATUS_FILTERS:
            raise InvalidRequestError(f"status must be one of {', '.join(alerts.STATUS_FILTERS)}")
        if severity is not None and severity not in SEVERITIES:
            raise InvalidRequestError(f"severity must be one of {', '.join(sorted(SEVERITIES))}")
        with _State(request).db.connection() as conn:
            rows = alerts.list_alerts(conn, status, severity, q, before, limit + 1)
        more = len(rows) > limit
        rows = rows[:limit]
        return _json({"alerts": rows, "next_before": rows[-1]["id"] if more else None})

    @app.get("/api/alerts/{alert_id}")
    def alert_detail(alert_id: int, request: Request, who: Who) -> JSONResponse:
        with _State(request).db.connection() as conn:
            detail = alerts.get_detail(conn, alert_id)
        if detail is None:
            raise NotFoundError(f"alert {alert_id} not found")
        return _json(detail)

    @app.post("/api/alerts/{alert_id}/decision")
    def decide(alert_id: int, body: DecisionBody, request: Request, who: Who) -> JSONResponse:
        st = _State(request)
        result = approvals.decide(
            st.db, alert_id, who.username, body.decision, body.note, st.settings.job_max_attempts
        )
        return _json(result)

    @app.post("/api/alerts/{alert_id}/retry-triage")
    def retry(alert_id: int, request: Request, who: Who) -> dict[str, bool]:
        st = _State(request)
        with st.db.connection() as conn:
            alerts.retry_triage(conn, alert_id, who.username, st.settings.job_max_attempts)
        return {"ok": True}

    @app.get("/api/events/{event_id}")
    def event(event_id: int, request: Request, who: Who) -> JSONResponse:
        with _State(request).db.connection() as conn:
            row = store.event_raw(conn, event_id)
        if row is None:
            raise NotFoundError(f"event {event_id} not found")
        return _json(row)

    # ---- overview, rules, audit -------------------------------------------------------------
    @app.get("/api/stats")
    def get_stats(request: Request, who: Who) -> JSONResponse:
        with _State(request).db.connection() as conn:
            return _json(stats.collect(conn))

    @app.get("/api/rules")
    def rules(who: Who) -> dict[str, Any]:
        return {"rules": [r.meta.as_dict() for r in all_rules()]}

    @app.get("/api/audit")
    def audit_entries(
        request: Request, who: Who, limit: Annotated[int, Query(ge=1, le=200)] = 100
    ) -> JSONResponse:
        with _State(request).db.connection() as conn:
            return _json({"entries": audit.entries(conn, limit=limit)})

    @app.get("/api/audit/verify")
    def audit_verify(request: Request, who: Who) -> JSONResponse:
        with _State(request).db.connection() as conn:
            return _json(audit.verify(conn))

    # ---- ingest ---------------------------------------------------------------------------
    def _bearer(request: Request) -> str:
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise UnauthorizedError("send the ingest key as 'Authorization: Bearer <key>'")
        return token.strip()

    def _items(body: bytes, ctype: str, key: str, text_lines: bool) -> list[Any]:
        if text_lines and ctype == "text/plain":
            return body.decode("utf-8", "replace").splitlines()
        try:
            doc = json.loads(body)
        except (ValueError, RecursionError) as exc:
            raise InvalidRequestError("body is not valid JSON") from exc
        if isinstance(doc, dict):
            doc = doc.get(key) if key in doc else doc.get(key.capitalize())
        if not isinstance(doc, list):
            raise InvalidRequestError(f"expected a JSON array, or an object with a '{key}' array")
        return doc

    async def _ingest(request: Request, source: str) -> JSONResponse:
        st = _State(request)
        token = _bearer(request)

        def check_key() -> str:
            with st.db.connection() as conn:
                return auth.verify_ingest_key(conn, token)

        key_name = await run_in_threadpool(check_key)
        body = await request.body()
        ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
        is_flow = source == "vpcflow"
        items = _items(body, ctype, "lines" if is_flow else "records", is_flow)
        if len(items) > st.settings.max_ingest_records:
            raise InvalidRequestError(
                f"at most {st.settings.max_ingest_records} records per request",
            )

        def store_items() -> dict[str, Any]:
            with st.db.connection() as conn:
                if is_flow:
                    result = ingest.ingest_vpcflow(conn, items, st.geo)
                else:
                    result = ingest.ingest_cloudtrail(conn, items, st.geo)
                if result.accepted:
                    store.add_change(
                        conn, "ingest", {"source": source, "accepted": result.accepted}
                    )
                return result.as_dict()

        out = await run_in_threadpool(store_items)
        log.info("ingest %s key=%s accepted=%s", source, key_name, out["accepted"])
        return _json(out, 202 if out["accepted"] else 200)

    @app.post("/api/ingest/cloudtrail")
    async def ingest_cloudtrail(request: Request) -> JSONResponse:
        return await _ingest(request, "cloudtrail")

    @app.post("/api/ingest/vpcflow")
    async def ingest_vpcflow(request: Request) -> JSONResponse:
        return await _ingest(request, "vpcflow")

    # ---- scenario lab ---------------------------------------------------------------------
    @app.get("/api/sim/scenarios")
    def sim_scenarios(request: Request, who: Who) -> dict[str, Any]:
        enabled = _State(request).settings.enable_sim
        return {"enabled": enabled, "scenarios": [s.as_dict() for s in SCENARIOS.values()]}

    @app.post("/api/sim/inject")
    def sim_inject(body: InjectBody, request: Request, who: Admin) -> JSONResponse:
        st = _State(request)
        if not st.settings.enable_sim:
            raise NotFoundError("the scenario lab is switched off")
        if body.scenario not in SCENARIOS:
            raise InvalidRequestError(f"unknown scenario {body.scenario!r}")
        out = runner.inject(st.db, st.geo, body.scenario, run_id=secrets.token_hex(6))
        with st.db.connection() as conn:
            audit.append(
                conn, f"user:{who.username}", "sim.inject", f"scenario:{body.scenario}",
                {"events": out["events"]},
            )  # fmt: skip
        return _json(out, 202)

    # ---- live stream ----------------------------------------------------------------------
    @app.get("/api/stream")
    async def stream(
        request: Request,
        who: Who,
        last: Annotated[int | None, Query(ge=0)] = None,
    ) -> StreamingResponse:
        st = _State(request)
        if app.state.streams >= MAX_STREAMS:
            raise RateLimitedError("too many open live connections", retry_after=5)
        header = request.headers.get("last-event-id", "")
        since = last if last is not None else (int(header) if header.isdigit() else None)
        token = request.cookies.get(st.cookie, "")
        return StreamingResponse(
            _events(app, st, token, since),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    def unknown_api(rest: str) -> JSONResponse:
        raise NotFoundError(f"no such endpoint: /api/{rest}")

    if WEB_DIR.is_dir():
        app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")
    return app


def _me(who: auth.Principal, s: Settings) -> dict[str, Any]:
    return {
        "username": who.username,
        "role": who.role,
        "csrf": who.csrf,
        "sim_enabled": s.enable_sim,
        "provider": s.provider,
    }


def _sse(event: str, data: dict[str, Any], seq: int | None = None) -> bytes:
    head = f"id: {seq}\n" if seq is not None else ""
    return f"{head}event: {event}\ndata: {json.dumps(jsonable_encoder(data))}\n\n".encode()


async def _events(app: FastAPI, st: _State, token: str, since: int | None) -> AsyncIterator[bytes]:
    """Server-sent events driven by the `changes` table; a client can resume from any sequence."""
    loop = asyncio.get_running_loop()
    clock: Callable[[], float] = loop.time
    app.state.streams += 1
    try:

        def start() -> tuple[int, int | None]:
            with st.db.connection() as conn:
                row = conn.execute(
                    "SELECT COALESCE(max(seq), 0) AS latest, min(seq) AS oldest FROM changes"
                ).fetchone()
            assert row is not None  # noqa: S101
            return int(row["latest"]), row["oldest"]

        latest, oldest = await asyncio.to_thread(start)
        yield b"retry: 3000\n\n"
        if since is None:
            cursor = latest
        elif since > latest or (since < latest and (oldest is None or since + 1 < oldest)):
            cursor = latest  # history was pruned or the database was reset: client must reload
            yield _sse("resync", {"reason": "history unavailable"}, latest)
        else:
            cursor = since
        yield _sse("ready", {"seq": cursor}, cursor)
        last_beat = last_check = clock()
        while True:

            def fetch(after: int = cursor) -> list[dict[str, Any]]:
                with st.db.connection() as conn:
                    return store.changes_after(conn, after, 100)

            rows = await asyncio.to_thread(fetch)
            for r in rows:
                cursor = int(r["seq"])
                yield _sse("change", {"topic": r["topic"], **r["payload"], "ts": r["ts"]}, cursor)
                last_beat = clock()
            now = clock()
            if now - last_check >= SESSION_RECHECK_S:
                last_check = now

                def alive() -> bool:
                    with st.db.connection() as conn:
                        return (
                            auth.resolve_session(conn, token, st.settings.session_idle_minutes)
                            is not None
                        )

                if not await asyncio.to_thread(alive):
                    yield _sse("signed_out", {})
                    return
            if now - last_beat >= HEARTBEAT_S:
                last_beat = now
                yield b": keep-alive\n\n"
            if not rows:
                await asyncio.sleep(POLL_S)
    finally:
        app.state.streams -= 1
