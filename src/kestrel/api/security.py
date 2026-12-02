"""Request guard, as one ASGI layer: body limits, content-type and origin checks, response headers."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any
from urllib.parse import urlsplit

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
DEFAULT_LIMIT = 64 * 1024
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)
STATIC_HEADERS = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
]


def security_headers(path: str) -> list[tuple[bytes, bytes]]:
    cache = b"no-store" if path.startswith("/api/") else b"no-cache"
    return [*STATIC_HEADERS, (b"cache-control", cache)]


async def _respond(send: Send, status: int, code: str, message: str, path: str) -> None:
    body = json.dumps({"error": {"code": code, "message": message}}).encode()
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode()),
        *security_headers(path),
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class Guard:
    """Applies to every HTTP request.

    * Bodies are capped; ingest paths get the configured ingest limit, everything else 64 KiB.
    * State-changing API calls must send JSON (a type a cross-site form cannot produce), except
      ingest, which authenticates with a bearer key and not a cookie.
    * A browser `Origin` that differs from `Host` on a state-changing call is refused.
    """

    def __init__(self, app: ASGIApp, ingest_limit: int) -> None:
        self.app = app
        self.ingest_limit = ingest_limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope["path"]
        method: str = scope["method"]
        headers = {k.lower(): v for k, v in scope["headers"]}
        is_ingest = path.startswith("/api/ingest/")
        limit = self.ingest_limit if is_ingest else DEFAULT_LIMIT
        length = headers.get(b"content-length", b"")
        if length.isdigit() and int(length) > limit:
            await _respond(send, 413, "payload_too_large", "request body is too large", path)
            return
        if method in UNSAFE and path.startswith("/api/"):
            origin = headers.get(b"origin")
            host = headers.get(b"host", b"").decode("latin-1")
            if origin and urlsplit(origin.decode("latin-1")).netloc != host:
                await _respond(send, 403, "forbidden", "cross-origin request refused", path)
                return
            ctype = headers.get(b"content-type", b"").split(b";")[0].strip().lower()
            has_body = (length.isdigit() and int(length) > 0) or b"transfer-encoding" in headers
            allowed = {b"application/json"} | ({b"text/plain"} if is_ingest else set())
            if has_body and ctype not in allowed:
                await _respond(send, 415, "unsupported_media_type", "send application/json", path)
                return

        seen = 0
        exceeded = False
        started = False

        async def limited() -> Message:
            # Past the limit the application is told the client went away; the 413 is sent below.
            nonlocal seen, exceeded
            if exceeded:
                return {"type": "http.disconnect"}
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > limit:
                    exceeded = True
                    return {"type": "http.disconnect"}
            return msg

        async def wrapped(msg: Message) -> None:
            nonlocal started
            if exceeded:
                return
            if msg["type"] == "http.response.start":
                started = True
                present = {k.lower() for k, _ in msg.get("headers", [])}
                extra = [(k, v) for k, v in security_headers(path) if k not in present]
                msg = {**msg, "headers": [*msg.get("headers", []), *extra]}
            await send(msg)

        try:
            await self.app(scope, limited, wrapped)
        except Exception:
            if not exceeded:
                raise
        if exceeded and not started:
            await _respond(send, 413, "payload_too_large", "request body is too large", path)
