"""Users, password hashing, sessions and ingest keys.

Passwords use scrypt. Session and ingest tokens are random 256-bit values, stored only as SHA-256
digests, so a database leak does not hand out live credentials.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Any

from . import audit
from .db import Conn, Row
from .errors import ConflictError, InvalidRequestError, RateLimitedError, UnauthorizedError

_N, _R, _P = 2**15, 8, 1
_MAXMEM = 128 * _N * _R * 2
MIN_PASSWORD = 12
_USERNAME = re.compile(r"^[a-z][a-z0-9._-]{2,63}$")
ROLES = ("analyst", "admin")
INGEST_PREFIX = "ksk_"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=_MAXMEM, dklen=32
    )
    return f"scrypt${_N}${_R}${_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        want = base64.b64decode(digest)
        got = hashlib.scrypt(
            password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
            maxmem=128 * int(n) * int(r) * 2, dklen=len(want),
        )  # fmt: skip
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, want)


# Verified when the user does not exist, so that a miss costs as much as a wrong password.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def normalize_username(name: str) -> str:
    return name.strip().lower()


def create_user(conn: Conn, username: str, password: str, role: str = "analyst") -> int:
    username = normalize_username(username)
    if not _USERNAME.match(username):
        raise InvalidRequestError(
            "username must be 3 to 64 characters: lowercase letters, digits, '.', '_' or '-', starting with a letter"
        )
    if role not in ROLES:
        raise InvalidRequestError(f"role must be one of {', '.join(ROLES)}")
    if len(password) < MIN_PASSWORD:
        raise InvalidRequestError(f"password must be at least {MIN_PASSWORD} characters")
    if len(password) > 256:
        raise InvalidRequestError("password must be at most 256 characters")
    row = conn.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)"
        " ON CONFLICT (username) DO NOTHING RETURNING id",
        (username, hash_password(password), role),
    ).fetchone()
    if row is None:
        raise ConflictError(f"user {username} already exists")
    audit.append(conn, "system:cli", "user.created", f"user:{username}", {"role": role})
    return int(row["id"])


@dataclass(frozen=True)
class Principal:
    user_id: int
    username: str
    role: str
    csrf: str = ""


def _check_rate(conn: Conn, key: str, ip: str, max_failures: int, window_min: int) -> None:
    """Refuse when recent failures from this address, or for this user from this address, pile up.

    A ceiling on all addresses for one username would let an outsider lock a real user out, so
    the per-user limit is keyed by address and a wider per-address limit catches spraying.
    """
    row = conn.execute(
        "SELECT"
        " count(*) FILTER (WHERE username_key = %(k)s AND ip = %(ip)s) AS pair,"
        " count(*) AS per_ip,"
        " EXTRACT(EPOCH FROM (min(ts) + make_interval(mins => %(w)s) - now())) AS wait"
        " FROM login_attempts WHERE ip = %(ip)s AND NOT success"
        " AND ts > now() - make_interval(mins => %(w)s)",
        {"k": key, "ip": ip, "w": window_min},
    ).fetchone()
    if row is not None and (row["pair"] >= max_failures or row["per_ip"] >= max_failures * 4):
        raise RateLimitedError(
            "too many failed sign-ins; wait before trying again",
            retry_after=max(1, int(row["wait"] or 60)),
        )


def login(
    conn: Conn, username: str, password: str, ip: str, max_failures: int, window_min: int,
    ttl_hours: int,
) -> tuple[str, Principal] | None:  # fmt: skip
    """Check credentials and open a session. Returns (token, principal), or None for a bad login.

    A bad login returns instead of raising so that the failure record commits with the caller's
    transaction; raising would roll it back and the rate limit would never trip.
    """
    key = normalize_username(username)[:64]
    if len(password) > 256:
        return None
    _check_rate(conn, key, ip, max_failures, window_min)
    user = conn.execute(
        "SELECT id, username, role, password_hash, disabled FROM users WHERE username = %s", (key,)
    ).fetchone()
    stored = user["password_hash"] if user else _DUMMY_HASH
    good = verify_password(password, stored) and user is not None and not user["disabled"]
    conn.execute(
        "INSERT INTO login_attempts (username_key, ip, success) VALUES (%s, %s, %s)",
        (key, ip, good),
    )
    if not good or user is None:
        audit.append(conn, "anonymous", "auth.failed", f"user:{key}", {"ip": ip})
        return None
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, csrf, expires_at)"
        " VALUES (%s, %s, %s, now() + make_interval(hours => %s))",
        (_digest(token), user["id"], csrf, ttl_hours),
    )
    audit.append(conn, f"user:{key}", "auth.login", f"user:{key}", {"ip": ip})
    return token, Principal(user["id"], user["username"], user["role"], csrf)


def resolve_session(conn: Conn, token: str, idle_minutes: int) -> Principal | None:
    row = conn.execute(
        "SELECT s.user_id, s.csrf, u.username, u.role FROM sessions s JOIN users u ON u.id = s.user_id"
        " WHERE s.token_hash = %s AND NOT u.disabled AND s.expires_at > now()"
        " AND s.last_seen > now() - make_interval(mins => %s)",
        (_digest(token), idle_minutes),
    ).fetchone()
    if row is None:
        return None
    conn.execute(
        "UPDATE sessions SET last_seen = now() WHERE token_hash = %s"
        " AND last_seen < now() - interval '1 minute'",
        (_digest(token),),
    )
    return Principal(row["user_id"], row["username"], row["role"], row["csrf"])


def logout(conn: Conn, token: str, who: Principal) -> None:
    conn.execute("DELETE FROM sessions WHERE token_hash = %s", (_digest(token),))
    audit.append(conn, f"user:{who.username}", "auth.logout", f"user:{who.username}", {})


def csrf_ok(expected: str, given: str | None) -> bool:
    return bool(given) and hmac.compare_digest(expected.encode(), (given or "").encode())


def set_disabled(conn: Conn, username: str, disabled: bool) -> None:
    row = conn.execute(
        "UPDATE users SET disabled = %s WHERE username = %s RETURNING id",
        (disabled, normalize_username(username)),
    ).fetchone()
    if row is None:
        raise InvalidRequestError(f"no such user: {username}")
    if disabled:
        conn.execute("DELETE FROM sessions WHERE user_id = %s", (row["id"],))
    audit.append(
        conn, "system:cli", "user.disabled" if disabled else "user.enabled", f"user:{username}", {}
    )


# ---- ingest keys --------------------------------------------------------------------------
def create_ingest_key(conn: Conn, name: str) -> str:
    name = name.strip()
    if not re.fullmatch(r"[A-Za-z0-9._ -]{1,64}", name):
        raise InvalidRequestError(
            "key name must be 1 to 64 letters, digits, spaces, '.', '_' or '-'"
        )
    token = INGEST_PREFIX + secrets.token_urlsafe(32)
    row = conn.execute(
        "INSERT INTO ingest_keys (name, key_hash) VALUES (%s, %s) ON CONFLICT (name) DO NOTHING"
        " RETURNING id",
        (name, _digest(token)),
    ).fetchone()
    if row is None:
        raise ConflictError(f"an ingest key named {name!r} already exists")
    audit.append(conn, "system:cli", "ingest_key.created", f"ingest_key:{name}", {})
    return token


def verify_ingest_key(conn: Conn, token: str) -> str:
    """Return the key's name, or raise UnauthorizedError."""
    row: Row | None = None
    if token.startswith(INGEST_PREFIX) and len(token) < 200:
        row = conn.execute(
            "SELECT id, name FROM ingest_keys WHERE key_hash = %s AND NOT revoked",
            (_digest(token),),
        ).fetchone()
    if row is None:
        raise UnauthorizedError("invalid ingest key")
    conn.execute(
        "UPDATE ingest_keys SET last_used = now() WHERE id = %s"
        " AND (last_used IS NULL OR last_used < now() - interval '1 minute')",
        (row["id"],),
    )
    return str(row["name"])


def revoke_ingest_key(conn: Conn, name: str) -> None:
    row = conn.execute(
        "UPDATE ingest_keys SET revoked = true WHERE name = %s RETURNING id", (name,)
    ).fetchone()
    if row is None:
        raise InvalidRequestError(f"no ingest key named {name!r}")
    audit.append(conn, "system:cli", "ingest_key.revoked", f"ingest_key:{name}", {})


def list_users(conn: Conn) -> list[dict[str, Any]]:
    return list(
        conn.execute("SELECT username, role, disabled, created_at FROM users ORDER BY username")
    )
