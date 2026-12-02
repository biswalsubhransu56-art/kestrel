"""Read-only investigation tools, used by the model agent and by the baseline analyst.

Every tool validates its arguments, caps its output, and anchors time windows to the alert so
a model cannot wander across the whole database.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ..db import Database, Row
from ..errors import NotFoundError
from ..models import KINDS
from ..store import EVENT_COLS
from ..textutil import clean_text
from .schema import ToolSpec

MAX_RESULT_CHARS = 7000
_DETAIL_KEYS = (
    "mfa_used", "policy", "privileged", "target", "mechanism", "public", "bytes",
    "direction", "tamper_action", "self_service", "error_code", "access_key_id",
)  # fmt: skip


class ToolError(Exception):
    """Bad arguments or an unknown tool. The message is returned to the model."""


@dataclass
class AlertCase:
    id: int
    rule_id: str
    title: str
    severity: str
    entities: dict[str, str]
    context: dict[str, Any]
    first_ts: datetime
    last_ts: datetime
    evidence_ids: list[int] = field(default_factory=list)
    edge: datetime | None = None  # history is everything before this moment


class ToolContext:
    def __init__(self, db: Database, case: AlertCase) -> None:
        self.db = db
        self.case = case
        self.seen: set[int] = set(case.evidence_ids)

    @classmethod
    def load(cls, db: Database, alert_id: int) -> ToolContext:
        with db.connection() as conn:
            row = conn.execute(
                "SELECT id, rule_id, title, severity, entities, context, first_event_ts, last_event_ts"
                " FROM alerts WHERE id = %s",
                (alert_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"alert {alert_id} not found")
            ids = [
                r["event_pk"]
                for r in conn.execute(
                    "SELECT event_pk FROM alert_events WHERE alert_id = %s ORDER BY event_pk",
                    (alert_id,),
                )
            ]
            earliest = conn.execute(
                "SELECT min(ts) AS t FROM events WHERE id = ANY(%s)", (ids,)
            ).fetchone()
        case = AlertCase(
            row["id"], row["rule_id"], row["title"], row["severity"], row["entities"],
            row["context"], row["first_event_ts"], row["last_event_ts"], ids,
        )  # fmt: skip
        first = min(case.first_ts, earliest["t"]) if earliest and earliest["t"] else case.first_ts
        # The hour before the incident belongs to the incident, not to the account's habits.
        case.edge = first - timedelta(hours=1)
        return cls(db, case)

    def evidence(self) -> list[Row]:
        with self.db.connection() as conn:
            return conn.execute(
                f"SELECT {EVENT_COLS} FROM events WHERE id = ANY(%s) ORDER BY ts, id",
                (self.case.evidence_ids,),
            ).fetchall()


def compact(row: Row) -> dict[str, Any]:
    attrs = row["attrs"]
    details: dict[str, Any] = {k: attrs[k] for k in _DETAIL_KEYS if k in attrs}
    geo = attrs.get("geo")
    if isinstance(geo, dict):
        details["city"] = geo.get("city")
    if attrs.get("user_agent"):
        details["user_agent"] = clean_text(attrs["user_agent"], 120)
    out: dict[str, Any] = {
        "id": row["id"],
        "ts": row["ts"].astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S"),
        "kind": row["kind"],
        "actor": row["actor"],
        "src_ip": row["src_ip"],
        "dst_ip": row["dst_ip"],
        "action": row["action"],
        "outcome": row["outcome"],
        "resource": row["resource"],
        "details": details,
    }
    return {k: v for k, v in out.items() if v not in (None, {})}


# ---- argument models ----------------------------------------------------------------------
class _Args(BaseModel):
    model_config = ConfigDict(extra="ignore")


def _ip(v: Any) -> str | None:
    if v in (None, ""):
        return None
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError as exc:
        raise ValueError("not an IP address") from exc


class SearchArgs(_Args):
    actor: str | None = Field(default=None, max_length=200)
    ip: str | None = None
    resource: str | None = Field(default=None, max_length=200)
    kind: str | None = None
    minutes_before: int = Field(default=120, ge=0, le=10080)
    minutes_after: int = Field(default=60, ge=0, le=1440)
    limit: int = Field(default=25, ge=1, le=50)

    @field_validator("ip", mode="before")
    @classmethod
    def _v_ip(cls, v: Any) -> str | None:
        return _ip(v)

    @field_validator("kind")
    @classmethod
    def _v_kind(cls, v: str | None) -> str | None:
        if v is not None and v not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}")
        return v


class ProfileArgs(_Args):
    actor: str = Field(min_length=1, max_length=200)
    ip: str | None = None

    @field_validator("ip", mode="before")
    @classmethod
    def _v_ip(cls, v: Any) -> str | None:
        return _ip(v)


class AssetArgs(_Args):
    resource: str = Field(min_length=1, max_length=200)


class TrafficArgs(_Args):
    resource: str = Field(min_length=1, max_length=200)
    dst_ip: str | None = None

    @field_validator("dst_ip", mode="before")
    @classmethod
    def _v_ip(cls, v: Any) -> str | None:
        return _ip(v)


# ---- tools --------------------------------------------------------------------------------
def search_events(ctx: ToolContext, a: SearchArgs) -> dict[str, Any]:
    if not (a.actor or a.ip or a.resource):
        raise ToolError("give at least one of actor, ip or resource")
    lo = (
        (ctx.case.edge or ctx.case.first_ts)
        - timedelta(minutes=a.minutes_before)
        + timedelta(hours=1)
    )
    hi = ctx.case.last_ts + timedelta(minutes=a.minutes_after)
    where = ["ts BETWEEN %s AND %s"]
    args: list[Any] = [lo, hi]
    if a.actor:
        where.append("actor = %s")
        args.append(a.actor)
    if a.ip:
        where.append("(src_ip = %s::inet OR dst_ip = %s::inet)")
        args += [a.ip, a.ip]
    if a.resource:
        where.append("resource = %s")
        args.append(a.resource)
    if a.kind:
        where.append("kind = %s")
        args.append(a.kind)
    clause = " AND ".join(where)
    with ctx.db.connection() as conn:
        total = conn.execute(f"SELECT count(*) AS n FROM events WHERE {clause}", args).fetchone()
        rows = conn.execute(
            f"SELECT {EVENT_COLS} FROM events WHERE {clause} ORDER BY ts, id LIMIT %s",
            [*args, a.limit],
        ).fetchall()
    ctx.seen.update(r["id"] for r in rows)
    return {
        "window": f"{lo:%Y-%m-%d %H:%M} to {hi:%Y-%m-%d %H:%M} UTC",
        "matching_events": total["n"] if total else 0,
        "returned": len(rows),
        "events": [compact(r) for r in rows],
    }


def actor_profile(ctx: ToolContext, a: ProfileArgs) -> dict[str, Any]:
    first = ctx.case.edge or ctx.case.first_ts
    since = first - timedelta(days=30)
    with ctx.db.connection() as conn:
        s = conn.execute(
            "SELECT count(*) AS events, min(ts) AS first_seen,"
            " count(*) FILTER (WHERE kind = 'auth.login' AND outcome = 'success') AS logins,"
            " count(*) FILTER (WHERE kind IN ('iam.principal_create', 'iam.policy_attach',"
            "   'iam.key_create')) AS iam_changes"
            " FROM events WHERE actor = %s AND ts < %s AND ts >= %s",
            (a.actor, first, since),
        ).fetchone()
        ips = conn.execute(
            "SELECT host(src_ip) AS ip, count(*) AS logins, max(attrs->'geo'->>'city') AS city"
            " FROM events WHERE kind = 'auth.login' AND outcome = 'success' AND actor = %s"
            " AND ts < %s AND ts >= %s AND src_ip IS NOT NULL GROUP BY src_ip"
            " ORDER BY logins DESC LIMIT 5",
            (a.actor, first, since),
        ).fetchall()
        extra: dict[str, Any] = {}
        if a.ip:
            by_actor = conn.execute(
                "SELECT count(*) AS n FROM events WHERE kind = 'auth.login' AND outcome = 'success'"
                " AND actor = %s AND src_ip = %s::inet AND ts < %s",
                (a.actor, a.ip, first),
            ).fetchone()
            anyone = conn.execute(
                "SELECT count(*) AS n FROM events WHERE (src_ip = %s::inet OR dst_ip = %s::inet)"
                " AND ts < %s",
                (a.ip, a.ip, first),
            ).fetchone()
            extra = {
                "queried_ip": a.ip,
                "queried_ip_prior_logins_by_actor": by_actor["n"] if by_actor else 0,
                "queried_ip_prior_events_any_actor": anyone["n"] if anyone else 0,
            }
    assert s is not None  # noqa: S101
    return {
        "actor": a.actor,
        "window": "30 days before the alert",
        "events": s["events"],
        "successful_logins": s["logins"],
        "iam_changes": s["iam_changes"],
        "first_seen": s["first_seen"].strftime("%Y-%m-%d") if s["first_seen"] else None,
        "usual_addresses": [dict(r) for r in ips],
        **extra,
    }


def asset_info(ctx: ToolContext, a: AssetArgs) -> dict[str, Any]:
    with ctx.db.connection() as conn:
        row = conn.execute(
            "SELECT resource, name, kind, owner, sensitivity, tags, notes FROM assets"
            " WHERE resource = %s",
            (a.resource,),
        ).fetchone()
    if row is None:
        return {"found": False, "resource": a.resource}
    return {
        "found": True,
        **{k: (clean_text(v, 300) if isinstance(v, str) else v) for k, v in row.items()},
    }


def _boundary(ctx: ToolContext) -> datetime:
    raw = ctx.case.context.get("hour_start")
    if isinstance(raw, str):
        try:
            return datetime.fromisoformat(raw)
        except ValueError:
            pass
    return ctx.case.first_ts.replace(minute=0, second=0, microsecond=0)


def traffic_baseline(ctx: ToolContext, a: TrafficArgs) -> dict[str, Any]:
    edge = _boundary(ctx)
    # An incident can span several hours of one UTC day and the rule raises one alert per day, so
    # destination history stops at midnight: earlier hours of the same incident are not history.
    day = edge.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    flt = (
        "kind = 'net.flow' AND resource = %s AND attrs->>'direction' = 'outbound'"
        " AND attrs->>'flow_action' = 'ACCEPT'"
    )
    with ctx.db.connection() as conn:
        hourly = conn.execute(
            f"SELECT sum((attrs->>'bytes')::bigint) AS b FROM events WHERE {flt}"
            " AND ts >= %s AND ts < %s GROUP BY floor(extract(epoch FROM ts) / 3600)",
            (a.resource, edge - timedelta(hours=24), edge),
        ).fetchall()
        dests = conn.execute(
            f"SELECT host(dst_ip) AS ip, sum((attrs->>'bytes')::bigint) AS bytes, min(ts) AS first_seen,"
            f" count(DISTINCT date_trunc('day', ts)) AS days_seen FROM events WHERE {flt}"
            " AND ts < %s AND ts >= %s GROUP BY dst_ip ORDER BY bytes DESC LIMIT 5",
            (a.resource, day, day - timedelta(days=14)),
        ).fetchall()
        out: dict[str, Any] = {}
        if a.dst_ip:
            d = conn.execute(
                f"SELECT COALESCE(sum((attrs->>'bytes')::bigint), 0) AS bytes, min(ts) AS first_seen,"
                f" count(DISTINCT date_trunc('day', ts)) AS days_seen FROM events WHERE {flt}"
                " AND dst_ip = %s::inet AND ts < %s",
                (a.resource, a.dst_ip, day),
            ).fetchone()
            assert d is not None  # noqa: S101
            out = {
                "queried_destination": a.dst_ip,
                "destination_prior_bytes": int(d["bytes"]),
                "destination_days_seen_before": d["days_seen"],
                "destination_first_seen": d["first_seen"].strftime("%Y-%m-%d")
                if d["first_seen"]
                else None,
            }
    sums = sorted(int(r["b"]) for r in hourly)
    median = sums[len(sums) // 2] if sums else 0
    return {
        "resource": a.resource,
        "destination_history_ends": day.strftime("%Y-%m-%d"),
        "hours_with_traffic_in_prior_24h": len(sums),
        "median_hourly_bytes": median,
        "max_hourly_bytes": sums[-1] if sums else 0,
        "usual_destinations_14d": [
            {
                "ip": d["ip"],
                "bytes": int(d["bytes"]),
                "days_seen": d["days_seen"],
                "first_seen": d["first_seen"].strftime("%Y-%m-%d"),
            }
            for d in dests
        ],
        **out,
    }


_REGISTRY: dict[
    str, tuple[type[_Args], Callable[[ToolContext, Any], dict[str, Any]], str, dict[str, Any]]
] = {
    "search_events": (
        SearchArgs,
        search_events,
        "Search stored events around this alert. Give at least one of actor, ip or resource. "
        "Returns at most 50 events, oldest first.",
        {
            "actor": {"type": "string", "description": "Account name, for example alice"},
            "ip": {"type": "string", "description": "Matches source or destination address"},
            "resource": {"type": "string", "description": "Bucket, trail, user or interface id"},
            "kind": {"type": "string", "enum": list(KINDS)},
            "minutes_before": {
                "type": "integer",
                "description": "Minutes before the alert, up to 10080",
            },
            "minutes_after": {
                "type": "integer",
                "description": "Minutes after the alert, up to 1440",
            },
            "limit": {"type": "integer", "description": "1 to 50"},
        },
    ),
    "actor_profile": (
        ProfileArgs,
        actor_profile,
        "Summarise one account's activity in the 30 days before the alert: usual addresses, "
        "number of IAM changes. Pass ip to learn whether that address is new for the account.",
        {
            "actor": {"type": "string"},
            "ip": {
                "type": "string",
                "description": "Address to check against the account's history",
            },
        },
    ),
    "asset_info": (
        AssetArgs,
        asset_info,
        "Look up an asset (bucket, host interface, trail, destination address, account) in the "
        "inventory: owner, sensitivity, tags.",
        {"resource": {"type": "string"}},
    ),
    "traffic_baseline": (
        TrafficArgs,
        traffic_baseline,
        "For a network interface: its usual hourly outbound volume before the alert, and its usual "
        "destinations before the alert's UTC day. Pass dst_ip to learn whether that destination "
        "was seen before.",
        {
            "resource": {"type": "string", "description": "Interface id, for example eni-0abc"},
            "dst_ip": {"type": "string"},
        },
    ),
}
_REQUIRED = {
    "search_events": [],
    "actor_profile": ["actor"],
    "asset_info": ["resource"],
    "traffic_baseline": ["resource"],
}

SUBMIT_SPEC: ToolSpec = {
    "name": "submit_verdict",
    "description": "Submit the final assessment of the alert. Call this exactly once, when done.",
    "parameters": {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["true_positive", "false_positive", "needs_review"]},
            "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
            "confidence": {"type": "number", "description": "0 to 1"},
            "summary": {"type": "string", "description": "Two or three plain sentences"},
            "reasons": {"type": "array", "items": {"type": "string"}, "description": "Up to five short facts"},
            "evidence_event_ids": {"type": "array", "items": {"type": "integer"}},
            "action": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": [
                        "lock_account", "revoke_access_key", "remove_policy", "block_ip",
                        "isolate_host", "restrict_bucket", "restore_logging", "notify_owner", "no_action",
                    ]},
                    "target": {"type": "string", "description": "An entity of the alert; omit for no_action"},
                },
                "required": ["kind"],
            },
        },
        "required": ["verdict", "severity", "confidence", "summary", "evidence_event_ids", "action"],
    },
}  # fmt: skip


def specs() -> list[ToolSpec]:
    out: list[ToolSpec] = []
    for name, (_model, _fn, desc, props) in _REGISTRY.items():
        out.append(
            {
                "name": name,
                "description": desc,
                "parameters": {"type": "object", "properties": props, "required": _REQUIRED[name]},
            }
        )
    out.append(SUBMIT_SPEC)
    return out


def dispatch(ctx: ToolContext, name: str, arguments: dict[str, Any]) -> str:
    """Run a tool and return its JSON result. Errors come back as {"error": ...}."""
    entry = _REGISTRY.get(name)
    if entry is None:
        return json.dumps({"error": f"unknown tool {name!r}"})
    model, fn, _desc, _props = entry
    try:
        args = model.model_validate(arguments if isinstance(arguments, dict) else {})
        result = fn(ctx, args)
    except ValidationError as exc:
        first = exc.errors()[0]
        field_name = ".".join(str(p) for p in first["loc"]) or "arguments"
        return json.dumps({"error": f"invalid {field_name}: {first['msg']}"})
    except ToolError as exc:
        return json.dumps({"error": str(exc)})
    text = json.dumps(result, default=str, ensure_ascii=False)
    if len(text) > MAX_RESULT_CHARS and isinstance(result.get("events"), list):
        events = result["events"]
        while events and len(text) > MAX_RESULT_CHARS:
            events.pop()
            result["returned"] = len(events)
            result["truncated"] = True
            text = json.dumps(result, default=str, ensure_ascii=False)
    return text[:MAX_RESULT_CHARS]


def call_direct(ctx: ToolContext, name: str, **kwargs: Any) -> dict[str, Any]:
    """In-process call for the baseline analyst. Returns the parsed result."""
    out = json.loads(dispatch(ctx, name, kwargs))
    if isinstance(out, dict) and "error" in out:
        raise ToolError(str(out["error"]))
    return out  # type: ignore[no-any-return]
