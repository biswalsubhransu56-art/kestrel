"""Canonical event model and shared literals."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, field_validator

from .textutil import clean_text

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}
Outcome = Literal["success", "failure", "unknown"]

KINDS = (
    "auth.login",
    "iam.principal_create",
    "iam.policy_attach",
    "iam.key_create",
    "cloud.trail_tamper",
    "storage.exposure",
    "net.flow",
    "api.call",
)

_MIN_YEAR = 2000


def _norm_ip(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError(f"not an IP address: {value[:64]!r}") from exc


class CanonicalEvent(BaseModel):
    """One normalised event. Every source parser produces this shape."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source: str
    event_id: str
    ts: datetime
    kind: str
    actor: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    action: str
    outcome: Outcome = "unknown"
    resource: str | None = None
    region: str | None = None
    attrs: dict[str, Any] = {}
    raw: dict[str, Any]

    @field_validator("source", "event_id", "action")
    @classmethod
    def _required_text(cls, v: str) -> str:
        v = clean_text(v, 256)
        if not v:
            raise ValueError("must not be empty")
        return v

    @field_validator("actor", "resource", "region")
    @classmethod
    def _optional_text(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = clean_text(v, 512)
        return v or None

    @field_validator("kind")
    @classmethod
    def _kind(cls, v: str) -> str:
        if v not in KINDS:
            raise ValueError(f"unknown kind {v!r}")
        return v

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        return _norm_ip(v)

    @field_validator("ts")
    @classmethod
    def _ts(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        v = v.astimezone(UTC)
        if v.year < _MIN_YEAR:
            raise ValueError("timestamp is before the year 2000")
        return v
