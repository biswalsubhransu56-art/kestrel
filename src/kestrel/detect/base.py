"""Shared types for detection rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..db import Conn, Row
from ..geo import GeoResolver


@dataclass(frozen=True)
class Thresholds:
    login_failures: int = 10
    login_window_min: int = 10
    burst_failures: int = 25
    travel_kmh: float = 900.0
    travel_min_km: float = 500.0
    travel_lookback_h: int = 24
    exfil_ratio: float = 10.0
    exfil_min_bytes: int = 1 << 30
    exfil_baseline_hours: int = 24
    exfil_min_baseline_hours: int = 6
    max_evidence: int = 30


@dataclass(frozen=True)
class RuleMeta:
    id: str
    name: str
    description: str
    severity: str
    attack: tuple[str, ...]
    kinds: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "attack": list(self.attack),
        }


@dataclass
class Finding:
    rule_id: str
    dedupe_key: str
    title: str
    severity: str
    entities: dict[str, str]
    evidence: list[int]
    first_ts: datetime
    last_ts: datetime
    context: dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleContext:
    conn: Conn
    geo: GeoResolver
    t: Thresholds


class Rule(ABC):
    meta: RuleMeta

    @abstractmethod
    def evaluate(self, ctx: RuleContext, events: list[Row]) -> list[Finding]:
        """Return findings for a batch of new events of the kinds this rule listens to.

        Rules query the events table for context, never rely on arrival order, and give each
        finding a dedupe key derived from stable event identifiers, so evaluating the same
        events twice yields the same alerts.
        """


def entities(**values: str | None) -> dict[str, str]:
    return {k: v for k, v in values.items() if v}


def sample_ids(ids: list[int], limit: int) -> list[int]:
    """Keep the earliest and latest ids when there are too many to store."""
    if len(ids) <= limit:
        return ids
    head = limit // 3
    return ids[:head] + ids[-(limit - head) :]
