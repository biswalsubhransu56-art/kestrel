"""Batch ingest: parse, enrich, de-duplicate, store. One transaction per batch."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from .db import INGEST_LOCK, Conn
from .errors import ParseError
from .geo import GeoResolver
from .models import CanonicalEvent
from .net import is_internal
from .normalize import parse_line, parse_record
from .store import insert_event
from .textutil import clean_text

MAX_RECORDED_REJECTS = 20
MAX_FUTURE = timedelta(days=1)


@dataclass
class IngestResult:
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    errors: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted, "duplicates": self.duplicates,
            "rejected": self.rejected, "errors": self.errors,
        }  # fmt: skip


def _enrich(event: CanonicalEvent, geo: GeoResolver) -> CanonicalEvent:
    if event.kind != "auth.login" or not event.src_ip or is_internal(event.src_ip):
        return event
    found = geo.lookup(event.src_ip)
    if found is None:
        return event
    return event.model_copy(update={"attrs": {**event.attrs, "geo": found.as_dict()}})


def _run(
    conn: Conn,
    source: str,
    items: Sequence[Any],
    parse: Callable[[Any], CanonicalEvent | None],
    geo: GeoResolver,
    now: datetime | None,
) -> IngestResult:
    # Shared lock: lets the detector wait for in-flight batches before it reads new event ids.
    conn.execute("SELECT pg_advisory_xact_lock_shared(%s)", (INGEST_LOCK,))
    result = IngestResult()
    limit = (now or datetime.now(UTC)) + MAX_FUTURE
    for index, item in enumerate(items):
        try:
            event = parse(item)
            if event is None:
                continue
            if event.ts > limit:
                raise ParseError("timestamp is more than one day in the future")
            stored = insert_event(conn, _enrich(event, geo))
        except ParseError as exc:
            result.rejected += 1
            if len(result.errors) < MAX_RECORDED_REJECTS:
                result.errors.append({"index": index, "reason": exc.message})
                conn.execute(
                    "INSERT INTO ingest_rejects (source, reason, sample) VALUES (%s, %s, %s)",
                    (source, exc.message[:300], clean_text(repr(item), 500)),
                )
            continue
        if stored is None:
            result.duplicates += 1
        else:
            result.accepted += 1
    return result


def ingest_cloudtrail(
    conn: Conn, records: Sequence[Any], geo: GeoResolver, now: datetime | None = None
) -> IngestResult:
    return _run(conn, "cloudtrail", records, parse_record, geo, now)


def ingest_vpcflow(
    conn: Conn, lines: Sequence[str], geo: GeoResolver, now: datetime | None = None
) -> IngestResult:
    return _run(conn, "vpcflow", lines, parse_line, geo, now)
