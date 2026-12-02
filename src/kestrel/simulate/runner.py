"""Loads simulator output through the real ingest path."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from ..db import Database
from ..geo import GeoResolver
from ..ingest import IngestResult, ingest_cloudtrail, ingest_vpcflow
from .generator import generate_baseline
from .records import Recorder
from .scenarios import SCENARIOS
from .world import seed_assets


def load(
    db: Database,
    geo: GeoResolver,
    rec: Recorder,
    now: datetime | None = None,
    batch: int = 500,
) -> IngestResult:
    """Ingest a recorder's records and flows in batches, as an agent would send them."""
    total = IngestResult()
    for i in range(0, len(rec.records), batch):
        with db.connection() as conn:
            part = ingest_cloudtrail(conn, rec.records[i : i + batch], geo, now)
        _add(total, part)
    for i in range(0, len(rec.flows), batch):
        with db.connection() as conn:
            part = ingest_vpcflow(conn, rec.flows[i : i + batch], geo, now)
        _add(total, part)
    return total


def _add(total: IngestResult, part: IngestResult) -> None:
    total.accepted += part.accepted
    total.duplicates += part.duplicates
    total.rejected += part.rejected
    total.errors.extend(part.errors[: 20 - len(total.errors)])


def seed_world(db: Database) -> int:
    with db.connection() as conn:
        return seed_assets(conn)


def load_baseline(
    db: Database, geo: GeoResolver, end: datetime, days: int, seed: int = 7
) -> dict[str, Any]:
    rec = Recorder(f"baseline:{seed}:{end.isoformat()}:{days}")
    generate_baseline(rec, end, days, seed)
    result = load(db, geo, rec, now=end)
    return {"records": len(rec.records), "flows": len(rec.flows), **result.as_dict()}


def inject(
    db: Database,
    geo: GeoResolver,
    scenario_id: str,
    now: datetime | None = None,
    start: datetime | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Inject one scenario so that it ends at `now` (or starts at `start`)."""
    scenario = SCENARIOS[scenario_id]
    now = now or datetime.now(UTC)
    begin = start or (now - scenario.duration)
    rid = (
        run_id
        or hashlib.sha1(
            f"{scenario_id}:{now.isoformat()}".encode(), usedforsecurity=False
        ).hexdigest()[:12]
    )
    rec = Recorder(f"{scenario_id}:{rid}")
    scenario.build(rec, begin)
    result = load(db, geo, rec, now=max(now, begin + scenario.duration))
    return {
        "scenario": scenario_id,
        "events": len(rec.records) + len(rec.flows),
        **result.as_dict(),
    }
