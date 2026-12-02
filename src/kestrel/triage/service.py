"""Runs triage for one alert and stores the verdict, falling back to the baseline analyst."""

from __future__ import annotations

import logging
import time
from typing import Any

from psycopg.types.json import Jsonb

from .. import audit
from ..actions import default_params, validate_action
from ..alerts import set_triage_state
from ..config import Settings
from ..db import Database, one
from ..store import add_change
from ..textutil import injection_markers
from .agent import run_agent
from .heuristic import heuristic_verdict
from .schema import ChatProvider, VerdictSubmission
from .tools import ToolContext

log = logging.getLogger("kestrel.triage")
HEURISTIC_MODEL = "rules-v1"


def _markers(ctx: ToolContext) -> list[str]:
    texts: list[Any] = [ctx.case.title, *ctx.case.entities.values()]
    for row in ctx.evidence():
        texts += [row["actor"], row["resource"], row["action"]]
        texts += [v for v in row["attrs"].values() if isinstance(v, str)]
    return injection_markers(*texts)


def triage_alert(
    db: Database, alert_id: int, settings: Settings, provider: ChatProvider | None
) -> dict[str, Any]:
    ctx = ToolContext.load(db, alert_id)
    with db.connection() as conn:
        row = one(
            conn.execute(
                "SELECT status FROM alerts WHERE id = %s FOR UPDATE", (alert_id,)
            ).fetchone()
        )
        if row["status"] != "new":
            return {"alert_id": alert_id, "skipped": "already triaged"}
        set_triage_state(conn, alert_id, "running")
    started = time.monotonic()
    sub: VerdictSubmission | None = None
    steps, fallback = 0, None
    provider_name, model = "heuristic", HEURISTIC_MODEL
    if provider is not None:
        try:
            result = run_agent(provider, ctx, settings.triage_max_steps)
            sub, steps = result.submission, result.steps
            provider_name, model = provider.name, provider.model
        except Exception as exc:  # the baseline analyst below is the designed safety net
            fallback = f"{type(exc).__name__}: {str(exc)[:200]}"
            log.warning(
                "alert %s: model triage failed, using baseline analyst: %s", alert_id, fallback
            )
    if sub is None:
        sub = heuristic_verdict(ctx)
    target_type = validate_action(
        ctx.case.rule_id, sub.action.kind, sub.action.target, ctx.case.entities
    )
    markers = _markers(ctx)
    duration = int((time.monotonic() - started) * 1000)
    with db.connection() as conn:
        row = one(
            conn.execute(
                "SELECT status FROM alerts WHERE id = %s FOR UPDATE", (alert_id,)
            ).fetchone()
        )
        if row["status"] != "new":
            return {"alert_id": alert_id, "skipped": "already triaged"}
        conn.execute(
            "INSERT INTO verdicts (alert_id, verdict, severity, confidence, summary, reasons,"
            " evidence_event_ids, provider, model, fallback_reason, steps, duration_ms,"
            " injection_markers) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                alert_id, sub.verdict, sub.severity, sub.confidence, sub.summary, Jsonb(sub.reasons),
                sub.evidence_event_ids, provider_name, model, fallback, steps, duration, Jsonb(markers),
            ),
        )  # fmt: skip
        conn.execute(
            "INSERT INTO actions (alert_id, kind, target_type, target, params)"
            " VALUES (%s, %s, %s, %s, %s)",
            (
                alert_id, sub.action.kind, target_type, sub.action.target,
                Jsonb(default_params(sub.action.kind, ctx.case.context)),
            ),
        )  # fmt: skip
        conn.execute(
            "UPDATE alerts SET status = 'triaged', triage_state = 'done', updated_at = now() WHERE id = %s",
            (alert_id,),
        )
        add_change(conn, "alert", {"alert_id": alert_id, "event": "triaged"})
        audit.append(
            conn,
            f"system:{provider_name}",
            "alert.triaged",
            f"alert:{alert_id}",
            {
                "verdict": sub.verdict, "severity": sub.severity, "action": sub.action.kind,
                "target": sub.action.target, "provider": provider_name, "fallback": fallback is not None,
                "injection_markers": markers,
            },
        )  # fmt: skip
    return {
        "alert_id": alert_id,
        "verdict": sub.verdict,
        "provider": provider_name,
        "fallback": fallback,
    }


def mark_triage_failed(db: Database, alert_id: int, error: str) -> None:
    with db.connection() as conn:
        conn.execute(
            "UPDATE alerts SET triage_state = 'failed', updated_at = now()"
            " WHERE id = %s AND status = 'new'",
            (alert_id,),
        )
        add_change(conn, "alert", {"alert_id": alert_id, "event": "triage_failed"})
        audit.append(
            conn,
            "system:worker",
            "alert.triage_failed",
            f"alert:{alert_id}",
            {"error": error[:300]},
        )
