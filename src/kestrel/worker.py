"""Background worker: runs the detector and processes triage and enforcement jobs."""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from . import audit, queue, store
from .config import Settings
from .db import Database
from .detect.engine import Detector
from .detect.rules import all_rules
from .enforce import Enforcer, SimulatedEnforcer, mark_action_failed, run_action
from .geo import GeoResolver, StaticGeo
from .triage.providers import make_provider
from .triage.schema import ChatProvider
from .triage.service import mark_triage_failed, triage_alert

log = logging.getLogger("kestrel.worker")
JOB_KINDS = ["triage", "execute_action"]
MAINTENANCE_EVERY_S = 60.0
PRUNE_EVERY_S = 3600.0


@dataclass
class Tick:
    detector_events: int = 0
    alerts: int = 0
    jobs_done: int = 0
    jobs_failed: int = 0
    errors: list[str] = field(default_factory=list)


class Worker:
    def __init__(
        self,
        db: Database,
        settings: Settings,
        provider: ChatProvider | None = None,
        enforcer: Enforcer | None = None,
        geo: GeoResolver | None = None,
        worker_id: str | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self.provider = provider
        self.enforcer = enforcer or SimulatedEnforcer()
        self.id = worker_id or f"{socket.gethostname()}:{os.getpid()}"
        self.detector = Detector(
            all_rules(), geo or StaticGeo(), batch=settings.detector_batch,
            max_attempts=settings.job_max_attempts,
        )  # fmt: skip
        self._last_maintenance = 0.0
        self._last_prune = 0.0

    # ---- one unit of work -----------------------------------------------------------------
    def heartbeat(self) -> None:
        with self.db.connection() as conn:
            conn.execute(
                "INSERT INTO detector_state (name, last_event_id) VALUES ('worker', 0)"
                " ON CONFLICT (name) DO UPDATE SET updated_at = now()"
            )

    def run_detector(self, tick: Tick) -> None:
        # Drain in batches so a large backlog does not wait a full poll interval per batch.
        while True:
            result = self.detector.tick(self.db)
            tick.detector_events += result.events
            tick.alerts += len(result.alerts)
            if result.skipped or result.events < self.settings.detector_batch:
                return

    def run_job(self, job: dict[str, Any]) -> None:
        kind, payload = job["kind"], job["payload"]
        if kind == "triage":
            triage_alert(self.db, int(payload["alert_id"]), self.settings, self.provider)
        elif kind == "execute_action":
            run_action(self.db, int(payload["action_id"]), self.enforcer)
        else:
            raise ValueError(f"unknown job kind {kind!r}")

    def _on_dead(self, job: dict[str, Any], error: str) -> None:
        if job["kind"] == "triage":
            mark_triage_failed(self.db, int(job["payload"]["alert_id"]), error)
        elif job["kind"] == "execute_action":
            mark_action_failed(self.db, int(job["payload"]["action_id"]), error)

    def _lease_keeper(self, job_id: int, stop: threading.Event) -> None:
        interval = max(1.0, self.settings.job_lease_s / 3)
        while not stop.wait(interval):
            try:
                with self.db.connection() as conn:
                    if not queue.extend_lease(conn, job_id, self.id, self.settings.job_lease_s):
                        return
            except Exception:
                log.exception("could not extend lease for job %s", job_id)

    def process_one(self, tick: Tick) -> bool:
        with self.db.connection() as conn:
            claimed = queue.claim(conn, JOB_KINDS, self.id, self.settings.job_lease_s, 1)
        if not claimed:
            return False
        job = claimed[0]
        stop = threading.Event()
        keeper = threading.Thread(target=self._lease_keeper, args=(job["id"], stop), daemon=True)
        keeper.start()
        try:
            self.run_job(job)
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"[:500]
            log.exception("job %s (%s) failed", job["id"], job["kind"])
            stop.set()
            with self.db.connection() as conn:
                state = queue.fail(conn, job, self.id, error)
            if state == "dead":
                self._on_dead(job, error)
            tick.jobs_failed += 1
            tick.errors.append(error)
        else:
            stop.set()
            with self.db.connection() as conn:
                queue.complete(conn, job["id"], self.id)
            tick.jobs_done += 1
        finally:
            stop.set()
            keeper.join(timeout=2)
        return True

    def maintain(self, now: float, force: bool = False) -> None:
        if force or now - self._last_maintenance >= MAINTENANCE_EVERY_S:
            self._last_maintenance = now
            with self.db.connection() as conn:
                reaped = queue.reap_exhausted(conn)
            for job in reaped:
                self._on_dead({"kind": job["kind"], "payload": job["payload"]}, "lease expired")
        if force or now - self._last_prune >= PRUNE_EVERY_S:
            self._last_prune = now
            with self.db.connection() as conn:
                removed = store.prune(conn, self.settings.retention_days)
                audit.append(conn, f"system:{self.id}", "maintenance.prune", "system", removed)

    def run_once(self, max_jobs: int = 100) -> Tick:
        """One pass: heartbeat, detect, then work through queued jobs. Used by tests and `--once`."""
        tick = Tick()
        self.heartbeat()
        self.run_detector(tick)
        for _ in range(max_jobs):
            if not self.process_one(tick):
                break
        return tick

    # ---- the loop -------------------------------------------------------------------------
    def run_forever(self, stop: threading.Event, clock: Callable[[], float] | None = None) -> None:
        now = clock or time.monotonic
        log.info("worker %s started (provider=%s)", self.id, self.settings.provider)
        while not stop.is_set():
            try:
                tick = self.run_once(max_jobs=5)
                self.maintain(now())
            except Exception:
                log.exception("worker loop error; continuing")
                tick = Tick()
            busy = tick.detector_events or tick.jobs_done or tick.jobs_failed
            stop.wait(0.2 if busy else 1.0)
        log.info("worker %s stopped", self.id)


def build_worker(db: Database, settings: Settings) -> Worker:
    return Worker(db, settings, provider=make_provider(settings))
