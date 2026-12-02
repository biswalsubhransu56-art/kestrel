# Architecture

## Data flow

```
log shipper ──HTTP──▶ api ──▶ normalize ──▶ events (PostgreSQL)
                                                │
                              detector ◀────────┘  (worker, watermark per source)
                                 │ alert + evidence
                                 ▼
                           jobs: triage ──▶ agent loop ──▶ verdict + proposed action
                                                                   │
console ◀── SSE ◀── changes table                                  ▼
   │                                                      person approves or rejects
   └── approve ──▶ actions + jobs: execute_action ──▶ enforcer ──▶ audit log
```

Three processes share one PostgreSQL database: the API, the worker, and the database itself. There is no message broker and no cache. PostgreSQL holds events, alerts, the job queue, sessions and the audit log, which keeps a failure to a single place to look at.

## Components

**Ingest.** `POST /api/ingest/cloudtrail` and `/vpcflow` accept batches under a bearer key. Each record is parsed into one canonical event (time, kind, actor, source and destination address, resource, outcome, attributes) and stored under a stable id (CloudTrail's `eventID`; for flow logs, a hash of the line), so a re-sent file adds nothing. Records that fail parsing are counted and the first 20 reasons are kept. Source addresses are enriched from a static geo table; addresses in private ranges are marked internal.

**Detector.** The worker polls every second when idle and every 0.2 s when busy. It reads events past a stored watermark and runs each rule. Rules return findings with a dedupe key, so a rule firing twice on the same incident updates one alert. An advisory lock keeps ingest and detection from interleaving in a way that would skip a late-arriving event.

**Job queue.** Jobs live in a PostgreSQL table. Workers claim with `FOR UPDATE SKIP LOCKED` and hold a lease that is renewed while the job runs; a worker that dies loses the lease and the job is claimed again. Failures retry with exponential backoff (5 s doubling to 5 min) up to a maximum attempt count, then the job is marked dead and the alert shows "Analysis failed" with a retry button. Enqueueing the same dedupe key twice creates one job.

**Triage agent.** For each alert the worker runs a bounded loop (6 steps by default). The model may call `search_events`, `actor_profile`, `asset_info`, `traffic_baseline`, and finally `submit_verdict`. The code, not the model, enforces what a verdict may contain:

- the proposed action must come from a fixed list, and its target must be an entity that appears in the alert;
- every evidence id the model cites must have been returned to it by a tool call in this run;
- a verdict that fails validation is sent back to the model with the reason, at most twice;
- if the provider fails, times out, or never produces a valid verdict, the rules analyst (`rules-v1`) produces one from the same tools, and the verdict records which analyst wrote it.

Text from logs is shown to the model as quoted data. Known instruction patterns inside log fields are flagged on the alert and recorded, but the real defence is that a verdict can only pick from the fixed action list for entities already in the alert.

**Approval and enforcement.** An approval writes the decision, the action state change and an `execute_action` job in one transaction (a transactional outbox), so an approval cannot be recorded without the job that carries it out, and the job cannot exist without the approval. The enforcer is called with the action row and is safe to call twice. The shipped enforcer is simulated: it updates an `enforcement_state` table and returns a description of the change.

**Audit log.** Every state change appends a row whose hash covers the previous row's hash. Database triggers reject updates and deletes on the table. `kestrel verify-audit` and the console's Audit page recompute the chain. An attacker with database superuser access can rewrite the whole chain; see the [threat model](threat-model.md).

**Live updates.** Every change to alerts, actions or ingest writes a row to a `changes` table. The console connects to `/api/stream` (server-sent events) and receives those rows. A reconnecting browser sends `Last-Event-ID` and receives what it missed; if it was away longer than the table retains, it gets a `resync` message and reloads. A session that ends sends `signed_out`.

**Console.** Plain ES modules served from the API process, no build step and no dependencies. The page builds elements through a small `h()` function that sets text content, never HTML, and the content security policy forbids inline script and style. Fonts are bundled (Atkinson Hyperlegible, OFL licence).

## Decisions and their costs

| Decision | Reason | Cost |
|---|---|---|
| PostgreSQL as queue, store and audit log | One system to run, back up and reason about; transactional outbox is possible | Throughput is bounded by one database. Fine for thousands of events per minute, not for a large AWS organisation |
| Detection rules in code, not a rule language | Each rule is tested against labelled data and can use the baseline queries it needs | Adding a rule means writing Python |
| Model proposes, code constrains | A small local model will sometimes be wrong or be steered by log content; the action list and entity check bound the damage | Valid but poor verdicts still reach a person, who has to judge them |
| Rules analyst as fallback | The queue keeps moving when the model is down or slow | Its verdicts are less nuanced; the verdict says which analyst wrote it |
| Simulated enforcement | No AWS credentials with write access are needed to try the system | It does not protect anything yet |
| SSE over WebSocket | One-way updates, automatic reconnect with `Last-Event-ID`, works through ordinary proxies | One long-lived connection per open console |
| No front-end build | Nothing to install or break; the CSP can stay strict | No type checking of the front end beyond Node tests of its logic |
