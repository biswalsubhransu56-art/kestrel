# Operations

## Processes

| Process | Command | Notes |
|---|---|---|
| API and console | `kestrel serve --host 0.0.0.0 --port 8000` | Stateless; run more than one behind a proxy if needed. Applies migrations at start |
| Worker | `kestrel worker` | Detection, triage, enforcement and maintenance. Several workers are safe: jobs are claimed with `SKIP LOCKED` and detection takes an advisory lock |
| PostgreSQL 16 | | The only stateful component |

Docker Compose runs `init` once (migrate, create the admin if missing), then `api` and `worker`.

## Configuration

All settings are environment variables, validated at start. A bad value stops the process with the name of the setting and what was expected.

| Variable | Default | Purpose |
|---|---|---|
| `KESTREL_DATABASE_URL` | required | PostgreSQL connection string |
| `KESTREL_DB_SCHEMA` | none | Use a schema other than `public` |
| `KESTREL_POOL_MAX` | 10 | Connection pool size |
| `KESTREL_PROVIDER` | `ollama` | `ollama`, `anthropic` or `heuristic` |
| `OLLAMA_URL`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT_S` | `http://localhost:11434`, `qwen2.5:3b`, 240 | Local model |
| `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL`, `ANTHROPIC_BASE_URL` | | Required only for `anthropic` |
| `KESTREL_TRIAGE_MAX_STEPS` | 6 | Tool calls the analyst may use per alert |
| `KESTREL_JOB_MAX_ATTEMPTS`, `KESTREL_JOB_LEASE_S` | 3, 300 | Retries and lease length |
| `KESTREL_SESSION_TTL_HOURS`, `KESTREL_SESSION_IDLE_MINUTES` | 12, 120 | Session limits |
| `KESTREL_COOKIE_SECURE` | `true` | Set `false` only for plain-HTTP local use |
| `KESTREL_ENABLE_SIM` | `false` | Allows the Scenario lab to inject traffic. Leave off with real data |
| `KESTREL_MAX_INGEST_RECORDS`, `KESTREL_MAX_INGEST_BYTES` | 1000, 5,000,000 | Per-request limits |
| `KESTREL_LOGIN_MAX_FAILURES`, `KESTREL_LOGIN_WINDOW_MINUTES` | 5, 15 | Lockout |
| `KESTREL_DETECTOR_BATCH` | 500 | Events per detector pass |
| `KESTREL_RETENTION_DAYS` | 30 | Age at which events are deleted; evidence for alerts is kept |
| `KESTREL_LOG_LEVEL` | `INFO` | |

## Ollama on Windows with Docker

The containers reach Ollama through `host.docker.internal`. Ollama listens on 127.0.0.1 by default, which Docker Desktop may not reach. If `docker compose run --rm api kestrel doctor` reports that it cannot reach Ollama, set a user environment variable `OLLAMA_HOST=0.0.0.0`, quit Ollama from the tray, and start it again. Windows Firewall may ask to allow it; allow private networks only.

A 3B model on this laptop's CPU should be given a long timeout and one worker. Expect tens of seconds per alert. The rules analyst covers the gap; a verdict shows which analyst wrote it.

## Putting it behind a proxy

```bash
kestrel serve --proxy-headers --forwarded-allow-ips 10.0.0.5
```

Set `KESTREL_COOKIE_SECURE=true` and terminate TLS at the proxy. The proxy must pass `Host` unchanged, because the API compares it with `Origin`, and must not buffer `/api/stream`.

## Backup and restore

All state is in PostgreSQL: `pg_dump` the database. Restoring and running `kestrel verify-audit` confirms the audit chain survived. The compose volume is `kestrel_pgdata`.

## Upgrading

Migrations are numbered files applied once, each with a stored checksum under an advisory lock. An edited applied migration stops start-up with an error naming the file, instead of running on a changed schema. Add a new file for each change.

## Retention

The worker prunes hourly: events older than `KESTREL_RETENTION_DAYS` that are not evidence for an alert, rejected-ingest records, expired sessions, old login attempts, finished jobs older than 7 days, and stream changes older than a day. Each run writes a `maintenance.prune` audit entry with counts. `kestrel prune` runs it on demand. The audit log itself is never pruned.

## Troubleshooting

| Symptom | Check |
|---|---|
| Console shows alerts stuck on "Analysing" | `kestrel doctor`: is the worker running, is Ollama reachable. Failed jobs appear as "Analysis failed" with a Retry button |
| `docker compose up` stops with "required variable" | `.env` is missing or lacks `POSTGRES_PASSWORD` or `KESTREL_ADMIN_PASSWORD`. Use letters and digits in `POSTGRES_PASSWORD`; other characters break the connection URL |
| Cannot sign in after a few attempts | Lockout: 5 failures per user and address in 15 minutes. It clears by itself after the window |
| Console shows "Live" as a pulsing dot but nothing arrives | Run `kestrel doctor`; check the worker heartbeat. Ingest alone does not create alerts until the worker runs |
| Ingest returns 401 | The key is wrong or revoked. Keys are shown once; create a new one |
| Ingest returns 413 or 400 | Body larger than `KESTREL_MAX_INGEST_BYTES`, or more than `KESTREL_MAX_INGEST_RECORDS` records. Split the file |
