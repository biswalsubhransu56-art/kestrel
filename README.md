# Kestrel

Kestrel reads AWS audit logs (CloudTrail) and network flow logs (VPC Flow Logs), raises alerts when activity matches known attack patterns, has an analyst investigate each alert, and waits for a person to approve before anything is changed.

The analyst is a language model running on your own machine through Ollama. It looks things up in the stored logs with a fixed set of tools, then proposes a verdict and one response action. If the model is missing, too slow or gives an answer that fails validation, a built-in rules analyst takes over, so no alert is left waiting.

Nothing is blocked, locked or deleted in AWS by this version. Approved actions run against a simulated enforcer that records what would have happened. See [known limits](docs/known-limits.md).

## What is in this release

| Part | State |
|---|---|
| CloudTrail and VPC Flow Log ingest over HTTP, with per-key authentication | built and tested |
| Nine detection rules mapped to MITRE ATT&CK | built and tested |
| Triage agent: Ollama, Anthropic API, or the built-in rules analyst | built; the two model providers are tested against recorded responses only |
| Approval queue, audit log with a hash chain, simulated enforcement | built and tested |
| Web console: queue, case view, overview, operations, scenario lab, audit log | built; checked in a real browser |
| Fictional company and 14 labelled scenarios, plus a scoring command | built |
| Redpanda buffering, Terraform and LocalStack, real AWS enforcement | not in this release |

## Run it

You need Docker Desktop (WSL2 backend) and, for the model analyst, Ollama on Windows.

```bash
cp .env.example .env          # then edit the two passwords
docker compose up --build -d
docker compose --profile demo run --rm seed
```

Open http://localhost:8000 and sign in with the admin user and password from `.env`.

`seed` loads 14 days of normal activity for a fictional company and then plays the attack scenarios. Alerts appear in the queue within seconds and move from "Analysing" to "Needs your decision" as triage finishes. Without the seed step the console starts empty.

### Use a local model

```powershell
ollama pull qwen2.5:3b
```

Ollama on Windows listens on 127.0.0.1 only. If the containers cannot reach it, set `OLLAMA_HOST=0.0.0.0` in the Windows environment, restart Ollama, and run:

```bash
docker compose run --rm api kestrel doctor
```

`doctor` checks the database, users, ingest keys, audit chain, worker heartbeat and model, and says what to fix. With `KESTREL_PROVIDER=heuristic` the model is not used at all.

On the target laptop (16 GB RAM, CPU only) a 3B model takes tens of seconds per alert. The rules analyst answers in milliseconds, so the queue never stalls while the model works.

## Send your own logs

```bash
docker compose run --rm api kestrel create-ingest-key aws-prod
```

The key is printed once. Then post CloudTrail files as they are, either the `{"Records": [...]}` document or a bare array:

```bash
curl -sS http://localhost:8000/api/ingest/cloudtrail \
  -H "Authorization: Bearer ksk_..." \
  -H "Content-Type: application/json" \
  --data-binary @000000000000_CloudTrail_us-east-1_20260310T1200Z.json
```

VPC Flow Logs go to `/api/ingest/vpcflow` as `text/plain`, one default-format record per line, or as JSON `{"lines": [...]}`. Responses report `accepted`, `duplicates` and `rejected`, with the reason for each rejected record. Sending the same file twice is safe.

## Commands

| Command | Purpose |
|---|---|
| `kestrel serve` | web server (`--proxy-headers` behind a reverse proxy) |
| `kestrel worker` | detection, triage and enforcement jobs |
| `kestrel migrate` | apply database migrations |
| `kestrel create-user NAME [--role admin]` | add a console user |
| `kestrel set-user NAME --disable` | disable or enable a user |
| `kestrel create-ingest-key NAME` | create a key for a log shipper |
| `kestrel simulate` | load the fictional company and scenarios |
| `kestrel eval [--provider ollama]` | score detection and triage on the labelled scenarios |
| `kestrel verify-audit` | check the audit log hash chain |
| `kestrel prune` | delete data past the retention period |
| `kestrel doctor` | check the setup |

## Checks

```bash
docker compose --profile test run --rm test     # full test suite against the compose database
make check                                      # ruff, mypy (strict), bandit
```

Without Docker, set `KESTREL_TEST_DATABASE_URL` to any PostgreSQL 16 database you can write to. Tests use their own schema and leave other data alone.

## Where things are

```
src/kestrel/
  normalize/   CloudTrail and VPC Flow Log parsers
  detect/      detection engine and the nine rules
  triage/      agent loop, tools, providers, rules analyst
  api/         HTTP API and request guards
  web/         the console (plain ES modules, no build step)
  simulate/    fictional company and labelled scenarios
docs/          architecture, detections, threat model, evaluation, operations, known limits
tests/         pytest suite and Node tests for the console logic
```

Read next: [architecture](docs/architecture.md), [detections](docs/detections.md), [threat model](docs/threat-model.md), [evaluation](docs/evaluation.md), [operations](docs/operations.md), [known limits](docs/known-limits.md).
