# Known limits

Plain statements of what this release does not do and where it can be wrong.

## Not built yet

- **Enforcement is simulated.** Approving "Lock account" records the change in a table and says so on the screen. No AWS API is called. Real enforcement needs write credentials; it belongs in the next drop together with Terraform for a test account.
- **No streaming ingest.** Logs arrive by HTTP POST. Redpanda buffering, and an S3 and SQS puller for CloudTrail, are planned.
- **AWS only.** No Azure, GCP or on-premises sources.
- **Nine rules.** They cover the first things an attacker does in an AWS account. They do not cover data events (S3 object reads), Lambda, KMS, or container activity.

## Behaviour to know about

- **Detection uses fixed thresholds.** They are defaults for a small company. A large account will need tuning in `Thresholds`.
- **Geo lookup is a static table.** Impossible-travel results are only as good as it is. Addresses missing from the table produce no travel alerts. VPNs and mobile carriers will produce false ones.
- **The traffic baseline needs history.** R006 stays silent for an interface with fewer than 6 hours of flow data in the previous day.
- **Duplicate flow lines.** Flow records are identified by a hash of the line. Two byte-identical lines collapse into one. Real flow lines carry start and end times, so this is rare.
- **Both roles can approve.** `admin` and `analyst` differ only in access to the Scenario lab. There is no second-person approval.
- **Alerts do not merge across rules.** A takeover that trips R001 and R004 appears as two alerts; the case view links related alerts.
- **Search is a substring match** over title, entities and rule id, not a full-text index.

## Model analyst

- Small local models make mistakes in tool use and judgement. Validation keeps their output inside the action list and the alert's own entities, but a wrong yet valid verdict is possible. That is why a person approves every action.
- Latency on CPU is high. The rules analyst exists so that the queue does not depend on it.
- The Ollama and Anthropic providers have been tested only against recorded responses.

## Environment

- Docker, Compose and the images were not run where this was built; the compose file was validated with `docker compose config`, and the package that the image installs was built and served from a clean environment. The first `docker compose up` on your machine is the first real container run.
- The console was checked in Chromium. Firefox and Safari were not tested.
- Python 3.11 and later; the image uses 3.12.
- The client address seen by the API inside Docker Desktop is the bridge gateway, so the per-address login lockout is shared.
