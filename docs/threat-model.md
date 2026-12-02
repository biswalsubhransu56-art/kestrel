# Threat model

This covers threats to Kestrel itself. It is a security tool that holds log data and can, eventually, change cloud settings, so it is a target.

## What is protected

| Asset | Why it matters |
|---|---|
| Console sessions and user credentials | A signed-in user can approve actions |
| Ingest keys | A key lets a caller insert events; forged events can hide an attack or raise false alerts |
| Stored events | Contain account names, addresses, resource names and user agents |
| The approval path | The only route from a model's suggestion to a change in the cloud |
| The audit log | The record of who approved what |

## Trust boundaries

1. Browser to API: authenticated with a session cookie.
2. Log shipper to API: authenticated with a bearer ingest key.
3. Log content to the analyst: **untrusted**. Anything in a log field can be written by an attacker (user agents, resource names, tags, error messages).
4. Model output to the system: **untrusted**. It is validated before it is stored.
5. API and worker to PostgreSQL: trusted; the database is inside the deployment.

## Threats and controls

| Threat | Control |
|---|---|
| Guessing console passwords | scrypt (N=2^15, r=8, p=1) with per-user salt; minimum 12 characters; 5 failures in 15 minutes locks that user from that address; 20 failures from one address locks the address; unknown users take the same time as wrong passwords |
| Stolen or fixed session | 256-bit random token; only its SHA-256 is stored; cookie is HttpOnly and SameSite=Strict, and uses the `__Host-` prefix when Secure; 12-hour lifetime, 120-minute idle timeout; logout deletes the row |
| Cross-site request forgery | SameSite=Strict, a per-session token in the `x-csrf-token` header, an `Origin` check against `Host`, and JSON-only content type on state-changing calls |
| Cross-site scripting | The console never writes HTML (a test fails the build on `innerHTML` and similar); CSP is `default-src 'none'` with `script-src 'self'` and no inline script or style |
| Ingest key theft | Keys are shown once, stored as SHA-256, revocable, and can only call the ingest routes |
| Oversized or malformed ingest | Body size and record count limits; per-record parse errors are rejected individually; timestamps more than a day in the future are rejected |
| SQL injection | Every query is parameterised; schema names come from a validated setting; `bandit` is part of `make check` |
| **Prompt injection through logs** | The model can only pick an action from a fixed list, for a target that is an entity of the alert, citing evidence it was shown. A verdict that breaks these rules is rejected. Known injection phrasing in log fields is flagged on the alert. A person still approves every action. The `injection_attempt` scenario tests this |
| A model proposing a harmful action | Same limits; the action's effect is shown in plain words next to the Approve button; approval is per alert |
| Duplicate or replayed approval | The approval locks the alert row and checks its status inside one transaction, so the second of two simultaneous approvals is refused; the action job is deduplicated; the enforcer is idempotent |
| Tampering with history | Audit rows are chained by hash; triggers reject UPDATE and DELETE; the chain is verified from the console and CLI |
| Denial of service through the stream | Open streams are capped at 100 per process; each has a keep-alive and is closed when its session ends |
| Secrets in logs or responses | Passwords, tokens and API keys are not logged; settings print without secrets |

## What is not covered

- **A database superuser can rewrite the audit chain** from the first row onward. Hash chaining detects partial edits, not a full rebuild. Mitigation is outside this release: ship the head hash to storage you do not administer.
- **Both roles can approve.** The `admin` role only gates the Scenario lab. There is no separation between who proposes and who approves, and no second approver for severe actions.
- **No TLS.** The server speaks HTTP. Use a reverse proxy for anything beyond localhost and set `KESTREL_COOKIE_SECURE=true`.
- **Client address behind a proxy.** Lockouts use the connection's address unless `--proxy-headers` is set with the proxy's address in `--forwarded-allow-ips`. In Docker on a laptop every request appears to come from the bridge gateway, so the per-address lockout is shared by everyone.
- **Event authenticity.** A holder of an ingest key can send any event. Keys are scoped per shipper, not per AWS account.
- **The model is not isolated.** Ollama runs on the same machine; its prompts and outputs are not logged separately.
- **No external review.** The controls above were tested by the project's own tests, not by an independent party.
