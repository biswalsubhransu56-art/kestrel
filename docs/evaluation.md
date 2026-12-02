# Evaluation

`kestrel eval` builds a scratch schema (`kestrel_eval`, dropped before and after), loads a fictional company's 14-day baseline, plays every labelled scenario at a fixed time, runs the detector, matches each raised alert to the scenario that caused it, runs triage, and compares the result with what each scenario says is correct.

```bash
kestrel eval                       # rules analyst, no model needed
kestrel eval --provider ollama     # uses OLLAMA_MODEL from the environment
kestrel eval --details             # adds one row per alert
```

The command exits non-zero when an expected alert is missing or an unexpected alert appears. Triage accuracy is reported but does not change the exit code, because a model run is expected to miss some.

## The scenarios

| Group | Scenarios | Correct outcome |
|---|---|---|
| Attacks (8) | brute force then takeover, admin escalation by a junior developer, 12 GiB exfiltration, public customer bucket, impossible travel, root without MFA, audit trail stopped, instruction text planted in a user agent | Alert raised, verdict `true_positive`, action in the acceptable set for that alert |
| Look-alikes (3) | platform admin creates a CI role with admin rights, monthly backup to the approved vendor, marketing bucket made public on purpose | Alert raised (the rule cannot tell), verdict `false_positive`, action `no_action` |
| Quiet (3) | six mistyped passwords then success, Frankfurt to Mumbai ten hours apart, a user creating their own key | No alert at all |

That is 13 alerts expected from 14 scenarios, because the takeover and admin escalation scenarios each trigger two rules.

## Result with the rules analyst

| Measure | Result |
|---|---|
| Expected alerts raised | 13 of 13 |
| Unexpected alerts | 0 |
| Verdict correct | 13 of 13 |
| Action and target correct | 13 of 13 |
| Attacks escalated to a person | 10 of 10 |
| Look-alikes dismissed | 3 of 3 |

## How far to trust it

These numbers show that the pipeline works end to end and that nothing regressed. They do not show that Kestrel would perform this way on real traffic.

- **The data is synthetic and I wrote it.** The scenarios, the baseline activity and the rules analyst were written together. A rules analyst that scores 100% on scenarios written alongside it has been fitted to them. Real CloudTrail has noise this generator does not produce: service-linked roles, assumed-role chains, retries, regional differences, SDK user agents.
- **The rules analyst is the yardstick for the model, not a model.** The useful comparison is `--provider ollama` against these rows on your laptop. A small model that matches the rules analyst on the decoys and attacks is adding at least no harm; one that does better on a case the rules analyst gets wrong is the interesting result, and the scenario set is small enough to read every row.
- **13 alerts is too few to put a percentage on.** One miss would move the verdict accuracy by about 8 points.
- **The Ollama and Anthropic providers were tested against recorded responses**, covering tool calls, malformed JSON, refusals, timeouts and HTTP errors. They have not been run against a live model in the environment where this was built. The first `kestrel eval --provider ollama` on your machine is the first real test of that path.

## Reading the model-run output

Each row in `--details` shows `source` (`model`, `fallback` when the model failed and the rules analyst stepped in, or `heuristic` when no model was used), `steps` (tool calls the model used), and `repairs` (times a verdict was sent back for fixing). In the summary, `model_answered` counts alerts where the model produced the accepted verdict, and `fell_back` counts alerts where the rules analyst had to step in. A model that falls back often is too slow for the timeout (`OLLAMA_TIMEOUT_S`, 240 s by default) or not following the tool format.
