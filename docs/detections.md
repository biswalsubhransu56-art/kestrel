# Detections

A rule receives a batch of new events of the kinds it listens to and returns findings. Each finding carries a dedupe key built from stable event ids, so evaluating the same events twice produces the same alerts, and a continuing incident updates one alert. Thresholds live in `Thresholds` in `detect/base.py`.

| ID | Rule | Severity | ATT&CK | Fires when |
|---|---|---|---|---|
| R001 | Password guessing, then a successful sign-in | high | T1110, T1078.004 | At least 10 failed console sign-ins from one address in the 10 minutes before a success from the same address |
| R002 | Burst of failed sign-ins | medium | T1110 | At least 25 failures from one address, each within 10 minutes of the previous, with no success in or just after the run |
| R003 | Impossible travel | high | T1078 | Two successful sign-ins by one account, at least 500 km apart, needing more than 900 km/h; compares each sign-in with its nearest neighbours within 24 hours |
| R004 | Administrator privileges granted | high; medium if the call failed | T1098, T1078.004 | An administrator-level policy is attached to a user or role |
| R005 | Access key created for another principal | medium | T1098.001 | A successful `CreateAccessKey` for someone other than the caller |
| R006 | Outbound traffic spike | high | T1048, T1567 | One interface sends at least 1 GiB in an hour, at least 10 times the median of its own hourly totals over the previous 24 hours, with 6 or more hours of history |
| R007 | Storage bucket exposed | high when public; medium for other changes; low if the call failed | T1530 | A bucket policy or ACL grants public read, or the public access block is removed |
| R008 | Root account sign-in | critical without MFA; high with MFA | T1078.004 | The root user signs in successfully |
| R009 | Audit trail disabled | critical; high if the call failed | T1562.008 | `StopLogging` or `DeleteTrail` |

## What each alert carries

The finding's `context` is what the analyst and the console show first.

- **R001, R002:** failure count, number of accounts targeted and a sample, window length; R001 adds whether the successful sign-in used MFA.
- **R003:** both cities, the first address, distance, hours between, and the speed that would be needed.
- **R004:** the policy, whether the actor granted it to themselves, whether the target was created by someone else, and how many minutes ago it was created. When the target was created shortly before, that creation event is included as evidence.
- **R006:** the hour, bytes sent, the baseline median and how many hours it is based on, the ratio, and the top three destinations with bytes.
- **R007:** the mechanism (policy, ACL or block removed). Tags and data classification are not copied into the alert; the analyst reads them from the asset table with `asset_info`.

## Design notes

- **R001 and R002 do not overlap.** A run of failures followed by a success belongs to R001. R002 skips any run that a success follows.
- **R003 needs a location for both sign-ins.** Internal and unrecognised addresses have no geo entry, and a missing location is not treated as travel.
- **R006 compares an interface with its own past.** A host that moves 3 GiB every night is judged against that. Hours with no outbound traffic do not appear in the history, so the median describes its active hours. The rule reports one alert per interface per UTC day, for the largest hour.
- **The "destination seen before" check** used by the analyst ends at midnight UTC of the day under test, so earlier hours of the same incident cannot make its destination look familiar.

## Adding a rule

1. Subclass `Rule` in `detect/rules/`, set `meta` (`RuleMeta`, including `kinds`), and implement `evaluate(ctx, events)` returning `Finding` objects. `ctx.conn` gives read access for context queries.
2. Add it to `all_rules()` in `detect/rules/__init__.py`.
3. Add scenarios to `simulate/scenarios.py`: the attack, and at least one benign look-alike, each stating the expected verdict and action for the rule.
4. Run `kestrel eval`. It exits with an error when an expected alert is missing or an unexpected one appears.

Rules do not write to the database. The detector stores findings, and applies the advisory lock that keeps detection from running in the middle of an ingest batch.
