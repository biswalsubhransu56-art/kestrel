"""The baseline analyst: fixed rules over the same tools the model uses.

It is used when no model is configured, when a model fails, and as the yardstick in the
evaluation. It has no learning and no language ability; every sentence it writes is a template
filled with values the tools returned.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .schema import ActionProposal, VerdictSubmission
from .tools import ToolContext, call_direct

ROUTINE_IAM_CHANGES = 5


def _ids(ctx: ToolContext, limit: int = 12) -> list[int]:
    ids = ctx.case.evidence_ids
    if len(ids) <= limit:
        return list(ids)
    head = limit // 3
    return ids[:head] + ids[-(limit - head) :]


def _related(ctx: ToolContext) -> list[str]:
    ents = ctx.case.entities
    with ctx.db.connection() as conn:
        rows = conn.execute(
            "SELECT rule_id FROM alerts WHERE id <> %s AND (entities->>'actor' = %s"
            " OR entities->>'src_ip' = %s) AND last_event_ts BETWEEN %s - interval '24 hours'"
            " AND %s + interval '24 hours' ORDER BY id",
            (
                ctx.case.id,
                ents.get("actor"),
                ents.get("src_ip"),
                ctx.case.last_ts,
                ctx.case.last_ts,
            ),
        ).fetchall()
    return sorted({r["rule_id"] for r in rows})


def _alerts(rules: list[str]) -> str:
    return ("alert " if len(rules) == 1 else "alerts ") + ", ".join(rules)


def _verdict(
    ctx: ToolContext,
    verdict: str,
    severity: str,
    confidence: float,
    summary: str,
    reasons: list[str],
    kind: str,
    target: str | None = None,
) -> VerdictSubmission:
    return VerdictSubmission.model_validate(
        {
            "verdict": verdict,
            "severity": severity,
            "confidence": confidence,
            "summary": summary,
            "reasons": reasons,
            "evidence_event_ids": _ids(ctx),
            "action": ActionProposal(kind=kind, target=target),  # type: ignore[arg-type]
        }
    )


def _profile(ctx: ToolContext, actor: str, ip: str | None) -> dict[str, Any]:
    return call_direct(ctx, "actor_profile", actor=actor, **({"ip": ip} if ip else {}))


def _known(profile: dict[str, Any]) -> bool:
    return int(profile.get("queried_ip_prior_logins_by_actor", 0)) > 0


def _routine(profile: dict[str, Any]) -> bool:
    return int(profile["iam_changes"]) >= ROUTINE_IAM_CHANGES


def _r001(ctx: ToolContext) -> VerdictSubmission:
    e, c = ctx.case.entities, ctx.case.context
    actor, ip = e["actor"], e["src_ip"]
    p = _profile(ctx, actor, ip)
    after = call_direct(ctx, "search_events", actor=actor, minutes_before=0, minutes_after=60)
    escalated = [
        x
        for x in after["events"]
        if x["kind"] == "iam.key_create" or x.get("details", {}).get("privileged")
    ]
    mfa = "with MFA" if c.get("mfa_used") else "without MFA"
    base = (
        f"{c['failed_count']} failed sign-ins from {ip} within {c['window_minutes']} minutes, "
        f"then a successful sign-in as {actor} {mfa}."
    )
    if _known(p):
        return _verdict(
            ctx, "needs_review", "medium", 0.5,
            f"{base} {ip} has signed in as {actor} before, so this may be the owner after a lockout.",
            [f"{ip} appears in {actor}'s earlier successful sign-ins", f"{c['failed_count']} failures is above the alert threshold"],
            "notify_owner", actor,
        )  # fmt: skip
    reasons = [
        f"{ip} has no earlier sign-in by {actor}",
        f"{c['failed_count']} failures against {c['accounts_targeted_count']} account name(s)",
    ]
    if not c.get("mfa_used"):
        reasons.append("the successful sign-in did not use MFA")
    if escalated:
        reasons.append(f"{len(escalated)} key or privilege change(s) by {actor} in the hour after")
    return _verdict(
        ctx, "true_positive", "critical" if escalated else "high", 0.92,
        f"{base} {ip} is new for this account"
        + (f", and {actor} then created keys or privileges." if escalated else "."),
        reasons, "lock_account", actor,
    )  # fmt: skip


def _r002(ctx: ToolContext) -> VerdictSubmission:
    e, c = ctx.case.entities, ctx.case.context
    ip, n = e["src_ip"], c["accounts_targeted_count"]
    return _verdict(
        ctx, "true_positive", "high" if n >= 5 else "medium", 0.8,
        f"{c['failed_count']} failed sign-ins from {ip} against {n} account name(s) with no success. "
        "This is password guessing that has not succeeded so far.",
        [f"{c['failed_count']} failures", f"{n} distinct account name(s) tried"],
        "block_ip", ip,
    )  # fmt: skip


def _r003(ctx: ToolContext) -> VerdictSubmission:
    e, c = ctx.case.entities, ctx.case.context
    actor, ip = e["actor"], e["src_ip"]
    p = _profile(ctx, actor, ip)
    gap = (
        f"{c['hours_between']} hours"
        if c["hours_between"] >= 1
        else f"{round(c['hours_between'] * 60)} minutes"
    )
    base = f"{actor} signed in from {c['from_city']} and then {c['to_city']} {gap} later, {c['distance_km']} km apart."
    if _known(p):
        return _verdict(
            ctx, "needs_review", "medium", 0.5,
            f"{base} {ip} appears in the account's earlier sign-ins, so a VPN or proxy is possible.",
            [f"{ip} is not new for {actor}"], "notify_owner", actor,
        )  # fmt: skip
    return _verdict(
        ctx, "true_positive", "high", 0.82,
        f"{base} That is faster than any flight, and {ip} is new for this account.",
        [f"{c['distance_km']} km in {gap}", f"{ip} has no earlier sign-in by {actor}"],
        "lock_account", actor,
    )  # fmt: skip


def _r004(ctx: ToolContext) -> VerdictSubmission:
    e, c = ctx.case.entities, ctx.case.context
    actor, target, ip = e["actor"], e["target"], e.get("src_ip")
    p = _profile(ctx, actor, ip)
    routine, known, related = _routine(p), _known(p), _related(ctx)
    made_by_actor = c.get("target_created_by") == actor and not c.get("self_grant")
    who = f"{actor} granted {c['policy']} to {target}"
    if c.get("attempt_failed"):
        return _verdict(
            ctx, "needs_review", "medium", 0.5, f"{who}, but the call was denied. Someone tried to gain admin rights.",
            ["the attach call failed"], "notify_owner", actor,
        )  # fmt: skip
    if routine and known and made_by_actor and not related:
        return _verdict(
            ctx, "false_positive", "low", 0.82,
            f"{who}, a role they created {c['target_age_minutes']} minutes earlier. "
            f"{actor} made {p['iam_changes']} IAM changes in the last 30 days and signed in from a usual address.",
            [f"{actor} has {p['iam_changes']} IAM changes in 30 days", f"{ip} is a usual address for {actor}", "target was created by the same person minutes earlier"],
            "no_action",
        )  # fmt: skip
    if routine and known and not related:
        return _verdict(
            ctx, "needs_review", "medium", 0.55,
            f"{who}. {actor} is an established administrator, but the target was not created by them in this session.",
            [f"{actor} has {p['iam_changes']} IAM changes in 30 days"], "notify_owner", actor,
        )  # fmt: skip
    reasons = [f"{actor} made {p['iam_changes']} IAM changes in the last 30 days"]
    if not known:
        reasons.append(f"{ip} is new for {actor}")
    if c.get("target_created_by"):
        reasons.append(
            f"{target} was created {c['target_age_minutes']} minutes earlier by {c['target_created_by']}"
        )
    if related:
        reasons.append("other alerts on the same account or address: " + ", ".join(related))
    return _verdict(
        ctx, "true_positive", "critical" if related else "high", 0.88,
        f"{who}. {actor} has no history of IAM administration"
        + (f" and also appears in {_alerts(related)}." if related else "."),
        reasons, "remove_policy", target,
    )  # fmt: skip


def _r005(ctx: ToolContext) -> VerdictSubmission:
    e = ctx.case.entities
    actor, target, ip, key = e["actor"], e["target"], e.get("src_ip"), e.get("access_key")
    p = _profile(ctx, actor, ip)
    tp = _profile(ctx, target, None)
    routine, known, related = _routine(p), _known(p), _related(ctx)
    base = f"{actor} created an access key for {target}."
    if routine and known and not related:
        return _verdict(
            ctx, "needs_review", "medium", 0.5,
            f"{base} {actor} is an established administrator and used a usual address.",
            [f"{actor} has {p['iam_changes']} IAM changes in 30 days"], "notify_owner", actor,
        )  # fmt: skip
    privileged_target = _routine(tp)
    reasons = [f"{actor} made {p['iam_changes']} IAM changes in the last 30 days"]
    if not known:
        reasons.append(f"{ip} is new for {actor}")
    if privileged_target:
        reasons.append(f"{target} is an administrator ({tp['iam_changes']} IAM changes)")
    if related:
        reasons.append("other alerts on the same account or address: " + ", ".join(related))
    severity = "high" if (privileged_target or related) else "medium"
    kind, tgt = ("revoke_access_key", key) if key else ("lock_account", actor)
    return _verdict(
        ctx, "true_positive", severity, 0.85,
        f"{base} {actor} does not normally manage other users' keys"
        + (f", and {target} is an administrator." if privileged_target else "."),
        reasons, kind, tgt,
    )  # fmt: skip


def _r006(ctx: ToolContext) -> VerdictSubmission:
    e, c = ctx.case.entities, ctx.case.context
    eni, dst = e["resource"], e.get("dst_ip")
    tb = call_direct(ctx, "traffic_baseline", resource=eni, **({"dst_ip": dst} if dst else {}))
    asset: dict[str, Any] = (
        call_direct(ctx, "asset_info", resource=dst) if dst else {"found": False}
    )
    host = call_direct(ctx, "asset_info", resource=eni)
    seen = int(tb.get("destination_days_seen_before", 0))
    gib = c["bytes"] / (1 << 30)
    name = host.get("name", eni)
    base = f"{name} sent {gib:.1f} GiB out in one hour, {c['ratio']:.0f} times its median."
    if asset.get("found") and asset.get("tags", {}).get("purpose") == "backup" and seen >= 3:
        return _verdict(
            ctx, "false_positive", "low", 0.86,
            f"{base} Most of it went to {asset['name']} ({dst}), an approved backup destination this host has sent to on {seen} earlier days.",
            [f"{dst} is tagged purpose=backup", f"{seen} earlier days of traffic to {dst}"],
            "no_action",
        )  # fmt: skip
    if seen == 0:
        sev = "critical" if host.get("sensitivity") == "high" else "high"
        return _verdict(
            ctx, "true_positive", sev, 0.9,
            f"{base} The main destination {dst} has never received traffic from this interface before"
            + (f", and {name} is a {host['sensitivity']}-sensitivity host." if host.get("found") else "."),
            [f"{dst} is a new destination", f"{c['ratio']:.0f}x the hourly median"], "isolate_host", eni,
        )  # fmt: skip
    return _verdict(
        ctx, "needs_review", "medium", 0.5,
        f"{base} {dst} has been seen on {seen} earlier day(s) but is not an approved destination.",
        [f"{dst} is not in the asset inventory as approved"], "notify_owner", eni,
    )  # fmt: skip


def _r007(ctx: ToolContext) -> VerdictSubmission:
    e, c = ctx.case.entities, ctx.case.context
    actor, bucket = e["actor"], e["resource"]
    a = call_direct(ctx, "asset_info", resource=bucket)
    what = {
        "policy": "a public policy",
        "acl": "a public ACL",
        "block_removed": "its public-access block removed",
    }.get(c["mechanism"], "a change")
    base = f"{actor} gave {bucket} {what}."
    if c.get("change_failed"):
        return _verdict(
            ctx, "needs_review", "low", 0.5, f"{base} The call was denied, so nothing is exposed.",
            ["the change failed"], "notify_owner", actor,
        )  # fmt: skip
    if a.get("found") and a.get("tags", {}).get("public_website") == "true" and c.get("public"):
        return _verdict(
            ctx, "false_positive", "low", 0.86,
            f"{base} {bucket} is tagged as the public website bucket and holds {a['sensitivity']}-sensitivity data only.",
            ["asset tag public_website=true", f"sensitivity is {a['sensitivity']}"], "no_action",
        )  # fmt: skip
    if a.get("found") and a.get("sensitivity") == "high" and c.get("public"):
        return _verdict(
            ctx, "true_positive", "critical", 0.9,
            f"{base} {bucket} is high sensitivity ({a.get('notes', '')}). Its contents are readable by anyone.",
            [f"sensitivity is high, owner {a.get('owner')}"], "restrict_bucket", bucket,
        )  # fmt: skip
    return _verdict(
        ctx, "needs_review", "high" if c.get("public") else "medium", 0.5,
        f"{base} " + ("The asset is not in the inventory." if not a.get("found") else f"Sensitivity is {a['sensitivity']}."),
        ["not enough asset context to judge"], "restrict_bucket", bucket,
    )  # fmt: skip


def _r008(ctx: ToolContext) -> VerdictSubmission:
    e, c = ctx.case.entities, ctx.case.context
    ip = e.get("src_ip")
    p = _profile(ctx, "root", ip)
    if not c.get("mfa_used"):
        return _verdict(
            ctx, "true_positive", "critical", 0.9,
            f"The root user signed in from {ip} without MFA. Root should not be used for daily work and should always require MFA.",
            ["no MFA on root", f"{ip} " + ("has" if _known(p) else "has not") + " been used by root before"],
            "notify_owner", "root",
        )  # fmt: skip
    if _known(p):
        return _verdict(
            ctx, "needs_review", "medium", 0.5, f"The root user signed in from a known address with MFA ({ip}).",
            ["MFA used", "known address"], "notify_owner", "root",
        )  # fmt: skip
    return _verdict(
        ctx, "true_positive", "high", 0.8, f"The root user signed in with MFA from {ip}, an address it has not used before.",
        ["new address for root"], "notify_owner", "root",
    )  # fmt: skip


def _r009(ctx: ToolContext) -> VerdictSubmission:
    e, c = ctx.case.entities, ctx.case.context
    actor, trail = e["actor"], e["resource"]
    if c.get("succeeded"):
        return _verdict(
            ctx, "true_positive", "critical", 0.93,
            f"{actor} ran {c['tamper_action']} on trail {trail}. While logging is off, later activity is not recorded.",
            [f"{c['tamper_action']} succeeded"], "restore_logging", trail,
        )  # fmt: skip
    return _verdict(
        ctx, "true_positive", "high", 0.85,
        f"{actor} tried {c['tamper_action']} on trail {trail} and was denied. Logging is still on.",
        ["the call was denied"], "lock_account", actor,
    )  # fmt: skip


_BY_RULE: dict[str, Callable[[ToolContext], VerdictSubmission]] = {
    "R001": _r001, "R002": _r002, "R003": _r003, "R004": _r004, "R005": _r005,
    "R006": _r006, "R007": _r007, "R008": _r008, "R009": _r009,
}  # fmt: skip


def heuristic_verdict(ctx: ToolContext) -> VerdictSubmission:
    fn = _BY_RULE.get(ctx.case.rule_id)
    if fn is None:
        return _verdict(
            ctx, "needs_review", "medium", 0.3,
            f"No baseline analysis exists for rule {ctx.case.rule_id}. A person should review it.",
            ["rule has no baseline analyst"], "no_action",
        )  # fmt: skip
    return fn(ctx)
