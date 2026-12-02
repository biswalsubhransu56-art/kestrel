"""Identity rules: privilege grants and access keys created for someone else."""

from __future__ import annotations

from ...db import Row
from ..base import Finding, Rule, RuleContext, RuleMeta, entities


class PrivilegeGrant(Rule):
    meta = RuleMeta(
        id="R004",
        name="Administrator privileges granted",
        description="An administrator-level policy was attached to a user or role.",
        severity="high",
        attack=("T1098", "T1078.004"),
        kinds=("iam.policy_attach",),
    )

    def evaluate(self, ctx: RuleContext, events: list[Row]) -> list[Finding]:
        out: list[Finding] = []
        for e in events:
            if not e["attrs"].get("privileged"):
                continue
            target = e["resource"]
            created = (
                ctx.conn.execute(
                    "SELECT id, ts, actor FROM events WHERE kind = 'iam.principal_create'"
                    " AND resource = %s AND ts <= %s ORDER BY ts DESC LIMIT 1",
                    (target, e["ts"]),
                ).fetchone()
                if target
                else None
            )
            context: dict[str, object] = {
                "policy": e["attrs"].get("policy"),
                "target_type": e["attrs"].get("target_type"),
                "self_grant": target == e["actor"],
                "attempt_failed": e["outcome"] == "failure",
            }
            evidence = [e["id"]]
            if created:
                context["target_created_by"] = created["actor"]
                context["target_age_minutes"] = round(
                    (e["ts"] - created["ts"]).total_seconds() / 60
                )
                evidence.insert(0, created["id"])
            out.append(
                Finding(
                    rule_id=self.meta.id,
                    dedupe_key=f"R004:{e['event_id']}",
                    title=f"{e['attrs'].get('policy') or 'Admin policy'} granted to {target} by {e['actor']}",
                    severity="high" if e["outcome"] == "success" else "medium",
                    entities=entities(actor=e["actor"], target=target, src_ip=e["src_ip"]),
                    evidence=evidence,
                    first_ts=e["ts"],
                    last_ts=e["ts"],
                    context=context,
                )
            )
        return out


class KeyForOtherPrincipal(Rule):
    meta = RuleMeta(
        id="R005",
        name="Access key created for another principal",
        description="An access key was created for a user other than the caller.",
        severity="medium",
        attack=("T1098.001",),
        kinds=("iam.key_create",),
    )

    def evaluate(self, ctx: RuleContext, events: list[Row]) -> list[Finding]:
        out: list[Finding] = []
        for e in events:
            if e["attrs"].get("self_service") or e["outcome"] != "success":
                continue
            target = e["resource"]
            out.append(
                Finding(
                    rule_id=self.meta.id,
                    dedupe_key=f"R005:{e['event_id']}",
                    title=f"{e['actor']} created an access key for {target}",
                    severity="medium",
                    entities=entities(
                        actor=e["actor"],
                        target=target,
                        src_ip=e["src_ip"],
                        access_key=e["attrs"].get("access_key_id"),
                    ),
                    evidence=[e["id"]],
                    first_ts=e["ts"],
                    last_ts=e["ts"],
                    context={},
                )
            )
        return out
