"""Cloud control-plane rules: storage exposure and audit-trail tampering."""

from __future__ import annotations

from ...db import Row
from ..base import Finding, Rule, RuleContext, RuleMeta, entities


class PublicStorage(Rule):
    meta = RuleMeta(
        id="R007",
        name="Storage bucket exposed",
        description="A bucket policy or ACL now allows everyone to read it, or its public-access block was removed.",
        severity="high",
        attack=("T1530",),
        kinds=("storage.exposure",),
    )

    def evaluate(self, ctx: RuleContext, events: list[Row]) -> list[Finding]:
        out: list[Finding] = []
        for e in events:
            mech = e["attrs"].get("mechanism")
            public = bool(e["attrs"].get("public"))
            ok = e["outcome"] == "success"
            severity = ("high" if public else "medium") if ok else "low"
            what = {
                "policy": "a public policy",
                "acl": "a public ACL",
                "block_removed": "its public-access block removed",
            }.get(mech, "a change")
            out.append(
                Finding(
                    rule_id=self.meta.id,
                    dedupe_key=f"R007:{e['event_id']}",
                    title=f"Bucket {e['resource']} given {what} by {e['actor']}",
                    severity=severity,
                    entities=entities(actor=e["actor"], resource=e["resource"], src_ip=e["src_ip"]),
                    evidence=[e["id"]],
                    first_ts=e["ts"],
                    last_ts=e["ts"],
                    context={
                        "mechanism": mech,
                        "public": public,
                        "change_failed": e["outcome"] != "success",
                    },
                )
            )
        return out


class TrailTamper(Rule):
    meta = RuleMeta(
        id="R009",
        name="Audit trail disabled",
        description="CloudTrail logging was stopped or a trail was deleted.",
        severity="critical",
        attack=("T1562.008",),
        kinds=("cloud.trail_tamper",),
    )

    def evaluate(self, ctx: RuleContext, events: list[Row]) -> list[Finding]:
        out: list[Finding] = []
        for e in events:
            ok = e["outcome"] == "success"
            out.append(
                Finding(
                    rule_id=self.meta.id,
                    dedupe_key=f"R009:{e['event_id']}",
                    title=f"{e['actor']} {'ran' if ok else 'tried'} {e['action']} on trail {e['resource']}",
                    severity="critical" if ok else "high",
                    entities=entities(actor=e["actor"], resource=e["resource"], src_ip=e["src_ip"]),
                    evidence=[e["id"]],
                    first_ts=e["ts"],
                    last_ts=e["ts"],
                    context={"tamper_action": e["attrs"].get("tamper_action"), "succeeded": ok},
                )
            )
        return out
