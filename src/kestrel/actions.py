"""The response actions that can be proposed, and which targets each may touch.

This is the control that matters most for model safety. Whatever a model (or an attacker
writing into a log field) says, a proposal is accepted only if its kind is allowed for the rule
that raised the alert and its target is one of the entities already attached to that alert.
"""

from __future__ import annotations

from typing import Any

from .errors import TriageError

# action kind -> entity keys its target may come from. Accounts are locked only when they are
# the actor of the alert: the "target" of a grant or key is often the victim, not the culprit.
TARGET_KEYS: dict[str, tuple[str, ...]] = {
    "lock_account": ("actor",),
    "revoke_access_key": ("access_key",),
    "remove_policy": ("target",),
    "block_ip": ("src_ip", "dst_ip"),
    "isolate_host": ("resource",),
    "restrict_bucket": ("resource",),
    "restore_logging": ("resource",),
    "notify_owner": ("actor", "target", "resource"),
    "no_action": (),
}

LABELS: dict[str, str] = {
    "lock_account": "Lock account",
    "revoke_access_key": "Revoke access key",
    "remove_policy": "Remove policy",
    "block_ip": "Block address",
    "isolate_host": "Isolate host",
    "restrict_bucket": "Block public access",
    "restore_logging": "Restore logging",
    "notify_owner": "Notify owner",
    "no_action": "Close without action",
}

RULE_ACTIONS: dict[str, tuple[str, ...]] = {
    "R001": ("lock_account", "block_ip", "notify_owner", "no_action"),
    "R002": ("block_ip", "notify_owner", "no_action"),
    "R003": ("lock_account", "notify_owner", "no_action"),
    "R004": ("remove_policy", "lock_account", "notify_owner", "no_action"),
    "R005": ("revoke_access_key", "lock_account", "notify_owner", "no_action"),
    "R006": ("isolate_host", "block_ip", "notify_owner", "no_action"),
    "R007": ("restrict_bucket", "notify_owner", "no_action"),
    "R008": ("notify_owner", "no_action"),
    "R009": ("restore_logging", "lock_account", "notify_owner", "no_action"),
}


def validate_action(
    rule_id: str, kind: str, target: str | None, entities: dict[str, str]
) -> str | None:
    """Check a proposal against the alert. Returns the entity key the target came from."""
    allowed = RULE_ACTIONS.get(rule_id)
    if allowed is None or kind not in allowed:
        raise TriageError(f"action {kind!r} is not allowed for rule {rule_id}")
    if kind == "no_action":
        if target:
            raise TriageError("no_action must not have a target")
        return None
    if not target:
        raise TriageError(f"action {kind!r} needs a target")
    for key in TARGET_KEYS[kind]:
        if entities.get(key) == target:
            return key
    raise TriageError(f"target {target[:60]!r} is not an entity of this alert for {kind!r}")


def default_params(kind: str, context: dict[str, Any]) -> dict[str, str]:
    if kind == "remove_policy" and context.get("policy"):
        return {"policy": str(context["policy"])[:128]}
    return {}


def describe(kind: str, target: str | None) -> str:
    label = LABELS.get(kind, kind)
    return f"{label}: {target}" if target else label
