"""AWS CloudTrail record parser.

Only the fields the detections need are interpreted. Anything unrecognised becomes a generic
`api.call` event so that it is still searchable by the triage tools.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from ..errors import ParseError
from ..models import CanonicalEvent
from ..net import is_ip
from ..textutil import clean_text

SOURCE = "cloudtrail"
PRIVILEGED_POLICIES = frozenset({"AdministratorAccess", "IAMFullAccess"})
_MAX_RECORD_CHARS = 100_000

Handler = Callable[
    [dict[str, Any], dict[str, Any], dict[str, Any]], tuple[str, str | None, dict[str, Any]]
]


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _parse_time(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ParseError(f"eventTime is not ISO 8601: {value[:40]!r}") from exc
    if dt.tzinfo is None:
        raise ParseError("eventTime has no timezone")
    return dt.astimezone(UTC)


def _actor(ident: dict[str, Any]) -> str | None:
    kind = ident.get("type")
    if kind == "Root":
        return "root"
    if isinstance(ident.get("userName"), str) and ident["userName"]:
        return str(ident["userName"])
    if kind == "AssumedRole":
        issuer = _dict(_dict(ident.get("sessionContext")).get("sessionIssuer")).get("userName")
        if isinstance(issuer, str) and issuer:
            return issuer
    arn = ident.get("arn")
    if isinstance(arn, str) and arn:
        return arn.rsplit("/", 1)[-1]
    for key in ("invokedBy", "principalId"):
        if isinstance(ident.get(key), str) and ident[key]:
            return str(ident[key])
    return None


def _as_obj(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return None
    return value


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def policy_is_public(doc: Any) -> bool:
    """True if an Allow statement grants everyone access with no condition attached."""
    doc = _as_obj(doc)
    if not isinstance(doc, dict):
        return False
    for stmt in _as_list(doc.get("Statement")):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow" or stmt.get("Condition"):
            continue
        principal = stmt.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, dict) and "*" in _as_list(principal.get("AWS")):
            return True
    return False


def policy_is_admin(doc: Any) -> bool:
    """True if an Allow statement grants every action on every resource."""
    doc = _as_obj(doc)
    if not isinstance(doc, dict):
        return False
    for stmt in _as_list(doc.get("Statement")):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
            continue
        if "*" in _as_list(stmt.get("Action")) and "*" in _as_list(stmt.get("Resource")):
            return True
    return False


def acl_is_public(params: dict[str, Any]) -> bool:
    grants = _as_list(
        _dict(_dict(params.get("AccessControlPolicy")).get("AccessControlList")).get("Grant")
    )
    for grant in grants:
        uri = str(_dict(_dict(grant).get("Grantee")).get("URI", ""))
        if uri.endswith(("/AllUsers", "/AuthenticatedUsers")):
            return True
    return False


def _login(
    rec: dict[str, Any], _ident: dict[str, Any], params: dict[str, Any]
) -> tuple[str, str | None, dict[str, Any]]:
    extra = _dict(rec.get("additionalEventData"))
    attrs = {"mfa_used": str(extra.get("MFAUsed", "")).lower() == "yes"}
    return "auth.login", None, attrs


def _create_key(
    rec: dict[str, Any], ident: dict[str, Any], params: dict[str, Any]
) -> tuple[str, str | None, dict[str, Any]]:
    target = params.get("userName") or _actor(ident)
    key = _dict(_dict(rec.get("responseElements")).get("accessKey")).get("accessKeyId")
    attrs: dict[str, Any] = {"target": target, "self_service": target == _actor(ident)}
    if isinstance(key, str):
        attrs["access_key_id"] = key
    return "iam.key_create", str(target) if target else None, attrs


def _attach(
    rec: dict[str, Any], _ident: dict[str, Any], params: dict[str, Any]
) -> tuple[str, str | None, dict[str, Any]]:
    name = rec["eventName"]
    if name == "AttachUserPolicy":
        target, target_type = params.get("userName"), "user"
    elif name == "AttachRolePolicy":
        target, target_type = params.get("roleName"), "role"
    else:
        target, target_type = params.get("groupName"), "group"
    arn = str(params.get("policyArn", ""))
    policy = arn.rsplit("/", 1)[-1]
    attrs = {
        "target": target,
        "target_type": target_type,
        "policy_arn": arn,
        "policy": policy,
        "privileged": policy in PRIVILEGED_POLICIES,
    }
    return "iam.policy_attach", str(target) if target else None, attrs


def _put_inline(
    rec: dict[str, Any], _ident: dict[str, Any], params: dict[str, Any]
) -> tuple[str, str | None, dict[str, Any]]:
    name = rec["eventName"]
    target = params.get("userName") if name == "PutUserPolicy" else params.get("roleName")
    attrs = {
        "target": target,
        "target_type": "user" if name == "PutUserPolicy" else "role",
        "policy": params.get("policyName"),
        "privileged": policy_is_admin(params.get("policyDocument")),
    }
    return "iam.policy_attach", str(target) if target else None, attrs


def _create_principal(
    rec: dict[str, Any], _ident: dict[str, Any], params: dict[str, Any]
) -> tuple[str, str | None, dict[str, Any]]:
    target = params.get("userName") or params.get("roleName")
    return "iam.principal_create", str(target) if target else None, {"target": target}


def _trail(
    rec: dict[str, Any], _ident: dict[str, Any], params: dict[str, Any]
) -> tuple[str, str | None, dict[str, Any]]:
    name = str(params.get("name", ""))
    return (
        "cloud.trail_tamper",
        name.rsplit("/", 1)[-1] or None,
        {"tamper_action": rec["eventName"]},
    )


def _bucket(
    rec: dict[str, Any], _ident: dict[str, Any], params: dict[str, Any]
) -> tuple[str, str | None, dict[str, Any]]:
    bucket = params.get("bucketName")
    resource = str(bucket) if bucket else None
    name = rec["eventName"]
    if name == "PutBucketPolicy" and policy_is_public(params.get("bucketPolicy")):
        return "storage.exposure", resource, {"mechanism": "policy", "public": True}
    if name == "PutBucketAcl" and acl_is_public(params):
        return "storage.exposure", resource, {"mechanism": "acl", "public": True}
    if name == "DeleteBucketPublicAccessBlock":
        return "storage.exposure", resource, {"mechanism": "block_removed", "public": False}
    return "api.call", resource, {}


_HANDLERS: dict[str, Handler] = {
    "ConsoleLogin": _login,
    "CreateAccessKey": _create_key,
    "AttachUserPolicy": _attach,
    "AttachRolePolicy": _attach,
    "AttachGroupPolicy": _attach,
    "PutUserPolicy": _put_inline,
    "PutRolePolicy": _put_inline,
    "CreateUser": _create_principal,
    "CreateRole": _create_principal,
    "StopLogging": _trail,
    "DeleteTrail": _trail,
    "PutBucketPolicy": _bucket,
    "PutBucketAcl": _bucket,
    "DeleteBucketPublicAccessBlock": _bucket,
}


def parse_record(rec: Any) -> CanonicalEvent:
    if not isinstance(rec, dict):
        raise ParseError("record is not a JSON object")
    for field in ("eventID", "eventTime", "eventName", "eventSource"):
        if not isinstance(rec.get(field), str) or not rec[field].strip():
            raise ParseError(f"missing or invalid {field}")
    if len(json.dumps(rec, default=str)) > _MAX_RECORD_CHARS:
        raise ParseError("record is larger than 100000 characters")
    ts = _parse_time(rec["eventTime"])
    ident = _dict(rec.get("userIdentity"))
    params = _dict(rec.get("requestParameters"))
    handler = _HANDLERS.get(rec["eventName"])
    kind, resource, attrs = handler(rec, ident, params) if handler else ("api.call", None, {})

    if kind == "auth.login":
        state = str(_dict(rec.get("responseElements")).get("ConsoleLogin", "")).lower()
        outcome = {"success": "success", "failure": "failure"}.get(state, "unknown")
    else:
        outcome = "failure" if rec.get("errorCode") else "success"

    ip_raw = rec.get("sourceIPAddress")
    src_ip = ip_raw if isinstance(ip_raw, str) and is_ip(ip_raw) else None
    attrs.update(
        {
            "event_source": clean_text(rec["eventSource"], 128),
            "user_type": clean_text(ident.get("type", ""), 32),
            "user_agent": clean_text(rec.get("userAgent", ""), 256),
            "account_id": clean_text(ident.get("accountId", rec.get("recipientAccountId", "")), 32),
        }
    )
    if isinstance(rec.get("errorCode"), str):
        attrs["error_code"] = clean_text(rec["errorCode"], 64)
    if src_ip is None and isinstance(ip_raw, str):
        attrs["source_host"] = clean_text(ip_raw, 128)
    try:
        return CanonicalEvent(
            source=SOURCE,
            event_id=rec["eventID"],
            ts=ts,
            kind=kind,
            actor=_actor(ident),
            src_ip=src_ip,
            action=rec["eventName"],
            outcome=outcome,  # type: ignore[arg-type]
            resource=resource,
            region=rec.get("awsRegion") if isinstance(rec.get("awsRegion"), str) else None,
            attrs=attrs,
            raw=rec,
        )
    except ValidationError as exc:
        first = exc.errors()[0]
        raise ParseError(f"{'.'.join(str(p) for p in first['loc'])}: {first['msg']}") from exc
