"""Builders for CloudTrail records and flow lines used across tests."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any


def ct(
    event_id: str,
    ts: datetime,
    name: str,
    *,
    user: str = "alice",
    utype: str = "IAMUser",
    ip: str = "203.0.113.10",
    params: dict[str, Any] | None = None,
    response: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
    error: str | None = None,
    source: str = "iam.amazonaws.com",
    ua: str = "aws-cli/2.15.0",
) -> dict[str, Any]:
    ident: dict[str, Any] = {"type": utype, "accountId": "111122223333"}
    if utype == "Root":
        ident["arn"] = "arn:aws:iam::111122223333:root"
    else:
        ident["userName"] = user
        ident["arn"] = f"arn:aws:iam::111122223333:user/{user}"
    rec: dict[str, Any] = {
        "eventVersion": "1.09",
        "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": name,
        "awsRegion": "ap-south-1",
        "sourceIPAddress": ip,
        "userAgent": ua,
        "userIdentity": ident,
        "requestParameters": params,
        "responseElements": response,
        "eventID": event_id,
    }
    if extra:
        rec["additionalEventData"] = extra
    if error:
        rec["errorCode"] = error
    return rec


def login(
    event_id: str,
    ts: datetime,
    user: str = "alice",
    ip: str = "203.0.113.10",
    ok: bool = True,
    mfa: bool = True,
    utype: str = "IAMUser",
) -> dict[str, Any]:
    return ct(
        event_id,
        ts,
        "ConsoleLogin",
        user=user,
        utype=utype,
        ip=ip,
        response={"ConsoleLogin": "Success" if ok else "Failure"},
        extra={"MFAUsed": "Yes" if mfa else "No"},
        source="signin.amazonaws.com",
    )


def flow(
    ts: int,
    src: str = "10.0.1.20",
    dst: str = "198.51.100.77",
    nbytes: int = 1000,
    eni: str = "eni-0aa11bb22cc33dd44",
    dport: int = 443,
    action: str = "ACCEPT",
    seq: int = 0,
) -> str:
    del seq
    return (
        f"2 111122223333 {eni} {src} {dst} 40000 {dport} 6 10 {nbytes} {ts} {ts + 59} {action} OK"
    )


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()
