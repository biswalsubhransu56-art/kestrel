"""Builds CloudTrail-shaped records and VPC flow lines for the simulator."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from typing import Any

from .world import ACCOUNT, REGION

ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
READ_ONLY_ARNS = (
    "arn:aws:iam::aws:policy/ReadOnlyAccess",
    "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
    "arn:aws:iam::aws:policy/CloudWatchLogsReadOnlyAccess",
)
_NS = uuid.UUID("6f1d1f0e-8d0b-4a8e-9a0f-2d6b3a6a1c11")
UA_CLI = "aws-cli/2.15.30 Python/3.11.8 Linux/6.5.0 exe/x86_64.ubuntu.22"
UA_BROWSER = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
)


def _stamp(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


class Recorder:
    """Collects records. Event ids are derived from a run id, so reruns are repeatable."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self._n = 0
        self.records: list[dict[str, Any]] = []
        self.flows: list[str] = []

    def _event_id(self) -> str:
        self._n += 1
        return str(uuid.uuid5(_NS, f"{self.run_id}:{self._n}"))

    def _add(
        self,
        ts: datetime,
        source: str,
        name: str,
        user: str,
        ip: str,
        *,
        ua: str = UA_CLI,
        params: dict[str, Any] | None = None,
        response: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
        error: str | None = None,
        root: bool = False,
    ) -> dict[str, Any]:
        if root:
            ident: dict[str, Any] = {
                "type": "Root",
                "principalId": ACCOUNT,
                "arn": f"arn:aws:iam::{ACCOUNT}:root",
                "accountId": ACCOUNT,
            }
        else:
            ident = {
                "type": "IAMUser",
                "principalId": hashlib.sha1(user.encode(), usedforsecurity=False)
                .hexdigest()[:21]
                .upper(),
                "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}",
                "accountId": ACCOUNT,
                "userName": user,
            }
        rec: dict[str, Any] = {
            "eventVersion": "1.09",
            "userIdentity": ident,
            "eventTime": _stamp(ts),
            "eventSource": source,
            "eventName": name,
            "awsRegion": REGION,
            "sourceIPAddress": ip,
            "userAgent": ua,
            "requestParameters": params,
            "responseElements": response,
            "eventID": self._event_id(),
            "eventType": "AwsConsoleSignIn" if name == "ConsoleLogin" else "AwsApiCall",
            "recipientAccountId": ACCOUNT,
        }
        if extra:
            rec["additionalEventData"] = extra
        if error:
            rec["errorCode"] = error
        self.records.append(rec)
        return rec

    def login(
        self, ts: datetime, user: str, ip: str, ok: bool, mfa: bool, ua: str = UA_BROWSER
    ) -> None:
        self._add(
            ts, "signin.amazonaws.com", "ConsoleLogin", user, ip, ua=ua,
            response={"ConsoleLogin": "Success" if ok else "Failure"},
            extra={"MFAUsed": "Yes" if mfa else "No", "LoginTo": "https://console.aws.amazon.com/"},
            root=user == "root",
        )  # fmt: skip

    def api(
        self, ts: datetime, user: str, ip: str, name: str, source: str, ua: str = UA_CLI
    ) -> None:
        self._add(ts, source, name, user, ip, ua=ua)

    def create_user(self, ts: datetime, actor: str, ip: str, name: str, ua: str = UA_CLI) -> None:
        self._add(
            ts, "iam.amazonaws.com", "CreateUser", actor, ip, ua=ua, params={"userName": name}
        )

    def create_role(self, ts: datetime, actor: str, ip: str, name: str) -> None:
        self._add(ts, "iam.amazonaws.com", "CreateRole", actor, ip, params={"roleName": name})

    def attach_user_policy(
        self, ts: datetime, actor: str, ip: str, user: str, arn: str, ua: str = UA_CLI
    ) -> None:
        self._add(ts, "iam.amazonaws.com", "AttachUserPolicy", actor, ip, ua=ua,
                  params={"userName": user, "policyArn": arn})  # fmt: skip

    def attach_role_policy(self, ts: datetime, actor: str, ip: str, role: str, arn: str) -> None:
        self._add(ts, "iam.amazonaws.com", "AttachRolePolicy", actor, ip,
                  params={"roleName": role, "policyArn": arn})  # fmt: skip

    def create_key(self, ts: datetime, actor: str, ip: str, target: str, ua: str = UA_CLI) -> str:
        key = (
            "AKIA"
            + hashlib.sha256(f"{self.run_id}:{target}:{self._n}".encode()).hexdigest()[:16].upper()
        )
        self._add(ts, "iam.amazonaws.com", "CreateAccessKey", actor, ip, ua=ua,
                  params={"userName": target},
                  response={"accessKey": {"userName": target, "accessKeyId": key, "status": "Active"}})  # fmt: skip
        return key

    def put_bucket_policy(
        self, ts: datetime, actor: str, ip: str, bucket: str, public: bool
    ) -> None:
        principal: Any = "*" if public else {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "ReadObjects",
                    "Effect": "Allow",
                    "Principal": principal,
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{bucket}/*",
                }
            ],
        }
        self._add(ts, "s3.amazonaws.com", "PutBucketPolicy", actor, ip,
                  params={"bucketName": bucket, "bucketPolicy": policy})  # fmt: skip

    def stop_logging(self, ts: datetime, actor: str, ip: str, trail: str) -> None:
        self._add(ts, "cloudtrail.amazonaws.com", "StopLogging", actor, ip,
                  params={"name": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/{trail}"})  # fmt: skip

    def flow(
        self, ts: datetime, src: str, dst: str, nbytes: int, eni: str, dport: int = 443
    ) -> None:
        start = int(ts.timestamp())
        packets = max(1, nbytes // 1200)
        self.flows.append(
            f"2 {ACCOUNT} {eni} {src} {dst} 41234 {dport} 6 {packets} {nbytes} {start} {start + 59} ACCEPT OK"
        )
