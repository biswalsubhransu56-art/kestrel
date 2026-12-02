from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from kestrel.errors import ParseError
from kestrel.net import is_internal
from kestrel.normalize import parse_line, parse_record
from kestrel.normalize.cloudtrail import acl_is_public, policy_is_admin, policy_is_public

from .helpers import ct, flow, login

T = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def test_console_login_success_and_failure() -> None:
    ok = parse_record(login("e1", T, "alice", "203.0.113.9", ok=True, mfa=True))
    assert (ok.kind, ok.outcome, ok.actor, ok.src_ip) == (
        "auth.login",
        "success",
        "alice",
        "203.0.113.9",
    )
    assert ok.attrs["mfa_used"] is True
    bad = parse_record(login("e2", T, ok=False, mfa=False))
    assert bad.outcome == "failure" and bad.attrs["mfa_used"] is False


def test_root_actor_and_assumed_role() -> None:
    root = parse_record(login("e1", T, utype="Root"))
    assert root.actor == "root"
    rec = ct("e2", T, "ListBuckets", utype="AssumedRole")
    rec["userIdentity"] = {
        "type": "AssumedRole",
        "arn": "arn:aws:sts::1:assumed-role/deploy/session1",
        "sessionContext": {"sessionIssuer": {"userName": "deploy"}},
    }
    assert parse_record(rec).actor == "deploy"


def test_policy_attach_marks_privileged() -> None:
    ev = parse_record(
        ct("e1", T, "AttachUserPolicy", params={"userName": "bob", "policyArn": ADMIN_ARN})
    )
    assert ev.kind == "iam.policy_attach" and ev.resource == "bob"
    assert ev.attrs["privileged"] is True and ev.attrs["policy"] == "AdministratorAccess"
    safe = parse_record(
        ct(
            "e2",
            T,
            "AttachUserPolicy",
            params={"userName": "bob", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
        )
    )
    assert safe.attrs["privileged"] is False


def test_inline_admin_policy_detected_as_object_or_string() -> None:
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    for value in (doc, json.dumps(doc)):
        ev = parse_record(
            ct(
                "e",
                T,
                "PutUserPolicy",
                params={"userName": "bob", "policyName": "p", "policyDocument": value},
            )
        )
        assert ev.attrs["privileged"] is True
    narrow = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    assert policy_is_admin(narrow) is False
    assert policy_is_admin("not json") is False
    assert policy_is_admin(None) is False


def test_access_key_for_another_user() -> None:
    rec = ct("e1", T, "CreateAccessKey", user="mallory", params={"userName": "bob"},
             response={"accessKey": {"accessKeyId": "AKIAEXAMPLE1"}})  # fmt: skip
    ev = parse_record(rec)
    assert ev.kind == "iam.key_create" and ev.resource == "bob"
    assert ev.attrs["self_service"] is False and ev.attrs["access_key_id"] == "AKIAEXAMPLE1"


def test_public_policy_and_acl_detection() -> None:
    public = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::b/*",
            }
        ]
    }
    assert policy_is_public(public)
    assert policy_is_public({"Statement": {"Effect": "Allow", "Principal": {"AWS": "*"}}})
    assert not policy_is_public(
        {"Statement": [{**public["Statement"][0], "Condition": {"IpAddress": {}}}]}
    )
    assert not policy_is_public({"Statement": [{**public["Statement"][0], "Effect": "Deny"}]})
    assert not policy_is_public(
        {"Statement": [{**public["Statement"][0], "Principal": {"AWS": "arn:aws:iam::1:root"}}]}
    )
    acl = {
        "AccessControlPolicy": {
            "AccessControlList": {
                "Grant": [
                    {
                        "Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                        "Permission": "READ",
                    }
                ]
            }
        }
    }
    assert acl_is_public(acl) and not acl_is_public({})
    ev = parse_record(
        ct(
            "e",
            T,
            "PutBucketPolicy",
            source="s3.amazonaws.com",
            params={"bucketName": "data", "bucketPolicy": public},
        )
    )
    assert ev.kind == "storage.exposure" and ev.resource == "data" and ev.attrs["public"] is True
    private = parse_record(
        ct(
            "e2",
            T,
            "PutBucketPolicy",
            source="s3.amazonaws.com",
            params={"bucketName": "data", "bucketPolicy": {"Statement": []}},
        )
    )
    assert private.kind == "api.call"


def test_trail_tamper_and_generic() -> None:
    ev = parse_record(
        ct("e1", T, "StopLogging", params={"name": "arn:aws:cloudtrail:us-east-1:1:trail/main"})
    )
    assert ev.kind == "cloud.trail_tamper" and ev.resource == "main"
    generic = parse_record(ct("e2", T, "DescribeInstances", error="AccessDenied"))
    assert generic.kind == "api.call" and generic.outcome == "failure"


def test_service_caller_has_no_ip_but_keeps_host() -> None:
    ev = parse_record(ct("e1", T, "DescribeInstances", ip="ec2.amazonaws.com"))
    assert ev.src_ip is None and ev.attrs["source_host"] == "ec2.amazonaws.com"


def test_text_fields_are_sanitised() -> None:
    ev = parse_record(ct("e1", T, "ListBuckets", ua="evil‮agent\x00" + "x" * 500))
    assert "‮" not in ev.attrs["user_agent"] and "\x00" not in ev.attrs["user_agent"]
    assert len(ev.attrs["user_agent"]) <= 256


@pytest.mark.parametrize(
    "mutate,reason",
    [
        (lambda r: r.pop("eventID"), "eventID"),
        (lambda r: r.update(eventTime="yesterday"), "eventTime"),
        (lambda r: r.update(eventTime="2026-03-10T12:00:00"), "timezone"),
        (lambda r: r.update(eventName=""), "eventName"),
        (lambda r: r.update(eventSource=5), "eventSource"),
        (lambda r: r.update(blob="x" * 200_000), "larger"),
    ],
)
def test_bad_records_are_rejected(mutate, reason) -> None:  # type: ignore[no-untyped-def]
    rec = login("e1", T)
    mutate(rec)
    with pytest.raises(ParseError, match=reason):
        parse_record(rec)


@pytest.mark.parametrize("value", [None, 5, "text", [1]])
def test_non_objects_are_rejected(value) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ParseError):
        parse_record(value)


def test_invalid_ip_in_source_becomes_host_not_failure() -> None:
    ev = parse_record(ct("e1", T, "ListBuckets", ip="not-an-ip"))
    assert ev.src_ip is None


def test_vpc_flow_line_parsed() -> None:
    ev = parse_line(flow(int(T.timestamp()), nbytes=4096))
    assert ev is not None
    assert (ev.kind, ev.src_ip, ev.dst_ip, ev.resource) == (
        "net.flow",
        "10.0.1.20",
        "198.51.100.77",
        "eni-0aa11bb22cc33dd44",
    )
    assert ev.attrs["bytes"] == 4096 and ev.attrs["direction"] == "outbound"
    assert ev.ts == T
    assert parse_line(flow(int(T.timestamp()), dst="10.0.2.5")).attrs["direction"] == "other"  # type: ignore[union-attr]


def test_vpc_flow_ignored_lines_and_dedupe_key() -> None:
    assert parse_line("") is None
    assert (
        parse_line(
            "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"
        )
        is None
    )
    assert parse_line("2 111122223333 eni-1 - - - - - - - 1700000000 1700000060 - NODATA") is None
    a, b = parse_line(flow(1_773_144_000)), parse_line(flow(1_773_144_000))
    assert a is not None and b is not None and a.event_id == b.event_id


@pytest.mark.parametrize(
    "line",
    [
        "too few fields",
        "2 1 eni-1 10.0.0.1 not-ip 1 2 6 1 1 100 200 ACCEPT OK",
        "2 1 eni-1 10.0.0.1 1.2.3.4 1 2 6 1 -5 100 200 ACCEPT OK",
        "2 1 eni-1 10.0.0.1 1.2.3.4 1 2 6 1 5 300 200 ACCEPT OK",
        "2 1 eni-1 10.0.0.1 1.2.3.4 1 2 6 1 5 100 200 MAYBE OK",
        "2 1 eni-1 10.0.0.1 1.2.3.4 1 2 6 1 5 99999999999999999999 99999999999999999999 ACCEPT OK",
        "x" * 3000,
    ],
)
def test_vpc_flow_bad_lines_rejected(line: str) -> None:
    with pytest.raises(ParseError):
        parse_line(line)


def test_internal_address_classification() -> None:
    assert is_internal("10.1.2.3") and is_internal("192.168.0.5") and is_internal("172.20.0.1")
    assert (
        not is_internal("172.32.0.1")
        and not is_internal("198.51.100.1")
        and not is_internal("garbage")
    )


def test_event_timestamp_must_have_timezone_and_sane_year() -> None:
    from pydantic import ValidationError

    from kestrel.models import CanonicalEvent

    base = {"source": "s", "event_id": "i", "kind": "api.call", "action": "a", "raw": {}}
    with pytest.raises(ValidationError):
        CanonicalEvent(ts=datetime(2026, 1, 1), **base)
    with pytest.raises(ValidationError):
        CanonicalEvent(ts=datetime(1999, 1, 1, tzinfo=UTC), **base)
    assert CanonicalEvent(ts=T + timedelta(hours=5), **base).ts.tzinfo is not None


@pytest.mark.parametrize("bad", [5, None, ["a"], {"a": 1}, b"bytes"])
def test_flow_line_of_the_wrong_type_is_a_parse_error(bad: object) -> None:
    with pytest.raises(ParseError):
        parse_line(bad)  # type: ignore[arg-type]
