"""The fictional company the simulator generates traffic for."""

from __future__ import annotations

from dataclasses import dataclass

from psycopg.types.json import Jsonb

from ..db import Conn

ACCOUNT = "111122223333"
REGION = "ap-south-1"
BACKUP_IP = "198.51.100.200"
USUAL_DESTINATIONS = ("198.51.100.50", "198.51.100.60", "198.51.100.30")


@dataclass(frozen=True)
class Person:
    name: str
    ip: str
    mfa: bool
    start_hour_utc: float  # when the working day begins
    role: str = "engineer"
    baseline: bool = True  # False: appears only in scenarios


@dataclass(frozen=True)
class Host:
    name: str
    eni: str
    ip: str
    mb_per_hour: float


PEOPLE: dict[str, Person] = {
    p.name: p
    for p in (
        Person("alice", "203.0.113.10", True, 3.5, "platform admin"),
        Person("bob", "203.0.113.11", True, 4.0, "backend engineer"),
        Person("carol", "203.0.113.12", True, 3.8, "data engineer"),
        Person("dave", "203.0.113.13", True, 4.2, "backend engineer"),
        Person("erin", "203.0.113.14", True, 3.6, "security engineer"),
        Person("farid", "203.0.113.70", True, 7.0, "remote engineer, Frankfurt"),
        Person("gita", "203.0.113.15", False, 4.1, "support lead"),
        Person("hari", "203.0.113.16", True, 4.3, "junior developer"),
        Person("ivy", "203.0.113.17", True, 4.0, "marketing"),
        Person("june", "203.0.113.20", True, 4.0, "sales, travels often", baseline=False),
    )
}

HOSTS: dict[str, Host] = {
    h.name: h
    for h in (
        Host("web-1", "eni-0a1b2c3d4e5f60001", "10.0.1.10", 150.0),
        Host("api-1", "eni-0a1b2c3d4e5f60002", "10.0.1.20", 80.0),
        Host("db-1", "eni-0a1b2c3d4e5f60003", "10.0.2.10", 15.0),
        Host("batch-1", "eni-0a1b2c3d4e5f60004", "10.0.3.10", 30.0),
    )
}

# resource key -> (name, kind, owner, sensitivity, tags, notes)
_ASSETS: tuple[tuple[str, str, str, str | None, str, dict[str, str], str], ...] = (
    ("marketing-assets", "marketing-assets", "bucket", "ivy", "low",
     {"public_website": "true"}, "Images and downloads served on the public website."),
    ("customer-exports", "customer-exports", "bucket", "carol", "high",
     {"data_class": "customer-pii"}, "Nightly customer data exports. Never public."),
    ("app-logs", "app-logs", "bucket", "dave", "moderate", {}, "Application logs."),
    ("terraform-state", "terraform-state", "bucket", "alice", "high", {}, "Infrastructure state files."),
    ("main-trail", "main-trail", "trail", "erin", "high", {}, "Organisation-wide CloudTrail trail."),
    (HOSTS["web-1"].eni, "web-1", "host", "dave", "low", {}, "Public web tier."),
    (HOSTS["api-1"].eni, "api-1", "host", "bob", "moderate", {}, "Internal API tier."),
    (HOSTS["db-1"].eni, "db-1", "host", "carol", "high", {"holds": "customer-pii"}, "Primary database."),
    (HOSTS["batch-1"].eni, "batch-1", "host", "dave", "low", {"role": "backup-client"}, "Batch and backup jobs."),
    (BACKUP_IP, "BackupCo storage endpoint", "destination", "alice", "low",
     {"purpose": "backup", "contract": "approved"}, "Approved off-site backup vendor."),
    ("root", "AWS account root user", "account", "alice", "high", {}, "Break-glass only."),
)  # fmt: skip


def seed_assets(conn: Conn) -> int:
    for resource, name, kind, owner, sens, tags, notes in _ASSETS:
        conn.execute(
            "INSERT INTO assets (resource, name, kind, owner, sensitivity, tags, notes)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (resource) DO UPDATE SET"
            " name = EXCLUDED.name, kind = EXCLUDED.kind, owner = EXCLUDED.owner,"
            " sensitivity = EXCLUDED.sensitivity, tags = EXCLUDED.tags, notes = EXCLUDED.notes",
            (resource, name, kind, owner, sens, Jsonb(tags), notes),
        )
    return len(_ASSETS)
