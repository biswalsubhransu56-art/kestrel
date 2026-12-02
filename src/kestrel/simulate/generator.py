"""Baseline traffic: ordinary days at the fictional company."""

from __future__ import annotations

import random
from datetime import datetime, timedelta

from .records import READ_ONLY_ARNS, Recorder
from .world import BACKUP_IP, HOSTS, PEOPLE, USUAL_DESTINATIONS

_CALLS = (
    ("ListBuckets", "s3.amazonaws.com"),
    ("DescribeInstances", "ec2.amazonaws.com"),
    ("GetCallerIdentity", "sts.amazonaws.com"),
    ("ListUsers", "iam.amazonaws.com"),
    ("DescribeLogGroups", "logs.amazonaws.com"),
    ("GetObject", "s3.amazonaws.com"),
)


def generate_baseline(rec: Recorder, end: datetime, days: int, seed: int) -> None:
    """Add `days` of normal activity ending at `end`. Same seed, same output."""
    rng = random.Random(seed)
    day = (end - timedelta(days=days)).replace(hour=0, minute=0, second=0, microsecond=0)
    while day < end:
        weekend = day.weekday() >= 5
        for p in PEOPLE.values():
            if not p.baseline or (weekend and rng.random() < 0.85):
                continue
            login_at = day + timedelta(hours=p.start_hour_utc, minutes=rng.randint(0, 40))
            if login_at >= end:
                continue
            if rng.random() < 0.06:  # an occasional typo
                for k in range(rng.randint(1, 2)):
                    rec.login(
                        login_at - timedelta(seconds=20 * (k + 1)), p.name, p.ip, False, False
                    )
            rec.login(login_at, p.name, p.ip, True, p.mfa)
            for _ in range(rng.randint(3, 8)):
                at = login_at + timedelta(minutes=rng.randint(2, 420))
                if at < end:
                    name, source = rng.choice(_CALLS)
                    rec.api(at, p.name, p.ip, name, source)
            if p.name == "alice":
                for k in range(rng.randint(1, 3)):
                    at = login_at + timedelta(minutes=30 + 40 * k)
                    if at + timedelta(minutes=2) < end:
                        role = f"svc-{day:%m%d}-{k}"
                        rec.create_role(at, p.name, p.ip, role)
                        rec.attach_role_policy(
                            at + timedelta(minutes=1),
                            p.name,
                            p.ip,
                            role,
                            rng.choice(READ_ONLY_ARNS),
                        )
        for hour in range(24):
            start = day + timedelta(hours=hour)
            if start + timedelta(hours=1) > end:
                break
            busy = 1.3 if 4 <= hour <= 14 else 0.7
            for host in HOSTS.values():
                total = host.mb_per_hour * 1e6 * rng.lognormvariate(0, 0.25) * busy
                for k, dst in enumerate(USUAL_DESTINATIONS):
                    at = start + timedelta(minutes=k * 18 + rng.randint(0, 5))
                    rec.flow(at, host.ip, dst, int(total / 3), host.eni)
            if hour == 2:  # nightly incremental backup, well under the alert floor
                rec.flow(start + timedelta(minutes=30), HOSTS["batch-1"].ip, BACKUP_IP,
                         int(300e6 * rng.uniform(0.8, 1.2)), HOSTS["batch-1"].eni)  # fmt: skip
        day += timedelta(days=1)
