"""The rule catalogue."""

from __future__ import annotations

from ..base import Rule
from .auth import FailedLoginBurst, GuessedPassword, ImpossibleTravel, RootSignIn
from .cloud import PublicStorage, TrailTamper
from .iam import KeyForOtherPrincipal, PrivilegeGrant
from .network import OutboundSpike


def all_rules() -> list[Rule]:
    rules: list[Rule] = [
        GuessedPassword(),
        FailedLoginBurst(),
        ImpossibleTravel(),
        PrivilegeGrant(),
        KeyForOtherPrincipal(),
        OutboundSpike(),
        PublicStorage(),
        RootSignIn(),
        TrailTamper(),
    ]
    ids = [r.meta.id for r in rules]
    if len(set(ids)) != len(ids):
        raise RuntimeError("duplicate rule id")
    return rules
