"""Small IP helpers shared by parsers and rules."""

from __future__ import annotations

import ipaddress

_INTERNAL = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fd00::/8")
)


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def is_internal(value: str) -> bool:
    """True for RFC 1918 private and unique-local addresses.

    Documentation ranges (192.0.2.0/24 and similar) are treated as external on purpose: the
    simulator uses them as stand-ins for public internet addresses.
    """
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL if net.version == addr.version)
