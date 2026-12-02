"""AWS VPC Flow Log parser (version 2 default format, 14 space-separated fields)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from pydantic import ValidationError

from ..errors import ParseError
from ..models import CanonicalEvent
from ..net import is_internal, is_ip

SOURCE = "vpcflow"
_FIELDS = 14
_MAX_LINE = 2000


def _int(text: str, name: str) -> int:
    if not text.isdigit():
        raise ParseError(f"{name} is not a non-negative integer: {text[:20]!r}")
    return int(text)


def parse_line(line: str) -> CanonicalEvent | None:
    """Parse one flow line. Returns None for blank lines, the header and NODATA/SKIPDATA rows."""
    if not isinstance(line, str):
        raise ParseError("flow line must be a string")
    text = line.strip()
    if not text or text.startswith("version"):
        return None
    if len(text) > _MAX_LINE:
        raise ParseError("flow line is longer than 2000 characters")
    parts = text.split()
    if len(parts) != _FIELDS:
        raise ParseError(f"expected {_FIELDS} fields, found {len(parts)}")
    (
        _version,
        account,
        eni,
        src,
        dst,
        sport,
        dport,
        proto,
        packets,
        nbytes,
        start,
        end,
        act,
        status,
    ) = parts
    if status in ("NODATA", "SKIPDATA"):
        return None
    if act not in ("ACCEPT", "REJECT"):
        raise ParseError(f"unknown action {act[:20]!r}")
    if not (is_ip(src) and is_ip(dst)):
        raise ParseError("source or destination address is not an IP")
    start_s, end_s = _int(start, "start"), _int(end, "end")
    if end_s < start_s:
        raise ParseError("end is before start")
    size = _int(nbytes, "bytes")
    attrs = {
        "bytes": size,
        "packets": _int(packets, "packets"),
        "srcport": _int(sport, "srcport"),
        "dstport": _int(dport, "dstport"),
        "protocol": _int(proto, "protocol"),
        "flow_action": act,
        "direction": "outbound" if is_internal(src) and not is_internal(dst) else "other",
        "account_id": account,
        "duration_s": end_s - start_s,
    }
    try:
        ts = datetime.fromtimestamp(start_s, UTC)
        return CanonicalEvent(
            source=SOURCE,
            event_id=hashlib.sha256(text.encode()).hexdigest()[:32],
            ts=ts,
            kind="net.flow",
            src_ip=src,
            dst_ip=dst,
            action="flow",
            outcome="success" if act == "ACCEPT" else "failure",
            resource=eni,
            attrs=attrs,
            raw={"line": text},
        )
    except (ValidationError, OverflowError, OSError, ValueError) as exc:
        raise ParseError(f"invalid flow record: {str(exc)[:120]}") from exc


__all__ = ["SOURCE", "is_internal", "parse_line"]
