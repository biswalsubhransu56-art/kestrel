"""Source parsers. Each turns one raw record into a `CanonicalEvent` or raises `ParseError`."""

from .cloudtrail import parse_record
from .vpcflow import parse_line

__all__ = ["parse_line", "parse_record"]
