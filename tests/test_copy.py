"""Plain-language guard: no marketing filler in anything a person reads (interface, messages, docs)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
FILES = [
    p
    for pattern in (
        "src/**/*.py",
        "src/**/*.js",
        "src/**/*.html",
        "src/**/*.css",
        "*.md",
        "docs/*.md",
        "*.yml",
        "Makefile",
        ".env.example",
    )
    for p in ROOT.glob(pattern)
    if "__pycache__" not in p.parts
]

BANNED = [
    "seamless",
    "seamlessly",
    "leverage",
    "leverages",
    "leveraging",
    "powerful",
    "cutting-edge",
    "revolutionary",
    "revolutionize",
    "delve",
    "supercharge",
    "unlock",
    "empower",
    "empowers",
    "elevate",
    "streamline",
    "effortless",
    "effortlessly",
    "game-changer",
    "game-changing",
    "next-generation",
    "state-of-the-art",
    "ai-powered",
    "ai-driven",
    "intelligent",
    "magic",
    "magical",
    "journey",
    "world-class",
    "best-in-class",
    "holistic",
    "tapestry",
    "paradigm",
    "synergy",
    "turnkey",
    "blazing",
    "lightning-fast",
    "oops",
    "whoops",
    "awesome",
    "amazing",
    "ultimate",
    "unparalleled",
    "battle-tested",
    "production-grade",
    "enterprise-grade",
    "mission-critical",
    "at scale",
    "robust",
    "comprehensive",
    "sophisticated",
    "cutting edge",
]
PATTERN = re.compile(r"(?<![\w-])(" + "|".join(re.escape(w) for w in BANNED) + r")(?![\w-])", re.I)


def test_files_were_found() -> None:
    assert len(FILES) > 40


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_no_marketing_words(path: Path) -> None:
    if path.name == "test_copy.py":
        return
    hits = [
        (i + 1, m.group(1))
        for i, line in enumerate(path.read_text().splitlines())
        for m in PATTERN.finditer(line)
    ]
    assert not hits, hits[:5]


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_no_em_dashes_or_decorative_symbols(path: Path) -> None:
    text = path.read_text()
    if path.name == "test_copy.py":
        return
    for ch in ("—", "✨", "\U0001f680", "✅", "❌"):
        assert ch not in text, f"{path.name} contains U+{ord(ch):04X}"
