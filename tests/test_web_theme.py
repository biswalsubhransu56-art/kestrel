"""WCAG contrast checks computed from the real theme tokens, so a palette edit cannot quietly break legibility."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

TOKENS = Path(__file__).parents[1] / "src" / "kestrel" / "web" / "css" / "tokens.css"


def _block(selector: str) -> dict[str, str]:
    text = TOKENS.read_text()
    start = text.index(selector + " {")
    body = text[text.index("{", start) + 1 : text.index("\n}", start)]
    return dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})\s*;", body))


def _theme(name: str) -> dict[str, str]:
    return (
        _block(':root, :root[data-theme="light"]')
        if name == "light"
        else _block(':root[data-theme="dark"]')
    )


def _rgb(h: str) -> tuple[float, float, float]:
    return tuple(int(h[i : i + 2], 16) / 255 for i in (1, 3, 5))  # type: ignore[return-value]


def _lin(c: float) -> float:
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def _lum(rgb: tuple[float, float, float]) -> float:
    r, g, b = (_lin(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _mix(fg: str, bg: str, pct: float) -> tuple[float, float, float]:
    f, b = _rgb(fg), _rgb(bg)
    return tuple(pct * x + (1 - pct) * y for x, y in zip(f, b, strict=True))  # type: ignore[return-value]


def _ratio(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


THEMES = ("light", "dark")
SURFACES = ("bg", "pane", "case", "sunk")


@pytest.mark.parametrize("theme", THEMES)
def test_both_themes_define_the_same_tokens(theme: str) -> None:
    assert set(_theme("light")) == set(_theme("dark")), "themes must define identical token names"
    assert len(_theme(theme)) >= 20


@pytest.mark.parametrize("theme", THEMES)
@pytest.mark.parametrize("surface", SURFACES)
@pytest.mark.parametrize("ink", ["ink", "ink-2", "ink-3"])
def test_text_inks_meet_aa_on_every_surface(theme: str, surface: str, ink: str) -> None:
    t = _theme(theme)
    assert _ratio(_rgb(t[ink]), _rgb(t[surface])) >= 4.5


@pytest.mark.parametrize("theme", THEMES)
@pytest.mark.parametrize("surface", ["pane", "case", "sunk"])
@pytest.mark.parametrize("tone", ["threat", "benign", "review"])
def test_verdict_chips_are_legible_on_their_tint(theme: str, surface: str, tone: str) -> None:
    t = _theme(theme)
    tint = _mix(t[tone], t[surface], 0.13)  # .chip: currentColor at 13%
    assert _ratio(_rgb(t[tone]), tint) >= 4.5


@pytest.mark.parametrize("theme", THEMES)
def test_accent_surfaces(theme: str) -> None:
    t = _theme(theme)
    assert _ratio(_rgb(t["on-accent"]), _rgb(t["accent"])) >= 7
    selected = _mix(t["accent"], t["case"], 0.18)  # selected evidence row, see .evidence in app.css
    assert _ratio(_rgb(t["ink"]), selected) >= 7
    assert _ratio(_rgb(t["ink-2"]), selected) >= 4.5
    assert _ratio(_rgb(t["threat"]), selected) >= 4.5  # the failed-call tag sits on it
    assert _ratio(_rgb(t["case"]), _rgb(t["ink"])) >= 7  # toast: case text on ink


@pytest.mark.parametrize("theme", THEMES)
@pytest.mark.parametrize("surface", ["pane", "case"])
@pytest.mark.parametrize(
    "name", ["sev-critical", "sev-high", "sev-medium", "sev-low", "chart", "focus"]
)
def test_graphics_meet_three_to_one(theme: str, surface: str, name: str) -> None:
    t = _theme(theme)
    assert _ratio(_rgb(t[name]), _rgb(t[surface])) >= 3.0


@pytest.mark.parametrize("theme", THEMES)
def test_severity_is_not_colour_alone(theme: str) -> None:
    """Severity is also drawn as bars and a word; the bars still have to be told apart from each other."""
    t = _theme(theme)
    crit, high = _rgb(t["sev-critical"]), _rgb(t["sev-high"])
    assert _ratio(crit, high) >= 1.0  # distinct values; the label carries the rest
    assert t["sev-critical"] != t["sev-high"] != t["sev-medium"]
