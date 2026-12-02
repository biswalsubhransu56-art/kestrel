"""Runs the Node unit tests for the console's pure logic, and guards the browser code's safety rules."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
WEB = ROOT / "src" / "kestrel" / "web"
JS_FILES = sorted(WEB.rglob("*.js"))


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_logic_unit_tests_pass() -> None:
    result = subprocess.run(  # noqa: S603
        [shutil.which("node") or "node", "--test", str(ROOT / "tests" / "js" / "logic.test.mjs")],
        capture_output=True,
        text=True,
        timeout=60,
        env={"TZ": "UTC", "PATH": "/usr/bin:/bin:/usr/local/bin"},
        check=False,
    )
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-1000:]


def test_there_are_scripts_to_check() -> None:
    assert len(JS_FILES) >= 15


@pytest.mark.parametrize("path", JS_FILES, ids=lambda p: str(p.relative_to(WEB)))
def test_no_script_writes_html_or_evaluates_strings(path: Path) -> None:
    code = re.sub(r"//[^\n]*", "", path.read_text())
    banned = (
        r"\.innerHTML",
        r"\.outerHTML",
        r"insertAdjacentHTML",
        r"document\.write",
        r"\beval\(",
        r"new Function\(",
        r"setTimeout\(\s*[\"'`]",
        r"dangerouslySet",
    )
    for pattern in banned:
        assert not re.search(pattern, code), f"{path.name}: {pattern}"


@pytest.mark.parametrize("path", JS_FILES, ids=lambda p: str(p.relative_to(WEB)))
def test_no_inline_styles_that_the_csp_would_block(path: Path) -> None:
    code = re.sub(r"//[^\n]*", "", path.read_text())
    assert not re.search(r"\.setAttribute\(\s*[\"']style[\"']", code), path.name
    assert not re.search(r"\.style\.cssText", code), path.name
    assert not re.search(r"[\"']style[\"']\s*:", code) or "dom.js" in path.name, path.name


def test_index_loads_only_local_assets() -> None:
    html = (WEB / "index.html").read_text()
    assert not re.search(r"(src|href)=[\"']https?://", html)
    assert "<style" not in html and "onclick=" not in html
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>\s*\S", html), "no inline script"


def test_stylesheets_load_nothing_remote() -> None:
    for css in (WEB / "css").glob("*.css"):
        assert not re.search(r"url\(\s*[\"']?https?:", css.read_text()), css.name
        assert "@import" not in css.read_text(), css.name
