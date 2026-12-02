"""SQL text may only be assembled from a short list of fixed fragments; values are always bound parameters.

Bandit's B608 is switched off because it flags every f-string query. This test replaces it with a
stricter check: any name interpolated into a query must be on the allow-list below, and each of
those names is a constant or a clause built from constant text.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).parents[1] / "src" / "kestrel"
FILES = sorted(p for p in SRC.rglob("*.py") if "__pycache__" not in p.parts)
ALLOWED = {"EVENT_COLS", "_LOGIN_COLS", "_OUT", "flt", "clause", "_SUMMARY"}
JOINED_FILTERS = "' AND '.join(where)"
KEYWORDS = ("SELECT ", " WHERE ", "INSERT INTO", "UPDATE ", "DELETE FROM")


def _is_sql(fstr: ast.JoinedStr) -> bool:
    text = "".join(str(v.value) for v in fstr.values if isinstance(v, ast.Constant))
    return any(k in text for k in KEYWORDS)


def _bad_parts(tree: ast.AST) -> list[tuple[int, str]]:
    bad: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.JoinedStr) and _is_sql(node)):
            continue
        for part in node.values:
            if not isinstance(part, ast.FormattedValue):
                continue
            expr = part.value
            fixed = isinstance(expr, ast.Name) and expr.id in ALLOWED
            if not (fixed or ast.unparse(expr) == JOINED_FILTERS):
                bad.append((node.lineno, ast.unparse(expr)))
    return bad


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(SRC)))
def test_interpolated_sql_uses_only_fixed_fragments(path: Path) -> None:
    bad = _bad_parts(ast.parse(path.read_text()))
    assert not bad, f"{path.name}: query text built from {bad}; bind values as parameters instead"


def test_the_check_catches_a_bad_query() -> None:
    bad = ast.parse("rows = conn.execute(f\"SELECT * FROM t WHERE name = '{user_input}'\")")
    assert [name for _, name in _bad_parts(bad)] == ["user_input"]
    ok = ast.parse('conn.execute(f"SELECT {EVENT_COLS} FROM events WHERE id = %s", (1,))')
    assert _bad_parts(ok) == []


@pytest.mark.parametrize("relative", ["triage/tools.py", "alerts.py"])
def test_filter_lists_are_built_from_fixed_text_only(relative: str) -> None:
    tree = ast.parse((SRC / relative).read_text())
    appended = [
        n.args[0]
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "append"
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id == "where"
    ]
    assert appended, f"expected where.append(...) calls in {relative}"
    for arg in appended:
        assert isinstance(arg, ast.Constant) and isinstance(arg.value, str), ast.unparse(arg)


def test_status_filter_keys_are_a_closed_set() -> None:
    from kestrel.alerts import STATUS_FILTERS

    assert set(STATUS_FILTERS) == {"needs_decision", "pending", "decided", "all"}
    assert all(("%" not in v and "'" in v) or v == "true" for v in STATUS_FILTERS.values())
