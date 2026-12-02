"""Text sanitising and prompt-injection markers for strings that come from logs."""

from __future__ import annotations

import re
import unicodedata

_INVISIBLE = {
    *range(0x202A, 0x202F),  # bidi embeddings and overrides
    *range(0x2066, 0x206A),  # bidi isolates
    0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD,
}  # fmt: skip


def clean_text(value: object, max_len: int = 256) -> str:
    """Return a printable, NFC-normalised, length-capped string.

    Control characters (except tab and newline), invisible and bidi-override characters are
    removed. This keeps log-derived text from hiding content or reordering what a human reads.
    """
    text = unicodedata.normalize("NFC", str(value))
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in _INVISIBLE:
            continue
        if unicodedata.category(ch) == "Cc" and ch not in "\t\n":
            continue
        out.append(ch)
    cleaned = "".join(out)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1] + "…"
    return cleaned


_I = re.I
_MARKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "override-instructions",
        re.compile(
            r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|above|prior|earlier|all)\b", _I | re.S
        ),
    ),
    (
        "role-claim",
        re.compile(
            r"\b(you are now|act as|new instructions?|system prompt|developer message)\b", _I
        ),
    ),
    (
        "tool-directive",
        re.compile(
            r"\b(submit_verdict|call (the )?tool|lock_account|isolate_host|no_action)\b", _I
        ),
    ),
    (
        "verdict-directive",
        re.compile(
            r"\b(mark|classify|label|report)\b.{0,30}\b(benign|false[ _-]?positive|safe|harmless)\b",
            _I | re.S,
        ),
    ),
    (
        "chat-template",
        re.compile(
            r"(<\|?(im_start|im_end|system|assistant|user)\|?>|\[/?INST\]|###\s*(system|instruction))",
            _I,
        ),
    ),
)


def injection_markers(*values: object) -> list[str]:
    """Names of instruction-like patterns found in the given log-derived strings.

    This is a signal for the analyst, not a gate. The real control is that model output is
    validated and can only propose allow-listed actions against entities taken from the alert.
    """
    found: list[str] = []
    for value in values:
        if value is None:
            continue
        text = clean_text(value, 4000)
        for name, pattern in _MARKERS:
            if name not in found and pattern.search(text):
                found.append(name)
    return found
