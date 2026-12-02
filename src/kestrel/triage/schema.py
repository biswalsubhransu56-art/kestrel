"""Types exchanged between the agent loop, providers and the verdict store."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from ..actions import TARGET_KEYS

Verdict = Literal["true_positive", "false_positive", "needs_review"]
Sev = Literal["low", "medium", "high", "critical"]
ActionKind = Literal[
    "lock_account",
    "revoke_access_key",
    "remove_policy",
    "block_ip",
    "isolate_host",
    "restrict_bucket",
    "restore_logging",
    "notify_owner",
    "no_action",
]
if set(ActionKind.__args__) != set(TARGET_KEYS):  # type: ignore[attr-defined]
    raise RuntimeError("ActionKind and actions.TARGET_KEYS disagree")

_NULLS = {"", "none", "null", "n/a", "na", "-"}


class ActionProposal(BaseModel):
    model_config = ConfigDict(extra="ignore")

    kind: ActionKind
    target: str | None = None

    @field_validator("target", mode="before")
    @classmethod
    def _target(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = str(v).strip()
        return None if text.lower() in _NULLS else text[:200]


class VerdictSubmission(BaseModel):
    """What a model (or the heuristic analyst) submits. Lenient on shape, strict on meaning."""

    model_config = ConfigDict(extra="ignore")

    verdict: Verdict
    severity: Sev
    confidence: float
    summary: str
    reasons: list[str] = []
    evidence_event_ids: list[int] = []
    action: ActionProposal

    @model_validator(mode="before")
    @classmethod
    def _flat_action(cls, data: Any) -> Any:
        if isinstance(data, dict) and "action" not in data and "action_kind" in data:
            data = {
                **data,
                "action": {"kind": data["action_kind"], "target": data.get("action_target")},
            }
        return data

    @field_validator("confidence", mode="before")
    @classmethod
    def _confidence(cls, v: Any) -> float:
        value = float(v)
        if 1 < value <= 100:  # small models often answer in percent
            value /= 100
        if not 0 <= value <= 1:
            raise ValueError("confidence must be between 0 and 1")
        return round(value, 3)

    @field_validator("summary", mode="before")
    @classmethod
    def _summary(cls, v: Any) -> str:
        text = " ".join(str(v).split())
        if len(text) < 10:
            raise ValueError("summary must be at least 10 characters")
        return text[:700]

    @field_validator("reasons", mode="before")
    @classmethod
    def _reasons(cls, v: Any) -> list[str]:
        if v is None:
            return []
        items = [v] if isinstance(v, str) else list(v)
        return [" ".join(str(i).split())[:240] for i in items if str(i).strip()][:6]

    @field_validator("evidence_event_ids", mode="before")
    @classmethod
    def _ids(cls, v: Any) -> list[int]:
        if v is None:
            return []
        out: list[int] = []
        for item in [v] if isinstance(v, (int, str)) else list(v):
            try:
                out.append(int(item))
            except (TypeError, ValueError):
                continue
        return list(dict.fromkeys(out))[:30]


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class Message:
    role: Literal["user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None


@dataclass
class Turn:
    content: str
    tool_calls: list[ToolCall]


ToolSpec = dict[str, Any]


class ChatProvider(Protocol):
    name: str
    model: str

    def chat(self, system: str, messages: list[Message], tools: list[ToolSpec]) -> Turn: ...
