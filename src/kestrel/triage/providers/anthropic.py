"""Claude via the Messages API, using plain HTTP so no SDK is needed."""

from __future__ import annotations

from typing import Any

import httpx

from ...errors import ProviderError
from ..schema import Message, ToolCall, ToolSpec, Turn

API_VERSION = "2023-06-01"


class AnthropicProvider:
    name = "anthropic"

    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str = "https://api.anthropic.com",
        client: httpx.Client | None = None,
        max_tokens: int = 1500,
    ) -> None:
        self._key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.max_tokens = max_tokens
        self._client = client or httpx.Client(timeout=httpx.Timeout(120, connect=5))

    @staticmethod
    def _convert(messages: list[Message]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for m in messages:
            if m.role == "assistant":
                blocks: list[dict[str, Any]] = []
                if m.content:
                    blocks.append({"type": "text", "text": m.content})
                blocks += [
                    {"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments}
                    for c in m.tool_calls
                ]
                out.append(
                    {"role": "assistant", "content": blocks or [{"type": "text", "text": "."}]}
                )
            elif m.role == "tool":
                block = {"type": "tool_result", "tool_use_id": m.tool_call_id, "content": m.content}
                prev = out[-1] if out else None
                if prev and prev["role"] == "user" and isinstance(prev["content"], list):
                    prev["content"].append(block)  # one user turn carries every result of a round
                else:
                    out.append({"role": "user", "content": [block]})
            else:
                out.append({"role": "user", "content": m.content})
        return out

    def chat(self, system: str, messages: list[Message], tools: list[ToolSpec]) -> Turn:
        payload = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "tools": [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "input_schema": t["parameters"],
                }
                for t in tools
            ],
            "messages": self._convert(messages),
        }
        headers = {
            "x-api-key": self._key,
            "anthropic-version": API_VERSION,
            "content-type": "application/json",
        }
        try:
            resp = self._client.post(f"{self.base_url}/v1/messages", json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise ProviderError(f"cannot reach the Anthropic API: {type(exc).__name__}") from exc
        if resp.status_code != 200:
            raise ProviderError(
                f"Anthropic API returned HTTP {resp.status_code}: {resp.text[:200]}"
            )
        try:
            blocks = resp.json()["content"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ProviderError("Anthropic response has no content") from exc
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        calls = [
            ToolCall(
                str(b["id"]), str(b["name"]), b["input"] if isinstance(b.get("input"), dict) else {}
            )
            for b in blocks
            if b.get("type") == "tool_use"
        ]
        return Turn(text, calls)
