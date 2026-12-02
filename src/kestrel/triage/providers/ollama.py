"""Ollama chat backend (local models, no cost)."""

from __future__ import annotations

import json
from typing import Any

import httpx

from ...errors import ProviderError
from ..schema import Message, ToolCall, ToolSpec, Turn


def _arguments(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except ValueError:
            return {}
        return value if isinstance(value, dict) else {}
    return {}


class OllamaProvider:
    name = "ollama"

    def __init__(
        self,
        base_url: str,
        model: str,
        timeout_s: int = 240,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._client = client or httpx.Client(timeout=httpx.Timeout(timeout_s, connect=5))
        self._n = 0

    @staticmethod
    def _convert(messages: list[Message]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for m in messages:
            if m.role == "assistant":
                entry: dict[str, Any] = {"role": "assistant", "content": m.content}
                if m.tool_calls:
                    entry["tool_calls"] = [
                        {"function": {"name": c.name, "arguments": c.arguments}}
                        for c in m.tool_calls
                    ]
                out.append(entry)
            elif m.role == "tool":
                out.append({"role": "tool", "tool_name": m.name or "", "content": m.content})
            else:
                out.append({"role": "user", "content": m.content})
        return out

    def chat(self, system: str, messages: list[Message], tools: list[ToolSpec]) -> Turn:
        payload = {
            "model": self.model,
            "stream": False,
            "messages": [{"role": "system", "content": system}, *self._convert(messages)],
            "tools": [{"type": "function", "function": t} for t in tools],
            "options": {"temperature": 0, "num_ctx": 8192},
        }
        try:
            resp = self._client.post(f"{self.base_url}/api/chat", json=payload)
        except httpx.HTTPError as exc:
            raise ProviderError(
                f"cannot reach Ollama at {self.base_url}: {type(exc).__name__}"
            ) from exc
        if resp.status_code != 200:
            raise ProviderError(f"Ollama returned HTTP {resp.status_code}: {resp.text[:200]}")
        try:
            message = resp.json()["message"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ProviderError("Ollama response has no message") from exc
        calls: list[ToolCall] = []
        for raw in message.get("tool_calls") or []:
            fn = raw.get("function") or {}
            if not isinstance(fn.get("name"), str):
                continue
            self._n += 1
            calls.append(ToolCall(f"call_{self._n}", fn["name"], _arguments(fn.get("arguments"))))
        return Turn(str(message.get("content") or ""), calls)
