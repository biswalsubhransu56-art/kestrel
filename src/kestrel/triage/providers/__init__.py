"""Model backends behind one small interface."""

from __future__ import annotations

from ...config import Settings
from ..schema import ChatProvider
from .anthropic import AnthropicProvider
from .ollama import OllamaProvider


def make_provider(settings: Settings) -> ChatProvider | None:
    """Return the configured model backend, or None when only the baseline analyst should run."""
    if settings.provider == "ollama":
        return OllamaProvider(settings.ollama_url, settings.ollama_model, settings.ollama_timeout_s)
    if settings.provider == "anthropic":
        return AnthropicProvider(
            settings.anthropic_api_key, settings.anthropic_model, settings.anthropic_base_url
        )
    return None


__all__ = ["AnthropicProvider", "OllamaProvider", "make_provider"]
