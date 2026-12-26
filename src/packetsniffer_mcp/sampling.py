"""FastMCP sampling handler for the configured LLM provider."""

from __future__ import annotations

from fastmcp.client.sampling.handlers.openai import OpenAISamplingHandler
from openai import AsyncOpenAI

from packetsniffer_mcp.config import LLMProvider


def make_sampling_handler(config: LLMProvider) -> OpenAISamplingHandler:
    """Return FastMCP's handler for the provider's OpenAI-compatible endpoint."""
    base_url = config.base_url.rstrip("/")
    if config.provider == "google" and not base_url.endswith("/openai"):
        base_url += "/openai"  # Gemini's OpenAI-compatible API lives below the native one
    client = AsyncOpenAI(
        base_url=base_url,
        api_key=config.api_key or "not-needed",  # local servers ignore it, the SDK insists on one
        timeout=120.0,
        max_retries=0,
    )
    return OpenAISamplingHandler(default_model=config.model, client=client)
