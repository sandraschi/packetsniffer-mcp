"""The server's own LLM handler, used when the client has no sampling (fleet BUG-135). Only the LLM's HTTP replies are canned."""

import json

import httpx2 as httpx  # the HTTP client the openai SDK uses
import pytest
from fastmcp import Client

from packetsniffer_mcp.config import LLMProvider
from packetsniffer_mcp.mcp_instance import get_mcp
from packetsniffer_mcp.sampling import make_sampling_handler


def _use_llm(monkeypatch, *replies: dict) -> list[dict]:
    """Script the model's replies (the last one repeats) and return the requests it receives."""
    requests: list[dict] = []

    def answer(request: httpx.Request) -> httpx.Response:
        requests.append(json.loads(request.content))
        message = replies[min(len(requests), len(replies)) - 1]
        choice = {
            "index": 0,
            "message": {"role": "assistant", **message},
            "finish_reason": "tool_calls" if message.get("tool_calls") else "stop",
        }
        body = {"id": "x", "object": "chat.completion", "created": 0, "model": "test-model", "choices": [choice]}
        return httpx.Response(200, json=body)

    _install(monkeypatch, answer)
    return requests


def _install(monkeypatch, answer) -> None:
    handler = make_sampling_handler(LLMProvider("ollama", "http://llm.test/v1", "test-model"))
    http = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    handler.client = handler.client.with_options(http_client=http)
    monkeypatch.setattr(get_mcp(), "sampling_handler", handler)


async def _run(**arguments) -> dict:
    async with Client(get_mcp()) as client:  # no sampling support
        return (await client.call_tool("agentic_packetsniffer_mcp_workflow", arguments)).data


_CALL_STATUS = {
    "content": None,
    "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "status", "arguments": "{}"}}],
}


async def test_client_without_sampling_gets_the_servers_llm(monkeypatch):
    requests = _use_llm(monkeypatch, _CALL_STATUS, {"content": "All good."})
    out = await _run(workflow_prompt="check the server")
    assert out["sampling_used"] is True, out
    assert out["result"] == "All good."
    assert requests[0]["model"] == "test-model"
    assert {t["function"]["name"] for t in requests[0]["tools"]} == {"help", "status"}
    assert requests[1]["messages"][-1]["role"] == "tool"  # the tool ran and its result went back


async def test_max_iterations_stops_a_model_that_never_finishes(monkeypatch):
    requests = _use_llm(monkeypatch, _CALL_STATUS)
    out = await _run(workflow_prompt="loop", max_iterations=3)
    assert len(requests) == 3
    assert out["success"] is False
    assert "3" in out["error"]


async def test_llm_failure_is_reported(monkeypatch):
    _install(monkeypatch, lambda request: httpx.Response(404, json={"error": {"message": "model not found"}}))
    out = await _run(workflow_prompt="x")
    assert out["sampling_used"] is False
    assert "model not found" in out["error"]


@pytest.mark.parametrize(
    ("provider", "url", "expected"),
    [
        ("google", "https://generativelanguage.googleapis.com/v1beta", "/v1beta/openai/"),
        ("ollama", "http://127.0.0.1:11434/v1", "/v1/"),
    ],
)
def test_base_url_is_the_openai_compatible_one(provider, url, expected):
    handler = make_sampling_handler(LLMProvider(provider, url, "m"))
    assert handler.client.base_url.path == expected
