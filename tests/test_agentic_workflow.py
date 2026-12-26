"""agentic_packetsniffer_mcp_workflow through a real client with a sampling handler (fleet BUG-118)."""

from fastmcp import Client
from mcp.types import SamplingCapability, SamplingToolsCapability

from packetsniffer_mcp.mcp_instance import get_mcp

_TOOL = "agentic_packetsniffer_mcp_workflow"
# Without the tools capability FastMCP skips the client and uses the server's own LLM handler
_CAPS = SamplingCapability(tools=SamplingToolsCapability())


async def _run(arguments: dict, reply: str = "plan ready") -> tuple[dict, list]:
    seen = []

    async def llm(messages, params, context) -> str:
        seen.append((messages[0].content.text, sorted(t.name for t in params.tools or [])))
        return reply

    async with Client(get_mcp(), sampling_handler=llm, sampling_capabilities=_CAPS) as client:
        result = await client.call_tool(_TOOL, arguments)
    return result.data, seen


async def test_workflow_returns_the_llm_text_and_offers_real_tools():
    out, seen = await _run({"workflow_prompt": "list interfaces"})
    assert out["sampling_used"] is True
    assert out["result"] == "plan ready"
    assert seen == [("list interfaces", ["help", "status"])]


async def test_workflow_offers_the_requested_tools():
    out, seen = await _run({"workflow_prompt": "sniff", "available_tools": ["packetsniffer_ops"]})
    assert out["sampling_used"] is True
    assert seen == [("sniff", ["packetsniffer_ops"])]


async def test_workflow_names_unknown_tools():
    out, seen = await _run({"workflow_prompt": "x", "available_tools": ["help", "no_such_tool"]})
    assert out["success"] is False
    assert "no_such_tool" in out["error"]
    assert not seen
