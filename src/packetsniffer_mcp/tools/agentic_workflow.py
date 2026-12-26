"""SEP-1577 agentic workflow via client sampling."""

from __future__ import annotations

import logging

from fastmcp import Context

from packetsniffer_mcp.mcp_instance import mcp

logger = logging.getLogger(__name__)


@mcp.tool()
async def agentic_packetsniffer_mcp_workflow(
    workflow_prompt: str,
    available_tools: list[str] | None = None,
    max_iterations: int = 5,
    ctx: Context | None = None,
) -> dict:
    """Run a multi-step workflow using FastMCP sampling when the client supports it."""
    if not workflow_prompt.strip():
        return {
            "success": False,
            "message": "Operation failed",
            "error": "workflow_prompt is required",
            "sampling_used": False,
        }

    tools = available_tools or ["help", "status"]
    error = "No MCP context"
    if ctx is not None and hasattr(ctx, "sample"):
        # ctx.sample needs the tools themselves, not their names
        found = {name: await mcp.get_tool(name) for name in tools}
        unknown = [name for name, tool in found.items() if tool is None]
        if unknown:
            return {
                "success": False,
                "message": "Operation failed",
                "error": f"Unknown tools: {', '.join(unknown)}",
                "sampling_used": False,
            }
        try:
            messages = workflow_prompt
            for _ in range(max_iterations):
                step = await ctx.sample_step(messages, tools=list(found.values()), max_tokens=2048)
                if not step.is_tool_use:
                    return {
                        "success": True,
                        "message": "Agentic workflow completed via sampling",
                        "sampling_used": True,
                        "result": step.text or "",
                    }
                messages = step.history
            return {
                "success": False,
                "message": "Operation failed",
                "error": f"The model did not finish within {max_iterations} iterations",
                "sampling_used": True,
            }
        except Exception as exc:
            logger.warning("Sampling failed: %s", exc)
            error = str(exc) or type(exc).__name__

    return {
        "success": True,
        "message": "Structured fallback - use a sampling-capable MCP host or check the server's LLM settings",
        "error": error,
        "sampling_used": False,
        "suggested_tools": tools,
        "workflow_prompt": workflow_prompt,
        "max_iterations": max_iterations,
    }
