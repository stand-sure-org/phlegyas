"""
Protocol-level tests for the phlegyas MCP server.

The rest of the suite calls ``list_tools()`` / ``call_tool()`` as plain
functions, so it cannot see how they are registered with the SDK. The MCP SDK
1.x -> 2.x upgrade broke exactly that registration (decorators removed), and it
showed up only as an import-time AttributeError. These tests drive the server
through a real in-process MCP client so registration is covered directly.
"""

import json

import pytest
from mcp import Client

from phlegyas.approver_mcp import app

EXPECTED_TOOLS = {
    "permissions__approve",
    "validate_operation",
    "get_approval_stats",
    "submit_approval",
    "poll_approval",
    "get_pending_approvals",
    "supervisor_approve",
}


@pytest.mark.asyncio
async def test_lists_all_seven_tools_with_object_schemas():
    async with Client(app) as client:
        result = await client.list_tools()

    names = {tool.name for tool in result.tools}
    assert names == EXPECTED_TOOLS
    for tool in result.tools:
        assert tool.input_schema.get("type") == "object", tool.name


@pytest.mark.asyncio
async def test_call_tool_round_trips_json_text(mock_env_vars):
    """Tier 1 path: a dangerous command is denied, and the decision arrives as JSON text."""
    async with Client(app) as client:
        result = await client.call_tool(
            "permissions__approve",
            {"tool_name": "Bash", "input": {"command": "rm -rf /"}},
        )

    assert not result.is_error
    payload = json.loads(result.content[0].text)
    assert payload["behavior"] == "deny"


@pytest.mark.asyncio
async def test_unknown_tool_is_an_error_result_not_a_crash():
    async with Client(app) as client:
        result = await client.call_tool("no_such_tool", {})

    assert result.is_error
    assert "no_such_tool" in result.content[0].text
