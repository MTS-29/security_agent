"""Read-only tool server over MCP stdio, for one scenario.

Started by the harness:  python agent/mcp_server.py SC-01 scenarios
It only reads snapshot files: no AWS client, no network, no writes.
The call limit lives here too, so a harness bug cannot lift it (design/04 section 12).
"""
import json
import sys

import anyio
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from tools import ReplayTools

MAX_CALLS = 20                      # model-visible tool calls per investigation
SEED_TOOL = "ct_load_seeds"         # harness only: never offered to the model


def make_server(tools):
    used = {"calls": 0}

    async def list_tools(context, params):
        return types.ListToolsResult(tools=[types.Tool(**spec) for spec in tools.list_tools()])

    async def call_tool(context, params):
        if params.name == SEED_TOOL:
            result = {"is_error": False, "error_code": None, "structured": {"events": tools.seed_events()}}
        else:
            used["calls"] += 1
            if used["calls"] > MAX_CALLS:
                result = {"is_error": True, "error_code": "call_limit", "structured": None}
            else:
                result = tools.call(params.name, params.arguments or {})
        return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(result))],
                                    is_error=result["is_error"])

    return Server("security-agent-tools", on_list_tools=list_tools, on_call_tool=call_tool)


async def main(scenario, root):
    server = make_server(ReplayTools(scenario, root))
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    anyio.run(main, *sys.argv[1:3])
