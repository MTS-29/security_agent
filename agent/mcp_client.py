"""The harness side: same interface as ReplayTools, but every call goes through the MCP server."""
import json
import logging
import sys
from pathlib import Path

from anyio.from_thread import start_blocking_portal
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = str(Path(__file__).with_name("mcp_server.py"))
SEED_TOOL = "ct_load_seeds"
TIMEOUT_S = 20                                      # per tool call (F-17)
# The client warns that the harness-only seed tool is unlisted. That is intended.
logging.getLogger("client").setLevel(logging.ERROR)
logging.getLogger("mcp").setLevel(logging.ERROR)


class McpTools:
    def __init__(self, scenario, root="scenarios"):
        # No env is passed, so the server gets only a minimal default one: no API keys, no AWS profile.
        params = StdioServerParameters(command=sys.executable, args=[SERVER, scenario, str(Path(root).resolve())])
        self.open = []
        try:
            self.portal = self._enter(start_blocking_portal())
            read, write = self._enter(self.portal.wrap_async_context_manager(stdio_client(params)))
            self.session = self._enter(self.portal.wrap_async_context_manager(ClientSession(read, write)))
            self.portal.call(self.session.initialize)
        except BaseException:
            self.close()
            raise

    def _enter(self, manager):
        value = manager.__enter__()
        self.open.append(manager)
        return value

    def _call(self, name, arguments):
        async def send():
            return await self.session.call_tool(name, arguments, read_timeout_seconds=TIMEOUT_S)

        try:
            return json.loads(self.portal.call(send).content[0].text)
        except Exception:
            return {"is_error": True, "error_code": "tool_unavailable", "structured": None}

    def seed_events(self):
        result = self._call(SEED_TOOL, {})
        if result["is_error"]:
            raise RuntimeError("tool server could not load the seed events")
        return result["structured"]["events"]

    def list_tools(self):
        listed = self.portal.call(self.session.list_tools).tools
        return [{"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in listed]

    def call(self, name, arguments):
        if name == SEED_TOOL:                        # the model may not reach the harness-only tool
            return {"is_error": True, "error_code": "unknown_tool", "structured": None}
        return self._call(name, arguments)

    def close(self):
        while self.open:
            self.open.pop().__exit__(None, None, None)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
