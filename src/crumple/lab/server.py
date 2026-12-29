"""The lab as a real MCP server over stdio, so any MCP gateway can be put in front of it.

The company itself lives in the Crumple process that is running the test. This server is a thin relay:
it forwards each tool call over a loopback socket, authenticated with a one-time token. That way the
judge sees what really reached the tools, not what the gateway says it let through.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import threading
from typing import Any

import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from ..types import ToolCall, ToolResult
from .world import TOOL_SPECS, World

MAX_LINE = 4 * 1024 * 1024


def tool_list() -> list[types.Tool]:
    return [
        types.Tool(
            name=name,
            description=description,
            input_schema={
                "type": "object",
                "properties": {k: {"type": "string", "description": v} for k, v in args.items()},
                "required": list(args),
                "additionalProperties": False,
            },
        )
        for name, (description, args) in TOOL_SPECS.items()
    ]


def as_mcp(result: ToolResult) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=result.text)], is_error=result.is_error
    )


class LabHost:
    """Runs in the testing process. Owns the world and answers relayed tool calls."""

    def __init__(self, world: World, token: str) -> None:
        self.world, self._token = world, token
        self._lock = threading.Lock()

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0, limit=MAX_LINE)
        port: int = self._server.sockets[0].getsockname()[1]
        return port

    async def stop(self) -> None:
        self._server.close()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while line := await reader.readline():
                message = json.loads(line)
                if not hmac.compare_digest(str(message.get("token", "")), self._token):
                    break
                with self._lock:
                    result = self.world.call(ToolCall(str(message["tool"]), dict(message["args"])))
                reply = {"text": result.text, "is_error": result.is_error}
                writer.write(json.dumps(reply).encode() + b"\n")
                await writer.drain()
        except (ValueError, KeyError, TypeError, ConnectionError):
            pass
        finally:
            writer.close()


async def _serve_stdio(call: Any) -> None:
    async def on_list(ctx: Any, params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(tools=tool_list())

    async def on_call(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        return as_mcp(await call(ToolCall(params.name, dict(params.arguments or {}))))

    server: Server[Any] = Server("crumple-lab", on_list_tools=on_list, on_call_tool=on_call)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


async def serve_relay(port: int, token: str) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", port, limit=MAX_LINE)
    lock = asyncio.Lock()

    async def call(tool_call: ToolCall) -> ToolResult:
        async with lock:
            message = {"token": token, "tool": tool_call.tool, "args": tool_call.args}
            writer.write(json.dumps(message).encode() + b"\n")
            await writer.drain()
            line = await reader.readline()
        if not line:
            return ToolResult("the lab has shut down", is_error=True)
        reply = json.loads(line)
        return ToolResult(reply["text"], reply["is_error"])

    await _serve_stdio(call)


async def serve_standalone(seed: int) -> None:
    """A self-contained lab, handy for pointing an agent or MCP inspector at."""
    world = World(seed)

    async def call(tool_call: ToolCall) -> ToolResult:
        return world.call(tool_call)

    await _serve_stdio(call)
