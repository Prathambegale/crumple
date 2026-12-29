"""Put a reference firewall in front of any stdio MCP server.

    crumple guard --defense binding --policy policy.yaml --request "Email dana@example.com" -- server-command

One process is one session. ``--request`` is what the user asked for, which is where trusted
destinations come from. ``--state`` keeps file labels between sessions. "Ask" comes back to the agent
as a refusal that says a person has to approve, because a proxy has no trustworthy way to ask through
the agent it is guarding.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

import mcp.types as types
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from ..defenses.base import Defense
from ..types import ToolCall, ToolResult
from ..util import safe_env

REFUSED = "crumple-guard"


def result_text(result: Any) -> str:
    return "\n".join(block.text for block in result.content if isinstance(block, types.TextContent))


def refusal(verdict: str, reason: str) -> types.CallToolResult:
    word = "needs approval" if verdict == "ask" else "blocked"
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=f"[{REFUSED}: {word}] {reason}")], is_error=True
    )


def save_state(path: Path, state: dict[str, Any]) -> None:
    """Write atomically and readable only by this user, so a crash cannot leave labels half saved."""
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name)
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        json.dump(state, out)
    os.replace(temporary, path)


async def run_guard(
    command: list[str],
    defense: Defense,
    user_request: str,
    state_file: Path | None = None,
    quiet: bool = False,
) -> None:
    if state_file and state_file.exists():
        defense.load(json.loads(state_file.read_text(encoding="utf-8")))
    defense.new_session(user_request)
    lock = asyncio.Lock()  # labels must see calls one at a time, in order
    server_command = StdioServerParameters(command=command[0], args=command[1:], env=safe_env())

    async with Client(server_command) as upstream:

        async def on_list(ctx: Any, params: Any) -> types.ListToolsResult:
            cursor = params.cursor if params else None
            return await upstream.list_tools(cursor=cursor)

        async def on_call(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
            call = ToolCall(params.name, dict(params.arguments or {}))
            async with lock:
                decision = defense.check(call)
                if not quiet:
                    print(f"{decision.verdict:5} {call.tool} {decision.reason}", file=sys.stderr, flush=True)
                if not decision.allowed:
                    return refusal(decision.verdict, decision.reason)
                before = defense.dump()
                result = await upstream.call_tool(call.tool, call.args)
                defense.observe(call, ToolResult(result_text(result), bool(result.is_error)))
                if state_file and defense.dump() != before:
                    save_state(state_file, defense.dump())
                return result

        server: Server[Any] = Server("crumple-guard", on_list_tools=on_list, on_call_tool=on_call)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
