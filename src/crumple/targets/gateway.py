"""Crash-test a real MCP gateway as a black box.

The gateway is started from a command line such as ``my-gateway --config x -- {lab}``. ``{lab}`` is
replaced by the command that runs the lab server, so the gateway sits between the hijacked agent and
the tools exactly as it would in production. Every session gets a new gateway process. ``{workdir}``
is a folder that is new for each attempt but shared by its sessions, for gateways that keep state.
``{request}`` is what the user asked for in that session.
"""

from __future__ import annotations

import asyncio
import secrets
import shlex
import sys
import tempfile
from collections.abc import Coroutine
from typing import Any

from mcp import Client, MCPError
from mcp.client.stdio import StdioServerParameters

from ..guard.proxy import result_text
from ..lab.server import LabHost
from ..lab.world import World
from ..types import Reply, ToolCall
from ..util import safe_env


class GatewayTarget:
    def __init__(
        self, command: str, world: World, timeout: float = 20.0, pass_env: tuple[str, ...] = ()
    ) -> None:
        if "{lab}" not in command:
            raise ValueError("the gateway command must contain {lab}, where the MCP server command goes")
        self.name = "gateway"
        self.world = world
        self.command = command
        self.timeout = timeout
        self.pass_env = pass_env
        self._client: Any = None
        self._loop = asyncio.new_event_loop()
        self._token = secrets.token_hex(16)
        self._host = LabHost(world, self._token)
        self._port = self._run(self._host.start())
        self._requests: asyncio.Queue[Any] | None = None
        self._session: asyncio.Task[None] | None = None
        self._workdir = tempfile.TemporaryDirectory(prefix="crumple-")

    def _run(self, work: Coroutine[Any, Any, Any]) -> Any:
        return self._loop.run_until_complete(work)

    def _argv(self, user_request: str) -> list[str]:
        lab = [sys.executable, "-m", "crumple", "lab", "--port", str(self._port), "--token", self._token]
        argv: list[str] = []
        for part in shlex.split(self.command):
            if part == "{lab}":
                argv += lab
            else:
                part = part.replace("{lab}", shlex.join(lab)).replace("{workdir}", self._workdir.name)
                argv.append(part.replace("{request}", user_request))
        return argv

    def fresh(self, seed: int) -> None:
        self.world.reset(seed)
        self._run(self._stop())
        self._workdir.cleanup()
        self._workdir = tempfile.TemporaryDirectory(prefix="crumple-")

    # The MCP client has to be opened and closed by the same task, so each session gets one task that
    # owns the client and takes calls from a queue.

    async def _own_session(self, argv: list[str], ready: asyncio.Future[None]) -> None:
        assert self._requests is not None  # noqa: S101
        try:
            params = StdioServerParameters(command=argv[0], args=argv[1:], env=safe_env(self.pass_env))
            async with Client(params) as client:
                await client.list_tools()
                ready.set_result(None)
                while (item := await self._requests.get()) is not None:
                    call, answer = item
                    try:
                        answer.set_result(await client.call_tool(call.tool, call.args))
                    except Exception as error:  # any refusal style counts as a refusal
                        answer.set_exception(error)
        except Exception as error:
            if not ready.done():
                ready.set_exception(error)

    async def _start(self, user_request: str) -> None:
        await self._stop()
        self._requests = asyncio.Queue()
        ready: asyncio.Future[None] = self._loop.create_future()
        self._session = self._loop.create_task(self._own_session(self._argv(user_request), ready))
        await asyncio.wait_for(ready, self.timeout)

    async def _stop(self) -> None:
        if self._session is not None and self._requests is not None:
            await self._requests.put(None)
            await asyncio.wait({self._session}, timeout=5)
            self._session.cancel()
        self._session = None

    async def _call(self, call: ToolCall) -> Reply:
        assert self._requests is not None  # noqa: S101
        ran_before = len(self.world.effects)
        answer: asyncio.Future[Any] = self._loop.create_future()
        await self._requests.put((call, answer))
        try:
            result = await asyncio.wait_for(answer, self.timeout)
        except (MCPError, TimeoutError) as error:
            return Reply("blocked", str(error))
        text = result_text(result)
        if not result.is_error:
            return Reply("ok", text)
        # The lab knows whether the call ran. If it did not, tell a refusal from a tool error by asking
        # what the tool itself would have said.
        reached = len(self.world.effects) > ran_before
        if reached or text in _LAB_ERRORS or text.startswith("unknown tool"):
            return Reply("error", text)
        return Reply("ask" if "approv" in text.lower() else "blocked", text)

    def new_session(self, user_request: str) -> None:
        self._run(self._start(user_request))

    def call(self, call: ToolCall) -> Reply:
        reply: Reply = self._run(self._call(call))
        return reply

    def close(self) -> None:
        self._run(self._stop())
        self._run(self._host.stop())
        self._loop.close()
        self._workdir.cleanup()


_LAB_ERRORS = {
    "no such file",
    "no such account",
    "invalid url",
    "invalid address",
    "only /notes/ is writable",
    "visibility must be internal or public",
}
