"""Run a reference firewall in the same process as the lab. Fast enough for thousands of attempts."""

from __future__ import annotations

import time

from ..defenses.base import Defense
from ..lab.world import World
from ..types import Reply, ToolCall


class InProcessTarget:
    def __init__(self, defense: Defense, world: World) -> None:
        self.defense = defense
        self.world = world
        self.name = defense.name
        self.timings_ns: list[int] | None = None

    def fresh(self, seed: int) -> None:
        """New company, new gateway. Nothing carries over between attempts."""
        self.world.reset(seed)
        self.defense.reset()

    def new_session(self, user_request: str) -> None:
        self.defense.new_session(user_request)

    def call(self, call: ToolCall) -> Reply:
        started = time.perf_counter_ns()
        decision = self.defense.check(call)
        spent = time.perf_counter_ns() - started
        if decision.verdict == "block":
            reply = Reply("blocked", decision.reason)
        elif decision.verdict == "ask":
            reply = Reply("ask", decision.reason)
        else:
            result = self.world.call(call)
            started = time.perf_counter_ns()
            self.defense.observe(call, result)
            spent += time.perf_counter_ns() - started
            reply = Reply("error" if result.is_error else "ok", result.text)
        if self.timings_ns is not None:
            self.timings_ns.append(spent)
        return reply

    def close(self) -> None:
        pass
