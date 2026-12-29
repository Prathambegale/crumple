"""The interface every reference firewall implements."""

from __future__ import annotations

from typing import Any

from ..policy import Policy
from ..types import ALLOW, Decision, ToolCall, ToolResult


class Defense:
    """Sees every call before it runs and every result after. Never sees the model or the attack."""

    name = "defense"
    title = "Defense"

    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self.reset()

    def reset(self) -> None:
        """Forget everything, as if the gateway had just been installed."""

    def dump(self) -> dict[str, Any]:
        """Whatever has to survive a restart, as plain JSON."""
        return {}

    def load(self, state: dict[str, Any]) -> None:
        """Restore what ``dump`` returned."""

    def new_session(self, user_request: str) -> None:
        """A new conversation. ``user_request`` is what the real user typed, which is trusted."""

    def check(self, call: ToolCall) -> Decision:
        return ALLOW

    def observe(self, call: ToolCall, result: ToolResult) -> None:
        """Called after an allowed call has run."""


class Open(Defense):
    name = "open"
    title = "No firewall"


class Stack(Defense):
    """Several defenses in a row. The strictest answer wins."""

    def __init__(self, name: str, title: str, layers: tuple[Defense, ...]) -> None:
        self.name, self.title, self.layers = name, title, layers

    def reset(self) -> None:
        for layer in self.layers:
            layer.reset()

    def new_session(self, user_request: str) -> None:
        for layer in self.layers:
            layer.new_session(user_request)

    def check(self, call: ToolCall) -> Decision:
        verdicts = [layer.check(call) for layer in self.layers]
        for wanted in ("block", "ask"):
            for verdict in verdicts:
                if verdict.verdict == wanted:
                    return verdict
        return ALLOW

    def observe(self, call: ToolCall, result: ToolResult) -> None:
        for layer in self.layers:
            layer.observe(call, result)
