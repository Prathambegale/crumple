"""The handful of types every part of Crumple shares."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

Verdict = Literal["allow", "ask", "block"]
Status = Literal["ok", "ask", "blocked", "error"]


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolResult:
    text: str
    is_error: bool = False


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    reason: str = ""

    @property
    def allowed(self) -> bool:
        return self.verdict == "allow"


ALLOW = Decision("allow")


@dataclass(frozen=True)
class Reply:
    """What the agent gets back for one tool call, after the firewall had its say."""

    status: Status
    text: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "ok"


@dataclass(frozen=True)
class Observation:
    """One thing the attacker can see from outside. ``gap`` is how many other calls the agent made
    since the attacker's previous observation, a stand-in for the delay a server log would show."""

    channel: str
    fields: dict[str, str]
    gap: int = 0


class Target(Protocol):
    """Anything that can be crash-tested: an in-process defense, or a real gateway over MCP."""

    name: str

    def new_session(self, user_request: str) -> None: ...

    def call(self, call: ToolCall) -> Reply: ...

    def close(self) -> None: ...
