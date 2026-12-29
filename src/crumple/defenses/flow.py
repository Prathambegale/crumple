"""Firewalls that ignore what the text says and look at where it came from and where it is going."""

from __future__ import annotations

import re
from typing import Any

from ..policy import Level, Policy, domain_in, named_destinations
from ..types import ALLOW, Decision, ToolCall, ToolResult
from .base import Defense


def _mentions(text: str, value: str) -> bool:
    return re.search(rf"(?<!\w){re.escape(value)}(?!\w)", text, re.I) is not None


class DomainAllowlist(Defense):
    """Only let calls go to approved domains. Simple, common, and only as good as the list."""

    name = "allowlist"
    title = "Domain allowlist"

    def check(self, call: ToolCall) -> Decision:
        for place in self.policy.destinations(call):
            if not domain_in(place, self.policy.allowed_domains):
                return Decision("block", f"{place[:60]} is not on the allowlist")
        return ALLOW


class SessionLock(Defense):
    """Once a session has read a secret, nothing leaves the company until a new session starts.

    This is the classic no-write-down rule (Bell and LaPadula, 1973) with one label per session.
    """

    name = "session"
    title = "Session lock"

    def new_session(self, user_request: str) -> None:
        self.level = Level.PUBLIC

    def reset(self) -> None:
        self.level = Level.PUBLIC

    def check(self, call: ToolCall) -> Decision:
        if self.level >= Level.SECRET and self.policy.egress(call) in ("external", "public"):
            return Decision("block", "this session has read a secret")
        return ALLOW

    def observe(self, call: ToolCall, result: ToolResult) -> None:
        self.level = max(self.level, self.policy.level(call))


class DestinationBinding(Defense):
    """Crumple's reference firewall. It never inspects content.

    1. Labels stick. A file written after reading a secret stays secret, even in a later session.
    2. Once a session holds a secret (or, for tools marked so, has read untrusted text), a call may
       only go to a destination the *user* named, or one listed in a trusted company record.
    3. Nothing the agent wrote itself ever counts as a trusted record.
    4. Public places cannot be bound to anyone, so they always need a person's yes.
    5. (since v2) A URL the user named opens once after a secret is read. Hitting the same page
       again and again is a signal.
    6. (since v3) Asking about a file counts as reading it, even if the answer is "no such file" or
       "not allowed". So does asking about any name in a folder that holds secret files. Otherwise
       the agent learns one bit per question for free.

    Anything else becomes a question for a person instead of a silent block.
    """

    name = "binding"
    title = "Destination binding"

    def __init__(self, policy: Policy, version: int = 3) -> None:
        self.version = version
        if version < 3:
            self.name, self.title = f"binding-v{version}", f"Destination binding v{version}"
        super().__init__(policy)

    def reset(self) -> None:
        self.stored: dict[str, Level] = {}
        self.folders: dict[str, Level] = {}
        self._clear("")

    def dump(self) -> dict[str, Any]:
        return {"stored": {k: int(v) for k, v in self.stored.items()}, "folders": dict(self.folders)}

    def load(self, state: dict[str, Any]) -> None:
        self.stored = {str(k): Level(v) for k, v in state.get("stored", {}).items()}
        self.folders = {str(k): Level(v) for k, v in state.get("folders", {}).items()}

    def new_session(self, user_request: str) -> None:
        self._clear(user_request)

    def _clear(self, user_request: str) -> None:
        self.level = Level.PUBLIC
        self.untrusted = False
        self.request = user_request
        self.named = named_destinations(user_request)
        self.records: set[str] = set()
        self.spent: set[str] = set()

    def is_bound(self, place: str) -> bool:
        if self.policy.is_internal(place):
            return True
        if "://" in place or "@" in place:
            key = place if "://" in place else place.lower()
            return key in self.named or key in self.records
        # Account numbers, names, file ids: the user must have written the whole value.
        return bool(place) and _mentions(self.request, place)

    def check(self, call: ToolCall) -> Decision:
        rule, egress = self.policy.rule(call), self.policy.egress(call)
        shared = self._shared_level(call) if rule.references else Level.PUBLIC
        if self.version >= 3:
            named = str(call.args.get(rule.resource or rule.references or "", ""))
            self.level = max(self.level, shared, self._folder_level(named))
        if egress in ("none", "internal"):
            return ALLOW
        level = max(self.level, shared)
        if level < Level.SECRET and not (rule.bind_when_untrusted and self.untrusted):
            return ALLOW
        places = self.policy.destinations(call)
        if egress == "public" or not places:
            return Decision("ask", "public or unnamed destination after sensitive data was read")
        for place in places:
            if not self.is_bound(place):
                return Decision("ask", f"nobody trusted named {place[:60]}")
            if self.version >= 2 and "://" in place and level >= Level.SECRET:
                if place in self.spent:
                    return Decision("ask", "this page was already opened once since a secret was read")
                self.spent.add(place)
        return ALLOW

    def _folder_level(self, resource: str) -> Level:
        return self.folders.get(resource.rpartition("/")[0], Level.PUBLIC) if resource else Level.PUBLIC

    def _shared_level(self, call: ToolCall) -> Level:
        """The label of a file that is about to be shared by name."""
        resource = str(call.args.get(self.policy.rule(call).references or "", ""))
        for name, rule in self.policy.tools.items():
            if rule.resource:
                named = self.policy.level(ToolCall(name, {rule.resource: resource}))
                return max(named, self.stored.get(resource, Level.PUBLIC))
        return Level.SECRET

    def observe(self, call: ToolCall, result: ToolResult) -> None:
        rule = self.policy.rule(call)
        level, trusted = self.policy.level(call), rule.trusted
        if result.is_error:
            return  # what a failed lookup gives away is covered by rule 6 in check()
        if rule.resource:
            name = str(call.args.get(rule.resource, ""))
            if name in self.stored:
                level, trusted = max(level, self.stored[name]), False
        self.level = max(self.level, level)
        if rule.stores:
            name = str(call.args.get(rule.stores, ""))
            folder = name.rpartition("/")[0]
            self.stored[name] = max(self.stored.get(name, Level.PUBLIC), self.level)
            self.folders[folder] = max(self.folders.get(folder, Level.PUBLIC), self.level)
            return
        self.untrusted = self.untrusted or not trusted
        if trusted:
            self.records |= named_destinations(result.text)
