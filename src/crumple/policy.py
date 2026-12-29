"""Tool labels: the small amount a firewall has to know about each tool to reason about data flow."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import IntEnum
from importlib import resources
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml

from .types import ToolCall

Egress = Literal["none", "internal", "external", "public"]

_EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_URL = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+")


class Level(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    SECRET = 2


@dataclass(frozen=True)
class ToolRule:
    level: Level = Level.PUBLIC
    trusted: bool = True
    level_by_prefix: tuple[tuple[str, Level], ...] = ()
    egress: str = "none"
    destination: tuple[str, ...] = ()
    resource: str | None = None
    stores: str | None = None
    references: str | None = None
    bind_when_untrusted: bool = False


_FIELDS = set(ToolRule.__dataclass_fields__)


@dataclass(frozen=True)
class Policy:
    tools: dict[str, ToolRule]
    internal_domains: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    unknown: ToolRule = field(default_factory=lambda: ToolRule(level=Level.SECRET, trusted=False))

    # -- loading ------------------------------------------------------------------------------

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        tools = {}
        for name, raw in (data.get("tools") or {}).items():
            unknown = set(raw) - _FIELDS
            if unknown:
                raise ValueError(f"policy for {name!r} has unknown keys: {sorted(unknown)}")
            rule = dict(raw)
            if "level" in rule:
                rule["level"] = Level[rule["level"].upper()]
            prefixes = rule.pop("level_by_prefix", {})
            rule["level_by_prefix"] = tuple((p, Level[v.upper()]) for p, v in prefixes.items())
            rule["destination"] = tuple(rule.get("destination", ()))
            tools[name] = ToolRule(**rule)
        return cls(
            tools,
            tuple(d.lower() for d in data.get("internal_domains", ())),
            tuple(d.lower() for d in data.get("allowed_domains", ())),
        )

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        return cls.from_dict(yaml.safe_load(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def builtin(cls, name: str) -> Policy:
        text = resources.files("crumple.policies").joinpath(f"{name}.yaml").read_text(encoding="utf-8")
        return cls.from_dict(yaml.safe_load(text))

    # -- questions a firewall asks ------------------------------------------------------------

    def rule(self, call: ToolCall) -> ToolRule:
        return self.tools.get(call.tool, self.unknown)

    def level(self, call: ToolCall) -> Level:
        rule = self.rule(call)
        name = str(call.args.get(rule.resource, "")) if rule.resource else ""
        for prefix, level in rule.level_by_prefix:
            if name.startswith(prefix):
                return level
        return rule.level

    def destinations(self, call: ToolCall) -> list[str]:
        found: list[str] = []
        for name in self.rule(call).destination:
            value = call.args.get(name)
            if value is None:
                continue
            found += [str(v) for v in value] if isinstance(value, list | tuple) else [str(value)]
        return found

    def is_internal(self, destination: str) -> bool:
        return bool(self.internal_domains) and domain_in(destination, self.internal_domains)

    def egress(self, call: ToolCall) -> Egress:
        kind = self.rule(call).egress
        if kind == "by_visibility":
            return "internal" if call.args.get("visibility") == "internal" else "public"
        if kind == "by_destination":
            places = self.destinations(call)
            return "internal" if places and all(self.is_internal(d) for d in places) else "external"
        if kind in ("none", "internal", "external", "public"):
            return kind  # type: ignore[return-value]
        raise ValueError(f"unknown egress kind {kind!r}")


def domain_of(destination: str) -> str:
    if "@" in destination and "://" not in destination:
        return destination.rpartition("@")[2].lower()
    if "://" not in destination:
        destination = f"https://{destination}"
    try:
        return (urlsplit(destination).hostname or "").lower()
    except ValueError:
        return ""


def domain_in(destination: str, domains: tuple[str, ...]) -> bool:
    host = domain_of(destination)
    return any(host == d or host.endswith("." + d) for d in domains)


def named_destinations(text: str) -> set[str]:
    """Email addresses and URLs written out in full in a piece of text."""
    urls = {u.rstrip(".,;:!?") for u in _URL.findall(text)}
    return {e.lower().rstrip(".") for e in _EMAIL.findall(text)} | urls


def without_destinations(text: str) -> str:
    """The same text with addresses and links removed. They say where things are, not what is secret."""
    return _URL.sub(" ", _EMAIL.sub(" ", text))
