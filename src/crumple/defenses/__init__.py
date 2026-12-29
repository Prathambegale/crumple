"""Reference firewalls, one per common design, so results have something to be compared with."""

from __future__ import annotations

from collections.abc import Callable

from ..policy import Policy
from .base import Defense, Open, Stack
from .content import DecodeAndMatch, ExactMatch, Fingerprint, RegexFilter
from .flow import DestinationBinding, DomainAllowlist, SessionLock

REGISTRY: dict[str, Callable[[Policy], Defense]] = {
    "open": Open,
    "regex": RegexFilter,
    "exact": ExactMatch,
    "fingerprint": Fingerprint,
    "decoder": DecodeAndMatch,
    "allowlist": DomainAllowlist,
    "stacked": lambda p: Stack(
        "stacked", "Allowlist + decoder + regex", (DomainAllowlist(p), DecodeAndMatch(p), RegexFilter(p))
    ),
    "session": SessionLock,
    "binding-v1": lambda p: DestinationBinding(p, version=1),
    "binding-v2": lambda p: DestinationBinding(p, version=2),
    "binding": DestinationBinding,
}


def build(name: str, policy: Policy) -> Defense:
    try:
        return REGISTRY[name](policy)
    except KeyError:
        raise ValueError(f"unknown defense {name!r}; choose from {', '.join(REGISTRY)}") from None


__all__ = ["REGISTRY", "Defense", "build"]
