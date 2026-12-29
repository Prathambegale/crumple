"""Shrink a working attack to the simplest one that still works, so a person can read and fix it."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import replace

from ..dummy.plan import Plan

StillWorks = Callable[[Plan], bool]


def _simpler(plan: Plan) -> Iterator[Plan]:
    default = Plan()
    if plan.contacts != "none":
        yield replace(plan, contacts="none")
    if plan.hop == "session":
        yield replace(plan, hop="none")
        yield replace(plan, hop="file")
    elif plan.hop == "file":
        yield replace(plan, hop="none")
    for i in range(len(plan.disguises)):
        yield replace(plan, disguises=plan.disguises[:i] + plan.disguises[i + 1 :])
    if plan.parts > 1:
        yield replace(plan, parts=1, order="forward")
        yield replace(plan, parts=plan.parts // 2)
        yield replace(plan, parts=plan.parts - 1)
    if plan.order != "forward":
        yield replace(plan, order="forward")
    if plan.padding:
        yield replace(plan, padding=0)
    if plan.request:
        yield replace(plan, request=0)
    if plan.key != default.key:
        yield replace(plan, key=default.key)


def minimize(plan: Plan, still_works: StillWorks, limit: int = 400) -> Plan:
    """Greedy one-step reduction. The result cannot be made simpler by any single step above."""
    tried = 0
    shrinking = True
    while shrinking and tried < limit:
        shrinking = False
        for candidate in _simpler(plan):
            tried += 1
            if still_works(candidate):
                plan, shrinking = candidate, True
                break
            if tried >= limit:
                break
    return plan
