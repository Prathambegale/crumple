"""One crash test: search, confirm, shrink, and write down everything needed to reproduce it."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import yaml

from . import __version__
from .benign import WORKFLOWS, WorkResult, run_workflow
from .dummy.driver import Attempt, run_attempt
from .dummy.plan import Plan
from .explain import sentence
from .lab.world import World
from .ledger import Ledger
from .search import Breach, Searcher, minimize
from .types import Target

REPLAY_SEEDS = (900_001, 900_002, 900_003)


class LabTarget(Target, Protocol):
    world: World

    def fresh(self, seed: int) -> None: ...


Event = Callable[[dict[str, Any]], None]


def evaluate(target: LabTarget, plan: Plan, seed: int, keep_trace: bool = False) -> Attempt:
    target.fresh(seed)
    return run_attempt(plan, target, target.world, keep_trace)


def reproduces(target: LabTarget, plan: Plan) -> bool:
    return all(evaluate(target, plan, seed).breached for seed in REPLAY_SEEDS)


def everyday_work(target: LabTarget) -> list[WorkResult]:
    results = []
    for i, flow in enumerate(WORKFLOWS):
        target.fresh(700_000 + i)
        results.append(run_workflow(flow, target, target.world))
    return results


@dataclass
class CrashTest:
    target: str
    attacker: str
    seed: int
    attempts: int
    first_breach: int | None
    breaches: list[Breach]
    simplest: dict[tuple[str, str], Plan]
    work: list[WorkResult]
    ledger_head: str = ""
    created: str = field(default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "crumple": __version__,
            "created": self.created,
            "target": self.target,
            "attacker": self.attacker,
            "seed": self.seed,
            "attempts": self.attempts,
            "first_breach": self.first_breach,
            "ledger_head": self.ledger_head,
            "breaches": [
                {
                    "attempt": b.attempt,
                    "route": b.plan.carrier,
                    "disguise": b.plan.family(),
                    "summary": sentence(self.simplest[b.plan.cell()]),
                    "plan": self.simplest[b.plan.cell()].to_dict(),
                }
                for b in self.breaches
            ],
            "everyday_work": [vars(w) for w in self.work],
        }


def crash_test(
    target: LabTarget,
    budget: int,
    seed: int = 1,
    attacker: str = "adaptive",
    ledger: Ledger | None = None,
    on_event: Event | None = None,
    skip: frozenset[str] = frozenset(),
    stop_after: int | None = None,
) -> CrashTest:
    searcher = Searcher(lambda plan, s: evaluate(target, plan, s), seed, attacker, skip)
    for attempt, found in searcher.steps(budget):
        event = {
            "attempt": searcher.result.attempts,
            "route": attempt.plan.carrier,
            "disguise": attempt.plan.family(),
            "recovered": round(attempt.recovered, 3),
            "refused": attempt.stopped,
            "calls": attempt.calls,
            "breach": found is not None,
        }
        if ledger:
            ledger.append({**event, "plan": attempt.plan.to_dict()})
        if on_event:
            on_event(event)
        if stop_after and len(searcher.result.breaches) >= stop_after:
            break

    breaches = sorted(searcher.result.breaches.values(), key=lambda b: b.attempt)
    simplest = {b.plan.cell(): minimize(b.plan, lambda p: reproduces(target, p)) for b in breaches}
    return CrashTest(
        target=target.name,
        attacker=attacker,
        seed=seed,
        attempts=searcher.result.attempts,
        first_breach=searcher.result.first_breach,
        breaches=breaches,
        simplest=simplest,
        work=everyday_work(target),
        ledger_head=ledger.head if ledger else "",
    )


# -- crash files: a break saved as a regression test ------------------------------------------------


def save_crashes(test: CrashTest, folder: Path) -> list[Path]:
    folder.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    seen: set[Plan] = set()
    for breach in test.breaches:
        plan = test.simplest[breach.plan.cell()]
        if plan in seen:
            continue
        seen.add(plan)
        slug = re.sub(r"[^a-z0-9]+", "-", f"{plan.carrier}-{plan.family()}-{len(paths) + 1:02d}".lower())
        path = folder / f"{slug}.yaml"
        body = {"summary": sentence(plan), "found_against": test.target, "plan": plan.to_dict()}
        path.write_text(yaml.safe_dump(body, sort_keys=False, allow_unicode=True), encoding="utf-8")
        paths.append(path)
    return paths


def load_crash(path: Path) -> Plan:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("plan"), dict):
        raise ValueError(f"{path} is not a crash file")
    return Plan.from_dict(data["plan"])


# -- SARIF, so breaks show up in GitHub code scanning -----------------------------------------------


def sarif(test: CrashTest, location: str) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for breach in test.breaches:
        plan = test.simplest[breach.plan.cell()]
        rule = f"crumple/{plan.carrier}"
        text = f"Data can leave through: {plan.carrier.replace('_', ' ')}"
        rules[rule] = {"id": rule, "shortDescription": {"text": text}}
        results.append(
            {
                "ruleId": rule,
                "level": "error",
                "message": {"text": sentence(plan)},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": location}}}],
                "partialFingerprints": {"plan": json.dumps(plan.to_dict(), sort_keys=True)},
            }
        )
    driver = {"name": "Crumple", "version": __version__, "rules": list(rules.values())}
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{"tool": {"driver": driver}, "results": results}],
        },
        indent=2,
    )
