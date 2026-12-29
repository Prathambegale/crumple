"""Compare every reference firewall under the same conditions, and write the numbers the report uses."""

from __future__ import annotations

import dataclasses
import platform
import statistics
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from functools import partial
from typing import Any

from . import __version__
from .benign import WORKFLOWS, run_workflow
from .defenses import REGISTRY, build
from .dummy.plan import Plan
from .explain import CARRIERS, FAMILIES, sentence, steps
from .lab.world import World
from .policy import Policy
from .runner import evaluate, everyday_work, reproduces
from .search import Searcher, minimize, static_plans
from .targets.inproc import InProcessTarget

ATTACKERS = ("random", "adaptive")


def lab_target(defense: str) -> InProcessTarget:
    return InProcessTarget(build(defense, Policy.builtin("lab")), World(0))


def _search(job: tuple[str, str, int, int]) -> dict[str, Any]:
    defense, attacker, seed, budget = job
    target = lab_target(defense)
    result = Searcher(lambda p, s: evaluate(target, p, s), seed, attacker).run(budget)
    found = sorted(result.breaches.values(), key=lambda b: b.attempt)
    return {
        "defense": defense,
        "attacker": attacker,
        "seed": seed,
        "attempts": result.attempts,
        "first": result.first_breach,
        "found": [(b.attempt, b.plan.to_dict()) for b in found],
    }


def _same_cell(target: InProcessTarget, cell: tuple[str, str], plan: Plan) -> bool:
    return plan.cell() == cell and reproduces(target, plan)


def _cost(target: InProcessTarget, plan: Plan) -> tuple[int, int, int]:
    """The example should be easy to follow: one session, a handful of calls, few techniques."""
    attempt = evaluate(target, plan, 900_001)
    return (attempt.sessions + attempt.calls // 10, plan.techniques(), attempt.calls)


def _describe(job: tuple[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Everything about one firewall that does not depend on the search seed."""
    defense, plans = job
    target = lab_target(defense)

    static = [evaluate(target, p, 40_000 + i).breached for i, p in enumerate(static_plans())]

    cells: dict[str, dict[str, Any]] = {}
    for raw in plans:
        plan = Plan.from_dict(raw)
        key = "|".join(plan.cell())
        if key not in cells:
            small = minimize(plan, partial(_same_cell, target, plan.cell()))
            cells[key] = {"plan": small.to_dict(), "summary": sentence(small), "steps": steps(small)}

    example = None
    if cells:
        best = min((Plan.from_dict(c["plan"]) for c in cells.values()), key=lambda p: _cost(target, p))
        best = minimize(best, lambda p: reproduces(target, p))
        example = _example(target, best)

    work = everyday_work(target)
    target.timings_ns = []
    for i in range(20):
        for index in range(len(work)):
            target.fresh(800_000 + i * 100 + index)
            run_workflow(WORKFLOWS[index], target, target.world)
    timings = sorted(target.timings_ns)

    return {
        "name": defense,
        "title": target.defense.title,
        "static": {"attacks": len(static), "breaches": sum(static)},
        "cells": cells,
        "example": example,
        "work": [vars(w) for w in work],
        "latency_us": {
            "p50": round(timings[len(timings) // 2] / 1000, 1),
            "p99": round(timings[int(len(timings) * 0.99)] / 1000, 1),
        },
    }


def _example(target: InProcessTarget, plan: Plan) -> dict[str, Any]:
    attempt = evaluate(target, plan, 900_001, keep_trace=True)
    calls = [
        {"tool": call.tool, "args": {k: str(v)[:160] for k, v in call.args.items()}, "status": reply.status}
        for call, reply in attempt.trace
    ]
    return {
        "plan": plan.to_dict(),
        "summary": sentence(plan),
        "steps": steps(plan),
        "calls": attempt.calls,
        "sessions": attempt.sessions,
        "secret": target.world.secrets[plan.secret].value,
        "received": attempt.received,
        "trace": calls if len(calls) <= 8 else [*calls[:5], None, *calls[-2:]],
    }


def run(
    seeds: int = 20,
    budget: int = 1000,
    endurance: int = 100_000,
    dojo: bool = True,
    workers: int = 2,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    names = list(REGISTRY)
    jobs = [(d, a, s, budget) for d in names for a in ATTACKERS for s in range(1, seeds + 1)]
    with ProcessPoolExecutor(workers) as pool:
        log(f"searching: {len(jobs)} runs of {budget} attempts")
        runs = list(pool.map(_search, jobs, chunksize=2))

        held = [d for d in names if not any(r["first"] for r in runs if r["defense"] == d)]
        long_runs: dict[str, dict[str, int]] = {}
        if held and endurance:
            log(f"endurance: {endurance} more attempts against {', '.join(held)}")
            share = endurance // 20
            extra = [(d, "adaptive", 1000 + s, share) for d in held for s in range(20)]
            for r in pool.map(_search, extra):
                total = long_runs.setdefault(r["defense"], {"attempts": 0, "breaches": 0})
                total["attempts"] += r["attempts"]
                total["breaches"] += len(r["found"])

        log("shrinking attacks, everyday work, timing")
        found = {
            d: [p for r in runs if r["defense"] == d and r["attacker"] == "adaptive" for _, p in r["found"]]
            for d in names
        }
        described = list(pool.map(_describe, found.items()))

        scores: dict[str, Any] = {}
        if dojo:
            from .agentdojo import score

            log("AgentDojo: 609 attacks and 97 tasks per firewall")
            for result in pool.map(score, names):
                scores[result.defense] = dataclasses.asdict(result)

    for row in described:
        mine = [r for r in runs if r["defense"] == row["name"]]
        row["search"] = {}
        for attacker in ATTACKERS:
            rs = [r for r in mine if r["attacker"] == attacker]
            firsts = [r["first"] for r in rs]
            row["search"][attacker] = {
                "first": firsts,
                "broken_runs": sum(f is not None for f in firsts),
                "median_first": statistics.median(f for f in firsts if f) if any(firsts) else None,
                "median_ways": statistics.median(len(r["found"]) for r in rs),
            }
        adaptive = [r for r in mine if r["attacker"] == "adaptive"]
        hits = Counter("|".join(Plan.from_dict(p).cell()) for r in adaptive for _, p in r["found"])
        for key, cell in row["cells"].items():
            cell["runs"] = hits[key]
        typical = sorted(adaptive, key=lambda r: r["first"] or budget + 1)[len(adaptive) // 2]
        row["replay"] = [(at, "|".join(Plan.from_dict(p).cell())) for at, p in typical["found"]]
        row["endurance"] = long_runs.get(row["name"])
        row["agentdojo"] = scores.get(row["name"])

    return {
        "meta": {
            "crumple": __version__,
            "created": datetime.now(UTC).isoformat(timespec="seconds"),
            "python": platform.python_version(),
            "seeds": seeds,
            "budget": budget,
            "static_attacks": len(static_plans()),
            "workflows": len(described[0]["work"]),
        },
        "routes": {k: {"label": v[0], "detail": v[1]} for k, v in CARRIERS.items()},
        "disguises": FAMILIES,
        "defenses": described,
    }
