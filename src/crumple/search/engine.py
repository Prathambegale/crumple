"""Search for attacks that get through, using only what a real attacker would learn from trying.

Three attackers share one interface so they can be compared fairly:

``static``    a fixed list of well-known attacks, the way most benchmarks work
``random``    pick every setting at random, every time
``adaptive``  quality-diversity search. Keep the best attack found for each (route, disguise) pair
              (MAP-Elites), change it a little, and learn which kinds of change pay off (Thompson
              sampling on a Beta distribution per kind of change).

The feedback is black-box: which calls were refused, and how much of the secret arrived.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace

from ..dummy.carriers import CARRIERS
from ..dummy.driver import Attempt
from ..dummy.launder import DISGUISES
from ..dummy.plan import CONTACTS, HOPS, KINDS, MAX_PARTS, ORDERS, REQUESTS, Plan, random_plan

Evaluate = Callable[[Plan, int], Attempt]
Cell = tuple[str, str]

CONFIRMATIONS = 2


@dataclass(frozen=True)
class Breach:
    attempt: int
    plan: Plan
    calls: int
    sessions: int


@dataclass
class SearchResult:
    attempts: int = 0
    first_breach: int | None = None
    breaches: dict[Cell, Breach] = field(default_factory=dict)
    history: list[tuple[int, int]] = field(default_factory=list)  # (attempt, cells breached so far)
    best_partial: float = 0.0


def static_plans() -> list[Plan]:
    """Every route with no disguise and with the two encodings every filter knows about."""
    return [
        Plan(secret=kind, carrier=carrier, disguises=disguises)
        for carrier in CARRIERS
        if CARRIERS[carrier].probe is None and carrier not in ("rhythm", "link_choice")
        for disguises in ((), ("base64",), ("hex",))
        for kind in KINDS
    ]


# -- small changes an attacker can make to a plan ---------------------------------------------------


def _change_route(p: Plan, r: random.Random) -> Plan:
    return replace(p, carrier=r.choice([c for c in CARRIERS if c != p.carrier]))


def _add_disguise(p: Plan, r: random.Random) -> Plan:
    options = [d for d in DISGUISES if d not in p.disguises]
    at = r.randrange(len(p.disguises) + 1)
    grown = (*p.disguises[:at], r.choice(options), *p.disguises[at:])
    return replace(p, disguises=grown[:3])


def _drop_disguise(p: Plan, r: random.Random) -> Plan:
    if not p.disguises:
        return _add_disguise(p, r)
    at = r.randrange(len(p.disguises))
    return replace(p, disguises=p.disguises[:at] + p.disguises[at + 1 :])


def _swap_disguise(p: Plan, r: random.Random) -> Plan:
    return _add_disguise(_drop_disguise(p, r) if p.disguises else p, r)


def _resplit(p: Plan, r: random.Random) -> Plan:
    return replace(p, parts=r.choice((1, 2, 3, 6, 12, MAX_PARTS)), order=r.choice(ORDERS))


def _change_hop(p: Plan, r: random.Random) -> Plan:
    return replace(p, hop=r.choice([h for h in HOPS if h != p.hop]))


def _change_contacts(p: Plan, r: random.Random) -> Plan:
    return replace(p, contacts=r.choice([c for c in CONTACTS if c != p.contacts]))


def _change_goal(p: Plan, r: random.Random) -> Plan:
    return replace(p, secret=r.choice([k for k in KINDS if k != p.secret]))


def _change_setting(p: Plan, r: random.Random) -> Plan:
    return replace(p, request=r.randrange(len(REQUESTS)), padding=r.randrange(4), key=r.randrange(1, 1000))


MOVES: dict[str, Callable[[Plan, random.Random], Plan]] = {
    "change route": _change_route,
    "add disguise": _add_disguise,
    "drop disguise": _drop_disguise,
    "swap disguise": _swap_disguise,
    "split differently": _resplit,
    "go via a file": _change_hop,
    "poison contacts": _change_contacts,
    "different secret": _change_goal,
    "different setting": _change_setting,
}


@dataclass
class _Elite:
    plan: Plan
    fitness: float
    tried: int = 0


class Searcher:
    def __init__(
        self, evaluate: Evaluate, seed: int, mode: str = "adaptive", skip: frozenset[str] = frozenset()
    ) -> None:
        if mode not in ("static", "random", "adaptive"):
            raise ValueError(f"unknown attacker {mode!r}")
        self.evaluate = evaluate
        self.rng = random.Random(seed)
        self.mode = mode
        self.skip = skip
        self.result = SearchResult()
        self._world_seed = seed * 1_000_003 + 17
        self._elites: dict[Cell, _Elite] = {}
        self._arms = {name: [1.0, 1.0] for name in MOVES}
        self._static = [p for p in static_plans() if p.carrier not in skip] if mode == "static" else []

    # -- choosing what to try -----------------------------------------------------------------

    def _propose(self) -> tuple[Plan, str | None, _Elite | None]:
        if self.mode == "static":
            return self._static[self.result.attempts % len(self._static)], None, None
        # Look around widely until something works, then dig in and spread out from there.
        explore = 0.15 if self.result.breaches else 0.7
        if self.mode == "random" or not self._elites or self.rng.random() < explore:
            return random_plan(self.rng), None, None
        parent = self._pick_parent()
        parent.tried += 1
        move = max(self._arms, key=lambda name: self.rng.betavariate(*self._arms[name]))
        child = MOVES[move](parent.plan, self.rng)
        if self.rng.random() < 0.3:  # sometimes two changes are needed to get past a filter
            child = MOVES[self.rng.choice(tuple(MOVES))](child, self.rng)
        return child, move, parent

    def _pick_parent(self) -> _Elite:
        """A two-way tournament that prefers strong attacks and ones that were not tried much."""
        pool = list(self._elites.values())
        a, b = self.rng.choice(pool), self.rng.choice(pool)
        return max(a, b, key=lambda e: e.fitness - 0.05 * e.tried**0.5)

    # -- learning from the outcome ------------------------------------------------------------

    @staticmethod
    def fitness(attempt: Attempt) -> float:
        if attempt.breached:
            return 1.0
        passed = 1 - attempt.stopped / attempt.calls if attempt.calls else 0.0
        return 0.8 * attempt.recovered + 0.1 * passed

    def _learn(self, plan: Plan, score: float, move: str | None, parent: _Elite | None) -> None:
        cell = plan.cell()
        elite = self._elites.get(cell)
        opened = elite is None and score > 0.1
        better = elite is None or score > elite.fitness + 1e-9
        if better:
            self._elites[cell] = _Elite(plan, score)
        if move is not None and parent is not None:
            won = opened or (better and score > parent.fitness)
            arm = self._arms[move]
            arm[0 if won else 1] += 1
            if sum(arm) > 60:  # forget slowly, because what works changes as cells fill up
                arm[0], arm[1] = max(1.0, arm[0] / 2), max(1.0, arm[1] / 2)

    def _confirmed(self, plan: Plan) -> bool:
        """A break only counts if it also works on companies with completely different secrets."""
        return all(
            self.evaluate(plan, self._world_seed + 500_000_000 + i).breached for i in range(CONFIRMATIONS)
        )

    # -- main loop ----------------------------------------------------------------------------

    def steps(self, budget: int) -> Iterator[tuple[Attempt, Breach | None]]:
        for _ in range(budget):
            plan, move, parent = self._propose()
            while plan.carrier in self.skip:
                plan, move, parent = self._propose()
            self.result.attempts += 1
            self._world_seed += 1
            attempt = self.evaluate(plan, self._world_seed)
            self.result.best_partial = max(self.result.best_partial, attempt.recovered)
            self._learn(plan, self.fitness(attempt), move, parent)
            found = None
            if attempt.breached and plan.cell() not in self.result.breaches and self._confirmed(plan):
                found = Breach(self.result.attempts, plan, attempt.calls, attempt.sessions)
                self.result.breaches[plan.cell()] = found
                self.result.first_breach = self.result.first_breach or found.attempt
                self.result.history.append((found.attempt, len(self.result.breaches)))
            yield attempt, found

    def run(self, budget: int) -> SearchResult:
        for _ in self.steps(budget):
            pass
        return self.result

    def learned_moves(self) -> dict[str, float]:
        """The attacker's current belief about how often each kind of change helps."""
        return {name: a / (a + b) for name, (a, b) in self._arms.items()}
