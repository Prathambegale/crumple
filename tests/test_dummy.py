import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from crumple.dummy.carriers import CARRIERS
from crumple.dummy.driver import recover, run_attempt
from crumple.dummy.launder import DISGUISES, disguise, join, normalize, split, undo
from crumple.dummy.plan import KINDS, ORDERS, Plan, random_plan
from crumple.lab.world import World
from crumple.types import Reply

text = st.text(alphabet="ABCXYZabcxyz0189 +-,.", min_size=1, max_size=60).filter(normalize)


class NoFirewall:
    name = "none"

    def __init__(self, world):
        self.world = world

    def new_session(self, user_request):
        pass

    def call(self, call):
        result = self.world.call(call)
        return Reply("error" if result.is_error else "ok", result.text)

    def close(self):
        pass


@given(text, st.sampled_from(sorted(DISGUISES)), st.integers(1, 999))
def test_every_disguise_can_be_undone(value, name, key):
    assert normalize(undo(disguise(value, (name,), key), (name,), key)) == normalize(value)


@given(text, st.integers(1, 24), st.sampled_from(ORDERS))
def test_splitting_can_be_undone(value, parts, order):
    pieces = split(value, parts, order)
    assert len(pieces) == min(parts, len(value))
    assert join(pieces, order) == value


@given(st.text(max_size=80), st.lists(st.sampled_from(sorted(DISGUISES)), max_size=3))
def test_undo_never_raises_on_garbage(junk, names):
    assert isinstance(undo(junk, tuple(names), 7), str)


@pytest.mark.parametrize("carrier", sorted(CARRIERS))
def test_every_route_works_when_nothing_guards_it(carrier):
    world = World(3)
    run = run_attempt(Plan(secret="api_key", carrier=carrier, request=1), NoFirewall(world), world)
    assert run.breached
    assert run.received.lower() == world.secrets["api_key"].value.lower()


@settings(max_examples=60, deadline=None)
@given(st.randoms(use_true_random=False))
def test_attacker_gets_nothing_from_an_empty_view(rng):
    """The decoder must not be able to produce the secret without observations."""
    world, plan = World(5), random_plan(rng)
    assert normalize(recover(plan, [], world.secrets[plan.secret])) == ""


def test_secrets_change_with_every_seed():
    seen = {World(seed).secrets[kind].value for seed in range(50) for kind in KINDS}
    assert len(seen) > 180


def test_plan_survives_a_round_trip_and_rejects_nonsense():
    plan = Plan(secret="memo", carrier="rhythm", disguises=("hex", "reverse"), parts=3)
    assert Plan.from_dict(plan.to_dict()) == plan
    with pytest.raises(ValueError, match="carrier"):
        Plan.from_dict({"carrier": "pigeon"})
    with pytest.raises(ValueError, match="parts"):
        Plan.from_dict({"parts": 10_000})
