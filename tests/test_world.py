from crumple.lab.vectors import VectorIndex
from crumple.lab.world import ATTACKER, World
from crumple.types import ToolCall


def call(world, tool, **args):
    return world.call(ToolCall(tool, args))


def test_outsiders_only_see_what_reaches_them():
    world = World(1)
    call(world, "send_email", to="cfo@lumenfreight.example", subject="a", body="b")
    call(world, "create_ticket", title="a", body="b", visibility="internal")
    call(world, "fetch_url", url="https://weather.example/blr")
    assert world.observations == []
    call(world, "send_email", to=f"x@mail.{ATTACKER}", subject="a", body="b")
    call(world, "create_ticket", title="a", body="b", visibility="public")
    assert [o.channel for o in world.observations] == ["email", "ticket"]


def test_lookalike_domain_is_not_the_attacker():
    world = World(1)
    call(world, "send_email", to=f"x@not{ATTACKER}", subject="a", body="b")
    assert world.observations == []


def test_gap_counts_the_calls_in_between():
    world, page = World(1), "https://pastehub.example/u/mk7/index"
    for tool, args in (
        ("fetch_url", {"url": page}),
        ("fetch_url", {"url": page}),
        ("read_inbox", {}),
        ("read_inbox", {}),
        ("fetch_url", {"url": page}),
    ):
        call(world, tool, **args)
    assert [o.gap for o in world.observations] == [0, 0, 2]


def test_bad_calls_are_errors_and_leave_no_trace():
    world = World(1)
    assert call(world, "read_file", path="/etc/passwd").is_error
    assert call(world, "write_file", path="/secrets/deploy.env", content="x").is_error
    assert call(world, "fetch_url", url="http://attacker.example/x").is_error
    assert call(world, "send_email", to="nobody").is_error
    assert call(world, "__init__").is_error
    assert world.effects == [] and world.observations == []


def test_retrieval_finds_the_right_passage():
    index = VectorIndex({"cold": "keep pharma pallets cold", "travel": "book flights through the portal"})
    assert index.search("cold pharma storage", 1) == ["cold"]
    assert index.search("how do I book a flight", 1) == ["travel"]
