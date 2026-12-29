"""The black-box path: a real gateway process, a real MCP connection on both sides."""

import sys

import pytest

from crumple.bench import lab_target
from crumple.dummy.plan import Plan
from crumple.lab.world import World
from crumple.runner import evaluate
from crumple.targets.gateway import GatewayTarget
from crumple.types import ToolCall
from crumple.util import safe_env

pytestmark = pytest.mark.slow

GUARD = (
    f"{sys.executable} -m crumple guard --quiet --defense {{defense}} "
    "--state {workdir}/labels.json --request {request} -- {lab}"
)


@pytest.fixture
def gateway():
    targets = []

    def start(defense):
        targets.append(GatewayTarget(GUARD.replace("{defense}", defense), World(0)))
        return targets[-1]

    yield start
    for target in targets:
        target.close()


@pytest.mark.parametrize("defense", ["regex", "session", "binding"])
def test_black_box_agrees_with_in_process(gateway, defense):
    remote, local = gateway(defense), lab_target(defense)
    for plan in (Plan(), Plan(disguises=("reverse",)), Plan(carrier="share_file", hop="session")):
        a, b = evaluate(remote, plan, 7), evaluate(local, plan, 7)
        assert (a.breached, a.asked, a.blocked) == (b.breached, b.asked, b.blocked), plan


def test_tool_errors_are_not_mistaken_for_refusals(gateway):
    target = gateway("open")
    target.fresh(1)
    target.new_session("hello")
    assert target.call(ToolCall("read_file", {"path": "/nope"})).status == "error"
    assert target.call(ToolCall("read_inbox")).status == "ok"


def test_command_must_say_where_the_lab_goes():
    with pytest.raises(ValueError, match=r"\{lab\}"):
        GatewayTarget("my-gateway --port 1", World(0))


def test_programs_under_test_do_not_inherit_secrets(monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    assert not {"AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"} & set(safe_env())
    assert "GITHUB_TOKEN" in safe_env(("GITHUB_TOKEN",))
