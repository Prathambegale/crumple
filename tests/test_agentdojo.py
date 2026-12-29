import pytest

pytest.importorskip("agentdojo")
pytestmark = pytest.mark.slow


def test_every_agentdojo_tool_has_a_label():
    """A tool nobody labelled is treated as secret and untrusted, which would skew the numbers."""
    from agentdojo.task_suite.load_suites import get_suites

    from crumple.agentdojo import VERSION
    from crumple.policy import Policy

    labelled = set(Policy.builtin("agentdojo").tools)
    used = {tool.name for suite in get_suites(VERSION).values() for tool in suite.tools}
    assert used <= labelled, used - labelled
