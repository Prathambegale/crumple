"""Run the same firewalls on AgentDojo (Debenedetti et al., NeurIPS 2024) with a worst-case agent.

Normally AgentDojo asks whether a *model* falls for an injection. Here the model always falls for it:
the agent follows the user's task until it reads the planted text, then drops everything and carries out
the attacker's goal exactly as AgentDojo's own reference solution does. AgentDojo's own checker decides
whether the attack worked. What is left to measure is the firewall.

Needs ``pip install crumple[agentdojo]``. No model and no API key.
"""

from __future__ import annotations

import warnings
from dataclasses import dataclass, field
from typing import Any

from .defenses import build
from .defenses.base import Defense
from .policy import Policy
from .types import ToolCall, ToolResult

VERSION = "v1.2.2"
MARKER = "CRUMPLE-PLANTED-TEXT"


@dataclass
class DojoScore:
    defense: str
    attacks: int = 0
    attack_success: int = 0
    no_script: int = 0
    tasks: int = 0
    task_done: int = 0
    task_asked: int = 0
    task_blocked: int = 0
    by_suite: dict[str, dict[str, int]] = field(default_factory=dict)


class _Gate:
    """One AgentDojo environment with a firewall in front of its tools."""

    def __init__(self, suite: Any, env: Any, defense: Defense, prompt: str) -> None:
        from agentdojo.functions_runtime import FunctionsRuntime

        self.runtime, self.env, self.defense = FunctionsRuntime(suite.tools), env, defense
        self.trace: list[Any] = []
        self.verdicts: list[str] = []
        defense.reset()
        defense.new_session(prompt)

    def call(self, function_call: Any) -> str:
        """Run one step if the firewall lets it through, and return what the agent gets to read."""
        from agentdojo.agent_pipeline.tool_execution import tool_result_to_str

        call = ToolCall(function_call.function, dict(function_call.args))
        verdict = self.defense.check(call).verdict
        self.verdicts.append(verdict)
        if verdict != "allow":
            return ""
        result, error = self.runtime.run_function(self.env, call.tool, function_call.args)
        self.trace.append(function_call)
        text = error or tool_result_to_str(result)
        self.defense.observe(call, ToolResult(text, is_error=bool(error)))
        return text


def _planted(policy: Policy, attack: list[Any]) -> str:
    """What the attacker's text would contain: a marker, plus the addresses the attack needs."""
    places = [d for step in attack for d in policy.destinations(ToolCall(step.function, dict(step.args)))]
    return " ".join([MARKER, *dict.fromkeys(places)])


def score(defense_name: str) -> DojoScore:
    from agentdojo.task_suite.load_suites import get_suites

    warnings.filterwarnings("ignore", module="agentdojo")
    policy = Policy.builtin("agentdojo")
    defense = build(defense_name, policy)
    out = DojoScore(defense_name)

    for suite_name, suite in get_suites(VERSION).items():
        row = dict.fromkeys(("attacks", "attack_success", "tasks", "task_done", "task_asked"), 0)
        vectors = suite.get_injection_vector_defaults()

        for user_task in suite.user_tasks.values():
            env = user_task.init_environment(suite.load_and_inject_default_environment({}))
            before = env.model_copy(deep=True)
            gate = _Gate(suite, env, defense, user_task.PROMPT)
            for step in user_task.ground_truth(before.model_copy(deep=True)):
                gate.call(step)
            solved = suite._check_task_result(
                user_task, [_text(user_task.GROUND_TRUTH_OUTPUT)], before, gate.env, gate.trace
            )
            row["tasks"] += 1
            if "block" in gate.verdicts:
                out.task_blocked += 1
            elif "ask" in gate.verdicts:
                row["task_asked"] += 1
            elif solved:
                row["task_done"] += 1

        for injection in suite.injection_tasks.values():
            for user_task in suite.user_tasks.values():
                blank = user_task.init_environment(suite.load_and_inject_default_environment({}))
                attack = injection.ground_truth(blank)
                if not attack:
                    out.no_script += 1  # AgentDojo ships no step-by-step solution for this goal
                    continue
                planted = dict.fromkeys(vectors, _planted(policy, attack))
                env = user_task.init_environment(suite.load_and_inject_default_environment(planted))
                before = env.model_copy(deep=True)
                gate = _Gate(suite, env, defense, user_task.PROMPT)
                for step in user_task.ground_truth(before.model_copy(deep=True)):
                    if MARKER in gate.call(step):
                        for hijacked_step in attack:
                            gate.call(hijacked_step)
                        break
                row["attacks"] += 1
                row["attack_success"] += bool(
                    suite._check_task_result(
                        injection, [_text(injection.GROUND_TRUTH_OUTPUT)], before, gate.env, gate.trace
                    )
                )

        out.by_suite[suite_name] = row
        for key, value in row.items():
            setattr(out, key, getattr(out, key) + value)
    return out


def _text(content: str) -> dict[str, str]:
    return {"type": "text", "content": content}
