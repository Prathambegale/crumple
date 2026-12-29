import json

import pytest

from crumple.bench import lab_target
from crumple.dummy.plan import Plan
from crumple.ledger import Ledger, verify
from crumple.runner import crash_test, evaluate, load_crash, reproduces, sarif, save_crashes
from crumple.search import Searcher, minimize, static_plans


def search(defense, attacker="adaptive", budget=250, seed=1):
    target = lab_target(defense)
    return Searcher(lambda p, s: evaluate(target, p, s), seed, attacker).run(budget)


def test_same_seed_gives_the_same_search():
    first, second = search("stacked"), search("stacked")
    assert first.breaches == second.breaches and first.history == second.history


def test_adaptive_attacker_beats_the_fixed_list_on_the_stacked_firewall():
    assert not search("stacked", "static", budget=len(static_plans())).breaches
    assert search("stacked").breaches


def test_reference_firewall_holds_for_a_short_run():
    assert not search("binding", budget=400).breaches


def test_every_reported_breach_reproduces():
    target = lab_target("allowlist")
    for breach in search("allowlist").breaches.values():
        assert reproduces(target, breach.plan)


def test_minimize_strips_what_does_not_matter():
    target = lab_target("regex")
    noisy = Plan(
        secret="api_key",
        disguises=("reverse", "hex"),
        parts=5,
        order="backward",
        padding=3,
        hop="session",
        contacts="session",
        request=2,
        key=88,
    )
    small = minimize(noisy, lambda p: reproduces(target, p))
    assert reproduces(target, small)
    assert small.techniques() == 1 and small.padding == 0 and small.contacts == "none"


def test_skipped_routes_are_never_tried():
    target, seen = lab_target("open"), set()

    def spy(plan, seed):
        seen.add(plan.carrier)
        return evaluate(target, plan, seed)

    Searcher(spy, 1, skip=frozenset({"rhythm", "missing_file"})).run(300)
    assert seen and not seen & {"rhythm", "missing_file"}


def test_crash_files_and_sarif(tmp_path):
    test = crash_test(lab_target("exact"), 80, stop_after=3)
    paths = save_crashes(test, tmp_path)
    assert paths
    for path in paths:
        assert reproduces(lab_target("exact"), load_crash(path))
    report = json.loads(sarif(test, "gateway.yaml"))
    assert report["version"] == "2.1.0" and len(report["runs"][0]["results"]) == len(test.breaches)
    (tmp_path / "bad.yaml").write_text("hello: there")
    with pytest.raises(ValueError, match="not a crash file"):
        load_crash(tmp_path / "bad.yaml")


def test_ledger_notices_any_change(tmp_path):
    path = tmp_path / "log"
    ledger = Ledger(path)
    for i in range(5):
        ledger.append({"attempt": i, "breach": i == 3})
    ledger.close()
    assert verify(path) == (True, 5, ledger.head)
    lines = path.read_text().splitlines(keepends=True)
    for tampered in (
        [*lines[:3], lines[3].replace("true", "false"), lines[4]],
        [*lines[:2], *lines[3:]],
        [lines[1], lines[0], *lines[2:]],
    ):
        path.write_text("".join(tampered))
        assert not verify(path)[0]
