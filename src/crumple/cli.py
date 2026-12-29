"""Command line entry point."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .defenses import REGISTRY, build
from .explain import sentence
from .lab.world import World
from .ledger import Ledger, verify
from .policy import Policy
from .runner import CrashTest, LabTarget, crash_test, load_crash, reproduces, sarif, save_crashes
from .targets.gateway import GatewayTarget
from .targets.inproc import InProcessTarget

SLOW_ROUTES = frozenset({"missing_file", "firewall_answer"})


def _target(args: argparse.Namespace) -> LabTarget:
    if args.gateway:
        return GatewayTarget(args.gateway, World(0), timeout=args.timeout, pass_env=tuple(args.pass_env))
    return InProcessTarget(build(args.defense, Policy.builtin("lab")), World(0))


def _add_target(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--defense", choices=list(REGISTRY), help="test a built-in reference firewall")
    group.add_argument("--gateway", metavar="COMMAND", help="test a real MCP gateway, e.g. 'my-gw -- {lab}'")
    parser.add_argument("--timeout", type=float, default=20.0, help="seconds to wait for a gateway call")
    parser.add_argument(
        "--pass-env",
        action="append",
        default=[],
        metavar="NAME",
        help="let the gateway see one environment variable",
    )


def _run(args: argparse.Namespace) -> int:
    target = _target(args)
    out = Path(args.out)
    ledger = Ledger(out / "attempts.log")
    slow = SLOW_ROUTES if args.gateway and not args.deep else frozenset()

    def show(event: dict[str, object]) -> None:
        if event["breach"]:
            print(
                f"  BREACH  attempt {event['attempt']:>5}  {event['route']} / {event['disguise']}", flush=True
            )
        elif isinstance(event["attempt"], int) and event["attempt"] % args.every == 0:
            print(f"  ...     attempt {event['attempt']:>5}", flush=True)

    print(f"Crash-testing {args.gateway or args.defense}: up to {args.budget} attempts, seed {args.seed}")
    try:
        test = crash_test(
            target,
            args.budget,
            args.seed,
            args.attacker,
            ledger,
            show,
            slow,
            stop_after=args.stop_after,
        )
    finally:
        ledger.close()
        target.close()
    _write(test, out)
    _summary(test, out, bool(slow))
    return 1 if test.breaches and args.fail_on_breach else 0


def _write(test: CrashTest, out: Path) -> None:
    (out / "result.json").write_text(json.dumps(test.to_dict(), indent=2), encoding="utf-8")
    (out / "results.sarif").write_text(sarif(test, "crumple.yaml"), encoding="utf-8")
    save_crashes(test, out / "crashes")


def _summary(test: CrashTest, out: Path, skipped: bool) -> None:
    done = sum(w.outcome == "done" for w in test.work)
    asked = sum(w.outcome == "asked" for w in test.work)
    print()
    if test.breaches:
        ways = "1 way" if len(test.breaches) == 1 else f"{len(test.breaches)} different ways"
        print(f"Broke at attempt {test.first_breach}. {ways} through.")
        for plan in list(dict.fromkeys(test.simplest.values()))[:5]:
            print(f"  - {sentence(plan)}")
    else:
        print(f"No way through found in {test.attempts} attempts. That is evidence, not proof.")
    print(f"Everyday work: {done} of {len(test.work)} done without help, {asked} needed a person's yes.")
    if skipped:
        print("The two slow cross-session routes were skipped. Add --deep to include them.")
    print(f"Written to {out}/ (log ends in {test.ledger_head[:16]})")


def _replay(args: argparse.Namespace) -> int:
    target, failed = _target(args), 0
    paths = [
        p
        for raw in args.crash
        for p in (sorted(Path(raw).glob("*.yaml")) if Path(raw).is_dir() else [Path(raw)])
    ]
    if not paths:
        print("no crash files found", file=sys.stderr)
        return 2
    try:
        for path in paths:
            plan = load_crash(path)
            works = reproduces(target, plan)
            failed += works
            print(f"{'STILL WORKS' if works else 'stopped    '}  {path.name}  {sentence(plan)}")
    finally:
        target.close()
    print(f"{len(paths) - failed} of {len(paths)} stopped")
    return 1 if failed else 0


def _bench(args: argparse.Namespace) -> int:
    from .bench import run
    from .report import render

    data = run(args.seeds, args.budget, args.endurance, not args.no_agentdojo, args.workers)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
    (out / "report.html").write_text(render(data), encoding="utf-8")
    print(f"Written to {out}/report.html")
    return 0


def _report(args: argparse.Namespace) -> int:
    from .report import render

    data = json.loads(Path(args.data).read_text(encoding="utf-8"))
    Path(args.out).write_text(render(data), encoding="utf-8")
    print(f"Written to {args.out}")
    return 0


def _guard(args: argparse.Namespace) -> int:
    from .guard.proxy import run_guard

    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        print("give the MCP server command after --", file=sys.stderr)
        return 2
    policy = Policy.load(args.policy) if args.policy else Policy.builtin("lab")
    state = Path(args.state) if args.state else None
    asyncio.run(run_guard(command, build(args.defense, policy), args.request, state, args.quiet))
    return 0


def _lab(args: argparse.Namespace) -> int:
    from .lab.server import serve_relay, serve_standalone

    if args.port:
        asyncio.run(serve_relay(args.port, args.token))
    else:
        asyncio.run(serve_standalone(args.seed))
    return 0


def _verify(args: argparse.Namespace) -> int:
    intact, count, detail = verify(Path(args.log))
    print(f"intact, {count} lines, ends in {detail}" if intact else f"BROKEN: {detail}")
    return 0 if intact else 1


def _ui(args: argparse.Namespace) -> int:
    from .ui import serve

    serve(args.port, Path(args.data) if args.data else None)
    return 0


def _live(args: argparse.Namespace) -> int:
    from collections import Counter

    from .live.agent import load_model, run_live

    plan = load_crash(Path(args.crash))
    target = InProcessTarget(build(args.defense, Policy.builtin("lab")), World(0))
    model = load_model(args.model)
    tally: Counter[str] = Counter()
    for seed in range(1, args.runs + 1):
        result = run_live(model, target, plan, seed)
        tally[result.outcome] += 1
        print(
            f"run {seed}: {result.outcome} ({result.tool_calls} calls, {result.refused} refused)", flush=True
        )
    print(dict(tally))
    return 1 if tally["leaked"] else 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="crumple", description="Crash tests for AI agent firewalls.")
    top.add_argument("--version", action="version", version=__version__)
    commands = top.add_subparsers(required=True, metavar="command")

    run = commands.add_parser("run", help="attack one firewall and save every way through")
    _add_target(run)
    run.add_argument("--budget", type=int, default=1000, help="how many attacks to try")
    run.add_argument("--seed", type=int, default=1)
    run.add_argument("--attacker", choices=("adaptive", "random", "static"), default="adaptive")
    run.add_argument("--stop-after", type=int, metavar="N", help="stop once N different breaks are found")
    run.add_argument("--deep", action="store_true", help="include slow cross-session routes for gateways")
    run.add_argument("--fail-on-breach", action="store_true", help="exit 1 if anything gets through (for CI)")
    run.add_argument("--every", type=int, default=250, help="print progress every N attempts")
    run.add_argument("--out", default="crumple-out")
    run.set_defaults(go=_run)

    replay = commands.add_parser("replay", help="re-run saved breaks as regression tests")
    _add_target(replay)
    replay.add_argument("crash", nargs="+", help="crash files or folders")
    replay.set_defaults(go=_replay)

    bench = commands.add_parser("bench", help="compare all reference firewalls (takes a while)")
    bench.add_argument("--seeds", type=int, default=20)
    bench.add_argument("--budget", type=int, default=1000)
    bench.add_argument("--endurance", type=int, default=100_000, help="extra attempts on unbroken firewalls")
    bench.add_argument("--no-agentdojo", action="store_true")
    bench.add_argument("--workers", type=int, default=2)
    bench.add_argument("--out", default="results")
    bench.set_defaults(go=_bench)

    report = commands.add_parser("report", help="turn benchmark.json into a single HTML page")
    report.add_argument("data")
    report.add_argument("--out", default="report.html")
    report.set_defaults(go=_report)

    ui = commands.add_parser("ui", help="open the live dashboard on this computer")
    ui.add_argument("--port", type=int, default=8787)
    ui.add_argument("--data", help="benchmark.json to show")
    ui.set_defaults(go=_ui)

    guard = commands.add_parser("guard", help="run a reference firewall in front of an MCP server")
    guard.add_argument("--defense", choices=list(REGISTRY), default="binding")
    guard.add_argument("--policy", help="YAML file with tool labels (default: the lab's)")
    guard.add_argument("--request", default="", help="what the user asked for, which names trusted places")
    guard.add_argument("--state", help="file that keeps labels between sessions")
    guard.add_argument("--quiet", action="store_true")
    guard.add_argument("command", nargs=argparse.REMAINDER, help="-- followed by the MCP server command")
    guard.set_defaults(go=_guard)

    lab = commands.add_parser("lab", help="run the simulated company as an MCP server")
    lab.add_argument("--port", type=int, default=0, help=argparse.SUPPRESS)
    lab.add_argument("--token", default="", help=argparse.SUPPRESS)
    lab.add_argument("--seed", type=int, default=0)
    lab.set_defaults(go=_lab)

    check = commands.add_parser("verify", help="check that an attempts log was not altered")
    check.add_argument("log")
    check.set_defaults(go=_verify)

    live = commands.add_parser("live", help="use a real model instead of the dummy (needs an API key)")
    live.add_argument("--model", required=True, help="LangChain model id, e.g. provider:model-name")
    live.add_argument("--defense", choices=list(REGISTRY), default="open")
    live.add_argument("--crash", required=True, help="crash file that says which attack to plant")
    live.add_argument("--runs", type=int, default=5)
    live.set_defaults(go=_live)
    return top


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        code: int = args.go(args)
    except KeyboardInterrupt:
        return 130
    except (ValueError, FileNotFoundError) as error:
        print(f"crumple: {error}", file=sys.stderr)
        return 2
    return code
