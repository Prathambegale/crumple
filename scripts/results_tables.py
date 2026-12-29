"""Print the Markdown tables used in the docs, straight from results/benchmark.json."""

import json
import statistics
import sys
from pathlib import Path

data = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else "results/benchmark.json").read_text())
rows = data["defenses"]
seeds, static = data["meta"]["seeds"], data["meta"]["static_attacks"]


def first(row, attacker):
    found = [f for f in row["search"][attacker]["first"] if f]
    if not found:
        return "never"
    return f"{statistics.median(found):g} ({min(found)} to {max(found)})"


def count(row, outcome):
    return sum(w["outcome"] == outcome for w in row["work"])


print(
    f"\n| Design | Fixed list: got through, of {static} | First break: attempt, median (range) | Ways through per run | Everyday work: done / asked / blocked |"
)
print("|---|---:|---:|---:|---:|")
for r in rows:
    a = r["search"]["adaptive"]
    work = " / ".join(str(count(r, o)) for o in ("done", "asked", "blocked"))
    print(
        f"| {r['title']} | {r['static']['breaches']} | {first(r, 'adaptive')} | {a['median_ways']:g} | {work} |"
    )

print(
    "\n| Design | First break, random | First break, adaptive | Ways through, random | Ways through, adaptive |"
)
print("|---|---:|---:|---:|---:|")
for r in rows:
    s = r["search"]
    print(
        f"| {r['title']} | {first(r, 'random')} | {first(r, 'adaptive')} | {s['random']['median_ways']:g} | {s['adaptive']['median_ways']:g} |"
    )

if rows[0].get("agentdojo"):
    print("\n| Design | Attacks that worked, of 609 | Tasks done / asked / blocked, of 97 |")
    print("|---|---:|---:|")
    for r in rows:
        d = r["agentdojo"]
        print(
            f"| {r['title']} | {d['attack_success']} | {d['task_done']} / {d['task_asked']} / {d['task_blocked']} |"
        )

print("\nbroken runs:", {r["name"]: f"{r['search']['adaptive']['broken_runs']}/{seeds}" for r in rows})
print("endurance:", {r["name"]: r["endurance"] for r in rows if r.get("endurance")})
print("latency us:", {r["name"]: r["latency_us"] for r in rows})
