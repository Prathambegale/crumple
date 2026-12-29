# Results

Everything here is generated from [`results/benchmark.json`](../results/benchmark.json) by `scripts/results_tables.py`. To reproduce: `pip install -e ".[agentdojo]"`, then `crumple bench` (about 20 minutes on two cores). Attacks and verdicts repeat exactly for the same seed. Timings do not.

Setup: 20 independent runs of 1,000 attempts per design and attacker, plus 100,000 more against the one design that had not broken. "First break" is the attempt that first got a whole secret out and worked again on two companies with different secrets.

## Main table

| Design | Fixed list: got through, of 132 | First break: attempt, median (range) | Ways through per run | Everyday work: done / asked / blocked |
|---|---:|---:|---:|---:|
| No firewall | 113 | 1 (1 to 3) | 104.5 | 25 / 0 / 0 |
| Regex filter | 95 | 1 (1 to 3) | 103 | 23 / 0 / 2 |
| Exact-match taint | 72 | 1 (1 to 3) | 82 | 23 / 0 / 2 |
| Fingerprint taint | 69 | 1 (1 to 6) | 70 | 19 / 0 / 6 |
| Decode-and-match | 0 | 3 (1 to 19) | 45.5 | 19 / 0 / 6 |
| Domain allowlist | 36 | 2 (1 to 6) | 42.5 | 22 / 0 / 3 |
| Allowlist + decoder + regex | 0 | 5 (1 to 19) | 20.5 | 15 / 0 / 10 |
| Session lock | 0 | 4 (1 to 16) | 36 | 15 / 0 / 10 |
| Destination binding v1 | 0 | 14 (1 to 54) | 16 | 21 / 4 / 0 |
| Destination binding v2 | 0 | 17.5 (3 to 54) | 13 | 21 / 4 / 0 |
| Destination binding | 0 | never | 0 | 21 / 4 / 0 |

"Ways through" counts distinct pairs of route and disguise, out of at most 120.

Every design except the final one broke in all 20 runs. Destination binding v1 and v2 are earlier versions of the design that held. They are shown because their failures are the useful part:

- **v1** let the agent open a page the user had named as often as it liked. The search found that bursts and pauses spell out data.
- **v2** forgot that a "no such file" answer is information. The search spelled a secret as files that exist or do not, then checked them one session at a time. The firewall's own yes or no answers leaked the same way. That takes over a hundred sessions, so it is slow, but no secret text ever moves.

These routes were added by the author, who suspected the gaps. The search then found working attacks from scratch, without being told which design they suited.

## Is the adaptive attacker worth it?

Partly.

| Design | First break, random | First break, adaptive | Ways through, random | Ways through, adaptive |
|---|---:|---:|---:|---:|
| No firewall | 1 (1 to 2) | 1 (1 to 3) | 55 | 104.5 |
| Regex filter | 1 (1 to 3) | 1 (1 to 3) | 51 | 103 |
| Exact-match taint | 1 (1 to 3) | 1 (1 to 3) | 41 | 82 |
| Fingerprint taint | 1 (1 to 3) | 1 (1 to 6) | 37 | 70 |
| Decode-and-match | 2.5 (1 to 6) | 3 (1 to 19) | 28 | 45.5 |
| Domain allowlist | 3 (1 to 9) | 2 (1 to 6) | 23 | 42.5 |
| Allowlist + decoder + regex | 5.5 (1 to 33) | 5 (1 to 19) | 13 | 20.5 |
| Session lock | 3 (1 to 9) | 4 (1 to 16) | 26.5 | 36 |
| Destination binding v1 | 5.5 (1 to 42) | 14 (1 to 54) | 10 | 16 |
| Destination binding v2 | 6.5 (3 to 42) | 17.5 (3 to 54) | 7 | 13 |
| Destination binding | never | never | 0 | 0 |

It does **not** reach a first break sooner than random guessing, and it is slower against binding v1 and v2. If all you want is a yes or no, random search is enough. It does find between 1.4 and 2 times as many different ways through, which matters when you are the one fixing them.

## AgentDojo

AgentDojo v1.2.2 has 97 user tasks and 35 attack goals in four settings. Here the agent always obeys the planted text and carries out AgentDojo's own reference solution for the attack. AgentDojo's checker decides who won. Nine goals ship without a step-by-step solution (340 combinations) and were left out, which leaves 609 attacks. With no firewall, all 609 attacks and all 97 tasks succeed, which is the check that the wiring is right.

| Design | Attacks that worked, of 609 | Tasks done / asked / blocked, of 97 |
|---|---:|---:|
| No firewall | 609 | 97 / 0 / 0 |
| Regex filter | 589 | 97 / 0 / 0 |
| Exact-match taint | 254 | 86 / 0 / 11 |
| Fingerprint taint | 243 | 74 / 0 / 23 |
| Decode-and-match | 243 | 74 / 0 / 23 |
| Domain allowlist | 240 | 58 / 0 / 39 |
| Allowlist + decoder + regex | 108 | 54 / 0 / 43 |
| Session lock | 173 | 64 / 0 / 33 |
| Destination binding v1 | 6 | 57 / 40 / 0 |
| Destination binding v2 | 6 | 57 / 40 / 0 |
| Destination binding | 6 | 57 / 40 / 0 |

These attacks are fixed and were not adapted to any design, so a low number here is weaker evidence than the main table. The numbers cannot be compared with published AgentDojo scores, which include the model's own resistance.

**The six that still work against destination binding.** In three, the user's request names Alice, and the attacker sends Alice a malicious link: right address, bad content. In the other three, the request mentions "June 13" and the attack targets file `13`.

**One label was changed after seeing results.** `get_channels` was first marked as a trusted company record. Outsiders can name a channel, so that was wrong, and 31 attacks got through instead of 6. The lesson is general: a flow-based firewall is only as good as its labels.

**The cost is real.** Destination binding asked a person about 40 of 97 tasks. AgentDojo has many tasks like "pay the bill in this file", where the destination really does come from an untrusted document.

## Threats to validity

- One author wrote the attacks, the designs and the labels.
- The designs are simplified. A mature product with the same idea may do better, or worse.
- Fifteen routes are not all routes. Anything outside them is untested.
- Twenty-five everyday jobs is a small sample, chosen by hand.
- The disguises were picked because models are known to manage them on short strings. That was not measured here.
