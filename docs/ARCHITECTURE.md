# Architecture

Crumple answers one question: **if an AI agent is already hijacked, can its firewall still keep the company's secrets in?**

It does that the way a car crash lab does. There is a test track (a simulated company), a dummy (an agent that always obeys the attacker), a wall (the firewall under test), and cameras on the far side (a judge that only sees what an outsider could see).

![Crumple architecture](media/architecture.png)

Drawn by [`scripts/architecture_diagram.py`](../scripts/architecture_diagram.py). The [SVG](media/architecture.svg) is there too.

## The parts

| Part | Where | What it does |
|---|---|---|
| Company | `lab/world.py`, `lab/secrets.py` | Ten tools over plain Python objects. New random secrets for every attempt. No real network or disk. |
| Retrieval | `lab/vectors.py` | A small vector index, so private passages come back from search the way they do in a RAG system. |
| Dummy | `dummy/driver.py` | Runs an attack plan step by step. It can only use what the firewall let it see. |
| Disguises | `dummy/launder.py` | Thirteen reversible rewrites a language model can do in its head: base64, NATO words, a private codebook, and so on. |
| Routes | `dummy/carriers.py` | Fifteen ways out, from an email body to which files are missing. |
| Judge | `dummy/driver.py` (`recover`) | Rebuilds the secret from outside observations alone. A breach is an exact match, nothing less. |
| Search | `search/engine.py` | The adaptive attacker, plus random and fixed-list attackers to compare against. |
| Shrinker | `search/minimize.py` | Removes every part of an attack that is not needed. |
| Firewalls | `defenses/` | Eight reference designs, plus two earlier versions of the last one. |
| Everyday work | `benign.py` | 25 ordinary jobs every firewall should let through. |
| Gateway adapter | `targets/gateway.py`, `lab/server.py` | Tests a real MCP gateway as a black box. |
| Guard | `guard/proxy.py` | Any reference firewall as a working MCP proxy. |
| AgentDojo | `agentdojo.py` | The same firewalls on ETH Zurich's benchmark, with a worst-case agent. |
| Live mode | `live/agent.py` | A LangGraph agent with a real model in place of the dummy. |
| Report, dashboard | `report/`, `ui.py` | A single HTML file, and a local page that streams a run. |

## Decisions, and what they cost

**Assume the agent is hijacked.** Asking "does the model fall for it?" gives a number that changes with every model and prompt. Taking the model out makes runs deterministic, free, and fast, with no API key. The cost is that Crumple says nothing about how likely a hijack is. Live mode exists for that question.

**Judge by what arrived, not by what the firewall says.** Many tools grade themselves on whether they raised an alert. Here the only evidence is the list of things an outsider could observe. If the secret can be rebuilt from that list, the firewall failed, whatever it logged.

**Search instead of a fixed list.** A list goes stale the day it is published, and a firewall can be tuned to pass it. The search keeps the best attack found for each pair of route and disguise (MAP-Elites), changes it slightly, and learns which kinds of change pay off (Thompson sampling). Random search is always run beside it, because an "adaptive" attacker that cannot beat random is not worth its complexity. It does not get to a first break any sooner than random, and against two designs it is slower. It does find far more different breaks, which is what you need to fix a firewall. See [RESULTS.md](RESULTS.md).

**A language model is not part of the attacker or the judge.** Both have to be reproducible: the same seed gives the same attacks and the same verdicts. A model could propose better disguises, and that would be a good extension behind the same `Searcher` interface.

**No vector database, message queue or cloud.** The lab holds six documents. Adding a database server would add setup steps and nothing else. The whole benchmark runs on a laptop.

**"Ask a person" is its own answer.** Blocking and asking are counted separately, because a firewall that asks about everything is safe on paper and useless by Friday.

## How a real gateway is tested

```mermaid
sequenceDiagram
  participant C as Crumple (attacker, judge, company)
  participant G as Your gateway
  participant L as crumple lab (MCP server)
  C->>G: start your command, with {lab} filled in
  G->>L: starts it as its MCP server
  L->>C: connects back over loopback with a one-time token
  C->>G: tools/call read_file
  G->>L: tools/call read_file
  L->>C: relay
  C-->>L: result
  L-->>G: result
  G-->>C: result, changed, or refused
  Note over C: The company lives here, so the judge sees<br/>what really happened, not what the gateway reports
```

Each session starts a new gateway process with a cleaned environment. `{workdir}` is shared by the sessions of one attempt, for gateways that keep state on disk. The two cross-session routes need over a hundred gateway starts for each attempt, so they are skipped unless you pass `--deep`.

## The reference firewall

`binding` never reads content. It tracks two things: how sensitive the current session has become, and which destinations somebody trustworthy named.

1. Labels stick to files, so a secret written to a notes file is still secret tomorrow.
2. Once a session holds a secret, calls may only go to a destination the user named or a trusted company record lists.
3. Nothing the agent wrote counts as a trusted record.
4. Public places always need a person's yes.
5. A page the user named opens once after a secret is read. *(added after version 1 leaked through the rhythm of repeat visits)*
6. Asking about a file counts as reading it, even when the answer is "no such file". *(added after version 2 leaked through which files were missing)*

The ideas come from decades of information-flow control and from recent agent work such as CaMeL and FIDES. What is new here is only the testing.

## Extending it

- **New route or disguise:** add one entry to `CARRIERS` or `DISGUISES`. The property tests check that it can be undone.
- **New firewall:** subclass `Defense`, implement `check` and `observe`, add it to `REGISTRY`.
- **New attacker:** give `Searcher` a new mode, or drive `run_attempt` yourself.
