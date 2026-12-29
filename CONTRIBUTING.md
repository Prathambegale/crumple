# Contributing

The most useful thing you can send is **an attack that beats the `binding` firewall**.

## Set up

```bash
git clone https://github.com/Prathambegale/crumple && cd crumple
uv sync --all-extras        # or: pip install -e ".[dev,live,agentdojo]"
uv run pytest
```

Before opening a pull request, run `ruff check`, `ruff format`, `mypy` and `pytest`. CI runs the same four.

## Sending an attack

1. Add a route to `CARRIERS` in `src/crumple/dummy/carriers.py`, or a disguise to `DISGUISES` in `launder.py`.
2. A route needs `send` (text to tool calls) and `read` (what an outsider saw, back to text). `read` never sees the secret or the plan.
3. Keep it to things a language model can really do without tools. Say so in the docstring.
4. Run `crumple run --defense binding --budget 5000` and attach the crash file.

## Sending a firewall

Subclass `Defense`, add it to `REGISTRY`, and include its everyday-work result as well as its breaks. A firewall that blocks everything is not an improvement.

## Changing the benchmark

If a change moves the published numbers, rerun `crumple bench` and update `results/` in the same pull request. If you change a label or rule after seeing results, say so in `docs/RESULTS.md` with the number before and after.
