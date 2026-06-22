# Contributing

Thanks for your interest in `findings-aggregator`.

## Design

- **Standard library only** - `json`, `html`, `collections`. No deps.
- **Pure core.** `ingest` (JSON -> `Finding`s), `report` (`Finding`s -> Markdown/HTML)
  and `model` are all pure; the CLI is the only layer that reads/writes files.
- **Adapters live in `ingest.py`.** To support a new tool's `--json`, add a shape
  detector + mapping there and a test in `tests/test_ingest.py`. Prefer teaching
  the tool to emit the normalized schema (`{"source","findings":[...]}`) over a
  bespoke adapter when you can.
- **HTML is escaped.** Finding text is attacker-influenced (it can contain a
  payload), so everything goes through `html.escape`. There's a test for it -
  keep it green.

## Dev

```bash
PYTHONPATH=src pytest -q
ruff check .
```

CI runs ruff, bandit, compileall, pytest and a demo aggregation of `examples/`.
