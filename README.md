<div align="center">

# 📊 findings-aggregator

**One unified report from all your security scanners.**

Feed it the `--json` output of github-actions-auditor, jwt-inspector, an AWS audit —
anything that emits findings — and get a single severity-ranked **Markdown + HTML**
report. Auto-detects each tool's format, de-duplicates, and gates CI on severity.

[![CI](https://github.com/bvlik/findings-aggregator/actions/workflows/ci.yml/badge.svg)](https://github.com/bvlik/findings-aggregator/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.10+-0A1929?style=for-the-badge&logo=python&logoColor=12ABDB)
![Deps](https://img.shields.io/badge/Dependencies-none-success?style=for-the-badge)

</div>

> 🧩 **The glue of the toolkit.** It turns a pile of separate scanners into one
> coherent posture report.

---

## Why

Each scanner speaks its own JSON. Reviewers don't want five formats — they want
*one* ranked list of what's wrong and how bad it is. `findings-aggregator`
normalizes them into a shared model and renders a report you can drop in a PR
comment, a wiki, or a pipeline artifact.

```mermaid
flowchart LR
    A["gha-audit --json"] --> N["normalize<br/>(ingest.py)"]
    B["jwt-inspect --json"] --> N
    C["aws-audit --json"] --> N
    N --> D["dedupe + sort<br/>by severity"]
    D --> M["report.md"]
    D --> H["report.html"]
    D --> G["CI gate<br/>--fail-on high"]
```

## Install

```bash
git clone https://github.com/bvlik/findings-aggregator
cd findings-aggregator && pip install .
# or run straight from source:
PYTHONPATH=src python -m findingsagg scan1.json scan2.json
```

## Use

```console
$ findings-agg examples/*.json
# Security Findings Report

**7** finding(s) from **3** source(s).

## Summary

| Severity | Count |
|----------|------:|
| CRITICAL | 1 |
| HIGH | 3 |
| MEDIUM | 3 |
...
```

Write files and gate your pipeline on severity:

```bash
findings-agg *.json -o report.md --html report.html
findings-agg *.json --fail-on high        # exit 1 if any HIGH or CRITICAL
```

## Supported inputs

| Format | Shape | Auto-detected |
|--------|-------|:-------------:|
| **Normalized** | `{"source": "...", "findings": [{"severity","id","message","location"}]}` | ✅ |
| **github-actions-auditor** | `{"<path>": [{"rule","severity","message","location"}]}` | ✅ |
| **jwt-inspector** | `{"header","payload","findings":[{"code","severity","message"}]}` | ✅ |

Any new tool just needs to emit the **normalized** schema — no adapter required.
Severity labels are mapped leniently (`crit`/`critical`, `warning`/`medium`, …).

## HTML report

The HTML output is a self-contained page (inline CSS, severity-coloured pills and
rows) — open it in a browser or attach it as a CI artifact. All finding text is
HTML-escaped, since it can contain attacker-controlled payloads.

## License

MIT — see [LICENSE](LICENSE).
