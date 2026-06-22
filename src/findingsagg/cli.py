"""CLI: merge several scanners' JSON output into one Markdown / HTML report.

    findings-agg gha.json jwt.json                 # Markdown to stdout
    findings-agg *.json -o report.md --html report.html
    findings-agg scan.json --fail-on high          # exit 1 if any HIGH+

Each input is one tool's --json output; formats are auto-detected (see ingest).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .ingest import dedupe, ingest
from .model import Severity, parse_severity
from .report import render_html, render_markdown


def _load_findings(paths: list[str]) -> list:
    findings = []
    for p in paths:
        path = Path(p)
        try:
            obj = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[ERROR] cannot read {p}: {exc}", file=sys.stderr)
            raise
        findings.extend(ingest(obj, filename=path.name))
    return dedupe(findings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="findings-agg",
        description="Aggregate security scanners' JSON output into one unified report.",
    )
    parser.add_argument("inputs", nargs="+", help="JSON files produced by scanners (--json output)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the Markdown report to FILE")
    parser.add_argument("--html", metavar="FILE", help="also write an HTML report to FILE")
    parser.add_argument("--title", default="Security Findings Report", help="report title")
    parser.add_argument("--fail-on", metavar="SEV", default=None,
                        help="exit 1 if any finding is at or above this severity (e.g. high)")
    args = parser.parse_args(argv)

    try:
        findings = _load_findings(args.inputs)
    except (OSError, json.JSONDecodeError):
        return 2

    markdown = render_markdown(findings, title=args.title)
    if args.output:
        Path(args.output).write_text(markdown, encoding="utf-8")
        print(f"[OK] wrote {args.output} ({len(findings)} finding(s))")
    else:
        sys.stdout.write(markdown)

    if args.html:
        Path(args.html).write_text(render_html(findings, title=args.title), encoding="utf-8")
        print(f"[OK] wrote {args.html}")

    if args.fail_on:
        threshold = parse_severity(args.fail_on)
        worst = max((f.severity for f in findings), default=Severity.INFO)
        if findings and worst >= threshold:
            print(f"[FAIL] worst severity {worst.name} >= {threshold.name}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
