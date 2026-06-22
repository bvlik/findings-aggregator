"""Render normalized findings into a unified Markdown or HTML report."""
from __future__ import annotations

import html
from collections import Counter

from .model import Finding, Severity

_SEV_ORDER = sorted(Severity, reverse=True)  # CRITICAL .. INFO
_SEV_COLOR = {
    Severity.CRITICAL: "#7b1fa2",
    Severity.HIGH: "#c62828",
    Severity.MEDIUM: "#ef6c00",
    Severity.LOW: "#2e7d32",
    Severity.INFO: "#546e7a",
}


def summarize(findings: list[Finding]) -> dict:
    """Counts by severity and by source, plus the total."""
    by_sev = Counter(f.severity for f in findings)
    by_src = Counter(f.source for f in findings)
    return {
        "total": len(findings),
        "by_severity": {s: by_sev.get(s, 0) for s in _SEV_ORDER},
        "by_source": dict(sorted(by_src.items())),
    }


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, f.source, f.rule_id, f.location or ""))


def render_markdown(findings: list[Finding], *, title: str = "Security Findings Report") -> str:
    s = summarize(findings)
    lines = [f"# {title}", ""]
    lines.append(f"**{s['total']}** finding(s) from **{len(s['by_source'])}** source(s).")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|------:|")
    for sev in _SEV_ORDER:
        count = s["by_severity"][sev]
        if count:
            lines.append(f"| {sev.name} | {count} |")
    lines.append("")
    lines.append("| Source | Count |")
    lines.append("|--------|------:|")
    for src, count in s["by_source"].items():
        lines.append(f"| {src} | {count} |")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not findings:
        lines.append("_No findings._")
        return "\n".join(lines) + "\n"
    current = None
    for f in _sorted(findings):
        if f.severity != current:
            current = f.severity
            lines.append(f"### {current.name}")
            lines.append("")
        loc = f" _({f.location})_" if f.location else ""
        rid = f"`{f.rule_id}` " if f.rule_id else ""
        lines.append(f"- **[{f.source}]** {rid}{f.message}{loc}")
    lines.append("")
    return "\n".join(lines) + "\n"


def render_html(findings: list[Finding], *, title: str = "Security Findings Report") -> str:
    s = summarize(findings)
    rows = []
    for f in _sorted(findings):
        color = _SEV_COLOR[f.severity]
        rows.append(
            "<tr>"
            f'<td><span class="sev" style="background:{color}">{f.severity.name}</span></td>'
            f"<td>{html.escape(f.source)}</td>"
            f"<td>{html.escape(f.rule_id)}</td>"
            f"<td>{html.escape(f.message)}</td>"
            f"<td>{html.escape(f.location or '')}</td>"
            "</tr>"
        )
    summary_cells = "".join(
        f'<span class="pill" style="background:{_SEV_COLOR[sev]}">{sev.name}: {s["by_severity"][sev]}</span>'
        for sev in _SEV_ORDER if s["by_severity"][sev]
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
 body{{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:2rem;color:#1a2027;background:#f5f7fa}}
 h1{{margin:0 0 .25rem}}
 .meta{{color:#546e7a;margin-bottom:1rem}}
 .pill,.sev{{color:#fff;border-radius:10px;padding:2px 10px;font-size:.8rem;font-weight:600}}
 .pill{{margin-right:.4rem;display:inline-block}}
 table{{border-collapse:collapse;width:100%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.1)}}
 th,td{{text-align:left;padding:.55rem .7rem;border-bottom:1px solid #eceff1;vertical-align:top}}
 th{{background:#0070ad;color:#fff;font-weight:600}}
 tr:hover td{{background:#f0f6fb}}
</style></head><body>
<h1>{html.escape(title)}</h1>
<div class="meta">{s['total']} finding(s) from {len(s['by_source'])} source(s)</div>
<div style="margin-bottom:1rem">{summary_cells}</div>
<table>
<thead><tr><th>Severity</th><th>Source</th><th>Rule</th><th>Message</th><th>Location</th></tr></thead>
<tbody>
{chr(10).join(rows) if rows else '<tr><td colspan="5">No findings.</td></tr>'}
</tbody>
</table>
</body></html>
"""
