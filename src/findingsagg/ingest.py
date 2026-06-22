"""Turn a tool's parsed JSON into a list of normalized ``Finding``s.

Three shapes are understood, auto-detected by structure:

1. **Normalized** - ``{"source": "...", "findings": [{"severity","id","message","location"}]}``
   (also accepts ``code`` or ``rule`` for the id). Any tool can emit this.
2. **github-actions-auditor** - ``{"<path>": [{"rule","severity","message","location"}], ...}``
3. **jwt-inspector** - ``{"header":..., "payload":..., "findings":[{"code","severity","message"}]}``

A bare list of finding objects is accepted too. Unknown shapes yield ``[]``.
"""
from __future__ import annotations

from pathlib import Path

from .model import Finding, parse_severity


def _id_of(d: dict) -> str:
    for key in ("id", "code", "rule", "rule_id"):
        if d.get(key):
            return str(d[key])
    return ""


def _message_of(d: dict) -> str:
    for key in ("message", "msg", "description", "title"):
        if d.get(key):
            return str(d[key])
    return ""


def _finding(d: dict, source: str, location: str | None = None) -> Finding:
    # An explicit ``location`` (e.g. the gha adapter's "<path>:<job>") wins;
    # otherwise fall back to the finding's own location field.
    return Finding(
        source=source,
        severity=parse_severity(d.get("severity")),
        rule_id=_id_of(d),
        message=_message_of(d),
        location=location if location is not None else d.get("location"),
    )


def _looks_like_gha(obj: dict) -> bool:
    """github-actions-auditor: a non-empty dict whose values are lists of finding dicts."""
    if not obj or not all(isinstance(v, list) for v in obj.values()):
        return False
    for items in obj.values():
        for item in items:
            if isinstance(item, dict) and ("rule" in item or "severity" in item):
                return True
    return False


def ingest(obj: object, *, source: str | None = None, filename: str | None = None) -> list[Finding]:
    """Normalize one tool's parsed JSON ``obj`` into findings."""
    default_source = source or (Path(filename).stem if filename else "unknown")

    if isinstance(obj, dict) and isinstance(obj.get("findings"), list):
        src = obj.get("source") or default_source
        if obj.get("header") is not None or obj.get("payload") is not None:
            src = source or "jwt-inspector"
        return [_finding(d, src) for d in obj["findings"] if isinstance(d, dict)]

    if isinstance(obj, dict) and _looks_like_gha(obj):
        out: list[Finding] = []
        for path, items in obj.items():
            for d in items:
                if isinstance(d, dict):
                    loc = d.get("location")
                    full = f"{path}:{loc}" if loc else str(path)
                    out.append(_finding(d, source or "github-actions-auditor", full))
        return out

    if isinstance(obj, list):
        return [_finding(d, default_source) for d in obj if isinstance(d, dict)]

    return []


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Drop exact-duplicate findings, preserving first-seen order."""
    seen: set[tuple] = set()
    out: list[Finding] = []
    for f in findings:
        if f.key() not in seen:
            seen.add(f.key())
            out.append(f)
    return out
