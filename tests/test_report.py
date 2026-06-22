"""Tests for the report renderers."""
from findingsagg.model import Finding, Severity
from findingsagg.report import render_html, render_markdown, summarize

FINDINGS = [
    Finding("jwt-inspector", Severity.CRITICAL, "JWT-ALG-NONE", "alg none", None),
    Finding("github-actions-auditor", Severity.HIGH, "GHA001", "prt", "wf.yml"),
    Finding("aws", Severity.MEDIUM, "IAM-MFA", "no mfa", "iam/deploy"),
    Finding("aws", Severity.MEDIUM, "S3", "public", "s3://x"),
]


def test_summarize_counts():
    s = summarize(FINDINGS)
    assert s["total"] == 4
    assert s["by_severity"][Severity.CRITICAL] == 1
    assert s["by_severity"][Severity.MEDIUM] == 2
    assert s["by_source"]["aws"] == 2


def test_markdown_has_sections_and_counts():
    md = render_markdown(FINDINGS)
    assert "# Security Findings Report" in md
    assert "**4** finding(s) from **3** source(s)." in md
    assert "### CRITICAL" in md and "### HIGH" in md and "### MEDIUM" in md
    # critical must appear before medium (severity-sorted)
    assert md.index("CRITICAL") < md.index("MEDIUM")
    assert "`JWT-ALG-NONE`" in md


def test_markdown_empty():
    md = render_markdown([])
    assert "_No findings._" in md
    assert "**0** finding(s)" in md


def test_html_is_wellformed_and_escapes():
    bad = [Finding("x", Severity.HIGH, "R", "<script>alert(1)</script>", None)]
    h = render_html(bad)
    assert h.startswith("<!doctype html>")
    assert "<script>alert(1)</script>" not in h          # raw payload must be escaped
    assert "&lt;script&gt;" in h
    assert "</html>" in h


def test_html_includes_severity_pills():
    h = render_html(FINDINGS)
    assert "CRITICAL: 1" in h and "MEDIUM: 2" in h
