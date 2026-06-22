"""End-to-end CLI tests against the shipped example files."""
from pathlib import Path

from findingsagg.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _ex(*names):
    return [str(EXAMPLES / n) for n in names]


def test_aggregates_all_three_formats(capsys):
    rc = main(_ex("gha-audit.json", "jwt-inspector.json", "normalized.json"))
    out = capsys.readouterr().out
    assert rc == 0
    # 3 (gha) + 2 (jwt) + 2 (normalized) = 7 findings, 3 sources
    assert "**7** finding(s) from **3** source(s)." in out
    assert "JWT-ALG-NONE" in out and "GHA001" in out and "S3-PUBLIC" in out


def test_writes_markdown_and_html(tmp_path, capsys):
    md, html = tmp_path / "r.md", tmp_path / "r.html"
    rc = main(_ex("jwt-inspector.json") + ["-o", str(md), "--html", str(html)])
    assert rc == 0
    assert md.exists() and html.exists()
    assert "Security Findings Report" in md.read_text(encoding="utf-8")
    assert "<!doctype html>" in html.read_text(encoding="utf-8")


def test_fail_on_high_returns_1(capsys):
    rc = main(_ex("jwt-inspector.json") + ["--fail-on", "high"])
    assert rc == 1


def test_fail_on_critical_only_passes_when_below(tmp_path, capsys):
    only_medium = tmp_path / "m.json"
    only_medium.write_text('{"source":"x","findings":[{"id":"A","severity":"medium","message":"m"}]}',
                           encoding="utf-8")
    rc = main([str(only_medium), "--fail-on", "high"])
    assert rc == 0


def test_bad_json_returns_2(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main([str(bad)]) == 2
