"""Tests for severity parsing and the format adapters."""
from findingsagg.ingest import dedupe, ingest
from findingsagg.model import Finding, Severity, parse_severity


def test_parse_severity_aliases():
    assert parse_severity("HIGH") == Severity.HIGH
    assert parse_severity("crit") == Severity.CRITICAL
    assert parse_severity("warning") == Severity.MEDIUM
    assert parse_severity(3) == Severity.HIGH
    assert parse_severity("nonsense") == Severity.INFO


def test_ingest_normalized_with_source():
    obj = {"source": "aws", "findings": [
        {"id": "S3", "severity": "high", "message": "public bucket", "location": "s3://x"}]}
    out = ingest(obj)
    assert out == [Finding("aws", Severity.HIGH, "S3", "public bucket", "s3://x")]


def test_ingest_normalized_accepts_code_key():
    obj = {"findings": [{"code": "X1", "severity": "low", "message": "m"}]}
    out = ingest(obj, source="tool")
    assert out[0].rule_id == "X1" and out[0].source == "tool"


def test_ingest_jwt_inspector_shape():
    obj = {"header": {"alg": "none"}, "payload": {},
           "findings": [{"code": "JWT-ALG-NONE", "severity": "CRITICAL", "message": "none"}]}
    out = ingest(obj)
    assert out[0].source == "jwt-inspector"
    assert out[0].severity == Severity.CRITICAL
    assert out[0].rule_id == "JWT-ALG-NONE"


def test_ingest_gha_audit_shape_builds_location():
    obj = {"wf.yml": [
        {"rule": "GHA002", "severity": "MEDIUM", "message": "unpinned", "location": "build"},
        {"rule": "GHA001", "severity": "HIGH", "message": "prt", "location": None}]}
    out = ingest(obj)
    locs = {f.rule_id: f.location for f in out}
    assert locs["GHA002"] == "wf.yml:build"
    assert locs["GHA001"] == "wf.yml"
    assert all(f.source == "github-actions-auditor" for f in out)


def test_ingest_bare_list():
    out = ingest([{"id": "A", "severity": "low", "message": "m"}], filename="scan.json")
    assert out[0].source == "scan" and out[0].rule_id == "A"


def test_ingest_unknown_shape_is_empty():
    assert ingest(42) == []
    assert ingest({"weird": "value"}) == []


def test_source_inferred_from_filename():
    obj = {"findings": [{"id": "A", "severity": "low", "message": "m"}]}
    assert ingest(obj, filename="my-scanner.json")[0].source == "my-scanner"


def test_dedupe_removes_exact_duplicates():
    f = Finding("s", Severity.HIGH, "R", "msg", "loc")
    assert dedupe([f, f, f]) == [f]


def test_dedupe_keeps_distinct():
    a = Finding("s", Severity.HIGH, "R", "msg", "loc1")
    b = Finding("s", Severity.HIGH, "R", "msg", "loc2")
    assert dedupe([a, b]) == [a, b]
