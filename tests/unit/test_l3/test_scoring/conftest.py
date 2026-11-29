"""Canonical adapter evidence fixtures for scoring tests."""

import pytest

from src.layers.l3_analysis.evidence_policy import build_codeql_flow_evidence


@pytest.fixture
def validated_flow(tmp_path):
    (tmp_path / "app.py").write_text("value = input()\neval(value)\n")
    record = build_codeql_flow_evidence(
        path=[{"file": "app.py", "line": 1}, {"file": "app.py", "line": 2}],
        rule_id="py/code-injection",
        tool_version="2.20.0",
        source_path=tmp_path,
    )
    assert record is not None
    return record
