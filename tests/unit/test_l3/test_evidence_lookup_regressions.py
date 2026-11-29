"""Exact finding-bound proof lookup and local SARIF URI regressions (offline)."""

from copy import deepcopy
from urllib.parse import quote

import pytest

from src.layers.l3_analysis.engines.codeql import CodeQLEngine
from src.layers.l3_analysis.evidence_policy import (
    build_codeql_flow_evidence,
    is_validated_flow_evidence,
)
from src.layers.l3_analysis.models import CodeLocation, Finding
from src.layers.l3_analysis.rounds.round_four import RoundFourExecutor


def _finding(rule_id, record=None, line=3):
    return Finding(
        id=rule_id, rule_id=rule_id, title="Test", description="Offline test",
        severity="high", source="codeql", location=CodeLocation(file="app.py", line=line),
        metadata={"flow_evidence": [record] if record else []},
    )


@pytest.mark.parametrize("reverse", [False, True])
def test_same_sink_different_rule_proofs_survive_both_result_orders(tmp_path, reverse):
    (tmp_path / "app.py").write_text("value = input()\n# propagation\neval(value)\n")
    records = {
        rule: build_codeql_flow_evidence(
            [{"file": "app.py", "line": 1}, {"file": "app.py", "line": 3}],
            rule, "2.20.0", tmp_path,
        )
        for rule in ("py/code-injection", "py/sql-injection")
    }
    findings = [_finding(rule, record) for rule, record in records.items()]
    if reverse:
        findings.reverse()
    executor = RoundFourExecutor(tmp_path, codeql_results=findings, enable_llm_assessment=False)
    for rule, record in records.items():
        assert executor._get_validated_codeql_flow(_finding(rule)) == record
    # A nearby unrelated finding must not borrow either canonical proof.
    assert executor._get_validated_codeql_flow(_finding("py/code-injection", line=2)) is None
    assert executor._get_validated_codeql_flow(_finding("py/path-injection")) is None


def test_multiple_matching_threads_choose_deterministically(tmp_path):
    (tmp_path / "app.py").write_text("value = input()\n# propagation\neval(value)\n")
    records = [build_codeql_flow_evidence(
        [{"file": "app.py", "line": source}, {"file": "app.py", "line": 3}],
        "py/code-injection", "2.20.0", tmp_path,
    ) for source in (1, 2)]
    selections = []
    for ordered in (records, list(reversed(records))):
        item = _finding("py/code-injection")
        item.metadata["flow_evidence"] = ordered
        executor = RoundFourExecutor(tmp_path, codeql_results=[item], enable_llm_assessment=False)
        selections.append(executor._get_validated_codeql_flow(item))
    assert selections[0] == selections[1]
    assert selections[0] in records


def _sarif(uri):
    def location(line):
        return {"physicalLocation": {
            "artifactLocation": {"uri": uri}, "region": {"startLine": line},
        }}
    return {"runs": [{
        "tool": {"driver": {"name": "CodeQL", "version": "2.20.0", "rules": [{
            "id": "py/code-injection", "properties": {"kind": "path-problem"},
        }]}},
        "results": [{
            "ruleId": "py/code-injection", "message": {"text": "Test"},
            "locations": [location(3)], "codeFlows": [{"threadFlows": [{
                "locations": [{"location": location(1)}, {"location": location(3)}],
            }]}],
        }],
    }]}


@pytest.mark.parametrize("uri_kind", ["relative_encoded", "absolute_encoded", "file_uri"])
def test_local_percent_encoded_and_file_uris_preserve_qualified_proof(tmp_path, uri_kind):
    source = tmp_path / "app with space.py"
    source.write_text("value = input()\n# propagation\neval(value)\n")
    uris = {
        "relative_encoded": quote(source.name),
        "absolute_encoded": quote(str(source)),
        "file_uri": source.as_uri(),
    }
    findings = CodeQLEngine(codeql_path="/not-executed/codeql")._parse_sarif(
        _sarif(uris[uri_kind]), tmp_path,
    )
    assert len(findings) == 1
    assert findings[0].location.file == source.name
    records = findings[0].metadata["flow_evidence"]
    assert len(records) == 1
    assert is_validated_flow_evidence(records[0], tmp_path)


def test_remote_authority_cannot_be_normalized_into_local_proof(tmp_path):
    (tmp_path / "app.py").write_text("value = input()\n# propagation\neval(value)\n")
    sarif = deepcopy(_sarif("file://remote-host/app.py"))
    findings = CodeQLEngine(codeql_path="/not-executed/codeql")._parse_sarif(sarif, tmp_path)
    assert all(not item.metadata["flow_evidence"] for item in findings)
