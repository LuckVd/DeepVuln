"""Offline positive and negative cases for versioned tool evidence."""

from copy import deepcopy

import pytest

from src.layers.l3_analysis.engines.codeql import CodeQLEngine
from src.layers.l3_analysis.evidence_policy import (
    EVIDENCE_SCHEMA_VERSION,
    build_codeql_flow_evidence,
    has_confirming_evidence,
    invalidate_legacy_verdict,
    is_validated_flow_evidence,
)
from src.layers.l3_analysis.models import CodeLocation, Finding, SeverityLevel


@pytest.fixture
def flow(tmp_path):
    (tmp_path / "app.py").write_text('x = request.args["x"]\n# propagation\neval(x)\n')
    return build_codeql_flow_evidence(
        [{"file": "app.py", "line": 1}, {"file": "app.py", "line": 3}],
        "py/code-injection",
        "2.20.0",
        tmp_path,
    )


def item(flow=None, **overrides):
    values = {
        "id": "flow",
        "title": "Code injection",
        "description": "tool result",
        "source": "codeql",
        "rule_id": "py/code-injection",
        "severity": SeverityLevel.HIGH,
        "location": CodeLocation(file="app.py", line=3),
        "metadata": {
            "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
            "verified_evidence": [flow] if flow else [],
        },
    }
    values.update(overrides)
    return Finding(**values)


def test_qualified_flow_survives_roundtrip_and_matches_snapshot(flow, tmp_path):
    assert flow is not None
    restored = Finding.model_validate_json(item(flow).model_dump_json())
    assert is_validated_flow_evidence(flow, tmp_path)
    assert has_confirming_evidence(restored, tmp_path)


@pytest.mark.parametrize(
    "change",
    [
        {"origin": "llm"},
        {"verification_status": "unverified"},
        {"evidence_schema_version": 1},
        {"semantic_kind": "call_reachability"},
        {"rule_id": "arbitrary/path-problem"},
        {"has_sanitizer": True},
        {"source": {"file": "app.py", "line": 2}},
        {"snapshot_id": "forged"},
    ],
)
def test_mutated_or_legacy_records_are_not_proof(flow, change):
    record = deepcopy(flow)
    record.update(change)
    assert not is_validated_flow_evidence(record)


def test_missing_or_changed_source_invalidates_flow(flow, tmp_path):
    (tmp_path / "app.py").write_text("changed\n")
    assert not is_validated_flow_evidence(flow, tmp_path)


@pytest.mark.parametrize(
    "verdict,backed", [("exploitable", True), ("conditional", False), (None, False)]
)
def test_stale_restore_cannot_resurrect_proof_in_rootless_consumer(flow, tmp_path, verdict, backed):
    restored = item(flow, exploitability=verdict, final_status=verdict)
    restored.metadata["dataflow_backed"] = backed
    restored.metadata["adjudication"] = {"final_status": "exploitable"}
    (tmp_path / "app.py").write_text("changed\n")
    invalidate_legacy_verdict(restored, tmp_path)
    assert restored.metadata["requires_revalidation"] is True
    assert not has_confirming_evidence(restored)
    from src.web.services.scan_orchestrator import ScanOrchestrator

    assert object.__new__(ScanOrchestrator)._derive_finding_status(restored) == "conditional"


@pytest.mark.asyncio
async def test_qualified_sarif_flow_reaches_round4_adjudication_and_restore(flow, tmp_path):
    from src.layers.l3_analysis.adjudication import apply_exploitability_override
    from src.layers.l3_analysis.models import ScanResult
    from src.layers.l3_analysis.reporting import map_to_report_status
    from src.layers.l3_analysis.rounds.models import VulnerabilityCandidate
    from src.layers.l3_analysis.rounds.round_four import RoundFourExecutor
    from src.web.services.scan_orchestrator import ScanOrchestrator

    engine = CodeQLEngine(codeql_path="/not-executed/codeql")
    tool_finding = engine._parse_sarif(sarif([[1, 3]]), tmp_path)[0]
    tool_finding.severity = SeverityLevel.HIGH
    executor = RoundFourExecutor(
        tmp_path, enable_llm_assessment=False, codeql_results=[tool_finding]
    )
    candidate = VulnerabilityCandidate(id="canonical", finding=tool_finding, discovered_in_round=1)
    result = await executor._verify_exploitability(candidate)
    assert result.status.value == "exploitable"
    executor._apply_verification_result(candidate, result)
    assert has_confirming_evidence(candidate.finding, tmp_path)
    adjudication = apply_exploitability_override(candidate.finding)
    assert adjudication.final_status.value == "exploitable"
    assert map_to_report_status(candidate.finding).value == "exploitable"
    candidate.finding.metadata["adjudication"] = {"final_status": "exploitable"}
    serialized = ScanResult(
        source_path=str(tmp_path), engine="codeql", findings=[candidate.finding]
    ).model_dump(mode="json")
    orchestrator = object.__new__(ScanOrchestrator)
    orchestrator.scan_results = {}
    orchestrator._restore_scan_results([{"engine": "codeql", "scan_result": serialized}])
    restored = orchestrator.scan_results["codeql"].findings[0]
    assert has_confirming_evidence(restored, tmp_path)
    assert orchestrator._derive_finding_status(restored) == "confirmed"
    (tmp_path / "app.py").write_text("changed\n")
    orchestrator._restore_scan_results([{"engine": "codeql", "scan_result": serialized}])
    stale = orchestrator.scan_results["codeql"].findings[0]
    assert not has_confirming_evidence(stale)
    assert orchestrator._derive_finding_status(stale) == "conditional"


def test_same_file_other_sink_or_vulnerability_cannot_borrow_flow(flow):
    assert not has_confirming_evidence(item(flow, location=CodeLocation(file="app.py", line=2)))
    assert not has_confirming_evidence(item(flow, rule_id="py/sql-injection", cwe="CWE-89"))


def test_legacy_restore_preserves_audit_and_demotes_flags():
    old = item(
        exploitability="exploitable",
        final_status="exploitable",
        report_status="exploitable",
        metadata={"dataflow_backed": True},
        taint_analysis={"is_exploitable": True},
    )
    restored = Finding.model_validate_json(old.model_dump_json())
    invalidate_legacy_verdict(restored)
    assert restored.exploitability == "needs_review"
    assert restored.final_status == "conditional"
    assert restored.report_status == "conditional"
    assert restored.metadata["dataflow_backed"] is False
    assert restored.metadata["legacy_evidence_verdict"]["exploitability"] == "exploitable"
    assert restored.metadata["legacy_taint_analysis"]["is_exploitable"] is True
    assert restored.taint_analysis is None


def sarif(threads, rule_id="py/code-injection", kind="path-problem"):
    def location(line):
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": "app.py"},
                "region": {"startLine": line},
            }
        }

    return {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "version": "2.20.0",
                        "rules": [
                            {"id": rule_id, "properties": {"kind": kind, "tags": ["security"]}},
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": rule_id,
                        "message": {"text": "Code injection"},
                        "locations": [location(3)],
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {"locations": [{"location": location(line)} for line in thread]}
                                    for thread in threads
                                ]
                            }
                        ],
                    }
                ],
            }
        ]
    }


def test_real_sarif_adapter_emits_qualified_flow(flow, tmp_path):
    engine = CodeQLEngine(codeql_path="/not-executed/codeql")
    result = engine._parse_sarif(sarif([[1, 3]]), tmp_path)
    records = result[0].metadata.get("flow_evidence", [])
    assert len(records) == 1
    assert is_validated_flow_evidence(records[0], tmp_path)


def test_sarif_threads_are_not_stitched_into_fake_flow(flow, tmp_path):
    engine = CodeQLEngine(codeql_path="/not-executed/codeql")
    result = engine._parse_sarif(sarif([[1], [3]]), tmp_path)
    assert result[0].metadata.get("flow_evidence", []) == []
    assert result[0].metadata["has_dataflow"] is False


@pytest.mark.parametrize(
    "rule_id,kind", [("custom/call-path", "path-problem"), ("py/code-injection", "problem")]
)
def test_non_taint_rules_remain_hints(flow, tmp_path, rule_id, kind):
    engine = CodeQLEngine(codeql_path="/not-executed/codeql")
    result = engine._parse_sarif(sarif([[1, 3]], rule_id, kind), tmp_path)
    assert result[0].metadata.get("flow_evidence", []) == []
