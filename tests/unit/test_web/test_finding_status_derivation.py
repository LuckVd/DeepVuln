"""Regression tests for audit 2026-09-08: ``_derive_finding_status`` must
map ``FinalStatus.EXPLOITABLE`` ("exploitable") instead of silently dropping
it to the default "pending".

Before the fix, the adjudication status_map lacked the "exploitable" key, so
every dataflow-backed EXPLOITABLE finding (the system's flagship verdict)
landed in the DB as "pending" under the default configuration
(adversarial verification off).
"""

from unittest.mock import MagicMock

from src.layers.l3_analysis.evidence_policy import EVIDENCE_SCHEMA_VERSION, build_codeql_flow_evidence
from src.layers.l3_analysis.models import (
    CodeLocation,
    EvidenceStrength,
    Finding,
    FindingType,
    SeverityLevel,
)
from src.web.services.scan_orchestrator import ScanOrchestrator


def _orch() -> ScanOrchestrator:
    return ScanOrchestrator(
        scan_id=1,
        source_path="/tmp",
        scan_config={"applicability_gate": False},
        progress_callback=MagicMock(),
    )


def _finding(metadata=None) -> Finding:
    return Finding(
        id="finding-1",
        rule_id="rule-x",
        type=FindingType.VULNERABILITY,
        severity=SeverityLevel.HIGH,
        confidence=0.8,
        title="SQL injection",
        description="desc",
        location=CodeLocation(file="app.py", line=12, function="get_user"),
        source="semgrep",
        cwe="CWE-89",
        evidence_strength=EvidenceStrength.MEDIUM,
        metadata=metadata or {},
    )


def _qualified(tmp_path, metadata):
    (tmp_path / "app.py").write_text("# fixture\n" * 12)
    record = build_codeql_flow_evidence(
        [{"file": "app.py", "line": 1}, {"file": "app.py", "line": 12}],
        "py/sql-injection", "2.20.0", tmp_path,
    )
    return {**metadata, "evidence_schema_version": EVIDENCE_SCHEMA_VERSION, "verified_evidence": [record]}


class TestAdjudicationStatusMapping:
    def test_exploitable_maps_to_confirmed(self, tmp_path):
        orch = _orch()
        finding = _finding(
            metadata=_qualified(tmp_path, {"adjudication": {"final_status": "exploitable"}})
        )
        assert orch._derive_finding_status(finding) == "confirmed"

    def test_confirmed_maps_to_confirmed(self, tmp_path):
        orch = _orch()
        finding = _finding(
            metadata=_qualified(tmp_path, {"adjudication": {"final_status": "confirmed"}})
        )
        assert orch._derive_finding_status(finding) == "confirmed"

    def test_conditional_maps_to_conditional(self):
        orch = _orch()
        finding = _finding(
            metadata={"adjudication": {"final_status": "conditional"}}
        )
        assert orch._derive_finding_status(finding) == "conditional"

    def test_not_exploitable_maps_to_false_positive(self):
        orch = _orch()
        finding = _finding(
            metadata={"adjudication": {"final_status": "not_exploitable"}}
        )
        assert orch._derive_finding_status(finding) == "conditional"

    def test_informational_maps_to_conditional(self):
        orch = _orch()
        finding = _finding(
            metadata={"adjudication": {"final_status": "informational"}}
        )
        assert orch._derive_finding_status(finding) == "conditional"

    def test_no_metadata_defaults_to_pending(self):
        orch = _orch()
        assert orch._derive_finding_status(_finding()) == "pending"


class TestAdversarialStatusPriority:
    def test_adversarial_beats_adjudication(self):
        orch = _orch()
        finding = _finding(
            metadata={
                "adversarial_verification": {"status": "rejected"},
                "adjudication": {"final_status": "exploitable"},
            }
        )
        assert orch._derive_finding_status(finding) == "conditional"

    def test_adversarial_confirmed(self, tmp_path):
        orch = _orch()
        finding = _finding(
            metadata=_qualified(tmp_path, {"adversarial_verification": {"status": "confirmed"}})
        )
        assert orch._derive_finding_status(finding) == "confirmed"

    def test_adversarial_uncertain_maps_to_conditional(self):
        orch = _orch()
        finding = _finding(
            metadata={"adversarial_verification": {"status": "uncertain"}}
        )
        assert orch._derive_finding_status(finding) == "conditional"

    def test_unknown_adversarial_status_falls_through(self):
        orch = _orch()
        finding = _finding(
            metadata={
                "adversarial_verification": {"status": "bogus"},
                "adjudication": {"final_status": "conditional"},
            }
        )
        assert orch._derive_finding_status(finding) == "conditional"
