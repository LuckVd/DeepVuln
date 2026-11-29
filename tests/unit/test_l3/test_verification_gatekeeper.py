"""
Unit tests for VerificationGatekeeper - P8-08f component.

Tests cover:
1. Clear false positive detection
2. Strong evidence detection
3. Low confidence + low severity handling
4. Auto-decision logic
5. Batch processing
"""

import pytest

from src.layers.l3_analysis.evidence_policy import (
    EVIDENCE_SCHEMA_VERSION,
    build_codeql_flow_evidence,
)

from src.layers.l3_analysis.models import (
    CodeLocation,
    Finding,
    FindingType,
    SeverityLevel,
)
from src.layers.l3_analysis.verification.verification_gatekeeper import (
    VerificationGatekeeper,
    BatchGatekeeper,
    AutoDecision,
    should_verify_finding,
)


@pytest.fixture
def qualified_finding(tmp_path):
    (tmp_path / "test.py").write_text("value = input()\n" + "# flow\n" * 8 + "eval(value)\n")
    record = build_codeql_flow_evidence(
        path=[{"file": "test.py", "line": 1}, {"file": "test.py", "line": 10}],
        rule_id="py/code-injection", tool_version="2.20.0", source_path=tmp_path,
    )
    assert record is not None
    return Finding(
        id="validated-flow", rule_id="py/code-injection",
        type=FindingType.VULNERABILITY, severity=SeverityLevel.HIGH,
        confidence=0.95, exploitability="exploitable", title="Code injection",
        description="Tool-reported taint flow", source="codeql",
        location=CodeLocation(file="test.py", line=10),
        metadata={"evidence_schema_version": EVIDENCE_SCHEMA_VERSION, "verified_evidence": [record]},
    )


class TestVerificationGatekeeper:
    """Test suite for VerificationGatekeeper class."""

    def test_init(self):
        """Test initialization."""
        gatekeeper = VerificationGatekeeper()
        assert gatekeeper.verification_threshold == 0.5

    def test_custom_threshold(self):
        """Test custom verification threshold."""
        gatekeeper = VerificationGatekeeper(verification_threshold=0.7)
        assert gatekeeper.verification_threshold == 0.7


class TestFalsePositiveDetection:
    """Test false positive detection."""

    def make_finding(self, snippet: str, confidence: float = 0.8) -> Finding:
        """Helper to create a test finding."""
        return Finding(
            id="test-001",
            rule_id="test_rule",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.MEDIUM,
            confidence=confidence,
            title="Test Finding",
            description="Test description",
            fix_suggestion="Fix it",
            location=CodeLocation(
                file="test.py",
                line=10,
                end_line=10,
                snippet=snippet,
            ),
            source="agent",
        )

    def test_return_only_string_requires_verification(self):
        """A returned string can flow into a downstream sink."""
        gatekeeper = VerificationGatekeeper()

        finding = self.make_finding('return "File: " + filename')

        result = gatekeeper.should_verify(finding)

        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
        assert result.should_verify is True

    def test_only_assignment_requires_verification(self):
        """An assignment is not proof of whole-path safety."""
        gatekeeper = VerificationGatekeeper()

        finding = self.make_finding('message = "User: " + input')

        result = gatekeeper.should_verify(finding)

        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
        assert result.should_verify is True

    def test_no_execution_description_requires_verification(self):
        """Model-written absence claims are not exclusion evidence."""
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="test-001",
            rule_id="path_traversal",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.HIGH,
            confidence=0.7,
            title="Path Traversal",
            description="Possible path traversal but no actual file operation",
            fix_suggestion="Fix it",
            location=CodeLocation(
                file="test.py",
                line=10,
                end_line=10,
                snippet='path = user_input',
            ),
            source="agent",
        )

        result = gatekeeper.should_verify(finding)

        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
        assert result.should_verify is True


class TestStrongEvidenceDetection:
    """Test strong evidence detection."""

    def test_poc_in_metadata_requires_verification(self):
        """A PoC proposal is not a validated execution result."""
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="test-001",
            rule_id="cmd_injection",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.CRITICAL,
            confidence=0.95,
            title="Command Injection",
            description="Confirmed command injection",
            fix_suggestion="Use safe alternatives",
            location=CodeLocation(
                file="test.py",
                line=10,
                end_line=10,
                snippet='os.system(user_input)',
            ),
            source="agent",
            metadata={"poc": {"url": "http://target/cmd", "command": "whoami"}},
        )

        result = gatekeeper.should_verify(finding)

        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
        assert result.should_verify is True

    def test_poc_in_description_requires_verification(self):
        """Neither PoC prose nor structured proposals confirm a flow."""
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="test-002",
            rule_id="sqli",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.HIGH,
            confidence=0.92,
            title="SQL Injection",
            description="Working PoC: OR 1=1 returns all rows",
            fix_suggestion="Use parameterized queries",
            location=CodeLocation(
                file="test.py",
                line=20,
                end_line=20,
                snippet='execute(f"SELECT * FROM users WHERE id = {user_id}")',
            ),
            source="agent",
            # Both the structured PoC proposal and free-text claim are unverified.
            metadata={"poc": {"payload": "OR 1=1", "result": "all rows"}},
        )

        result = gatekeeper.should_verify(finding)

        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
        assert result.should_verify is True

    def test_high_confidence_without_poc_needs_verification(self):
        """Test high confidence without PoC needs verification."""
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="test-003",
            rule_id="xss",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.HIGH,
            confidence=0.9,
            title="XSS",
            description="Possible XSS via innerHTML",
            fix_suggestion="Use textContent",
            location=CodeLocation(
                file="test.js",
                line=15,
                end_line=15,
                snippet='el.innerHTML = userInput',
            ),
            source="agent",
        )

        result = gatekeeper.should_verify(finding)

        # High confidence but no strong evidence → needs verification
        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
        assert result.should_verify is True


class TestLowSeverityHandling:
    """Test low confidence + low severity handling."""

    def test_low_confidence_low_severity_skipped(self):
        """Test low confidence + low severity is skipped."""
        gatekeeper = VerificationGatekeeper(verification_threshold=0.5)

        finding = Finding(
            id="test-001",
            rule_id="info_leak",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.INFO,
            confidence=0.3,
            title="Information Disclosure",
            description="Possible information leak",
            fix_suggestion="Remove debug output",
            location=CodeLocation(
                file="test.py",
                line=1,
                end_line=1,
                snippet='print(debug_info)',
            ),
            source="agent",
        )

        result = gatekeeper.should_verify(finding)

        assert result.decision == AutoDecision.NEEDS_REVIEW
        assert result.should_verify is False

    def test_low_confidence_high_severity_needs_verification(self):
        """Test low confidence + high severity needs verification."""
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="test-001",
            rule_id="rce",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.CRITICAL,
            confidence=0.4,
            title="RCE",
            description="Possible remote code execution",
            fix_suggestion="Avoid eval",
            location=CodeLocation(
                file="test.py",
                line=10,
                end_line=10,
                snippet='eval(user_input)',
            ),
            source="agent",
        )

        result = gatekeeper.should_verify(finding)

        # High severity needs verification even with low confidence
        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
        assert result.should_verify is True


class TestConfirmedExploitability:
    """Test confirmed exploitability auto-confirm."""

    def test_confirmed_label_with_legacy_flag_requires_verification(self):
        """A confirmed label and legacy backing flag are not proof."""
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="test-001",
            rule_id="sql_injection",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.HIGH,
            confidence=0.9,
            exploitability="confirmed",
            title="SQL Injection",
            description="Confirmed SQL injection",
            fix_suggestion="Use parameterized queries",
            location=CodeLocation(
                file="test.py",
                line=10,
                end_line=10,
                snippet='execute(f"SELECT * FROM users WHERE id = {user_id}")',
            ),
            source="agent",
            # A legacy backing boolean cannot replace the canonical record.
            metadata={"dataflow_backed": True},
        )

        result = gatekeeper.should_verify(finding)

        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
        assert result.should_verify is True

    def test_exploitable_label_with_legacy_flag_requires_verification(self):
        """An exploitable label still needs actual qualified flow evidence."""
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="test-001",
            rule_id="cmd_injection",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.CRITICAL,
            confidence=0.85,
            exploitability="exploitable",
            title="Command Injection",
            description="Exploitable command injection",
            fix_suggestion="Use subprocess",
            location=CodeLocation(
                file="test.py",
                line=10,
                end_line=10,
                snippet='os.system(cmd)',
            ),
            source="agent",
            # Legacy persisted flags are explicitly not trusted.
            metadata={"dataflow_backed": True},
        )

        result = gatekeeper.should_verify(finding)

        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
        assert result.should_verify is True

    def test_exploitable_without_dataflow_backing_requires_verification(self):
        """Phase 18/P6: an EXPLOITABLE label without dataflow backing (e.g. a
        LLM-only override) must still require verification — never auto-confirm
        a label that no real source->sink dataflow supports.
        """
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="test-llm-override",
            rule_id="cmd_injection",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.HIGH,
            confidence=0.85,
            exploitability="exploitable",
            title="Command Injection",
            description="Possibly exploitable",
            fix_suggestion="Use subprocess",
            location=CodeLocation(
                file="test.py",
                line=10,
                end_line=10,
                snippet='os.system(cmd)',
            ),
            source="agent",
        )

        result = gatekeeper.should_verify(finding)

        assert result.should_verify is True


class TestQualifiedEvidence:
    @pytest.mark.parametrize("label,confidence", [(None, 0.95), ("confirmed", 0.9), ("exploitable", 0.85)])
    def test_matching_validated_flow_auto_confirms(self, qualified_finding, label, confidence):
        qualified_finding.exploitability = label
        qualified_finding.confidence = confidence
        result = VerificationGatekeeper().should_verify(qualified_finding)
        assert result.decision == AutoDecision.CONFIRMED
        assert result.should_verify is False

    @pytest.mark.parametrize("mismatch", ["rule", "sink", "version", "integrity"])
    def test_unqualified_flow_requires_verification(self, qualified_finding, mismatch):
        if mismatch == "rule":
            qualified_finding.rule_id = "py/sql-injection"
        elif mismatch == "sink":
            qualified_finding.location.line = 9
        elif mismatch == "version":
            qualified_finding.metadata["evidence_schema_version"] = 1
        else:
            qualified_finding.metadata["verified_evidence"][0]["evidence_id"] = "forged"
        result = VerificationGatekeeper().should_verify(qualified_finding)
        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
        assert result.should_verify is True

    def test_auto_decide_accepts_only_qualified_record(self, qualified_finding):
        gatekeeper = VerificationGatekeeper()
        assert gatekeeper.auto_decide(qualified_finding, "Strong evidence - auto-confirm") == "confirmed"
        qualified_finding.metadata = {"dataflow_backed": True, "poc": {"result": "success"}}
        assert gatekeeper.auto_decide(qualified_finding, "Strong evidence - auto-confirm") == "needs_review"


class TestAutoDecision:
    """Test auto-decision logic."""

    def test_auto_decide_confirmation_reason_without_finding_is_review(self):
        """Reason text cannot create evidence or authorize confirmation."""
        gatekeeper = VerificationGatekeeper()

        reason = "Strong evidence (PoC) with high confidence - auto-confirm"
        decision = gatekeeper.auto_decide(None, reason)

        assert decision == "needs_review"

    def test_auto_decide_false_positive_reason_without_proof_is_review(self):
        """False-positive wording is not exclusion proof."""
        gatekeeper = VerificationGatekeeper()

        reason = "Clear false positive pattern detected"
        decision = gatekeeper.auto_decide(None, reason)

        assert decision == "needs_review"

    def test_auto_decide_needs_review(self):
        """Test auto-decide returns 'needs_review' for low priority."""
        gatekeeper = VerificationGatekeeper()

        reason = "Low confidence (0.30) + low severity - needs review only"
        decision = gatekeeper.auto_decide(None, reason)

        assert decision == "needs_review"


class TestBatchGatekeeper:
    """Test batch gatekeeper functionality."""

    def make_finding(self, id: str, severity: SeverityLevel, confidence: float) -> Finding:
        """Helper to create a test finding."""
        return Finding(
            id=id,
            rule_id="test_rule",
            type=FindingType.VULNERABILITY,
            severity=severity,
            confidence=confidence,
            title=f"Finding {id}",
            description="Test description",
            fix_suggestion="Fix it",
            location=CodeLocation(
                file="test.py",
                line=1,
                end_line=1,
                snippet="code",
            ),
            source="agent",
        )

    def test_categorize_findings(self):
        """Test findings are categorized correctly."""
        gatekeeper = BatchGatekeeper()

        findings = [
            # Low priority - should be needs_review
            self.make_finding("f1", SeverityLevel.INFO, 0.3),
            # High priority - needs verification
            self.make_finding("f2", SeverityLevel.HIGH, 0.7),
        ]

        categories = gatekeeper.categorize_findings(findings)

        assert "needs_review" in categories
        assert "requires_verification" in categories
        assert len(categories["needs_review"]) >= 1
        assert len(categories["requires_verification"]) >= 1

    def test_get_stats(self):
        """Test statistics calculation."""
        gatekeeper = BatchGatekeeper()

        findings = [
            self.make_finding(f"f{i}", SeverityLevel.MEDIUM, 0.5)
            for i in range(10)
        ]

        categories = gatekeeper.categorize_findings(findings)
        stats = gatekeeper.get_stats(categories)

        assert stats["confirmed"] + stats["false_positive"] + stats["needs_review"] + stats["requires_verification"] == 10


class TestConvenienceFunction:
    """Test the convenience function."""

    def test_returns_tuple(self):
        """Test function returns (bool, str) tuple."""
        finding = Finding(
            id="test",
            rule_id="test",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.MEDIUM,
            confidence=0.5,
            title="Test",
            description="Test",
            fix_suggestion=None,
            location=CodeLocation(
                file="test.py",
                line=1,
                end_line=1,
                snippet="code",
            ),
            source="agent",
        )

        should_verify, reason = should_verify_finding(finding)

        assert isinstance(should_verify, bool)
        assert isinstance(reason, str)


class TestIntegrationScenarios:
    """Integration tests for real-world scenarios."""

    def test_apparent_false_positive_remains_reviewable(self):
        """A short snippet cannot establish safety."""
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="fp-001",
            rule_id="path_traversal",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.HIGH,
            confidence=0.7,
            title="Path Traversal?",
            description="Returns only file name string",
            fix_suggestion=None,
            location=CodeLocation(
                file="handler.py",
                line=10,
                end_line=10,
                snippet='return "File: " + filename',
            ),
            source="agent",
        )

        result = gatekeeper.should_verify(finding)

        assert result.should_verify is True
        assert result.decision == AutoDecision.REQUIRES_VERIFICATION

    def test_poc_claim_is_not_confirmed(self):
        """An unexecuted PoC claim must still be verified."""
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="poc-001",
            rule_id="rce",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.CRITICAL,
            confidence=0.95,
            title="RCE with PoC",
            description="Remote code execution confirmed with working PoC",
            fix_suggestion="Remove eval",
            location=CodeLocation(
                file="route.py",
                line=20,
                end_line=20,
                snippet='eval(request.data["cmd"])',
            ),
            source="agent",
            metadata={"poc": {"command": "python -c 'import socket; ...'"}},
        )

        result = gatekeeper.should_verify(finding)

        assert result.should_verify is True
        assert result.decision == AutoDecision.REQUIRES_VERIFICATION

    def test_uncertain_needs_verification(self):
        """Test uncertain finding needs verification."""
        gatekeeper = VerificationGatekeeper()

        finding = Finding(
            id="uncertain-001",
            rule_id="xss",
            type=FindingType.VULNERABILITY,
            severity=SeverityLevel.HIGH,
            confidence=0.7,
            title="Possible XSS",
            description="Possible XSS via template rendering",
            fix_suggestion="Escape output",
            location=CodeLocation(
                file="view.py",
                line=15,
                end_line=15,
                snippet='render_template(user_input)',
            ),
            source="agent",
        )

        result = gatekeeper.should_verify(finding)

        assert result.should_verify is True
        assert result.decision == AutoDecision.REQUIRES_VERIFICATION
