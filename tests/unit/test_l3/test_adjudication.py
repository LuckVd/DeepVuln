"""Unit tests for Exploitability Adjudication module."""

import pytest

from src.layers.l3_analysis.evidence_policy import (
    EVIDENCE_SCHEMA_VERSION,
    build_codeql_flow_evidence,
)

from src.layers.l3_analysis.adjudication import (
    AdjudicationResult,
    AdjudicationSummary,
    ArchitectureViolationError,
    FinalStatus,
    adjudicate_findings,
    apply_exploitability_override,
    get_exploitability_value,
    get_final_status,
    get_severity_value,
    is_exploitable,
    requires_action,
    validate_no_conflict,
)


@pytest.fixture
def verified_metadata(tmp_path):
    (tmp_path / "test.py").write_text("value = input()\n" + "# flow\n" * 8 + "eval(value)\n")
    record = build_codeql_flow_evidence(
        path=[{"file": "test.py", "line": 1}, {"file": "test.py", "line": 10}],
        rule_id="py/code-injection", tool_version="2.20.0", source_path=tmp_path,
    )
    assert record is not None
    return {"evidence_schema_version": EVIDENCE_SCHEMA_VERSION, "verified_evidence": [record]}


class MockFinding:
    """Mock Finding object for testing."""

    def __init__(
        self,
        finding_id="test-001",
        rule_id="py/code-injection",
        severity="high",
        exploitability=None,
        final_score=0.8,
        confidence=0.8,
        metadata=None,
    ):
        self.id = finding_id
        self.rule_id = rule_id
        self.severity = severity
        self.exploitability = exploitability
        self.final_score = final_score
        self.confidence = confidence
        self.final_status = None
        self.metadata = metadata or {}
        self.location = MockLocation()


class MockLocation:
    """Mock Location object for testing."""

    def __init__(self, file="test.py", line=10):
        self.file = file
        self.line = line


class TestFinalStatus:
    """Test FinalStatus enum."""

    def test_exploitable_value(self):
        """Test EXPLOITABLE enum value."""
        assert FinalStatus.EXPLOITABLE.value == "exploitable"

    def test_conditional_value(self):
        """Test CONDITIONAL enum value."""
        assert FinalStatus.CONDITIONAL.value == "conditional"

    def test_not_exploitable_value(self):
        """Test NOT_EXPLOITABLE enum value."""
        assert FinalStatus.NOT_EXPLOITABLE.value == "not_exploitable"

    def test_informational_value(self):
        """Test INFORMATIONAL enum value."""
        assert FinalStatus.INFORMATIONAL.value == "informational"

    def test_all_values_exist(self):
        """Test all expected values exist."""
        values = [s.value for s in FinalStatus]
        assert "exploitable" in values
        assert "conditional" in values
        assert "not_exploitable" in values
        assert "informational" in values


class TestGetExploitabilityValue:
    """Test get_exploitability_value function."""

    def test_direct_attribute(self):
        """Test getting exploitability from direct attribute."""
        finding = MockFinding(exploitability="exploitable")
        assert get_exploitability_value(finding) == "exploitable"

    def test_from_metadata(self):
        """Test getting exploitability from metadata."""
        finding = MockFinding(metadata={"exploitability": "likely"})
        assert get_exploitability_value(finding) == "likely"

    def test_none_exploitability(self):
        """Test when exploitability is None."""
        finding = MockFinding(exploitability=None)
        assert get_exploitability_value(finding) is None

    def test_no_exploitability(self):
        """Test when no exploitability is set."""
        finding = MockFinding()
        assert get_exploitability_value(finding) is None

    def test_enum_value(self):
        """Test when exploitability is an enum."""
        class MockEnum:
            value = "possible"

        finding = MockFinding()
        finding.exploitability = MockEnum()
        assert get_exploitability_value(finding) == "possible"


class TestGetSeverityValue:
    """Test get_severity_value function."""

    def test_string_severity(self):
        """Test getting string severity."""
        finding = MockFinding(severity="high")
        assert get_severity_value(finding) == "high"

    def test_enum_severity(self):
        """Test getting enum severity."""
        class MockSeverity:
            value = "CRITICAL"

        finding = MockFinding()
        finding.severity = MockSeverity()
        assert get_severity_value(finding) == "critical"

    def test_default_severity(self):
        """Test default when no severity."""
        finding = MockFinding()
        delattr(finding, "severity")
        assert get_severity_value(finding) == "medium"


class TestApplyExploitabilityOverride:
    """Test apply_exploitability_override function."""

    def test_not_exploitable_override(self):
        """Unverified safety claims remain conditional and need review."""
        finding = MockFinding(severity="critical", exploitability="not_exploitable")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL
        assert finding.exploitability == "needs_review"
        assert result.override_applied is True
        assert finding.final_status == FinalStatus.CONDITIONAL

    def test_not_exploitable_with_high_severity(self):
        """High severity does not make an unsupported safety claim trusted."""
        finding = MockFinding(severity="high", exploitability="not_exploitable")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL
        assert finding.exploitability == "needs_review"
        assert "no exclusion evidence" in result.override_reason.lower()

    def test_unlikely_with_high_downgrade(self):
        """Test UNLIKELY + HIGH → CONDITIONAL."""
        finding = MockFinding(severity="high", exploitability="unlikely")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL
        assert result.override_applied is True
        assert "downgrade" in result.override_reason.lower()

    def test_unlikely_with_critical_downgrade(self):
        """Test UNLIKELY + CRITICAL → CONDITIONAL."""
        finding = MockFinding(severity="critical", exploitability="unlikely")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL
        assert result.override_applied is True

    def test_unlikely_with_low_severity(self):
        """Test UNLIKELY + LOW → CONDITIONAL (no override needed)."""
        finding = MockFinding(severity="low", exploitability="unlikely")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL
        assert result.override_applied is False

    def test_exploitable_with_high(self, verified_metadata):
        """Test EXPLOITABLE + HIGH + qualified flow → EXPLOITABLE."""
        finding = MockFinding(
            severity="high", exploitability="exploitable",
            metadata=verified_metadata,
        )
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.EXPLOITABLE
        assert result.override_applied is True
        assert "confirms" in result.override_reason.lower()

    def test_exploitable_without_dataflow_backed_downgraded(self):
        """Audit 2026-09-08 evidence gate: an LLM-only EXPLOITABLE verdict
        (no dataflow_backed metadata) must NOT confirm as EXPLOITABLE —
        it surfaces as CONDITIONAL for review."""
        finding = MockFinding(severity="high", exploitability="exploitable")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL
        assert result.override_applied is True
        assert "dataflow_backed" in result.override_reason

    def test_exploitable_critical_without_dataflow_backed_downgraded(self):
        finding = MockFinding(severity="critical", exploitability="exploitable")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL

    @pytest.mark.parametrize("legacy_flag", [True, False])
    def test_legacy_dataflow_backed_flag_does_not_confirm(self, legacy_flag):
        finding = MockFinding(
            severity="high", exploitability="exploitable",
            metadata={"dataflow_backed": legacy_flag},
        )
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL

    def test_exploitable_medium_with_dataflow_still_conditional(self, verified_metadata):
        """Severity rule unchanged: MEDIUM stays CONDITIONAL even backed."""
        finding = MockFinding(
            severity="medium", exploitability="exploitable",
            metadata=verified_metadata,
        )
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL

    def test_exploitable_with_critical(self, verified_metadata):
        """Test EXPLOITABLE + CRITICAL + qualified flow → EXPLOITABLE."""
        finding = MockFinding(
            severity="critical", exploitability="exploitable",
            metadata=verified_metadata,
        )
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.EXPLOITABLE
        assert result.override_applied is True

    def test_exploitable_with_medium(self):
        """Test EXPLOITABLE + MEDIUM → CONDITIONAL."""
        finding = MockFinding(severity="medium", exploitability="exploitable")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL
        assert result.override_applied is False

    def test_likely_with_high(self):
        """Test LIKELY + HIGH → CONDITIONAL."""
        finding = MockFinding(severity="high", exploitability="likely")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL
        # LIKELY is elevated but not confirmed

    def test_possible_default(self):
        """Test POSSIBLE → CONDITIONAL."""
        finding = MockFinding(severity="high", exploitability="possible")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL

    def test_no_exploitability_default(self):
        """Test no exploitability → CONDITIONAL."""
        finding = MockFinding(severity="critical", exploitability=None)
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL
        assert result.override_applied is False
        assert "default" in result.override_reason.lower()

    def test_confirmed_alias(self, verified_metadata):
        """Test 'confirmed' as alias for 'exploitable'."""
        finding = MockFinding(
            severity="high", exploitability="confirmed",
            metadata=verified_metadata,
        )
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.EXPLOITABLE

    def test_safe_alias(self):
        """Test 'safe' as alias for 'not_exploitable'."""
        finding = MockFinding(severity="critical", exploitability="safe")
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.CONDITIONAL
        assert finding.exploitability == "needs_review"


class TestValidateNoConflict:
    """Test validate_no_conflict function."""

    def test_no_conflict(self):
        """Test no conflict detection."""
        finding = MockFinding(severity="high", exploitability="exploitable")
        finding.final_status = FinalStatus.EXPLOITABLE

        assert validate_no_conflict(finding) is True

    def test_conflict_raises(self):
        """Test conflict raises ArchitectureViolationError."""
        finding = MockFinding(severity="high", exploitability="not_exploitable")
        finding.final_status = FinalStatus.EXPLOITABLE

        with pytest.raises(ArchitectureViolationError) as exc_info:
            validate_no_conflict(finding)

        assert "conflict" in str(exc_info.value).lower()

    def test_none_final_status(self):
        """Test with None final_status."""
        finding = MockFinding(severity="high", exploitability="not_exploitable")
        finding.final_status = None

        assert validate_no_conflict(finding) is True

    def test_safe_with_exploitable_conflict(self):
        """Test 'safe' alias with EXPLOITABLE status raises."""
        finding = MockFinding(severity="high", exploitability="safe")
        finding.final_status = FinalStatus.EXPLOITABLE

        with pytest.raises(ArchitectureViolationError):
            validate_no_conflict(finding)


class TestAdjudicateFindings:
    """Test adjudicate_findings function."""

    @pytest.mark.asyncio
    async def test_batch_adjudication(self, verified_metadata):
        """Test adjudicating multiple findings."""
        # Use different rule_ids to avoid consistency conflicts
        findings = [
            MockFinding(finding_id="f1", rule_id="py/code-injection", severity="critical", exploitability="exploitable", metadata=verified_metadata),
            MockFinding(finding_id="f2", rule_id="rule-b", severity="high", exploitability="not_exploitable"),
            MockFinding(finding_id="f3", rule_id="rule-c", severity="medium", exploitability="possible"),
        ]

        result, summary = await adjudicate_findings(findings)

        assert summary.total_findings == 3
        assert summary.by_status["exploitable"] == 1
        assert summary.by_status["not_exploitable"] == 0
        assert summary.by_status["conditional"] == 2
        # P4-03: Consistency check should pass
        assert summary.consistency_check is not None
        assert summary.consistency_check["passed"] is True

    @pytest.mark.asyncio
    async def test_overrides_counted(self):
        """Test that overrides are counted."""
        # Use different rule_ids to avoid consistency conflicts
        findings = [
            MockFinding(finding_id="f1", rule_id="rule-x", severity="critical", exploitability="not_exploitable"),
            MockFinding(finding_id="f2", rule_id="rule-y", severity="high", exploitability="unlikely"),
        ]

        result, summary = await adjudicate_findings(findings)

        # Both should have overrides applied
        assert summary.overrides_applied >= 2

    @pytest.mark.asyncio
    async def test_conflicts_detected(self):
        """Test that conflicts are detected when validate is enabled.

        Note: Conflicts can only occur if final_status is manually set after
        apply_exploitability_override. The override will always set the correct status.
        """
        # This test verifies that the conflict detection mechanism exists
        # In normal operation, apply_exploitability_override prevents conflicts
        findings = [
            MockFinding(finding_id="f1", rule_id="rule-z", severity="high", exploitability="not_exploitable"),
        ]

        result, summary = await adjudicate_findings(findings, validate=True)

        # An unsupported safety claim remains reviewable, without conflict.
        assert summary.conflicts_detected == 0
        assert findings[0].final_status == FinalStatus.CONDITIONAL
        assert findings[0].exploitability == "needs_review"


class TestGetFinalStatus:
    """Test get_final_status function."""

    def test_existing_qualified_status(self, verified_metadata):
        """A cached positive status still requires matching canonical evidence."""
        finding = MockFinding(metadata=verified_metadata)
        finding.final_status = FinalStatus.EXPLOITABLE

        assert get_final_status(finding) == FinalStatus.EXPLOITABLE

    @pytest.mark.parametrize("cached", [FinalStatus.EXPLOITABLE, "exploitable", FinalStatus.NOT_EXPLOITABLE, "not_exploitable"])
    def test_unverified_cached_verdict_remains_conditional(self, cached):
        finding = MockFinding(metadata={"dataflow_backed": True})
        finding.final_status = cached
        assert get_final_status(finding) == FinalStatus.CONDITIONAL

    def test_computes_if_not_set(self, verified_metadata):
        """Test computing status if not set."""
        finding = MockFinding(
            severity="high", exploitability="exploitable",
            metadata=verified_metadata,
        )
        finding.final_status = None

        status = get_final_status(finding)

        assert status == FinalStatus.EXPLOITABLE

    def test_string_status(self):
        """Test handling string status."""
        finding = MockFinding()
        finding.final_status = "conditional"

        status = get_final_status(finding)

        assert status == FinalStatus.CONDITIONAL


class TestIsExploitable:
    """Test is_exploitable function."""

    def test_qualified_exploitable_true(self, verified_metadata):
        """A cached EXPLOITABLE with qualified evidence returns True."""
        finding = MockFinding(metadata=verified_metadata)
        finding.final_status = FinalStatus.EXPLOITABLE

        assert is_exploitable(finding) is True

    def test_conditional_false(self):
        """Test CONDITIONAL returns False."""
        finding = MockFinding()
        finding.final_status = FinalStatus.CONDITIONAL

        assert is_exploitable(finding) is False

    def test_not_exploitable_false(self):
        """Test NOT_EXPLOITABLE returns False."""
        finding = MockFinding()
        finding.final_status = FinalStatus.NOT_EXPLOITABLE

        assert is_exploitable(finding) is False


class TestRequiresAction:
    """Test requires_action function."""

    def test_exploitable_requires_action(self):
        """Test EXPLOITABLE requires action."""
        finding = MockFinding()
        finding.final_status = FinalStatus.EXPLOITABLE

        assert requires_action(finding) is True

    def test_conditional_requires_action(self):
        """Test CONDITIONAL requires action."""
        finding = MockFinding()
        finding.final_status = FinalStatus.CONDITIONAL

        assert requires_action(finding) is True

    def test_unverified_not_exploitable_still_requires_action(self):
        """An unsupported safety label cannot remove a finding from review."""
        finding = MockFinding()
        finding.final_status = FinalStatus.NOT_EXPLOITABLE

        assert requires_action(finding) is True

    def test_informational_no_action(self):
        """Test INFORMATIONAL does not require action."""
        finding = MockFinding()
        finding.final_status = FinalStatus.INFORMATIONAL

        assert requires_action(finding) is False


class TestAdjudicationResult:
    """Test AdjudicationResult dataclass."""

    def test_create_result(self):
        """Test creating an AdjudicationResult."""
        result = AdjudicationResult(
            finding_id="test-001",
            final_status=FinalStatus.EXPLOITABLE,
            exploitability="exploitable",
            severity="high",
            override_applied=True,
            override_reason="Test reason",
        )

        assert result.finding_id == "test-001"
        assert result.final_status == FinalStatus.EXPLOITABLE
        assert result.override_applied is True

    def test_to_dict(self):
        """Test converting to dictionary."""
        result = AdjudicationResult(
            finding_id="test-001",
            final_status=FinalStatus.EXPLOITABLE,
            exploitability="exploitable",
            severity="high",
        )

        d = result.to_dict()
        assert d["finding_id"] == "test-001"
        assert d["final_status"] == "exploitable"


class TestAdjudicationSummary:
    """Test AdjudicationSummary dataclass."""

    def test_empty_summary(self):
        """Test creating empty summary."""
        summary = AdjudicationSummary()

        assert summary.total_findings == 0
        assert summary.overrides_applied == 0
        assert summary.conflicts_detected == 0

    def test_to_dict(self):
        """Test converting to dictionary."""
        summary = AdjudicationSummary(
            total_findings=10,
            overrides_applied=5,
            conflicts_detected=0,
        )
        summary.by_status = {"exploitable": 3, "conditional": 5, "not_exploitable": 2}

        d = summary.to_dict()
        assert d["override_enabled"] is True
        assert d["total_findings"] == 10
        assert d["conflict_detected"] is False


class TestArchitectureViolationError:
    """Test ArchitectureViolationError exception."""

    def test_exception_message(self):
        """Test exception message."""
        error = ArchitectureViolationError("Test violation")

        assert "Test violation" in str(error)

    def test_exception_inheritance(self):
        """Test exception inherits from Exception."""
        error = ArchitectureViolationError("Test")

        assert isinstance(error, Exception)


class TestEdgeCases:
    """Test edge cases and special scenarios."""

    def test_final_score_preserved(self):
        """Test that final_score is not modified."""
        finding = MockFinding(severity="high", exploitability="not_exploitable")
        finding.final_score = 0.95

        apply_exploitability_override(finding)

        # final_score should still exist
        assert finding.final_score == 0.95

    def test_severity_not_modified(self):
        """Test that severity field is not modified."""
        finding = MockFinding(severity="critical", exploitability="not_exploitable")

        apply_exploitability_override(finding)

        # severity should remain critical
        assert finding.severity == "critical"

    def test_case_insensitive_exploitability(self, verified_metadata):
        """Test case-insensitive exploitability matching."""
        finding = MockFinding(
            severity="high", exploitability="EXPLOITABLE",
            metadata=verified_metadata,
        )
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.EXPLOITABLE

    def test_whitespace_in_exploitability(self, verified_metadata):
        """Test whitespace handling in exploitability."""
        finding = MockFinding(
            severity="high", exploitability="  exploitable  ",
            metadata=verified_metadata,
        )
        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.EXPLOITABLE

    def test_metadata_exploitability(self, verified_metadata):
        """Test getting exploitability from metadata."""
        finding = MockFinding(severity="high")
        finding.metadata = {**verified_metadata, "exploitability": "exploitable"}

        result = apply_exploitability_override(finding)

        assert result.final_status == FinalStatus.EXPLOITABLE
