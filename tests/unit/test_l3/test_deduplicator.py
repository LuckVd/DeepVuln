"""Unit tests for AST-Based Semantic Deduplication module."""

import pytest

from src.layers.l3_analysis.deduplicator import (
    ASTDeduplicator,
    ClusterBasedDeduplicator,
    ClusterDeduplicatorConfig,
    DeduplicationResult,
    LLMClusterResult,
    # P6-17: Cluster-based deduplication
    LocationCluster,
    cluster_findings_by_location,
    compare_findings_for_merge,
    deduplicate_findings,
    extract_category,
    extract_data_flow_path,
    extract_sink,
    extract_source,
    generate_ast_hash,
    get_engine_weight,
    get_exploitability_level,
    merge_findings,
    normalize_code_element,
    normalize_file_path,
    normalize_function_name,
)


class MockFinding:
    """Mock Finding object for testing."""

    def __init__(
        self,
        finding_id="test-001",
        rule_id="rule-001",
        source="semgrep",
        severity="high",
        final_score=0.8,
        exploitability="exploitable",
        final_status="exploitable",
        location=None,
        metadata=None,
        cwe=None,
        owasp=None,
        title="Test Finding",
        description="A test vulnerability",
    ):
        self.id = finding_id
        self.rule_id = rule_id
        self.source = source
        self.severity = severity
        self.final_score = final_score
        self.exploitability = exploitability
        self.final_status = final_status
        # Only create MockLocation if location is explicitly provided
        # For location=None testing, we need to handle this specially
        if location is False:
            # Sentinel value for testing missing location
            self.location = None
        else:
            self.location = location or MockLocation()
        self.metadata = metadata or {}
        self.cwe = cwe
        self.owasp = owasp
        self.related_engines = []
        self.duplicate_count = 0
        self.title = title
        self.description = description


class MockLocation:
    """Mock Location object for testing."""

    def __init__(self, file="test.py", line=10, function="process_input"):
        self.file = file
        self.line = line
        self.function = function


# ============================================================
# Test DeduplicationResult
# ============================================================

class TestDeduplicationResult:
    """Test DeduplicationResult dataclass."""

    def test_create_result(self):
        """Test creating result."""
        result = DeduplicationResult(
            unique_findings=[MockFinding()],
            removed_count=5,
            merged_groups=3,
        )
        assert len(result.unique_findings) == 1
        assert result.removed_count == 5
        assert result.merged_groups == 3

    def test_to_dict(self):
        """Test converting to dictionary."""
        result = DeduplicationResult(
            unique_findings=[MockFinding(), MockFinding()],
            removed_count=3,
            merged_groups=2,
        )
        d = result.to_dict()
        assert d["removed"] == 3
        assert d["groups"] == 2
        assert d["unique_count"] == 2

    def test_empty_result(self):
        """Test empty result."""
        result = DeduplicationResult(unique_findings=[])
        assert len(result.unique_findings) == 0
        assert result.removed_count == 0


# ============================================================
# Test Normalization Functions
# ============================================================

class TestNormalizeCodeElement:
    """Test normalize_code_element function."""

    def test_normalize_whitespace(self):
        """Test whitespace normalization."""
        assert normalize_code_element("  hello   world  ") == "hello world"

    def test_normalize_quotes(self):
        """Test quote normalization."""
        assert normalize_code_element('"test"') == "'x'"

    def test_normalize_variables(self):
        """Test variable name anonymization."""
        assert normalize_code_element("$USER_INPUT") == "$x"
        assert normalize_code_element("${variable}") == "$x"
        assert normalize_code_element("{{template_var}}") == "{{x}}"

    def test_normalize_empty(self):
        """Test empty input."""
        assert normalize_code_element(None) == ""
        assert normalize_code_element("") == ""

    def test_normalize_case(self):
        """Test case normalization."""
        assert normalize_code_element("EXEC") == "exec"


class TestNormalizeFunctionName:
    """Test normalize_function_name function."""

    def test_remove_self_prefix(self):
        """Test removing self. prefix."""
        assert normalize_function_name("self.process") == "process"

    def test_remove_this_prefix(self):
        """Test removing this. prefix."""
        assert normalize_function_name("this.handle") == "handle"

    def test_remove_cls_prefix(self):
        """Test removing cls. prefix."""
        assert normalize_function_name("cls.validate") == "validate"

    def test_normalize_empty(self):
        """Test empty input."""
        assert normalize_function_name(None) == ""
        assert normalize_function_name("") == ""

    def test_normalize_case(self):
        """Test case normalization."""
        assert normalize_function_name("ProcessInput") == "processinput"


class TestNormalizeFilePath:
    """Test normalize_file_path function."""

    def test_normalize_separators(self):
        """Test path separator normalization."""
        assert normalize_file_path("path\\to\\file.py") == "path/to/file.py"

    def test_remove_leading_dot_slash(self):
        """Test removing leading ./"""
        assert normalize_file_path("./src/file.py") == "src/file.py"

    def test_remove_leading_slash(self):
        """Test removing leading /"""
        assert normalize_file_path("/home/user/file.py") == "home/user/file.py"

    def test_normalize_empty(self):
        """Test empty input."""
        assert normalize_file_path(None) == ""
        assert normalize_file_path("") == ""


# ============================================================
# Test Extract Functions
# ============================================================

class TestExtractSink:
    """Test extract_sink function."""

    def test_extract_from_metadata_sink(self):
        """Test extracting sink from metadata."""
        finding = MockFinding(metadata={"sink": "eval()"})
        assert extract_sink(finding) == "eval()"

    def test_extract_from_metadata_taint_sink(self):
        """Test extracting from taint_sink."""
        finding = MockFinding(metadata={"taint_sink": "exec()"})
        assert extract_sink(finding) == "exec()"

    def test_extract_from_location_function(self):
        """Test extracting from location function."""
        finding = MockFinding()
        assert extract_sink(finding) == "process_input"

    def test_extract_none(self):
        """Test when no sink available."""
        finding = MockFinding()
        finding.location.function = None
        finding.metadata = {}
        assert extract_sink(finding) is None


class TestExtractSource:
    """Test extract_source function."""

    def test_extract_from_metadata_source(self):
        """Test extracting source from metadata."""
        finding = MockFinding(metadata={"source": "request.params"})
        assert extract_source(finding) == "request.params"

    def test_extract_from_metadata_taint_source(self):
        """Test extracting from taint_source."""
        finding = MockFinding(metadata={"taint_source": "user_input"})
        assert extract_source(finding) == "user_input"

    def test_extract_none(self):
        """Test when no source available."""
        finding = MockFinding(metadata={})
        assert extract_source(finding) is None


class TestExtractDataFlowPath:
    """Test extract_data_flow_path function."""

    def test_extract_data_flow_path(self):
        """Test extracting data flow path."""
        finding = MockFinding(metadata={"data_flow_path": "a -> b -> c"})
        assert extract_data_flow_path(finding) == "a -> b -> c"

    def test_extract_taint_path(self):
        """Test extracting taint path."""
        finding = MockFinding(metadata={"taint_path": "input -> sanitize -> output"})
        assert extract_data_flow_path(finding) == "input -> sanitize -> output"

    def test_extract_none(self):
        """Test when no path available."""
        finding = MockFinding(metadata={})
        assert extract_data_flow_path(finding) is None


class TestExtractCategory:
    """Test extract_category function."""

    def test_extract_cwe(self):
        """Test extracting CWE."""
        finding = MockFinding(cwe="CWE-79")
        assert extract_category(finding) == "cwe:CWE-79"

    def test_extract_owasp(self):
        """Test extracting OWASP."""
        finding = MockFinding(owasp="A03:2021")
        assert extract_category(finding) == "owasp:A03:2021"

    def test_extract_rule_id(self):
        """Test extracting rule_id as fallback."""
        finding = MockFinding(cwe=None, owasp=None, rule_id="xss-rule")
        assert extract_category(finding) == "rule:xss-rule"

    def test_extract_unknown(self):
        """Test unknown category."""
        finding = MockFinding(cwe=None, owasp=None, rule_id=None)
        assert extract_category(finding) == "unknown"


# ============================================================
# Test AST Hash Generation
# ============================================================

class TestGenerateAstHash:
    """Test generate_ast_hash function."""

    def test_generate_basic(self):
        """Test basic hash generation."""
        finding = MockFinding()
        hash1 = generate_ast_hash(finding)
        assert hash1.startswith("ast_")
        assert len(hash1) == 20  # "ast_" + 16 hex chars

    def test_same_finding_same_hash(self):
        """Test same finding produces same hash."""
        finding = MockFinding()
        hash1 = generate_ast_hash(finding)
        hash2 = generate_ast_hash(finding)
        assert hash1 == hash2

    def test_different_rule_different_hash(self):
        """Test different rule_id produces different hash."""
        finding1 = MockFinding(rule_id="rule-001")
        finding2 = MockFinding(rule_id="rule-002")
        hash1 = generate_ast_hash(finding1)
        hash2 = generate_ast_hash(finding2)
        assert hash1 != hash2

    def test_different_file_different_hash(self):
        """Test different file produces different hash."""
        finding1 = MockFinding(location=MockLocation(file="a.py"))
        finding2 = MockFinding(location=MockLocation(file="b.py"))
        hash1 = generate_ast_hash(finding1)
        hash2 = generate_ast_hash(finding2)
        assert hash1 != hash2

    def test_same_semantic_same_hash(self):
        """Test semantically equivalent findings have same hash."""
        # Same rule, file, function, sink
        finding1 = MockFinding(
            rule_id="xss-rule",
            location=MockLocation(file="api.py", function="handle"),
            metadata={"sink": "response.write"},
        )
        finding2 = MockFinding(
            rule_id="xss-rule",
            location=MockLocation(file="api.py", function="handle"),
            metadata={"sink": "response.write"},
        )
        hash1 = generate_ast_hash(finding1)
        hash2 = generate_ast_hash(finding2)
        assert hash1 == hash2

    def test_different_line_same_hash(self):
        """Test different line numbers don't affect hash."""
        finding1 = MockFinding(location=MockLocation(file="test.py", line=10))
        finding2 = MockFinding(location=MockLocation(file="test.py", line=100))
        hash1 = generate_ast_hash(finding1)
        hash2 = generate_ast_hash(finding2)
        # Same hash because line number is not part of hash
        assert hash1 == hash2


# ============================================================
# Test Helper Functions
# ============================================================

class TestGetExploitabilityLevel:
    """Test get_exploitability_level function."""

    def test_exploitable_level(self):
        """Test exploitable is highest."""
        assert get_exploitability_level("exploitable") == 4
        assert get_exploitability_level("confirmed") == 4

    def test_not_exploitable_level(self):
        """Test not_exploitable is lowest."""
        assert get_exploitability_level("not_exploitable") == 0
        assert get_exploitability_level("safe") == 0

    def test_intermediate_levels(self):
        """Test intermediate levels."""
        assert get_exploitability_level("unlikely") == 1
        assert get_exploitability_level("possible") == 2
        assert get_exploitability_level("likely") == 3

    def test_none_level(self):
        """Test None returns 0."""
        assert get_exploitability_level(None) == 0

    def test_unknown_level(self):
        """Test unknown returns default."""
        assert get_exploitability_level("unknown") == 2


class TestGetEngineWeight:
    """Test get_engine_weight function."""

    def test_agent_weight(self):
        """Test agent has highest weight."""
        assert get_engine_weight("agent") == 1.0

    def test_codeql_weight(self):
        """Test codeql weight."""
        assert get_engine_weight("codeql") == 0.9

    def test_semgrep_weight(self):
        """Test semgrep weight."""
        assert get_engine_weight("semgrep") == 0.8

    def test_unknown_weight(self):
        """Test unknown engine returns default."""
        assert get_engine_weight("unknown") == 0.5

    def test_none_weight(self):
        """Test None returns default."""
        assert get_engine_weight(None) == 0.5


class TestCompareFindingsForMerge:
    """Test compare_findings_for_merge function."""

    def test_higher_score_wins(self):
        """Test higher final_score wins."""
        a = MockFinding(final_score=0.9)
        b = MockFinding(final_score=0.5)
        assert compare_findings_for_merge(a, b) > 0

    def test_higher_engine_weight_wins(self):
        """Test higher engine weight wins when scores equal."""
        a = MockFinding(final_score=0.8, source="agent")
        b = MockFinding(final_score=0.8, source="semgrep")
        assert compare_findings_for_merge(a, b) > 0

    def test_higher_exploitability_wins(self):
        """Test higher exploitability wins when others equal."""
        a = MockFinding(final_score=0.8, source="semgrep", exploitability="exploitable")
        b = MockFinding(final_score=0.8, source="semgrep", exploitability="possible")
        assert compare_findings_for_merge(a, b) > 0

    def test_equal_findings(self):
        """Test equal findings return 0."""
        a = MockFinding()
        b = MockFinding()
        assert compare_findings_for_merge(a, b) == 0


class TestMergeFindings:
    """Test merge_findings function."""

    def test_merge_adds_related_engine(self):
        """Test merge adds secondary engine to related_engines."""
        primary = MockFinding(source="semgrep")
        secondary = MockFinding(source="codeql")
        result = merge_findings(primary, secondary)
        assert "semgrep" in result.related_engines
        assert "codeql" in result.related_engines

    def test_merge_increments_duplicate_count(self):
        """Test merge increments duplicate_count."""
        primary = MockFinding()
        secondary = MockFinding()
        result = merge_findings(primary, secondary)
        assert result.duplicate_count == 1

    def test_merge_multiple(self):
        """Test merging multiple findings."""
        primary = MockFinding(source="agent")
        secondary1 = MockFinding(source="semgrep")
        secondary2 = MockFinding(source="codeql")
        result = merge_findings(primary, secondary1)
        result = merge_findings(result, secondary2)
        assert result.duplicate_count == 2
        assert len(result.related_engines) == 3

    def test_merge_preserves_metadata(self):
        """Test merge preserves metadata."""
        primary = MockFinding(metadata={"key1": "value1"})
        secondary = MockFinding(metadata={"key2": "value2"})
        result = merge_findings(primary, secondary)
        assert result.metadata.get("key1") == "value1"
        assert result.metadata.get("key2") == "value2"


# ============================================================
# Test ASTDeduplicator
# ============================================================

class TestASTDeduplicator:
    """Test ASTDeduplicator class."""

    def test_empty_findings(self):
        """Test empty findings."""
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate([])
        assert len(result.unique_findings) == 0
        assert result.removed_count == 0

    def test_single_finding(self):
        """Test single finding."""
        finding = MockFinding()
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate([finding])
        assert len(result.unique_findings) == 1
        assert result.removed_count == 0

    def test_no_duplicates(self):
        """Test no duplicates."""
        findings = [
            MockFinding(finding_id="f1", rule_id="r1"),
            MockFinding(finding_id="f2", rule_id="r2"),
            MockFinding(finding_id="f3", rule_id="r3"),
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert len(result.unique_findings) == 3
        assert result.removed_count == 0

    def test_cross_engine_dedup(self):
        """Test cross-engine deduplication."""
        # Same semantic finding from different engines
        findings = [
            MockFinding(
                finding_id="f1",
                source="semgrep",
                rule_id="xss-rule",
                location=MockLocation(file="api.py", function="handle"),
                metadata={"sink": "response.write"},
                final_score=0.7,
            ),
            MockFinding(
                finding_id="f2",
                source="codeql",
                rule_id="xss-rule",
                location=MockLocation(file="api.py", function="handle"),
                metadata={"sink": "response.write"},
                final_score=0.8,
            ),
            MockFinding(
                finding_id="f3",
                source="agent",
                rule_id="xss-rule",
                location=MockLocation(file="api.py", function="handle"),
                metadata={"sink": "response.write"},
                final_score=0.9,
            ),
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert len(result.unique_findings) == 1
        assert result.removed_count == 2
        assert result.merged_groups == 1

    def test_keeps_highest_score(self):
        """Test keeps finding with highest score."""
        findings = [
            MockFinding(
                finding_id="f1",
                source="semgrep",
                rule_id="r1",
                location=MockLocation(file="a.py"),
                final_score=0.5,
            ),
            MockFinding(
                finding_id="f2",
                source="semgrep",
                rule_id="r1",
                location=MockLocation(file="a.py"),
                final_score=0.9,
            ),
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert len(result.unique_findings) == 1
        assert result.unique_findings[0].id == "f2"

    def test_keeps_higher_engine_weight(self):
        """Test keeps finding with higher engine weight when scores equal."""
        findings = [
            MockFinding(
                finding_id="f1",
                source="semgrep",
                rule_id="r1",
                location=MockLocation(file="a.py"),
                final_score=0.8,
            ),
            MockFinding(
                finding_id="f2",
                source="agent",
                rule_id="r1",
                location=MockLocation(file="a.py"),
                final_score=0.8,
            ),
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert len(result.unique_findings) == 1
        assert result.unique_findings[0].id == "f2"  # agent wins

    def test_keeps_higher_exploitability(self):
        """Test keeps finding with higher exploitability when others equal."""
        findings = [
            MockFinding(
                finding_id="f1",
                source="semgrep",
                rule_id="r1",
                location=MockLocation(file="a.py"),
                final_score=0.8,
                exploitability="possible",
            ),
            MockFinding(
                finding_id="f2",
                source="semgrep",
                rule_id="r1",
                location=MockLocation(file="a.py"),
                final_score=0.8,
                exploitability="exploitable",
            ),
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert len(result.unique_findings) == 1
        assert result.unique_findings[0].id == "f2"

    def test_different_vulnerabilities_not_merged(self):
        """Test different vulnerabilities are not merged."""
        findings = [
            MockFinding(
                finding_id="f1",
                rule_id="xss-rule",
                location=MockLocation(file="a.py", function="func1"),
            ),
            MockFinding(
                finding_id="f2",
                rule_id="sqli-rule",
                location=MockLocation(file="a.py", function="func2"),
            ),
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert len(result.unique_findings) == 2

    def test_different_lines_same_semantic_merged(self):
        """Test different line numbers but same semantic are merged."""
        findings = [
            MockFinding(
                finding_id="f1",
                rule_id="xss-rule",
                location=MockLocation(file="a.py", line=10, function="handle"),
            ),
            MockFinding(
                finding_id="f2",
                rule_id="xss-rule",
                location=MockLocation(file="a.py", line=50, function="handle"),
            ),
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert len(result.unique_findings) == 1
        assert result.removed_count == 1

    def test_related_engines_tracked(self):
        """Test related engines are tracked."""
        findings = [
            MockFinding(
                finding_id="f1",
                source="semgrep",
                rule_id="r1",
                location=MockLocation(file="a.py"),
            ),
            MockFinding(
                finding_id="f2",
                source="codeql",
                rule_id="r1",
                location=MockLocation(file="a.py"),
            ),
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert len(result.unique_findings[0].related_engines) == 2

    def test_duplicate_count_tracked(self):
        """Test duplicate count is tracked."""
        findings = [
            MockFinding(
                finding_id="f1",
                source="semgrep",
                rule_id="r1",
                location=MockLocation(file="a.py"),
            ),
            MockFinding(
                finding_id="f2",
                source="codeql",
                rule_id="r1",
                location=MockLocation(file="a.py"),
            ),
            MockFinding(
                finding_id="f3",
                source="agent",
                rule_id="r1",
                location=MockLocation(file="a.py"),
            ),
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert result.unique_findings[0].duplicate_count == 2

    def test_get_duplicates(self):
        """Test get_duplicates method."""
        findings = [
            MockFinding(
                finding_id="f1",
                source="semgrep",
                rule_id="r1",
                location=MockLocation(file="a.py"),
            ),
            MockFinding(
                finding_id="f2",
                source="codeql",
                rule_id="r1",
                location=MockLocation(file="a.py"),
            ),
            MockFinding(
                finding_id="f3",
                rule_id="r2",
                location=MockLocation(file="b.py"),
            ),
        ]
        deduplicator = ASTDeduplicator()
        duplicates = deduplicator.get_duplicates(findings)
        assert len(duplicates) == 1  # Only one group has duplicates


# ============================================================
# Test Convenience Function
# ============================================================

class TestDeduplicateFindings:
    """Test deduplicate_findings convenience function."""

    def test_basic_deduplication(self):
        """Test basic deduplication."""
        findings = [
            MockFinding(finding_id="f1", rule_id="r1"),
            MockFinding(finding_id="f2", rule_id="r1"),
        ]
        result = deduplicate_findings(findings)
        assert isinstance(result, DeduplicationResult)

    def test_strict_mode(self):
        """Test strict mode parameter."""
        findings = [MockFinding()]
        result = deduplicate_findings(findings, strict=True)
        assert len(result.unique_findings) == 1


# ============================================================
# Test Edge Cases
# ============================================================

class TestEdgeCases:
    """Test edge cases."""

    def test_large_batch(self):
        """Test large batch of findings."""
        findings = [
            MockFinding(
                finding_id=f"f{i}",
                rule_id=f"r{i % 10}",
                location=MockLocation(file=f"file{i % 5}.py"),
            )
            for i in range(100)
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert len(result.unique_findings) > 0
        assert result.unique_findings[0].metadata.get("ast_hash") is not None

    def test_missing_attributes(self):
        """Test finding with missing attributes."""
        finding = MockFinding()
        finding.rule_id = None
        finding.location = None
        finding.metadata = None
        # Should not raise
        hash_val = generate_ast_hash(finding)
        assert hash_val.startswith("ast_")

    def test_unicode_handling(self):
        """Test unicode in findings."""
        finding = MockFinding(
            metadata={"sink": "eval('用户输入')"},
        )
        # Should not raise
        hash_val = generate_ast_hash(finding)
        assert hash_val.startswith("ast_")

    def test_merge_details_limited(self):
        """Test merge details are limited in to_dict."""
        findings = []
        for i in range(20):
            findings.append(MockFinding(
                finding_id=f"f{i}",
                rule_id="r1",
                location=MockLocation(file="a.py"),
            ))

        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        d = result.to_dict()
        assert len(d["merge_details"]) <= 10


# ============================================================
# Test Integration with Metadata
# ============================================================

class TestMetadataIntegration:
    """Test metadata integration."""

    def test_ast_hash_stored_in_metadata(self):
        """Test AST hash is stored in finding metadata."""
        findings = [MockFinding()]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert "ast_hash" in result.unique_findings[0].metadata

    def test_merge_details_in_result(self):
        """Test merge details are in result."""
        findings = [
            MockFinding(
                finding_id="f1",
                source="semgrep",
                rule_id="r1",
                location=MockLocation(file="a.py"),
            ),
            MockFinding(
                finding_id="f2",
                source="codeql",
                rule_id="r1",
                location=MockLocation(file="a.py"),
            ),
        ]
        deduplicator = ASTDeduplicator()
        result = deduplicator.deduplicate(findings)
        assert len(result.merge_details) == 1
        assert result.merge_details[0]["group_size"] == 2

    def test_result_to_dict_for_metadata(self):
        """Test result to_dict for metadata storage."""
        result = DeduplicationResult(
            unique_findings=[MockFinding()],
            removed_count=5,
            merged_groups=3,
        )
        d = result.to_dict()
        assert "removed" in d
        assert "groups" in d
        assert "unique_count" in d


# ============================================================
# P6-17: Cluster-Based Deduplication Tests
# ============================================================

class TestClusterDeduplicatorConfig:
    """Test ClusterDeduplicatorConfig."""

    def test_default_config(self):
        """Test default configuration values."""
        config = ClusterDeduplicatorConfig()
        assert config.line_tolerance == 10
        assert config.enable_llm_dedup is True
        assert config.llm_timeout == 180
        assert config.max_cluster_size == 10

    def test_custom_config(self):
        """Test custom configuration values."""
        config = ClusterDeduplicatorConfig(
            line_tolerance=5,
            enable_llm_dedup=False,
            llm_timeout=60,
            max_cluster_size=5,
        )
        assert config.line_tolerance == 5
        assert config.enable_llm_dedup is False
        assert config.llm_timeout == 60
        assert config.max_cluster_size == 5


class TestLocationCluster:
    """Test LocationCluster dataclass."""

    def test_create_cluster(self):
        """Test creating a location cluster."""
        cluster = LocationCluster(
            file_path="test.py",
            start_line=10,
            end_line=20,
            findings=[MockFinding()],
        )
        assert cluster.file_path == "test.py"
        assert cluster.start_line == 10
        assert cluster.end_line == 20
        assert len(cluster.findings) == 1


class TestClusterFindingsByLocation:
    """Test location clustering logic (P6-17a)."""

    def test_empty_list(self):
        """Test clustering empty findings list."""
        clusters = cluster_findings_by_location([])
        assert clusters == []

    def test_single_finding(self):
        """Test clustering single finding."""
        findings = [MockFinding(location=MockLocation(file="test.py", line=10))]
        clusters = cluster_findings_by_location(findings)
        assert len(clusters) == 1
        assert len(clusters[0].findings) == 1

    def test_same_file_within_tolerance(self):
        """Test findings in same file within line tolerance."""
        findings = [
            MockFinding(location=MockLocation(file="test.py", line=10)),
            MockFinding(location=MockLocation(file="test.py", line=15)),
            MockFinding(location=MockLocation(file="test.py", line=20)),
        ]
        clusters = cluster_findings_by_location(
            findings,
            ClusterDeduplicatorConfig(line_tolerance=10)
        )
        assert len(clusters) == 1
        assert len(clusters[0].findings) == 3

    def test_same_file_outside_tolerance(self):
        """Test findings in same file outside line tolerance."""
        findings = [
            MockFinding(location=MockLocation(file="test.py", line=10)),
            MockFinding(location=MockLocation(file="test.py", line=50)),
        ]
        clusters = cluster_findings_by_location(
            findings,
            ClusterDeduplicatorConfig(line_tolerance=10)
        )
        assert len(clusters) == 2
        assert clusters[0].start_line == 10
        assert clusters[1].start_line == 50

    def test_different_files(self):
        """Test findings in different files."""
        findings = [
            MockFinding(location=MockLocation(file="test1.py", line=10)),
            MockFinding(location=MockLocation(file="test2.py", line=10)),
        ]
        clusters = cluster_findings_by_location(findings)
        assert len(clusters) == 2
        assert clusters[0].file_path == "test1.py"
        assert clusters[1].file_path == "test2.py"

    def test_sorting_by_line_number(self):
        """Test findings are sorted by line number within cluster."""
        findings = [
            MockFinding(location=MockLocation(file="test.py", line=20)),
            MockFinding(location=MockLocation(file="test.py", line=10)),
            MockFinding(location=MockLocation(file="test.py", line=15)),
        ]
        clusters = cluster_findings_by_location(findings)
        assert len(clusters) == 1
        assert clusters[0].findings[0].location.line == 10
        assert clusters[0].findings[1].location.line == 15
        assert clusters[0].findings[2].location.line == 20

    def test_finding_without_location(self):
        """Test findings without location are skipped."""
        findings = [
            MockFinding(location=MockLocation(file="test.py", line=10)),
            MockFinding(location=False),  # Use False as sentinel for None
        ]
        clusters = cluster_findings_by_location(findings)
        assert len(clusters) == 1
        assert len(clusters[0].findings) == 1

    def test_path_normalization(self):
        """Test file paths are normalized for clustering."""
        findings = [
            MockFinding(location=MockLocation(file="./src/test.py", line=10)),
            MockFinding(location=MockLocation(file="src/test.py", line=15)),
        ]
        clusters = cluster_findings_by_location(findings)
        # Both should be in same cluster (same normalized path)
        assert len(clusters) == 1
        assert len(clusters[0].findings) == 2


class TestClusterBasedDeduplicator:
    """Test ClusterBasedDeduplicator (P6-17b, P6-17c)."""

    @pytest.mark.asyncio
    async def test_empty_list(self):
        """Test deduplicating empty list."""
        dedup = ClusterBasedDeduplicator()
        result = await dedup.deduplicate([])
        assert len(result.unique_findings) == 0
        assert result.removed_count == 0
        assert result.merged_groups == 0

    @pytest.mark.asyncio
    async def test_single_finding(self):
        """Test deduplicating single finding."""
        findings = [MockFinding(location=MockLocation(file="test.py", line=10))]
        dedup = ClusterBasedDeduplicator()
        result = await dedup.deduplicate(findings)
        assert len(result.unique_findings) == 1
        assert result.removed_count == 0

    @pytest.mark.asyncio
    async def test_no_llm_client_keeps_all(self):
        """Test without LLM client, all findings in cluster are kept."""
        findings = [
            MockFinding(location=MockLocation(file="test.py", line=10)),
            MockFinding(location=MockLocation(file="test.py", line=15)),
        ]
        dedup = ClusterBasedDeduplicator(llm_client=None)
        result = await dedup.deduplicate(findings)
        # Without LLM, should keep all findings in cluster
        assert len(result.unique_findings) == 2
        assert result.removed_count == 0

    @pytest.mark.asyncio
    async def test_llm_dedup_disabled_keeps_all(self):
        """Test with LLM dedup disabled, all findings are kept."""
        findings = [
            MockFinding(location=MockLocation(file="test.py", line=10)),
            MockFinding(location=MockLocation(file="test.py", line=15)),
        ]
        config = ClusterDeduplicatorConfig(enable_llm_dedup=False)
        dedup = ClusterBasedDeduplicator(config=config)
        result = await dedup.deduplicate(findings)
        assert len(result.unique_findings) == 2
        assert result.removed_count == 0

    @pytest.mark.asyncio
    async def test_separate_clusters_kept(self):
        """Test findings in separate clusters are all kept."""
        findings = [
            MockFinding(location=MockLocation(file="test1.py", line=10)),
            MockFinding(location=MockLocation(file="test2.py", line=10)),
        ]
        dedup = ClusterBasedDeduplicator()
        result = await dedup.deduplicate(findings)
        assert len(result.unique_findings) == 2
        assert result.removed_count == 0

    def test_build_dedup_prompt_structure(self):
        """Test prompt structure for LLM judgment."""
        findings = [
            MockFinding(
                location=MockLocation(file="test.py", line=10),
                source="semgrep",
                rule_id="java.lang.security.audit.command-injection",
                title="Command Injection",
                description="Process builder with user input",
            ),
        ]
        cluster = LocationCluster(
            file_path="test.py",
            start_line=10,
            end_line=10,
            findings=findings,
        )
        dedup = ClusterBasedDeduplicator()
        prompt = dedup._build_dedup_prompt(cluster)
        assert "检测结果" in prompt
        assert "semgrep" in prompt
        assert "Command Injection" in prompt
        assert "Process builder with user input" in prompt
        assert "test.py" in prompt


class TestLLMClusterResult:
    """Test LLMClusterResult dataclass."""

    def test_create_result(self):
        """Test creating LLM cluster result."""
        result = LLMClusterResult(
            keep=[MockFinding()],
            removed=[],
            reasoning="All unique",
            confidence=0.9,
        )
        assert len(result.keep) == 1
        assert len(result.removed) == 0
        assert result.reasoning == "All unique"
        assert result.confidence == 0.9


class TestLLMDedupCoverageGuarantee:
    """Audit 2026-09-08 fix: an LLM grouping response that omits some
    findings from its groups used to silently DROP them (neither kept nor
    removed). Ungrouped findings must be preserved."""

    def _dedup(self):
        return ClusterBasedDeduplicator()

    def _resp(self, groups):
        import json as _json
        return _json.dumps({"groups": groups, "analysis": "test"})

    def test_omitted_findings_are_preserved(self):
        d = self._dedup()
        f1 = MockFinding(finding_id="f1", final_score=0.9)
        f2 = MockFinding(finding_id="f2", final_score=0.8)
        f3 = MockFinding(finding_id="f3", final_score=0.7)
        # LLM groups only cover f1/f2 (f2 deduped into f1) — f3 must not vanish
        result = d._parse_llm_response(
            [f1, f2, f3],
            self._resp([{"indices": [0, 1], "reason": "same root cause"}]),
        )
        kept_ids = {f.id for f in result.keep}
        assert kept_ids == {"f1", "f3"}
        assert [f.id for f in result.removed] == ["f2"]

    def test_negative_index_is_rejected(self):
        d = self._dedup()
        f1 = MockFinding(finding_id="f1", final_score=0.9)
        f2 = MockFinding(finding_id="f2", final_score=0.8)
        result = d._parse_llm_response(
            [f1, f2],
            self._resp([{"indices": [0, -1], "reason": "negative alias"}]),
        )
        # -1 must not alias f2; f2 is ungrouped → preserved
        kept_ids = [f.id for f in result.keep]
        assert set(kept_ids) == {"f1", "f2"}

    def test_full_coverage_still_works(self):
        d = self._dedup()
        f1 = MockFinding(finding_id="f1", final_score=0.9)
        f2 = MockFinding(finding_id="f2", final_score=0.5)
        result = d._parse_llm_response(
            [f1, f2],
            self._resp([{"indices": [0, 1], "reason": "dup"}]),
        )
        assert [f.id for f in result.keep] == ["f1"]
        assert [f.id for f in result.removed] == ["f2"]

    def test_duplicate_count_accumulates_not_overwrites(self):
        d = self._dedup()
        f1 = MockFinding(finding_id="f1", final_score=0.9)
        f1.duplicate_count = 2  # already carries dupes from earlier merging
        f2 = MockFinding(finding_id="f2", final_score=0.5)
        result = d._parse_llm_response(
            [f1, f2],
            self._resp([{"indices": [0, 1], "reason": "dup"}]),
        )
        assert result.keep[0].duplicate_count == 3
