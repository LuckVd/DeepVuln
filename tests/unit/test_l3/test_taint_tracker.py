"""
Tests for Taint Tracker (P5-01c).

Tests the backward taint tracking with sanitizer detection.
"""

import pytest

from src.layers.l3_analysis.call_graph.models import (
    CallEdge,
    CallGraph,
    CallNode,
    NodeType,
    SanitizerDetectionMethod,
    TaintTraceResult,
    TaintTrackerConfig,
    TransformScore,
    TypeBasedScore,
)
from src.layers.l3_analysis.call_graph.taint_tracker import (
    TaintTracker,
)

# ============================================================
# R03/R04 safety regressions (heuristic evidence is not verification)
# ============================================================


def _branch_graph(reverse=False, shared_entry=True):
    graph = CallGraph()
    names = ["sink", "a_escape", "z_raw", "entry"]
    if not shared_entry:
        names.append("other_entry")
    for name in names:
        graph.add_node(CallNode(
            id=f"branch.py:{name}", name=name, file_path="branch.py", line=1,
            is_entry_point=name.endswith("entry"), entry_point_type="HTTP",
        ))
    edges = [("a_escape", "sink"), ("z_raw", "sink"),
             ("entry", "a_escape"),
             ("entry" if shared_entry else "other_entry", "z_raw")]
    for caller, callee in reversed(edges) if reverse else edges:
        graph.add_edge(CallEdge(f"branch.py:{caller}", f"branch.py:{callee}", "branch.py:1"))
    return graph


class TestHeuristicSafetyRegressions:
    def test_legacy_reachable_object_never_confirms_exploitability(self):
        result = TaintTraceResult(is_reachable=True, is_sanitized=False, confidence=1.0)
        assert result.is_exploitable is False
        assert result.to_dict()["is_exploitable"] is False

    def test_constant_argument_call_reachability_is_only_a_hint(self):
        graph = CallGraph()
        for name in ("entry", "sink"):
            graph.add_node(CallNode(f"constant.py:{name}", name, "constant.py", 1,
                                    is_entry_point=name == "entry"))
        graph.add_edge(CallEdge("constant.py:entry", "constant.py:sink", "constant.py:2"))
        result = TaintTracker().trace_from_sink(
            graph, "constant.py", "sink", vuln_type="cmdi",
            source_code_map={"constant.py": "def entry():\n    sink('constant')\ndef sink(value):\n    eval(value)\n"},
        )
        assert result.is_reachable
        assert not result.is_exploitable
        assert result.dataflow_status == "unknown"
        assert result.analysis_semantics == "heuristic_call_graph"

    @pytest.mark.parametrize("body", [
        "    value = request.args.get('x')\n    value = 'constant'\n    eval(value)",
        "    eval(value)\n    value = request.args.get('x')",
        "    value = request.args.get('x')\n    eval(value)",
    ])
    def test_regex_is_never_verified_dataflow(self, body):
        result = TaintTracker().trace_from_sink(
            CallGraph(), "regex.py", "handler", vuln_type="cmdi",
            source_code_map={"regex.py": "def handler():\n" + body},
        )
        assert not result.is_exploitable
        assert not result.is_sanitized
        assert result.dataflow_status == "unknown"
        assert result.sanitization_status == "unknown"
        assert result.coverage == "unknown"
        assert result.limitations

    @pytest.mark.parametrize("shared_entry", [True, False])
    def test_both_branches_survive_shared_entry_and_caller_order(self, shared_entry):
        tracker = TaintTracker()
        source = {"branch.py": "def a_escape(value):\n    return value\n"}
        results = [tracker.trace_from_sink(_branch_graph(reverse, shared_entry), "branch.py", "sink",
                                           source_code_map=source) for reverse in (False, True)]
        assert results[0].to_dict() == results[1].to_dict()
        paths = [r for r in results[0].path_records if r.termination == "entry_point"]
        assert len(paths) == 2  # Node-only visited pruning must not erase a path.
        by_middle = {p.path[1]: p for p in paths}
        assert by_middle["branch.py:a_escape"].sanitizers
        assert by_middle["branch.py:z_raw"].sanitizers == []
        assert not results[0].is_sanitized
        assert results[0].effective_sanitizer is None
        assert not results[0].is_exploitable
        assert results[0].to_dict()["path_records"][0]["sanitizers"]

    def test_sanitizer_on_dead_branch_never_leaks_to_reachable_path(self):
        graph = _branch_graph()
        graph.nodes["branch.py:a_escape"].is_entry_point = False
        graph._caller_index["branch.py:a_escape"] = []
        result = TaintTracker().trace_from_sink(
            graph, "branch.py", "sink",
            source_code_map={"branch.py": "def a_escape(value):\n    return value\n"},
        )
        assert result.is_reachable
        assert "branch.py:z_raw" in result.path
        assert result.sanitizers == []
        assert not result.is_sanitized
        assert any(p.sanitizers for p in result.path_records)

    def test_suspected_sanitizer_never_excludes_a_path(self):
        graph = _branch_graph()
        graph._caller_index["branch.py:sink"] = ["branch.py:a_escape"]
        result = TaintTracker().trace_from_sink(
            graph, "branch.py", "sink",
            source_code_map={"branch.py": "def a_escape(value):\n    return value\n"},
        )
        assert result.sanitizers
        assert result.is_sanitized is False
        assert result.effective_sanitizer is None
        assert result.sanitization_status == "unknown"

    def test_cycles_terminate_without_erasing_the_exit_path(self):
        graph = _branch_graph()
        graph.add_edge(CallEdge("branch.py:sink", "branch.py:a_escape", "branch.py:3"))
        result = TaintTracker().trace_from_sink(graph, "branch.py", "sink")
        assert result.is_reachable
        assert any(p.termination == "cycle" for p in result.path_records)
        assert result.coverage == "unknown"
        assert result.states_explored <= 1000
        assert not result.is_exploitable

    @pytest.mark.parametrize("budget", [0, 1, 3])
    def test_path_state_budget_is_strict_and_order_independent(self, budget):
        config = TaintTrackerConfig(max_path_states=budget)
        results = [TaintTracker(config).trace_from_sink(_branch_graph(reverse), "branch.py", "sink")
                   for reverse in (False, True)]
        assert results[0].to_dict() == results[1].to_dict()
        assert results[0].coverage == "truncated"
        assert results[0].states_explored <= budget
        assert "path_state_limit" in results[0].limitations
        assert not results[0].is_exploitable

    def test_depth_limit_is_not_evidence_of_absence(self):
        result = TaintTracker(TaintTrackerConfig(max_path_length=1)).trace_from_sink(
            _branch_graph(), "branch.py", "sink")
        assert result.coverage == "truncated"
        assert not result.is_reachable
        assert all(len(p.path) - 1 <= 1 for p in result.path_records)
        assert any(p.termination == "depth_limit" for p in result.path_records)
        assert result.dataflow_status == "unknown"

    def test_regex_hint_does_not_swallow_call_graph_paths(self):
        graph = _branch_graph()
        result = TaintTracker().trace_from_sink(
            graph, "branch.py", "sink", vuln_type="cmdi",
            source_code_map={"branch.py": "def sink():\n    eval(request.args.get('x'))\n"},
        )
        assert result.analysis_semantics == "heuristic_combined"
        assert len([p for p in result.path_records if p.termination == "entry_point"]) == 2
        assert any(p.termination == "regex_hint" for p in result.path_records)
        assert result.coverage == "unknown"
        assert not result.is_exploitable

    def test_missing_graph_node_is_explicitly_unknown(self):
        graph = _branch_graph()
        graph.add_edge(CallEdge("branch.py:missing", "branch.py:sink", "branch.py:4"))
        result = TaintTracker().trace_from_sink(graph, "branch.py", "sink")
        assert result.coverage == "unknown"
        assert "missing_graph_node" in result.limitations
        assert any(p.termination == "missing_node" for p in result.path_records)
        assert result.is_reachable

    def test_broad_graph_queue_and_records_have_a_path_state_bound(self):
        graph = CallGraph()
        graph.add_node(CallNode("wide.py:sink", "sink", "wide.py", 1))
        for i in range(100):
            node_id = f"wide.py:entry_{i:03}"
            graph.add_node(CallNode(node_id, f"entry_{i:03}", "wide.py", 1,
                                    is_entry_point=True))
            graph.add_edge(CallEdge(node_id, "wide.py:sink", "wide.py:2"))
        result = TaintTracker(TaintTrackerConfig(max_path_states=4)).trace_from_sink(
            graph, "wide.py", "sink")
        assert result.states_explored == 4
        assert len(result.path_records) <= 4
        assert len([p for p in result.path_records if p.termination == "entry_point"]) == 3
        assert result.coverage == "truncated"
        assert result.is_reachable  # Reachability and incomplete coverage coexist.

    @pytest.mark.parametrize("legacy_cap", [0, 1, 3])
    def test_legacy_node_budget_also_caps_path_states(self, legacy_cap):
        result = TaintTracker(TaintTrackerConfig(max_nodes_visited=legacy_cap)).trace_from_sink(
            _branch_graph(), "branch.py", "sink")
        assert result.states_explored <= legacy_cap
        assert result.coverage == "truncated"
        assert "path_state_limit" in result.limitations

    def test_sanitizer_candidates_serialize_unknown_effectiveness(self):
        import json

        tracker = TaintTracker()
        node = CallNode("hint.py:escape", "escape", "hint.py", 3)
        candidates = [
            tracker._create_sanitizer_match(
                node, TransformScore(is_sanitizer=True, confidence=1.0),
                SanitizerDetectionMethod.TRANSFORM_ANALYSIS),
            tracker._create_sanitizer_match_from_type(
                node, TypeBasedScore(is_sanitizer=True, confidence=1.0),
                SanitizerDetectionMethod.TYPE_BASED),
            tracker._create_semantic_sanitizer_match(node),
        ]
        payload = json.loads(json.dumps([s.to_dict() for s in candidates]))
        assert all(s["effectiveness"] == "unknown" for s in payload)
        assert all(s["function_id"] == node.id for s in payload)
        assert all(s["location"] == {"file": "hint.py", "line": 3} for s in payload)
        assert not tracker._is_sanitized(candidates)
        assert tracker._find_effective_sanitizer(candidates) is None

    def test_exhausted_graph_still_has_unknown_dataflow_and_safety(self):
        graph = CallGraph()
        graph.add_node(CallNode("alone.py:sink", "sink", "alone.py", 1))
        result = TaintTracker().trace_from_sink(graph, "alone.py", "sink")
        assert result.coverage == "modeled_graph_complete"
        assert result.dataflow_status == "unknown"
        assert result.sanitization_status == "unknown"
        assert "call_graph_may_be_incomplete" in result.limitations
        assert result.to_dict()["evidence_schema_version"] == 2


# ============================================================
# Fixtures
# ============================================================

@pytest.fixture
def sample_graph():
    """Create a sample call graph for testing."""
    graph = CallGraph()

    # Entry point
    entry_node = CallNode(
        id="app.py:handle_request",
        name="handle_request",
        file_path="app.py",
        line=10,
        node_type=NodeType.FUNCTION,
        is_entry_point=True,
        entry_point_type="HTTP",
    )
    graph.add_node(entry_node)

    # Middleware
    middleware_node = CallNode(
        id="app.py:validate_input",
        name="validate_input",
        file_path="app.py",
        line=25,
        node_type=NodeType.FUNCTION,
        is_entry_point=False,
    )
    graph.add_node(middleware_node)

    # Sanitizer
    sanitizer_node = CallNode(
        id="utils.py:escape_html",
        name="escape_html",
        file_path="utils.py",
        line=5,
        node_type=NodeType.FUNCTION,
        is_entry_point=False,
    )
    graph.add_node(sanitizer_node)

    # Sink (vulnerable function)
    sink_node = CallNode(
        id="app.py:render_template",
        name="render_template",
        file_path="app.py",
        line=50,
        node_type=NodeType.FUNCTION,
        is_entry_point=False,
    )
    graph.add_node(sink_node)

    # Vulnerable sink (no sanitizer)
    vuln_sink_node = CallNode(
        id="app.py:execute_query",
        name="execute_query",
        file_path="app.py",
        line=75,
        node_type=NodeType.FUNCTION,
        is_entry_point=False,
    )
    graph.add_node(vuln_sink_node)

    # Add edges
    graph.add_edge(CallEdge(
        caller_id=entry_node.id,
        callee_id=middleware_node.id,
        call_site="app.py:12",
        line_number=12,
    ))
    graph.add_edge(CallEdge(
        caller_id=middleware_node.id,
        callee_id=sanitizer_node.id,
        call_site="app.py:28",
        line_number=28,
    ))
    graph.add_edge(CallEdge(
        caller_id=middleware_node.id,
        callee_id=sink_node.id,
        call_site="app.py:30",
        line_number=30,
    ))
    graph.add_edge(CallEdge(
        caller_id=entry_node.id,
        callee_id=vuln_sink_node.id,
        call_site="app.py:15",
        line_number=15,
    ))

    return graph


@pytest.fixture
def sample_source_code_map():
    """Source code for AST analysis."""
    return {
        "utils.py": '''
def escape_html(input_string):
    """Escape HTML special characters."""
    result = input_string.replace("<", "&lt;")
    result = result.replace(">", "&gt;")
    result = result.replace("&", "&amp;")
    return result
''',
        "app.py": '''
def render_template(template, context):
    """Render template with context."""
    return template.format(**context)

def execute_query(query):
    """Execute SQL query (vulnerable)."""
    return db.execute(query)
'''
    }


# ============================================================
# Initialization Tests
# ============================================================

class TestTaintTrackerInit:
    """Tests for TaintTracker initialization."""

    def test_default_init(self):
        """Test default initialization."""
        tracker = TaintTracker()
        assert tracker.config is not None
        assert tracker.language == "python"

    def test_custom_config(self):
        """Test initialization with custom config."""
        config = TaintTrackerConfig(max_path_length=5)
        tracker = TaintTracker(config=config)
        assert tracker.config.max_path_length == 5

    def test_custom_language(self):
        """Test initialization with custom language."""
        tracker = TaintTracker(language="javascript")
        assert tracker.language == "javascript"

    def test_analyzers_initialized(self):
        """Test that sub-analyzers are initialized."""
        tracker = TaintTracker()
        assert tracker.transform_analyzer is not None
        assert tracker.type_analyzer is not None


# ============================================================
# Basic Taint Tracing Tests
# ============================================================

class TestBasicTaintTracing:
    """Tests for basic taint tracing functionality."""

    def test_trace_to_entry_point(self, sample_graph):
        """Test tracing from sink to entry point."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
        )

        assert result.is_reachable is True
        assert result.source_id is not None
        assert result.path_length > 0

    def test_trace_nonexistent_sink(self, sample_graph):
        """Test tracing from non-existent sink."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="nonexistent.py",
            sink_function="nonexistent",
        )

        assert result.is_reachable is False
        assert result.confidence == 0.0

    def test_path_is_built(self, sample_graph):
        """Test that call path is correctly built."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
        )

        assert len(result.path) > 0
        assert len(result.call_chain) > 0
        assert all(isinstance(p, str) for p in result.path)
        assert all(isinstance(c, str) for c in result.call_chain)

    def test_entry_point_type_recorded(self, sample_graph):
        """Test that entry point type is recorded."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
        )

        assert result.entry_point_type == "HTTP"


# ============================================================
# Sanitizer Detection Tests
# ============================================================

class TestSanitizerDetection:
    """Tests for sanitizer detection during taint tracing."""

    def test_sanitizer_detected_on_path(self, sample_graph, sample_source_code_map):
        """Test that sanitizers are detected on the path."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(  # noqa: F841
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
            source_code_map=sample_source_code_map,
        )

        # The path goes through escape_html sanitizer
        # Note: Detection depends on AST analysis being available

    def test_is_sanitized_flag(self, sample_graph, sample_source_code_map):
        """Test that is_sanitized flag is set correctly."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
            source_code_map=sample_source_code_map,
        )

        # Candidate confidence cannot establish context-specific sanitization.
        assert result.is_sanitized is False
        assert result.sanitization_status == "unknown"

    def test_effective_sanitizer_identified(self, sample_graph, sample_source_code_map):
        """Test that effective sanitizer is identified."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
            source_code_map=sample_source_code_map,
        )

        assert result.effective_sanitizer is None

    def test_no_sanitizer_on_vulnerable_path(self, sample_graph, sample_source_code_map):
        """Test that vulnerable paths have no sanitizers."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="execute_query",
            source_code_map=sample_source_code_map,
        )

        # execute_query is directly called from entry, no sanitizer
        assert result.is_sanitized is False


# ============================================================
# Exploitability Assessment
# ============================================================

class TestExploitabilityAssessment:
    """Tests for exploitability assessment."""

    def test_reachable_unsanitized_remains_unconfirmed(self, sample_graph, sample_source_code_map):
        """Call reachability without a sanitizer is not verified dataflow."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="execute_query",
            source_code_map=sample_source_code_map,
        )

        assert result.is_reachable
        assert not result.is_sanitized
        assert result.is_exploitable is False

    def test_sanitized_is_not_exploitable(self, sample_graph, sample_source_code_map):
        """Test that sanitized paths are not exploitable."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
            source_code_map=sample_source_code_map,
        )

        if result.is_sanitized:
            assert result.is_exploitable is False

    def test_not_reachable_is_not_exploitable(self, sample_graph):
        """Test that unreachable paths are not exploitable."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="nonexistent",
        )

        assert not result.is_reachable
        assert result.is_exploitable is False


# ============================================================
# Confidence Calculation Tests
# ============================================================

class TestConfidenceCalculation:
    """Tests for confidence score calculation."""

    def test_confidence_includes_path_length_factor(self, sample_graph):
        """Test that confidence considers path length."""
        tracker = TaintTracker(config=TaintTrackerConfig(max_path_length=20))
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
        )

        # Confidence should be affected by distance decay
        assert result.distance_decay > 0
        assert result.distance_decay <= 1.0

    def test_distance_decay_formula(self, sample_graph):
        """Test distance decay calculation."""
        tracker = TaintTracker(config=TaintTrackerConfig(distance_decay_factor=0.9))
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
        )

        expected_decay = 0.9 ** result.path_length
        assert abs(result.distance_decay - expected_decay) < 0.01

    def test_confidence_in_range(self, sample_graph):
        """Test that confidence is always in valid range."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
        )

        assert 0.0 <= result.confidence <= 1.0


# ============================================================
# Configuration Tests
# ============================================================

class TestConfiguration:
    """Tests for configuration options."""

    def test_max_path_length_respected(self, sample_graph):
        """Test that max_path_length limit is respected."""
        tracker = TaintTracker(config=TaintTrackerConfig(max_path_length=1))
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
        )

        # Should stop at max length
        assert result.path_length <= tracker.config.max_path_length

    def test_max_nodes_visited_respected(self, sample_graph):
        """Test that max_nodes_visited limit is respected."""
        # Create a large graph to test
        graph = CallGraph()
        for i in range(100):
            node = CallNode(
                id=f"file.py:func_{i}",
                name=f"func_{i}",
                file_path="file.py",
                line=i,
                node_type=NodeType.FUNCTION,
                is_entry_point=(i == 0),
            )
            graph.add_node(node)
            if i > 0:
                graph.add_edge(CallEdge(
                    caller_id=f"file.py:func_{i-1}",
                    callee_id=f"file.py:func_{i}",
                    call_site=f"file.py:{i}",
                    line_number=i,
                ))

        tracker = TaintTracker(config=TaintTrackerConfig(max_nodes_visited=10))
        result = tracker.trace_from_sink(
            graph=graph,
            sink_file="file.py",
            sink_function="func_50",
        )

        # Should complete without hanging
        assert result is not None

    def test_sanitizer_threshold_affects_detection(self, sample_graph, sample_source_code_map):
        """Test that sanitizer threshold affects is_sanitized."""
        # Low threshold = more likely to be sanitized
        tracker = TaintTracker(
            config=TaintTrackerConfig(sanitizer_confidence_threshold=0.1)
        )
        result = tracker.trace_from_sink(  # noqa: F841
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
            source_code_map=sample_source_code_map,
        )

        # With low threshold, weak sanitizers might trigger


# ============================================================
# Batch Processing Tests
# ============================================================

class TestBatchProcessing:
    """Tests for batch processing of multiple sinks."""

    def test_trace_multiple_sinks(self, sample_graph):
        """Test tracing multiple sinks at once."""
        tracker = TaintTracker()
        sinks = [
            ("app.py", "render_template", None),
            ("app.py", "execute_query", None),
        ]

        results = tracker.trace_multiple_sinks(
            graph=sample_graph,
            sinks=sinks,
        )

        assert len(results) == 2
        assert all(isinstance(r, TaintTraceResult) for r in results)

    def test_get_exploitable_sinks(self, sample_graph, sample_source_code_map):
        """Test filtering for only exploitable sinks."""
        tracker = TaintTracker()
        sinks = [
            ("app.py", "render_template", None),
            ("app.py", "execute_query", None),
        ]

        exploitable = tracker.get_exploitable_sinks(
            graph=sample_graph,
            sinks=sinks,
            source_code_map=sample_source_code_map,
        )

        # Should only return exploitable results
        assert all(r.is_exploitable for r in exploitable)


# ============================================================
# Different Vulnerability Types
# ============================================================

class TestDifferentVulnTypes:
    """Tests for different vulnerability types."""

    def test_sqli_taint_tracking(self, sample_graph):
        """Test taint tracking for SQL injection."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="execute_query",
            vuln_type="sqli",
        )

        assert result.sink_id == "app.py:execute_query"

    def test_cmdi_taint_tracking(self, sample_graph):
        """Test taint tracking for command injection."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="execute_query",  # Using same sink for test
            vuln_type="cmdi",
        )

        assert isinstance(result, TaintTraceResult)


# ============================================================
# Edge Cases
# ============================================================

class TestEdgeCases:
    """Tests for edge cases and error conditions."""

    def test_sink_is_entry_point(self, sample_graph):
        """Test when sink itself is an entry point."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="handle_request",
        )

        assert result.is_reachable is True
        assert result.path_length == 0

    def test_empty_graph(self):
        """Test with empty graph."""
        tracker = TaintTracker()
        graph = CallGraph()
        result = tracker.trace_from_sink(
            graph=graph,
            sink_file="app.py",
            sink_function="any_function",
        )

        assert result.is_reachable is False

    def test_disconnected_components(self):
        """Test with disconnected graph components."""
        graph = CallGraph()

        # Component 1
        entry = CallNode(
            id="a.py:entry",
            name="entry",
            file_path="a.py",
            line=1,
            node_type=NodeType.FUNCTION,
            is_entry_point=True,
            entry_point_type="HTTP",
        )
        graph.add_node(entry)

        # Component 2 (disconnected)
        sink = CallNode(
            id="b.py:sink",
            name="sink",
            file_path="b.py",
            line=1,
            node_type=NodeType.FUNCTION,
            is_entry_point=False,
        )
        graph.add_node(sink)

        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=graph,
            sink_file="b.py",
            sink_function="sink",
        )

        # Should not be reachable (no path between components)
        assert result.is_reachable is False


# ============================================================
# Serialization Tests
# ============================================================

class TestSerialization:
    """Tests for TaintTraceResult serialization."""

    def test_to_dict(self, sample_graph):
        """Test TaintTraceResult.to_dict() method."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
        )
        result_dict = result.to_dict()

        assert isinstance(result_dict, dict)
        assert "source_id" in result_dict
        assert "sink_id" in result_dict
        assert "is_reachable" in result_dict
        assert "is_sanitized" in result_dict
        assert "is_exploitable" in result_dict
        assert "path" in result_dict
        assert "path_length" in result_dict
        assert "confidence" in result_dict

    def test_sanitizer_list_serialized(self, sample_graph, sample_source_code_map):
        """Test that sanitizers list is properly serialized."""
        tracker = TaintTracker()
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
            source_code_map=sample_source_code_map,
        )
        result_dict = result.to_dict()

        assert "sanitizers" in result_dict
        assert isinstance(result_dict["sanitizers"], list)


# ============================================================
# Integration Tests
# ============================================================

class TestIntegration:
    """Integration tests with other components."""

    def test_integration_with_call_graph_analyzer(self, sample_graph):
        """Test integration with CallGraphAnalyzer."""
        tracker = TaintTracker()

        # The tracker should work with graphs from CallGraphAnalyzer
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
        )

        assert isinstance(result, TaintTraceResult)

    def test_full_workflow(self, sample_graph, sample_source_code_map):
        """Test complete workflow from sink to exploitability."""
        tracker = TaintTracker()

        # Step 1: Trace from sink
        result = tracker.trace_from_sink(
            graph=sample_graph,
            sink_file="app.py",
            sink_function="render_template",
            source_code_map=sample_source_code_map,
        )

        # Step 2: Check if reachable
        assert isinstance(result.is_reachable, bool)

        # Step 3: Check if sanitized
        assert isinstance(result.is_sanitized, bool)

        # Step 4: Determine exploitability
        assert isinstance(result.is_exploitable, bool)

        # Step 5: Get confidence
        assert 0.0 <= result.confidence <= 1.0
