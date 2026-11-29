"""Bounded call-graph reachability and regex review hints.

Neither graph traversal nor source/sink regex co-occurrence verifies dataflow.
Sanitizer detection supplies suspected candidates, never a proof of safety.
"""

from collections import deque
from pathlib import Path

from src.core.logger.logger import get_logger
from src.layers.l3_analysis.call_graph.models import (
    CallGraph,
    CallNode,
    SanitizerDetectionMethod,
    SanitizerMatchEx,
    SanitizerType,
    TaintPathRecord,
    TaintTraceResult,
    TaintTrackerConfig,
    TransformScore,
    TypeBasedScore,
)
from src.layers.l3_analysis.call_graph.transform_analyzer import TransformAnalyzer
from src.layers.l3_analysis.call_graph.type_analyzer import TypeAnalyzer
from src.layers.l3_analysis.codeql.sanitizer_detector import (
    SanitizerEffectiveness,
)
from src.layers.l3_analysis.models import CodeLocation


class TaintTracker:
    """
    Collects heuristic paths from vulnerability sinks to modeled entry points.

    Backward BFS explores bounded path states. Function-level call edges do not
    establish argument flow, and suspected sanitizers do not establish safety.

    Integrates:
    - TransformAnalyzer: AST-based sanitizer detection
    - TypeAnalyzer: Type-based sanitizer detection
    - Semantic sanitizer detection from known library functions
    """

    def __init__(
        self,
        config: TaintTrackerConfig | None = None,
        language: str = "python",
    ) -> None:
        """
        Initialize the taint tracker.

        Args:
            config: Configuration for taint tracking
            language: Programming language for analysis
        """
        self.logger = get_logger(__name__)
        self.config = config or TaintTrackerConfig()
        self.language = language

        # Initialize analyzers
        self.transform_analyzer = TransformAnalyzer(
            vuln_type="xss", language=language
        )
        self.type_analyzer = TypeAnalyzer(
            vuln_type="xss", language=language
        )

    def trace_from_sink(
        self,
        graph: CallGraph,
        sink_file: str,
        sink_function: str,
        sink_line: int | None = None,
        vuln_type: str = "xss",
        source_code_map: dict[str, str] | None = None,
        source_path: str | None = None,
    ) -> TaintTraceResult:
        """
        Perform backward taint tracking from sink to entry points.

        Args:
            graph: The call graph to analyze
            sink_file: File path of the vulnerability
            sink_function: Function name where vulnerability occurs
            sink_line: Line number of vulnerability (optional)
            vuln_type: Type of vulnerability (xss, sqli, cmdi, etc.)
            source_code_map: Map of file paths to source code for AST analysis

        Returns:
            TaintTraceResult with trace information and exploitability assessment
        """
        # Update analyzers for the specific vulnerability type
        self.transform_analyzer.vuln_type = vuln_type
        self.type_analyzer.vuln_type = vuln_type

        # Find sink node
        sink_node = self._find_sink_node(graph, sink_file, sink_function, sink_line)
        if not sink_node:
            # Missing graph coverage remains unknown. Regex co-occurrence may
            # still provide a review hint; it cannot confirm a vulnerability.
            intra = self._trace_intra_function_raw(
                sink_file, sink_function, source_code_map or {}, vuln_type, source_path
            )
            if intra is not None:
                return intra
            return TaintTraceResult(
                sink_id=f"{sink_file}:{sink_function}",
                is_reachable=False,
                is_sanitized=False,
                confidence=0.0,
                limitations=[
                    "no_verified_dataflow", "no_verified_sanitization",
                    "call_graph_may_be_incomplete",
                    "graph_search_does_not_prove_vulnerability_absence", "missing_sink_node",
                ],
            )

        # Regex co-occurrence may hint at same-function source/sink usage.
        # It ignores overwrites, statement ordering, and control flow.
        intra = self._trace_intra_function(sink_node, source_code_map or {}, vuln_type, source_path)
        # A regex hint must not swallow independent call-graph paths.
        result = self._backward_bfs(graph, sink_node, vuln_type, source_code_map or {})
        if intra is not None:
            if not result.is_reachable:
                result.source_id = intra.source_id
                result.path = intra.path
                result.path_length = intra.path_length
                result.call_chain = intra.call_chain
                result.sanitizers = intra.sanitizers
                result.confidence = intra.confidence
                result.distance_decay = intra.distance_decay
                result.entry_point_type = intra.entry_point_type
            result.is_reachable = True  # Legacy regex/reachability hint only.
            result.path_records.extend(intra.path_records)
            result.analysis_semantics = "heuristic_combined"
            if result.coverage != "truncated":
                result.coverage = "unknown"
            result.limitations = sorted(set(result.limitations + intra.limitations))
        return result

    def _find_sink_node(
        self,
        graph: CallGraph,
        sink_file: str,
        sink_function: str,
        sink_line: int | None = None,
    ) -> CallNode | None:
        """Find the sink node in the graph.

        Matches by file + function name. ``sink_line`` (the line of the sink
        *call* inside the function) is used only as a tiebreaker among
        multiple same-name functions — a graph node's line is the function's
        def line, which is not expected to equal the sink call line.
        """
        candidates = [
            node
            for node in graph.nodes.values()
            if self._path_match(node.file_path, sink_file) and node.name == sink_function
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda n: (
            abs((n.line or 0) - sink_line) if sink_line else 0, n.file_path, n.line, n.id,
        ))
        return candidates[0]

    def _path_match(self, node_path: str, target_path: str) -> bool:
        """Check if two paths match (handles relative/absolute differences)."""
        # Exact match
        if node_path == target_path:
            return True

        # Suffix match (for relative paths)
        if node_path.endswith(target_path) or target_path.endswith(node_path):
            return True

        # Basename match
        if Path(node_path).name == Path(target_path).name:
            return True

        return False

    # --- Intra-function regex hints (NOT dataflow analysis) ---
    # Source/sink name co-occurrence and shared variable spelling can guide
    # review, but do not establish statement ordering or value propagation.

    _PY_SOURCE_PATTERNS = [
        r"request\.args\.get", r"request\.args\[", r"request\.form\.get", r"request\.form\[",
        r"request\.values", r"request\.cookies", r"request\.headers", r"request\.GET",
        r"request\.POST", r"request\.data", r"request\.json", r"flask\.request",
        r"os\.environ", r"os\.getenv", r"sys\.argv", r"\binput\(", r"raw_input\(",
    ]
    _PY_SINK_PATTERNS: dict[str, list[str]] = {
        "cmdi": [r"\beval\(", r"\bexec\(", r"os\.system\(", r"os\.popen\(",
                 r"subprocess\.[\w.]*\(.*shell\s*=\s*True", r"commands\.\w+\("],
        "sqli": [r"\.execute\(", r"\.executemany\(", r"\.executescript\("],
        "path_traversal": [r"\bopen\(", r"\.read\(", r"\.readlines\("],
        "ldap": [r"ldap\.\w+\(", r"\.search_s\(", r"\.search_ext\("],
        "xss": [],  # XSS sinks are output calls; intra flow not modeled here
    }
    # Normalize vuln_type aliases (e.g. rule_id prefixes) to canonical sink keys
    _VULN_TYPE_ALIASES = {
        "rce": "cmdi", "command": "cmdi", "os_command": "cmdi", "code_exec": "cmdi",
        "sql": "sqli", "sql_injection": "sqli",
        "path": "path_traversal", "lfi": "path_traversal", "rfi": "path_traversal",
    }
    # JavaScript taint sources/sinks (intra-procedural). Extend per language
    # by adding a _<LANG>_SOURCE_PATTERNS / _<LANG>_SINK_PATTERNS and wiring it
    # into _source_patterns() / _sink_patterns() below.
    _JS_SOURCE_PATTERNS = [
        r"req\.query", r"req\.body", r"req\.params", r"req\.cookies",
        r"request\.body", r"request\.query", r"request\.params",
        r"process\.env", r"require\(.readline",
    ]
    _JS_SINK_PATTERNS: dict[str, list[str]] = {
        "cmdi": [r"\beval\(", r"child_process\.(exec|execSync|spawn)\(", r"new\s+Function\("],
        "sqli": [r"\.query\(", r"\.execute\("],
        "path_traversal": [r"fs\.(readFile|writeFile|readFileSync|writeFileSync|createReadStream|readdir)\("],
        "xss": [],
    }

    def _source_patterns(self) -> list[str]:
        return {
            "python": self._PY_SOURCE_PATTERNS,
            "javascript": self._JS_SOURCE_PATTERNS,
        }.get(self.language, [])

    def _sink_patterns(self, vuln_type: str) -> list[str]:
        per_lang = {
            "python": self._PY_SINK_PATTERNS,
            "javascript": self._JS_SINK_PATTERNS,
        }.get(self.language, {})
        return per_lang.get(vuln_type, [])

    def _extract_function(self, file_source: str, func_name: str) -> str | None:
        """Extract a function body by name, dispatching by language."""
        if self.language == "python":
            return self._extract_python_function(file_source, func_name)
        if self.language == "javascript":
            return self._extract_js_function(file_source, func_name)
        return None

    def _extract_js_function(self, file_source: str, func_name: str) -> str | None:
        """Heuristic JS function extraction via brace matching.

        Less precise than the Python indent-based extractor (string/regex
        braces can confuse it); accurate extraction needs tree-sitter-javascript,
        which is not currently installed.
        """
        import re

        lines = file_source.splitlines()
        pat = re.compile(
            rf"(function\s+{re.escape(func_name)}\s*\(|"
            rf"{re.escape(func_name)}\s*[:=]\s*(async\s+)?(\([^)]*\)\s*=>|function)|"
            rf"\b{re.escape(func_name)}\s*\([^)]*\)\s*\{{)"
        )
        start = None
        for i, line in enumerate(lines):
            if pat.search(line):
                start = i
                break
        if start is None:
            return None
        body = [lines[start]]
        depth = lines[start].count("{") - lines[start].count("}")
        for line in lines[start + 1:]:
            if pat.search(line):
                break  # next function definition
            body.append(line)
            depth += line.count("{") - line.count("}")
            if depth <= 0 and "{" in "".join(body):
                break
        return "\n".join(body)

    def _trace_intra_function(self, sink_node, source_code_map, vuln_type, source_path=None):
        """Collect an unverified same-function regex co-occurrence hint."""
        source = self._get_node_source(sink_node, source_code_map, source_path)
        if not source:
            return None
        func_body = self._extract_function(source, sink_node.name)
        if not func_body:
            return None
        reachable, evidence = self._find_intra_taint(func_body, vuln_type)
        if not reachable:
            return None
        return self._regex_trace_result(sink_node.id, evidence, sink_node.entry_point_type)

    def _trace_intra_function_raw(self, sink_file, sink_function, source_code_map, vuln_type, source_path=None):
        """Collect a regex review hint when graph coverage is missing."""
        source = source_code_map.get(sink_file) if source_code_map else None
        if not source:
            candidates = [sink_file]
            if source_path:
                candidates.append(str(Path(source_path) / sink_file))
            for c in candidates:
                try:
                    p = Path(c)
                    if p.exists():
                        source = p.read_text(encoding="utf-8", errors="replace")
                        break
                except Exception:
                    continue
        if not source:
            return None
        func_body = self._extract_function(source, sink_function)
        if not func_body:
            return None
        reachable, evidence = self._find_intra_taint(func_body, vuln_type)
        if not reachable:
            return None
        result = self._regex_trace_result(f"{sink_file}:{sink_function}", evidence)
        result.limitations.append("missing_sink_node")
        return result

    def _regex_trace_result(self, sink_id, evidence, entry_point_type=None):
        """Preserve regex co-occurrence as a review hint, not a flow witness."""
        chain = evidence.get("chain") or [sink_id]
        result = TaintTraceResult(
            sink_id=sink_id, source_id=evidence.get("source"),
            is_reachable=True, path=[sink_id], call_chain=chain,
            confidence=0.7, entry_point_type=entry_point_type,
            analysis_semantics="heuristic_regex", coverage="unknown",
            path_records=[TaintPathRecord(
                path=[sink_id], termination="regex_hint", source_id=evidence.get("source"),
                entry_point_type=entry_point_type, call_chain=chain,
            )],
        )
        result.limitations.extend([
            "regex_cooccurrence_is_not_dataflow",
            "regex_ignores_overwrites_and_statement_order",
            "heuristic_function_extraction",
        ])
        return result

    def _get_node_source(self, node, source_code_map, source_path=None):
        """Get source code for a node's file.

        Tries the source_code map, then the raw file_path, then
        ``source_path / file_path`` (call-graph nodes often store relative paths).
        """
        src = source_code_map.get(node.file_path) if source_code_map else None
        if src:
            return src
        candidates = [node.file_path]
        if source_path:
            candidates.append(str(Path(source_path) / node.file_path))
        for c in candidates:
            try:
                p = Path(c)
                if p.exists():
                    return p.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
        return None

    def _extract_python_function(self, file_source, func_name):
        """Extract a Python function body by name (def + indent heuristic)."""
        import re

        lines = file_source.splitlines()
        start = None
        for i, line in enumerate(lines):
            if re.match(rf"\s*(async\s+)?def\s+{re.escape(func_name)}\s*\(", line):
                start = i
                break
        if start is None:
            return None
        body = [lines[start]]
        for line in lines[start + 1:]:
            if line.strip() == "":
                body.append(line)
                continue
            stripped = line.lstrip()
            # Stop at ANY nested def (any indent) so an inner function's body
            # is NOT merged into this scope (would cause scope-confusion false
            # positives). Also stop at a top-level class / decorator.
            if re.match(r"(def |async def )", stripped):
                break
            if re.match(r"\S", line) and re.match(r"(class |@)", line):
                break
            body.append(line)
        return "\n".join(body)

    def _find_intra_taint(self, func_body, vuln_type):
        """Find lexical source/sink co-occurrence, not verified dataflow.

        Shared variable names ignore overwrites and statement ordering. The
        boolean is a legacy review hint only; a miss is not proof of absence.
        """
        import re

        # Unsupported languages/vulnerability types produce no regex hint.
        # Missing patterns or oversized functions leave coverage unknown.
        if len(func_body.splitlines()) > 500:
            return False, {}
        vuln_type = self._VULN_TYPE_ALIASES.get(vuln_type, vuln_type)
        src_pats = self._source_patterns()
        sink_pats = self._sink_patterns(vuln_type)
        if not src_pats or not sink_pats:
            return False, {}
        src_re = [re.compile(p) for p in src_pats]
        sink_re = [re.compile(p) for p in sink_pats]

        # 1. Collect variables assigned from a source call
        tainted_vars: dict[str, str] = {}
        # Match ``var = <source>`` (Python) and ``var|let|const x = <source>`` (JS)
        assign_re = re.compile(r"^\s*(?:(?:var|let|const)\s+)?(\w+)\s*=\s*(.+)$")
        for line in func_body.splitlines():
            for r in src_re:
                if r.search(line):
                    m = assign_re.match(line)
                    if m:
                        tainted_vars[m.group(1)] = r.pattern

        # 2. For each sink call, check whether a tainted var or a source
        #    appears on the same statement
        for line in func_body.splitlines():
            for r in sink_re:
                if not r.search(line):
                    continue
                for var, pat in tainted_vars.items():
                    if re.search(r"\b" + re.escape(var) + r"\b", line):
                        return True, {
                            "source": pat,
                            "chain": [f"source({pat}) -> var({var}) -> sink"],
                        }
                for sr in src_re:
                    if sr.search(line):
                        return True, {
                            "source": sr.pattern,
                            "chain": [f"source({sr.pattern}) -> sink"],
                        }
        return False, {}

    def _backward_bfs(
        self,
        graph: CallGraph,
        sink_node: CallNode,
        vuln_type: str,
        source_code_map: dict[str, str],
    ) -> TaintTraceResult:
        """
        Perform backward BFS from sink to entry points.

        Args:
            graph: The call graph
            sink_node: The vulnerability node
            vuln_type: Type of vulnerability
            source_code_map: Source code for AST analysis

        Returns:
            TaintTraceResult with trace information
        """
        result = TaintTraceResult(sink_id=sink_node.id)
        budget = max(0, min(self.config.max_nodes_visited, self.config.max_path_states))
        depth_limit = max(0, self.config.max_path_length)
        # Count admitted path states, not nodes: shared callers must be revisited
        # for distinct paths. Admission bounds queue growth as well as CPU work.
        queue: deque[tuple[list[str], list[SanitizerMatchEx]]] = deque()
        admitted = 0
        truncated = False
        uncertain = False
        sanitizer_cache: dict[str, list[SanitizerMatchEx]] = {}

        def record(path, sanitizers, termination, node=None):
            result.path_records.append(TaintPathRecord(
                path=path.copy(), sanitizers=sanitizers.copy(), termination=termination,
                source_id=node.id if termination == "entry_point" else None,
                entry_point_type=node.entry_point_type if node else None,
                call_chain=self._build_call_chain(graph, path),
            ))

        if budget:
            queue.append(([sink_node.id], []))
            admitted = 1
        else:
            truncated = True
            result.limitations.append("path_state_limit")

        while queue:
            path, inherited = queue.popleft()
            result.states_explored += 1
            current_id = path[-1]
            # A cycle is local to this path, never a global visited-node prune.
            if current_id in path[:-1]:
                record(path, inherited, "cycle")
                uncertain = True
                result.limitations.append("cycle_detected")
                continue
            node = graph.nodes.get(current_id)
            if node is None:
                record(path, inherited, "missing_node")
                uncertain = True
                result.limitations.append("missing_graph_node")
                continue
            if current_id not in sanitizer_cache:
                sanitizer_cache[current_id] = self._check_node_for_sanitizer(
                    node, source_code_map, vuln_type
                )
            local = inherited + sanitizer_cache[current_id]
            if node.is_entry_point:
                record(path, local, "entry_point", node)
                continue  # Keep exploring other paths, including the same entry.
            callers = sorted(set(graph.get_callers(current_id)))
            if not callers:
                record(path, local, "dead_end", node)
                continue
            if len(path) - 1 >= depth_limit:
                record(path, local, "depth_limit", node)
                truncated = True
                result.limitations.append("depth_limit")
                continue
            for caller_id in callers:
                if admitted >= budget:
                    # One terminal record represents this unexplored frontier,
                    # not an assertion that any omitted caller is unreachable.
                    record(path, local, "path_state_limit", node)
                    truncated = True
                    result.limitations.append("path_state_limit")
                    break
                queue.append((path + [caller_id], local.copy()))
                admitted += 1

        result.path_records.sort(key=lambda p: (len(p.path), tuple(p.path), p.termination))
        reachable = [p for p in result.path_records if p.is_reachable]
        result.is_reachable = bool(reachable)
        # Legacy display fields belong to ONE representative path only.
        representative = (reachable or result.path_records or [None])[0]
        if representative:
            result.path = representative.path.copy()
            result.source_id = representative.source_id
            result.entry_point_type = representative.entry_point_type
            result.sanitizers = representative.sanitizers.copy()
            result.call_chain = representative.call_chain.copy()
        else:
            result.path = [sink_node.id]
            result.call_chain = [sink_node.name]
        result.path_length = max(0, len(result.path) - 1)
        result.coverage = ("truncated" if truncated else
                           "unknown" if uncertain else "modeled_graph_complete")
        result.limitations = sorted(set(result.limitations))
        # Candidate sanitizer presence never establishes context-specific safety.
        result.is_sanitized = False
        result.effective_sanitizer = None
        result.distance_decay = self.config.distance_decay_factor ** result.path_length
        result.confidence = self._calculate_confidence(result) * result.distance_decay
        return result

    def _check_node_for_sanitizer(
        self,
        node: CallNode,
        source_code_map: dict[str, str],
        vuln_type: str,
    ) -> list[SanitizerMatchEx]:
        """
        Check if a node is a sanitizer using multiple detection methods.

        Returns:
            List of SanitizerMatchEx detected at this node
        """
        sanitizers = []

        # Get source code for this node if available
        source_code = source_code_map.get(node.file_path, "")

        if not source_code:
            return sanitizers

        # Method 1: Transform analysis (AST-based)
        transform_score = self.transform_analyzer.analyze_from_source(
            source_code, node.name
        )
        if transform_score.is_sanitizer:
            sanitizers.append(self._create_sanitizer_match(
                node, transform_score, SanitizerDetectionMethod.TRANSFORM_ANALYSIS
            ))

        # Method 2: Type-based detection
        type_score = self.type_analyzer.analyze_from_source(
            source_code, node.name
        )
        if type_score.is_sanitizer:
            sanitizers.append(self._create_sanitizer_match_from_type(
                node, type_score, SanitizerDetectionMethod.TYPE_BASED
            ))

        # Method 3: Semantic detection (known library functions)
        if self._is_semantic_sanitizer(node):
            sanitizers.append(self._create_semantic_sanitizer_match(node))

        return sanitizers

    def _create_sanitizer_match(
        self,
        node: CallNode,
        transform_score: TransformScore,
        method: SanitizerDetectionMethod,
    ) -> SanitizerMatchEx:
        """Create a SanitizerMatchEx from TransformScore."""
        return SanitizerMatchEx(
            name=node.name,
            category="suspected_escape",
            function_name=node.name,
            function_id=node.id,
            location=CodeLocation(file=node.file_path, line=node.line),
            sanitizer_type=SanitizerType.ESCAPE,
            notes="Heuristic candidate; dataflow and context-specific effectiveness unverified.",
            effectiveness=SanitizerEffectiveness.UNKNOWN,
            detection_method=method,
            transform_score=transform_score,
            combined_confidence=transform_score.confidence,
        )

    def _create_sanitizer_match_from_type(
        self,
        node: CallNode,
        type_score: TypeBasedScore,
        method: SanitizerDetectionMethod,
    ) -> SanitizerMatchEx:
        """Create a SanitizerMatchEx from TypeBasedScore."""
        return SanitizerMatchEx(
            name=node.name,
            category="suspected_escape",
            function_name=node.name,
            function_id=node.id,
            location=CodeLocation(file=node.file_path, line=node.line),
            sanitizer_type=SanitizerType.ESCAPE,
            notes="Heuristic candidate; dataflow and context-specific effectiveness unverified.",
            effectiveness=SanitizerEffectiveness.UNKNOWN,
            detection_method=method,
            type_score=type_score,
            combined_confidence=type_score.confidence,
        )

    def _create_semantic_sanitizer_match(
        self, node: CallNode
    ) -> SanitizerMatchEx:
        """Create a SanitizerMatchEx for semantic detection."""
        return SanitizerMatchEx(
            name=node.name,
            category="suspected_escape",
            function_name=node.name,
            function_id=node.id,
            location=CodeLocation(file=node.file_path, line=node.line),
            sanitizer_type=SanitizerType.ESCAPE,
            notes="Heuristic candidate; dataflow and context-specific effectiveness unverified.",
            effectiveness=SanitizerEffectiveness.UNKNOWN,
            detection_method=SanitizerDetectionMethod.SEMANTIC,
            combined_confidence=0.9,  # High confidence for known functions
        )

    def _is_semantic_sanitizer(self, node: CallNode) -> bool:
        """Check if node is a known semantic sanitizer."""
        known_sanitizers = {
            # Python
            "html.escape",
            "urllib.parse.quote",
            "urllib.parse.quote_plus",
            "cgi.escape",
            "xml.sax.saxutils.escape",
            "markupsafe.escape",
            "flask.escape",
            "django.utils.html.escape",
            # JavaScript
            "encodeURIComponent",
            "encodeURI",
            "DOMPurify.sanitize",
            # Java
            "StringEscapeUtils.escapeHtml4",
            "StringEscapeUtils.escapeEcmaScript",
            "URLEncoder.encode",
            # Go
            "html.EscapeString",
            "url.QueryEscape",
        }

        for name in known_sanitizers:
            if name in node.name or node.name.endswith(name.split(".")[-1]):
                return True

        return False

    def _is_sanitized(self, sanitizers: list[SanitizerMatchEx]) -> bool:
        """Compatibility helper: heuristic candidates cannot verify sanitization."""
        return False

    def _find_effective_sanitizer(
        self, sanitizers: list[SanitizerMatchEx]
    ) -> SanitizerMatchEx | None:
        """Compatibility helper: no candidate is a verified effective barrier."""
        return None

    def _calculate_confidence(self, result: TaintTraceResult) -> float:
        """
        Calculate overall confidence for the trace result.

        Considers:
        - Path length (shorter = higher confidence)
        - Sanitizer effectiveness
        - Entry point type
        """
        if not result.is_reachable:
            return 0.0

        # Base confidence from reachability
        confidence = 0.7

        # Adjust based on path length
        length_penalty = 0.05 * result.path_length
        confidence -= length_penalty

        # Adjust based on entry point type
        if result.entry_point_type == "HTTP":
            confidence += 0.2  # HTTP entry points are high confidence
        elif result.entry_point_type == "CLI":
            confidence += 0.1
        elif result.entry_point_type == "UNKNOWN":
            confidence -= 0.1

        return max(0.0, min(confidence, 1.0))

    def _build_call_chain(self, graph: CallGraph, path: list[str]) -> list[str]:
        """Build human-readable call chain from node IDs."""
        chain = []
        for node_id in path:
            node = graph.nodes.get(node_id)
            if node:
                chain.append(node.name)
            else:
                # Extract function name from ID
                chain.append(node_id.split(":")[-1])
        return chain

    def trace_multiple_sinks(
        self,
        graph: CallGraph,
        sinks: list[tuple[str, str, int | None]],
        vuln_type: str = "xss",
        source_code_map: dict[str, str] | None = None,
    ) -> list[TaintTraceResult]:
        """
        Trace multiple sinks in batch.

        Args:
            graph: The call graph
            sinks: List of (file, function, line) tuples
            vuln_type: Type of vulnerability
            source_code_map: Source code map

        Returns:
            List of TaintTraceResult for each sink
        """
        results = []
        for sink_file, sink_func, sink_line in sinks:
            result = self.trace_from_sink(
                graph=graph,
                sink_file=sink_file,
                sink_function=sink_func,
                sink_line=sink_line,
                vuln_type=vuln_type,
                source_code_map=source_code_map,
            )
            results.append(result)

        return results

    def get_exploitable_sinks(
        self,
        graph: CallGraph,
        sinks: list[tuple[str, str, int | None]],
        vuln_type: str = "xss",
        source_code_map: dict[str, str] | None = None,
    ) -> list[TaintTraceResult]:
        """
        Legacy confirmation filter (empty for this heuristic-only tracker).

        Use trace_multiple_sinks for review hints. An empty list here does not
        establish that the sinks are safe.

        Args:
            graph: The call graph
            sinks: List of (file, function, line) tuples
            vuln_type: Type of vulnerability
            source_code_map: Source code map

        Returns:
            List of exploitable TaintTraceResult
        """
        results = self.trace_multiple_sinks(
            graph=graph,
            sinks=sinks,
            vuln_type=vuln_type,
            source_code_map=source_code_map,
        )

        return [r for r in results if r.is_exploitable]
