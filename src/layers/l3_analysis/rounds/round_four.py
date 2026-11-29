"""
Round Four Executor - Exploitability Verification

Fourth round of multi-round audit: verify vulnerability exploitability
and calibrate severity based on real-world attack feasibility.

For vulnerabilities that cannot be determined by static rules (NEEDS_REVIEW),
LLM-assisted assessment is available for more accurate judgment.
"""

from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, Field

from src.core.logger.logger import get_logger
from src.core.models.attack_surface import (
    AttackSurfaceReport,
    EntryPoint,
    EntryPointType,
)

# P5-01c: Call graph taint tracking
from src.layers.l3_analysis.call_graph import (
    CallGraphAnalyzer,
    TaintTracker,
    TaintTrackerConfig,
)
from src.layers.l3_analysis.evidence_policy import (
    EVIDENCE_SCHEMA_VERSION,
    flow_matches_finding,
    has_confirming_evidence,
    has_exclusion_evidence,
    invalidate_legacy_verdict,
    is_validated_flow_evidence,
)
from src.layers.l3_analysis.models import Finding, SeverityLevel
from src.layers.l3_analysis.prompts.exploitability import (
    build_exploitability_prompt,
    parse_exploitability_response,
)
from src.layers.l3_analysis.rounds.models import (
    ConfidenceLevel,
    CoverageStats,
    EngineStats,
    RoundResult,
    RoundStatus,
    VulnerabilityCandidate,
)
from src.layers.l3_analysis.strategy.models import AuditStrategy
from src.layers.l3_analysis.task.context_builder import (
    CallChainInfo,
    ContextBuilder,
    DataFlowMarker,
)

# P6-04: Confidence scoring integration
from src.layers.l3_analysis.confidence_scorer import (
    ConfidenceScorer,
    ConfidenceReport,
)
from src.layers.l3_analysis.taint_report import (
    TaintAnalysisReport,
)


class LLMClientProtocol(Protocol):
    """Protocol for LLM client interface."""

    async def complete_with_context(
        self,
        system_prompt: str,
        user_prompt: str,
        context: list[dict[str, str]] | None = None,
        **kwargs,
    ) -> "LLMResponse":
        """Generate completion from LLM."""
        ...


class LLMResponse:
    """Simplified LLM response type for protocol."""

    content: str
    usage: "TokenUsage"


class TokenUsage:
    """Token usage info."""

    prompt_tokens: int
    completion_tokens: int


class ExploitabilityStatus(str, Enum):
    """Status of exploitability verification."""

    EXPLOITABLE = "exploitable"  # Can be exploited in real attack
    CONDITIONAL = "conditional"  # Exploitable under specific conditions
    UNLIKELY = "unlikely"  # Unlikely to be exploitable
    NOT_EXPLOITABLE = "not_exploitable"  # Cannot be exploited
    NEEDS_REVIEW = "needs_review"  # Needs manual review


class SeverityAdjustment(BaseModel):
    """Record of a severity adjustment."""

    original_severity: SeverityLevel
    adjusted_severity: SeverityLevel
    reason: str
    factors: list[str] = Field(default_factory=list)


class ExploitabilityResult(BaseModel):
    """Result of exploitability verification for a single finding."""

    finding_id: str
    status: ExploitabilityStatus
    confidence: float = Field(ge=0.0, le=1.0)

    # Analysis results
    is_entry_point: bool = False
    entry_point_type: str | None = None
    is_user_controlled: bool = False
    data_source_type: str | None = None
    prerequisites: list[str] = Field(default_factory=list)

    # Severity adjustment
    severity_adjustment: SeverityAdjustment | None = None

    # Evidence
    call_chain: CallChainInfo | None = None
    data_flow_markers: list[DataFlowMarker] = Field(default_factory=list)

    # Reasoning
    reasoning: str = ""

    # P6-04: Confidence scoring and taint analysis
    confidence_report: ConfidenceReport | None = None
    taint_analysis_report: TaintAnalysisReport | None = None

    # Metadata
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RoundFourExecutor:
    """
    Fourth round executor: Exploitability Verification.

    This round performs:
    1. Attack surface analysis (is code reachable?)
    2. Data source verification (is input user-controlled?)
    3. Prerequisite analysis (what conditions must be met?)
    4. Severity calibration (adjust based on real-world feasibility)
    """

    # Confidence threshold for auto-confirmation
    AUTO_CONFIRM_THRESHOLD = 0.85

    # Confidence threshold for auto-false-positive
    AUTO_FP_THRESHOLD = 0.25

    # Severity downgrade rules
    DOWNGRADE_RULES = {
        "no_entry_point": {
            "new_severity": SeverityLevel.INFO,
            "reason": "Code is not reachable from external entry points",
        },
        "internal_config_source": {
            "new_severity": SeverityLevel.LOW,
            "reason": "Input comes from internal configuration, not user",
        },
        "trusted_source": {
            "new_severity": SeverityLevel.LOW,
            "reason": "Input comes from trusted internal source",
        },
        "requires_auth": {
            "new_severity": None,  # Downgrade by one level
            "reason": "Exploitation requires authentication",
        },
        "requires_admin": {
            "new_severity": SeverityLevel.LOW,
            "reason": "Exploitation requires administrative privileges",
        },
        "framework_internal": {
            "new_severity": SeverityLevel.INFO,
            "reason": "This is internal framework code, not directly exploitable",
        },
        "rare_conditions": {
            "new_severity": None,  # Downgrade by one level
            "reason": "Exploitation requires rare/specific conditions",
        },
    }

    def __init__(
        self,
        source_path: Path,
        context_builder: ContextBuilder | None = None,
        llm_client: LLMClientProtocol | None = None,
        enable_llm_assessment: bool = True,
        attack_surface_report: AttackSurfaceReport | None = None,
        codeql_results: list[Finding] | None = None,  # 新增：CodeQL 数据流结果
    ):
        """
        Initialize the round four executor.

        Args:
            source_path: Path to source code.
            context_builder: Context builder instance (creates one if None).
            llm_client: LLM client for AI-assisted exploitability assessment.
            enable_llm_assessment: Whether to enable LLM-assisted assessment
                for NEEDS_REVIEW vulnerabilities.
            attack_surface_report: Pre-computed attack surface report from L1.
                When provided, this is used instead of ContextBuilder's
                simplified entry point detection for more accurate results.
            codeql_results: CodeQL scan results containing dataflow information.
                When provided, these results are used to enhance exploitability
                assessment with precise taint analysis from CodeQL.
        """
        self.logger = get_logger(__name__)
        self.source_path = source_path
        self._context_builder = context_builder or ContextBuilder()
        self._llm_client = llm_client
        self._enable_llm_assessment = enable_llm_assessment and llm_client is not None
        self._attack_surface_report = attack_surface_report

        # Store CodeQL results and build index
        self._codeql_results = codeql_results
        self._codeql_index = self._build_codeql_index(codeql_results)

        # Build entry point lookup index for fast queries
        self._entry_point_index: dict[str, list[EntryPoint]] = {}
        # Track which files have entry points (for same-file matching)
        self._entry_point_files: set[str] = set()
        # Track imports in entry point files (for import-based matching)
        self._entry_point_imports: dict[str, list[str]] = {}

        if attack_surface_report:
            self._build_entry_point_index(attack_surface_report)
            self._build_entry_point_import_index()
            self.logger.info(
                f"Using pre-computed attack surface report with "
                f"{attack_surface_report.total_entry_points} entry points"
            )

        if self._enable_llm_assessment:
            self.logger.info("LLM-assisted exploitability assessment enabled")
        elif llm_client is None:
            self.logger.debug("No LLM client provided, LLM assessment disabled")
        else:
            self.logger.debug("LLM assessment explicitly disabled")

        # P5-01c: Initialize call graph taint tracker
        self._call_graph_analyzer: CallGraphAnalyzer | None = None
        self._taint_tracker: TaintTracker | None = None
        self._source_code_map: dict[str, str] = {}  # Cache for source code
        # Cached call graph (built once per scan, shared across all findings).
        # Previously build_graph ran per-finding; caching makes large projects tractable.
        self._cached_graph = None

        try:
            self._call_graph_analyzer = CallGraphAnalyzer(
                reachability_config=None  # Use default config
            )
            # P5-01e C4: Detect language from source instead of hardcoding
            detected_language = self._detect_language(source_path)
            self._taint_tracker = TaintTracker(
                config=TaintTrackerConfig(),
                language=detected_language,
            )
            self.logger.info(f"P5-01c: Call graph taint tracker initialized (language: {detected_language})")
        except Exception as e:
            self.logger.warning(f"Failed to initialize taint tracker: {e}")
            self._call_graph_analyzer = None
            self._taint_tracker = None

        # P5-01d: Initialize multi-dimensional scorer
        self._multi_dim_scorer = None
        try:
            from src.layers.l3_analysis.scoring import MultiDimConfig, MultiDimScorer

            self._multi_dim_scorer = MultiDimScorer(
                config=MultiDimConfig(
                    strategy_name="weighted_average",
                    exploitable_threshold=0.7,
                    not_exploitable_threshold=0.3,
                )
            )
            self.logger.info("P5-01d: Multi-dimensional scorer initialized")
        except Exception as e:
            self.logger.warning(f"Failed to initialize multi-dim scorer: {e}")

    def _detect_language(self, source_path: Path) -> str:
        """Detect the primary programming language for taint tracking.

        P5-01e C4: Language detection instead of hardcoding "python".

        Args:
            source_path: Path to the source code.

        Returns:
            Language name string (e.g., "python", "java", "go").
        """
        try:
            from src.layers.l1_intelligence.tech_stack_detector.detector import TechStackDetector
            detector = TechStackDetector()
            result = detector.detect(source_path)
            if result.languages:
                lang = result.languages[0].language.value.lower()
                # Map to supported taint tracker languages
                lang_map = {
                    "python": "python",
                    "java": "java",
                    "go": "go",
                    "javascript": "javascript",
                    "typescript": "javascript",
                    "c": "c",
                    "cpp": "cpp",
                    "c++": "cpp",
                }
                detected = lang_map.get(lang, "python")
                if detected != lang:
                    self.logger.debug(f"Mapped detected language '{lang}' to '{detected}' for taint tracking")
                return detected
        except Exception as e:
            self.logger.debug(f"Language detection failed, defaulting to python: {e}")
        return "python"

    def _build_entry_point_index(self, report: AttackSurfaceReport) -> None:
        """Build an index of entry points by file for fast lookup.

        Args:
            report: The attack surface report to index.
        """
        for entry in report.entry_points:
            # Index by file path
            file_key = entry.file
            if file_key not in self._entry_point_index:
                self._entry_point_index[file_key] = []
            self._entry_point_index[file_key].append(entry)

            # Track files with entry points
            self._entry_point_files.add(file_key)

            # Also index by handler name for function matching
            handler_key = entry.handler.lower()
            if handler_key not in self._entry_point_index:
                self._entry_point_index[handler_key] = []
            self._entry_point_index[handler_key].append(entry)

        self.logger.debug(
            f"Built entry point index with {len(self._entry_point_index)} keys, "
            f"{len(self._entry_point_files)} files with entry points"
        )

    def _build_codeql_index(self, results: list[Finding] | None) -> dict[str, Finding]:
        """Build an index of CodeQL results by file and line.

        This allows fast lookup of CodeQL dataflow information for a given finding.

        Args:
            results: List of CodeQL findings.

        Returns:
            Dictionary mapping "file:line" to the corresponding Finding.
        """
        if not results:
            return {}

        index = {}
        for finding in results:
            # Index by file and line number
            if finding.location:
                key = f"{finding.location.file}:{finding.location.line}"
                index[key] = finding

        self.logger.debug(
            f"Built CodeQL index with {len(index)} entries from {len(results)} results"
        )
        return index

    def _get_codeql_dataflow(self, finding: Finding) -> Finding | None:
        """Get CodeQL dataflow information for a finding.

        Args:
            finding: The finding to look up.

        Returns:
            The CodeQL finding with dataflow info, or None if not found.
        """
        if not self._codeql_index or not finding.location:
            return None

        # Try exact match first
        key = f"{finding.location.file}:{finding.location.line}"
        if key in self._codeql_index:
            return self._codeql_index[key]

        # Try fuzzy match (same file, nearby line)
        file_key = finding.location.file
        for k, v in self._codeql_index.items():
            if k.startswith(f"{file_key}:"):
                # Check if within 5 lines
                stored_line = int(k.split(":")[-1])
                if abs(stored_line - finding.location.line) <= 5:
                    self.logger.debug(
                        f"CodeQL fuzzy match: {k} for finding at {key}"
                    )
                    return v

        return None

    def _build_entry_point_import_index(self) -> None:
        """Build an index of imports in entry point files.

        This allows us to check if a vulnerability file is imported by
        an entry point file, indicating potential reachability.
        """
        for file_path in self._entry_point_files:
            try:
                full_path = self.source_path / file_path
                if not full_path.exists():
                    continue

                content = full_path.read_text(encoding="utf-8", errors="ignore")
                imports = self._extract_imports(content)

                if imports:
                    self._entry_point_imports[file_path] = imports

            except Exception as e:
                self.logger.debug(f"Failed to extract imports from {file_path}: {e}")

        self.logger.debug(
            f"Built import index for {len(self._entry_point_imports)} entry point files"
        )

    def _extract_imports(self, content: str) -> list[str]:
        """Extract import statements from Python code.

        Args:
            content: Source code content.

        Returns:
            List of imported module/file names.
        """
        import re

        imports = []

        # Python: from X import Y
        for match in re.finditer(r'from\s+([\w.]+)\s+import', content):
            module = match.group(1)
            imports.append(module)

        # Python: import X
        for match in re.finditer(r'import\s+([\w.]+)', content):
            module = match.group(1)
            imports.append(module)

        # Java: import com.example.X
        for match in re.finditer(r'import\s+([\w.]+)', content):
            module = match.group(1)
            if module not in imports:
                imports.append(module)

        return imports

    def _is_imported_by_entry_point_file(self, file_path: str) -> tuple[bool, str | None]:
        """Check if a file is imported by any entry point file.

        Args:
            file_path: File path to check.

        Returns:
            Tuple of (is_imported, importing_entry_file).
        """
        if not self._entry_point_imports:
            return False, None

        # Extract module name from file path
        # e.g., "copyparty/authsrv.py" -> "authsrv" or "copyparty.authsrv"
        file_module = file_path.replace("/", ".").replace("\\", ".")
        if file_module.endswith(".py"):
            file_module = file_module[:-3]

        # Also try just the base name
        base_name = file_path.split("/")[-1].replace(".py", "")

        for entry_file, imports in self._entry_point_imports.items():
            for imp in imports:
                # Precise module match only. We deliberately do NOT use
                # `base_name in imp.split(".")` (segment membership) because
                # common file names (util, models, common, base...) match far
                # too many imports and inflate the attack surface.
                if imp == file_module or imp.endswith(f".{file_module}") or imp == base_name:
                    return True, entry_file

        return False, None

    def _find_entry_point(
        self,
        file_path: str,
        function_name: str | None,
    ) -> EntryPoint | None:
        """Find an entry point matching the given file and function.

        Args:
            file_path: File path to search for.
            function_name: Function name to search for.

        Returns:
            Matching EntryPoint or None if not found.
        """
        if not self._entry_point_index:
            return None

        # Try to find by file path first
        entries = self._entry_point_index.get(file_path, [])
        if entries and function_name:
            # Look for matching handler
            func_lower = function_name.lower()
            for entry in entries:
                if entry.handler.lower() == func_lower:
                    return entry
            # Return first entry for this file if no exact match
            return entries[0] if entries else None

        # Try to find by handler name
        if function_name:
            handler_key = function_name.lower()
            entries = self._entry_point_index.get(handler_key, [])
            if entries:
                return entries[0]

        return None

    def _is_in_attack_surface(
        self,
        file_path: str,
        function_name: str | None,
    ) -> tuple[bool, str | None]:
        """Check if the file/function is in the pre-computed attack surface.

        Uses a tiered matching strategy:
        1. Exact match: function is an entry point handler
        2. Same-file match: function is in a file with entry points
        3. Import-based match: file is imported by an entry point file

        Args:
            file_path: File path to check.
            function_name: Function name to check.

        Returns:
            Tuple of (is_entry_point, entry_point_type).
        """
        # Map EntryPointType to string
        type_map = {
            EntryPointType.HTTP: "HTTP",
            EntryPointType.RPC: "RPC",
            EntryPointType.GRPC: "gRPC",
            EntryPointType.MQ: "MQ",
            EntryPointType.CRON: "SCHEDULED",
            EntryPointType.FILE: "FILE",
            EntryPointType.WEBSOCKET: "WEBSOCKET",
            EntryPointType.CLI: "CLI",
        }

        # Tier 1: Exact match
        entry = self._find_entry_point(file_path, function_name)
        if entry:
            return True, type_map.get(entry.type, entry.type.value)

        # Tier 2: Same-file match
        # If the vulnerability is in a file that contains entry points,
        # it's likely reachable
        if file_path in self._entry_point_files:
            # Find the entry type from this file
            entries = self._entry_point_index.get(file_path, [])
            if entries:
                entry_type = type_map.get(entries[0].type, "HTTP")
                self.logger.debug(
                    f"Same-file match: {function_name} in {file_path} "
                    f"(file has {len(entries)} entry points)"
                )
                return True, f"{entry_type}_SAME_FILE"
            return True, "SAME_FILE"

        # Tier 3: Import-based match
        # If the vulnerability file is imported by an entry point file,
        # it may be reachable
        is_imported, importing_file = self._is_imported_by_entry_point_file(file_path)
        if is_imported and importing_file:
            # Find the entry type from the importing file
            entries = self._entry_point_index.get(importing_file, [])
            if entries:
                entry_type = type_map.get(entries[0].type, "HTTP")
                self.logger.debug(
                    f"Import-based match: {file_path} imported by {importing_file}"
                )
                return True, f"{entry_type}_IMPORTED"

        return False, None

    async def execute(
        self,
        strategy: AuditStrategy,
        previous_round: RoundResult | None = None,
    ) -> RoundResult:
        """
        Execute round four: Exploitability Verification.

        Args:
            strategy: Audit strategy with targets.
            previous_round: Result from round three (contains candidates).

        Returns:
            Round result with verified/adjusted findings.
        """
        self.logger.info("Starting Round 4: Exploitability Verification")

        # Initialize round result
        round_result = RoundResult(
            round_number=4,
            status=RoundStatus.RUNNING,
            started_at=datetime.now(UTC),
        )

        # Initialize coverage stats
        coverage = CoverageStats(
            total_targets=strategy.total_targets,
        )

        # Initialize engine stats
        engine_stats = EngineStats(
            engine="exploitability-verifier",
            enabled=True,
            executed=True,
            start_time=datetime.now(UTC),
        )

        try:
            # Get candidates from previous round
            if not previous_round or not previous_round.candidates:
                self.logger.info("No candidates to verify in Round 4")
                round_result.status = RoundStatus.SKIPPED
                round_result.mark_completed()
                return round_result

            candidates = previous_round.candidates
            coverage.total_targets = len(candidates)

            self.logger.info(f"Verifying exploitability for {len(candidates)} candidates")

            # Process each candidate
            for candidate in candidates:
                try:
                    result = await self._verify_exploitability(candidate)

                    # Update candidate based on result
                    self._apply_verification_result(candidate, result)

                    # Add to round result
                    round_result.add_candidate(candidate)
                    coverage.analyzed_targets += 1

                    # Track for next round if needed
                    if result.status == ExploitabilityStatus.NEEDS_REVIEW:
                        round_result.next_round_candidates.append(candidate.id)

                except Exception as e:
                    self.logger.warning(f"Error verifying {candidate.id}: {e}")
                    candidate.add_evidence("exploitability_verification", {
                        "error": str(e),
                        "status": "error",
                    })

            # Update engine stats
            engine_stats.end_time = datetime.now(UTC)
            engine_stats.duration_seconds = (
                engine_stats.end_time - engine_stats.start_time
            ).total_seconds()
            engine_stats.targets_analyzed = coverage.analyzed_targets

            # Complete round
            round_result.coverage = coverage
            round_result.engine_stats["exploitability-verifier"] = engine_stats
            round_result.mark_completed()

            self.logger.info(
                f"Round 4 completed: {coverage.analyzed_targets} verified, "
                f"{len(round_result.next_round_candidates)} need manual review"
            )

            return round_result

        except Exception as e:
            self.logger.error(f"Round 4 failed: {e}")
            round_result.mark_failed(str(e))
            return round_result

    def _get_call_graph(self):
        """Build the call graph once per scan and cache it (shared across findings)."""
        if self._cached_graph is None and self._call_graph_analyzer is not None:
            try:
                self._cached_graph = self._call_graph_analyzer.build_graph(self.source_path)
            except Exception as e:
                self.logger.warning(f"Call graph build failed: {e}")
                self._cached_graph = None
        return self._cached_graph

    # SinkCategory -> TaintTracker vuln_type (TaintTracker supports xss/sqli/cmdi/path_traversal/ldap)
    _SINK_CATEGORY_TO_VULN_TYPE = {
        "rce": "cmdi",
        "sqli": "sqli",
        "xss": "xss",
        "path_traversal": "path_traversal",
        "ldap": "ldap",
    }

    def _infer_vuln_type(self, finding) -> str:
        """Infer the vuln_type for taint tracking from the sink category.

        Prefers rule_id prefix; otherwise matches the sink snippet against the
        sink registry and maps SinkCategory → vuln_type; falls back to 'xss'.
        """
        if finding.rule_id and "." in finding.rule_id:
            return finding.rule_id.split(".")[0]
        try:
            from src.layers.l3_analysis.sinks_sources import get_sink_registry
            snippet = finding.location.snippet if finding.location else ""
            if snippet:
                registry = get_sink_registry()
                for lang in ("python", "javascript", "java", "go", "php"):
                    matches = registry.match_function(function_call=snippet, language=lang)
                    if matches:
                        cat = getattr(matches[0].category, "value", str(matches[0].category))
                        return self._SINK_CATEGORY_TO_VULN_TYPE.get(cat, "xss")
        except Exception:
            pass
        return "xss"

    def _persist_evidence_to_finding(self, finding, taint_trace_result, reachability_result) -> None:
        """Persist heuristic context with explicit limitations, never as proof."""
        try:
            if taint_trace_result is not None:
                sanitizers = [
                    getattr(s, "function_name", None) or str(s)
                    for s in (taint_trace_result.sanitizers or [])
                ]
                finding.taint_analysis = {
                    **taint_trace_result.to_dict(),
                    "source": taint_trace_result.source_id,
                    "sink": taint_trace_result.sink_id,
                    "path": taint_trace_result.call_chain or taint_trace_result.path,
                    "sanitizers": sanitizers,
                    "effective_sanitizer": (
                        getattr(taint_trace_result.effective_sanitizer, "function_name", None)
                        if taint_trace_result.effective_sanitizer else None
                    ),
                    "is_reachable": taint_trace_result.is_reachable,
                    "is_sanitized": False,
                    "is_exploitable": False,
                    "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
                    "dataflow_status": "unknown",
                    "sanitization_status": "unknown",
                    "confidence": taint_trace_result.confidence,
                }
            if reachability_result is not None:
                finding.cpg_path = {
                    "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
                    "semantic_kind": "call_reachability",
                    "verification_status": "unverified",
                    "limitations": ["call_edges_are_not_value_flow"],
                    "entry_point": reachability_result.source_id,
                    "sink": reachability_result.target_id,
                    "path": reachability_result.call_chain or reachability_result.path,
                    "confidence": reachability_result.confidence,
                    "reaches_sink": reachability_result.is_reachable,
                    "entry_point_type": reachability_result.entry_point_type,
                    "path_length": reachability_result.path_length,
                }
        except Exception as e:
            self.logger.warning(f"Failed to persist evidence to finding {finding.id}: {e}")

    async def _verify_exploitability(
        self,
        candidate: VulnerabilityCandidate,
    ) -> ExploitabilityResult:
        """
        Verify exploitability of a single vulnerability candidate.

        Args:
            candidate: The vulnerability candidate to verify.

        Returns:
            ExploitabilityResult with verification details.
        """
        finding = candidate.finding
        # Re-run verification rather than inheriting a legacy/checkpoint flag.
        invalidate_legacy_verdict(finding, self.source_path)
        finding.metadata["dataflow_backed"] = False
        finding.metadata["verified_evidence"] = []
        finding.metadata["evidence_schema_version"] = EVIDENCE_SCHEMA_VERSION
        flow_record = self._extract_codeql_dataflow_dict(candidate)
        if is_validated_flow_evidence(flow_record, self.source_path):
            finding.metadata["verified_evidence"] = [flow_record]
            finding.metadata["requires_revalidation"] = False
            finding.metadata["dataflow_backed"] = True

        # P5-01e C3: Add null check for location
        if not finding.location:
            return ExploitabilityResult(
                finding_id=finding.id,
                status=ExploitabilityStatus.NEEDS_REVIEW,
                confidence=0.1,
                reasoning="Cannot verify - missing location information",
            )

        location = finding.location

        # Get function name - prefer location.function, fallback to extracting from snippet
        function_name = location.function or self._extract_function_name(location.snippet or "")

        # First, check if this is in the pre-computed attack surface
        is_entry_from_report, entry_type_from_report = self._is_in_attack_surface(
            location.file, function_name
        )

        # Get call chain analysis (still useful for finding callers)
        call_chain = self._context_builder.analyze_call_chain(
            source_path=self.source_path,
            file_path=location.file,
            function_name=function_name,
        )

        # If we have a pre-computed attack surface report, use it to enhance call_chain
        if is_entry_from_report and call_chain:
            # Override entry point info with more accurate data from L1
            call_chain.is_entry_point = True
            call_chain.entry_point_type = entry_type_from_report
            self.logger.debug(
                f"Enhanced call_chain with L1 data: {function_name} is {entry_type_from_report}"
            )
        elif is_entry_from_report and not call_chain:
            # Create a minimal CallChainInfo from the report data
            call_chain = CallChainInfo(
                function_name=function_name or "unknown",
                file_path=location.file,
                callers=[],
                is_entry_point=True,
                entry_point_type=entry_type_from_report,
            )

        # Get data flow analysis
        data_flow = self._context_builder.analyze_data_flow(
            source_path=self.source_path,
            file_path=location.file,
            function_name=function_name,
        )

        # P5-01c/d: Use multi-dimensional scorer for exploitability assessment
        status = None
        confidence = 0.0
        reasoning = ""

        # P5-01c: Get taint tracking + precise reachability (cached call graph)
        taint_trace_result = None
        reachability_result = None
        graph = self._get_call_graph()  # cached, built once per scan
        if graph is not None:
            # Precise reachability from entry points (CallGraphAnalyzer) —
            # replaces the lightweight context_builder CallChainInfo as the
            # authoritative reachability evidence source.
            if self._call_graph_analyzer:
                try:
                    reachability_result = self._call_graph_analyzer.check_reachability(
                        graph, location.file, function_name
                    )
                except Exception as e:
                    self.logger.warning(f"Reachability check failed for {finding.id}: {e}")
            if self._taint_tracker:
                try:
                    taint_trace_result = self._taint_tracker.trace_from_sink(
                        graph=graph,
                        sink_file=location.file,
                        sink_function=function_name or "unknown",
                        sink_line=location.line,
                        vuln_type=self._infer_vuln_type(finding),
                        source_code_map=self._source_code_map,
                        source_path=str(self.source_path),
                    )
                    self.logger.debug(
                        f"Taint tracking result for {finding.id}: "
                        f"reachable={taint_trace_result.is_reachable}, "
                        f"sanitized={taint_trace_result.is_sanitized}"
                    )
                except Exception as e:
                    self.logger.warning(f"Taint tracking failed for {finding.id}: {e}")

        if self._multi_dim_scorer:
            try:
                # Gather evidence for each dimension
                codeql_dataflow = self._extract_codeql_dataflow_dict(candidate)
                attack_surface_type = entry_type_from_report if is_entry_from_report else None

                # Use multi-dimensional scorer
                multi_score = self._multi_dim_scorer.score_candidate(
                    finding=finding,
                    codeql_dataflow=codeql_dataflow,
                    taint_trace_result=taint_trace_result,
                    call_chain=call_chain,
                    attack_surface_type=attack_surface_type,
                    reachability_result=reachability_result,
                )

                # Use multi-dim results
                status = multi_score.exploitability_status
                confidence = multi_score.final_confidence

                # Phase 18/P6: record whether the verdict is backed by a real
                # source->sink dataflow. The verification gatekeeper reads
                # this to auto-confirm safely (dataflow-backed EXPLOITABLE)
                # and to ignore LLM-only overrides that lack dataflow backing.
                if finding.metadata is None:
                    finding.metadata = {}
                finding.metadata["dataflow_backed"] = has_confirming_evidence(
                    finding, self.source_path
                )

                # Build reasoning from multi-dim evidence
                reasoning_parts = [
                    f"Multi-dimensional scoring (strategy: {multi_score.strategy_used})",
                    f"Final score: {multi_score.final_score:.2f}",
                    f"Dimensions used: {', '.join(multi_score.dimensions_used)}",
                ]

                if multi_score.missing_dimensions:
                    reasoning_parts.append(f"Missing: {', '.join(multi_score.missing_dimensions)}")

                # Add dimension-specific reasoning
                if multi_score.codeql.available:
                    reasoning_parts.append(f"CodeQL: {multi_score.codeql.score:.2f}")
                if multi_score.taint_tracking.available:
                    reasoning_parts.append(f"Taint: {multi_score.taint_tracking.score:.2f}")
                if multi_score.reachability.available:
                    reasoning_parts.append(f"Reachability: {multi_score.reachability.score:.2f}")
                if multi_score.attack_surface.available:
                    reasoning_parts.append(f"AttackSurface: {multi_score.attack_surface.score:.2f}")

                reasoning = " | ".join(reasoning_parts)

                # Add multi-dim scoring evidence to candidate
                candidate.add_evidence("multi_dim_scoring", multi_score.to_dict())

                self.logger.debug(
                    f"P5-01d multi-dim scoring for {finding.id}: "
                    f"status={status.value}, score={multi_score.final_score:.2f}, "
                    f"confidence={confidence:.2f}"
                )

            except Exception as e:
                self.logger.warning(f"P5-01d multi-dim scoring failed for {finding.id}: {e}")
                # Fall back to taint tracking or static assessment

        # Fallback: use taint tracking results directly if available
        if status is None and taint_trace_result is not None:
            status = (
                ExploitabilityStatus.CONDITIONAL if taint_trace_result.is_reachable
                else ExploitabilityStatus.NEEDS_REVIEW
            )
            reasoning = (
                "Heuristic call/regex trace only; value propagation and sanitizer "
                "applicability are unverified. No automatic confirmation or exclusion."
            )
            confidence = taint_trace_result.confidence

        # Final fallback: static assessment
        if status is None:
            status, confidence, reasoning = self._assess_exploitability(
                call_chain=call_chain,
                data_flow=data_flow,
                finding=finding,
            )

        # Persist precise structured evidence onto the finding BEFORE the LLM
        # assessment so the LLM is grounded in real source→sink evidence.
        self._persist_evidence_to_finding(finding, taint_trace_result, reachability_result)

        # If NEEDS_REVIEW and LLM is available, use LLM-assisted assessment
        if status == ExploitabilityStatus.NEEDS_REVIEW and self._enable_llm_assessment:
            self.logger.info(
                f"Using LLM-assisted assessment for {finding.title} (NEEDS_REVIEW)"
            )

            llm_result = await self._llm_assisted_assessment(
                candidate=candidate,
                call_chain=call_chain,
                data_flow=data_flow,
            )

            if llm_result:
                status = llm_result.get("status", status)
                confidence = llm_result.get("confidence", confidence)
                reasoning = llm_result.get("reasoning", reasoning)

                # Ensure status is valid enum value
                try:
                    status = ExploitabilityStatus(status)
                except ValueError:
                    self.logger.warning(
                        f"Invalid LLM status '{status}', keeping NEEDS_REVIEW"
                    )
                    status = ExploitabilityStatus.NEEDS_REVIEW

                self.logger.info(
                    f"LLM assessment result: {status.value} (confidence: {confidence})"
                )

        # One gate after ALL producers (including LLM and fallback), for every
        # severity. Scores and model assertions cannot create evidence semantics.
        if status == ExploitabilityStatus.EXPLOITABLE and not has_confirming_evidence(finding, self.source_path):
            status = ExploitabilityStatus.NEEDS_REVIEW
            reasoning += " | Confirmation withheld: no validated matching evidence."
        if status in (ExploitabilityStatus.NOT_EXPLOITABLE, ExploitabilityStatus.UNLIKELY) and not has_exclusion_evidence(finding):
            status = ExploitabilityStatus.NEEDS_REVIEW
            reasoning += " | Exclusion withheld: no verified blocking evidence."
        finding.metadata["dataflow_backed"] = has_confirming_evidence(finding, self.source_path)

        # Determine severity adjustment
        severity_adjustment = self._calculate_severity_adjustment(
            original_severity=finding.severity,
            call_chain=call_chain,
            data_flow=data_flow,
            status=status,
        )

        # P6-04d: Calculate confidence score using verification methodology
        confidence_report = self._calculate_confidence_score(
            finding=finding,
            call_chain=call_chain,
            data_flow=data_flow,
            status=status,
            confidence=confidence,
        )

        # P6-04c: Build taint analysis report
        taint_analysis_report = self._build_taint_analysis_report(
            finding=finding,
            call_chain=call_chain,
            data_flow=data_flow,
            status=status,
        )

        return ExploitabilityResult(
            finding_id=finding.id,
            status=status,
            confidence=confidence,
            is_entry_point=call_chain.is_entry_point if call_chain else False,
            entry_point_type=call_chain.entry_point_type if call_chain else None,
            is_user_controlled=self._has_user_controlled_data(data_flow),
            data_source_type=self._get_primary_data_source(data_flow),
            prerequisites=self._extract_prerequisites(call_chain, data_flow),
            severity_adjustment=severity_adjustment,
            call_chain=call_chain,
            data_flow_markers=data_flow,
            reasoning=reasoning,
            confidence_report=confidence_report,
            taint_analysis_report=taint_analysis_report,
        )

    async def _llm_assisted_assessment(
        self,
        candidate: VulnerabilityCandidate,
        call_chain: CallChainInfo | None,
        data_flow: list[DataFlowMarker],
    ) -> dict[str, Any] | None:
        """
        Use LLM to assess exploitability when static rules are inconclusive.

        Args:
            candidate: The vulnerability candidate to assess.
            call_chain: Call chain analysis results.
            data_flow: Data flow markers.

        Returns:
            Dict with 'status', 'confidence', 'reasoning' or None on failure.
        """
        if not self._llm_client:
            return None

        finding = candidate.finding
        location = finding.location

        # Build finding dict for prompt
        finding_dict = {
            "type": finding.rule_id or "unknown",
            "title": finding.title,
            "severity": finding.severity.value,
            "confidence": finding.confidence,
            "location": location.to_display() if location else "Unknown",
            "description": finding.description,
            "cwe": finding.cwe,
            "owasp": finding.owasp,
        }

        # Build call chain dict for prompt
        call_chain_dict = None
        if call_chain:
            call_chain_dict = {
                "is_entry_point": call_chain.is_entry_point,
                "entry_point_type": call_chain.entry_point_type,
                "callers": [
                    {"name": c.get("name"), "file": c.get("file")}
                    for c in (call_chain.callers or [])
                ],
            }

        # Build data flow list for prompt
        data_flow_list = None
        if data_flow:
            data_flow_list = [
                {
                    "variable": m.variable_name,
                    "source_type": m.source_type,
                    "line": m.source_location,
                }
                for m in data_flow
            ]

        # Get source code for context
        source_code = None
        try:
            file_path = self.source_path / location.file
            if file_path.exists():
                source_code = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception as e:
            self.logger.warning(f"Could not read source file: {e}")

        # Build prompts
        try:
            system_prompt, user_prompt = build_exploitability_prompt(
                finding=finding_dict,
                call_chain=call_chain_dict,
                data_flow=data_flow_list,
                source_code=source_code,
                taint_analysis=finding.taint_analysis,
            )
        except Exception as e:
            self.logger.error(f"Failed to build exploitability prompt: {e}")
            return None

        # Call LLM
        try:
            response = await self._llm_client.complete_with_context(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                context=None,
                temperature=0.1,  # Low temperature for consistent results
                max_tokens=1000,
            )

            # Extract content from response
            response_text = response.content if hasattr(response, 'content') else str(response)

            # Parse response
            result = parse_exploitability_response(response_text)

            if result:
                # Validate and normalize the result
                status = result.get("status", "needs_review")
                confidence = result.get("confidence", 0.5)

                # Ensure confidence is within bounds
                try:
                    confidence = float(confidence)
                    confidence = max(0.0, min(1.0, confidence))
                except (TypeError, ValueError):
                    confidence = 0.5

                # Map LLM status to our enum
                status_mapping = {
                    "exploitable": ExploitabilityStatus.EXPLOITABLE,
                    "conditional": ExploitabilityStatus.CONDITIONAL,
                    "unlikely": ExploitabilityStatus.UNLIKELY,
                    "not_exploitable": ExploitabilityStatus.NOT_EXPLOITABLE,
                    "needs_review": ExploitabilityStatus.NEEDS_REVIEW,
                }

                if status.lower() in status_mapping:
                    status = status_mapping[status.lower()]
                else:
                    status = ExploitabilityStatus.NEEDS_REVIEW

                return {
                    "status": status,
                    "confidence": confidence,
                    "reasoning": result.get("reasoning", "LLM assessment"),
                    "entry_point_analysis": result.get("entry_point_analysis"),
                    "data_source_analysis": result.get("data_source_analysis"),
                    "attack_scenario": result.get("attack_scenario"),
                    "prerequisites": result.get("prerequisites", []),
                }

            return None

        except Exception as e:
            self.logger.error(f"LLM-assisted assessment failed: {e}")
            return None

    def _assess_exploitability(
        self,
        call_chain: CallChainInfo | None,
        data_flow: list[DataFlowMarker],
        finding: Finding,
    ) -> tuple[ExploitabilityStatus, float, str]:
        """
        Assess the exploitability of a finding.

        Priority order:
        1. CodeQL confirmed taint flow (highest confidence)
        2. Entry point + user-controlled input (static analysis)
        3. Pattern-based analysis (fallback)

        Returns:
            Tuple of (status, confidence, reasoning).
        """
        reasoning_parts = []

        # Only a matching, versioned tool path may establish flow semantics.
        if self._get_validated_codeql_flow(finding):
            return (
                ExploitabilityStatus.EXPLOITABLE, 0.90,
                "Validated CodeQL taint-flow evidence for this rule, sink and source snapshot; "
                "tool-modeled result, not runtime reproduction.",
            )
        if self._get_codeql_dataflow(finding):
            reasoning_parts.append("CodeQL alert exists, but matching flow evidence is unverified.")

        # === Priority 2: Static analysis (fallback) ===
        # Check 1: Is this code reachable from external entry points?
        if call_chain:
            if call_chain.is_entry_point:
                entry_type = call_chain.entry_point_type or "unknown"
                reasoning_parts.append(
                    f"Code IS an external entry point ({entry_type})."
                )
            elif call_chain.callers:
                reasoning_parts.append(
                    f"Code is called by {len(call_chain.callers)} other functions."
                )
                # Check if any caller is an entry point
                has_entry_caller = any(
                    self._is_entry_caller(c) for c in call_chain.callers
                )
                if not has_entry_caller:
                    reasoning_parts.append("No external entry points found in call chain.")
            else:
                reasoning_parts.append("No external callers found - may be internal/dead code.")
        else:
            reasoning_parts.append("Could not determine call chain.")

        # Check 2: Is the input user-controlled?
        user_controlled = self._has_user_controlled_data(data_flow)
        if user_controlled:
            reasoning_parts.append("Input appears to be USER-CONTROLLED.")
        else:
            sources = [m.source_type for m in data_flow if m.source_type]
            if "config" in sources:
                reasoning_parts.append("Input comes from CONFIGURATION (not user-controlled).")
            elif "trusted" in sources:
                reasoning_parts.append("Input comes from TRUSTED source.")
            elif not data_flow:
                reasoning_parts.append("Could not determine data sources.")
            else:
                reasoning_parts.append("No user-controlled input path found.")

        # Filter out None values from reasoning_parts
        reasoning_parts = [str(p) for p in reasoning_parts if p is not None]
        reasoning_base = " | ".join(reasoning_parts)

        # Check 3: Determine final status
        # P5-01e C2: Changed NOT_EXPLOITABLE to NEEDS_REVIEW for ambiguous cases
        if not call_chain or (not call_chain.is_entry_point and not call_chain.callers):
            # Could not determine reachability - needs manual review
            return (
                ExploitabilityStatus.NEEDS_REVIEW,
                0.35,
                reasoning_base + " | Could not determine reachability - needs manual review."
            )

        if not user_controlled:
            # Input not user-controlled
            if call_chain.is_entry_point:
                return (
                    ExploitabilityStatus.UNLIKELY,
                    0.4,
                    reasoning_base + " | Entry point exists but input is not user-controlled."
                )
            else:
                return (
                    ExploitabilityStatus.NEEDS_REVIEW,
                    0.25,
                    reasoning_base + " | No input flow proven; absence of markers is not safety evidence."
                )

        if call_chain.is_entry_point and user_controlled:
            return (
                ExploitabilityStatus.CONDITIONAL,
                0.60,
                reasoning_base + " | Supporting hints only: source-to-sink value binding is unverified."
            )

        # Default: needs review
        return (
            ExploitabilityStatus.NEEDS_REVIEW,
            0.5,
            reasoning_base + " | Could not determine exploitability - needs manual review."
        )

    def _calculate_severity_adjustment(
        self,
        original_severity: SeverityLevel,
        call_chain: CallChainInfo | None,
        data_flow: list[DataFlowMarker],
        status: ExploitabilityStatus,
    ) -> SeverityAdjustment | None:
        """
        Calculate severity adjustment based on exploitability analysis.

        Returns:
            SeverityAdjustment if adjustment is needed, None otherwise.
        """
        # Missing entrypoints/input markers are analysis gaps, not proof that
        # risk is lower. Preserve severity while evidence is unresolved.
        if status in (ExploitabilityStatus.NEEDS_REVIEW, ExploitabilityStatus.CONDITIONAL, ExploitabilityStatus.UNLIKELY):
            return None
        factors = []
        new_severity = original_severity
        reason = ""

        # Unbound input markers and missing heuristic call edges cannot
        # contradict a verified tool flow, either. Only a gated negative
        # conclusion may justify a safety-based severity adjustment.
        if status == ExploitabilityStatus.NOT_EXPLOITABLE:
            new_severity = SeverityLevel.INFO
            reason = "Vulnerability is not exploitable"
            factors.append("not_exploitable")
        elif status == ExploitabilityStatus.UNLIKELY:
            new_severity = self._downgrade_one_level(original_severity)
            reason = "Exploitation is unlikely"
            factors.append("unlikely_exploitation")

        # No adjustment needed
        if new_severity == original_severity:
            return None

        return SeverityAdjustment(
            original_severity=original_severity,
            adjusted_severity=new_severity,
            reason=reason,
            factors=factors,
        )

    def _apply_verification_result(
        self,
        candidate: VulnerabilityCandidate,
        result: ExploitabilityResult,
    ) -> None:
        """Apply a result without allowing callers to bypass the evidence gate."""
        if result.status == ExploitabilityStatus.EXPLOITABLE and not has_confirming_evidence(candidate.finding, self.source_path):
            result.status = ExploitabilityStatus.NEEDS_REVIEW
            result.severity_adjustment = None
        if result.status in (ExploitabilityStatus.NOT_EXPLOITABLE, ExploitabilityStatus.UNLIKELY) and not has_exclusion_evidence(candidate.finding):
            result.status = ExploitabilityStatus.NEEDS_REVIEW
            result.severity_adjustment = None
        # Add evidence
        candidate.add_evidence("exploitability_verification", {
            "status": result.status.value,
            "confidence": result.confidence,
            "is_entry_point": result.is_entry_point,
            "is_user_controlled": result.is_user_controlled,
            "reasoning": result.reasoning,
        })

        # Apply severity adjustment
        if result.severity_adjustment:
            adj = result.severity_adjustment
            candidate.finding.severity = adj.adjusted_severity
            candidate.finding.metadata = candidate.finding.metadata or {}
            candidate.finding.metadata["severity_adjustment"] = {
                "original": adj.original_severity.value,
                "adjusted": adj.adjusted_severity.value,
                "reason": adj.reason,
                "factors": adj.factors,
            }

            self.logger.info(
                f"Adjusted severity for {candidate.finding.title}: "
                f"{adj.original_severity.value} -> {adj.adjusted_severity.value} "
                f"({adj.reason})"
            )

        # D5: confidence_score is unified to the multi-dim confidence
        # (result.confidence, 0-1) scaled to 0-100 — the single source of truth.
        # The legacy ConfidenceScorer (confidence_report) is demoted to audit
        # evidence so the persisted score and the status-deciding confidence no
        # longer diverge. multi-dim dimension breakdown is already stored as
        # the "multi_dim_scoring" evidence by _verify_exploitability.
        candidate.finding.confidence_score = round(result.confidence * 100)
        candidate.finding.confidence_factors = []
        # Phase 18/A3: sync finding.confidence (0-1) and finding.exploitability to
        # the multi-dim verdict. final_score.calculate_finding_score reads
        # finding.confidence (not confidence_score), so without this the persisted
        # score and the score actually driving sort order diverged (D5 half-done).
        # Persisting exploitability on the finding also lets scan_orchestrator map
        # Round 4 verdicts back without reaching into candidate evidence.
        candidate.finding.confidence = result.confidence
        candidate.finding.exploitability = result.status.value
        if result.confidence_report:
            candidate.add_evidence("confidence_scorer_audit", {
                "score": result.confidence_report.score,
                "level": result.confidence_report.level.value,
                "factors": [
                    (f.name, f.score_delta) for f in result.confidence_report.factors
                ],
            })

        # P6-04c: Store taint analysis report on finding
        if result.taint_analysis_report:
            candidate.finding.metadata["taint_report_audit"] = result.taint_analysis_report.to_dict()
            # Do not overwrite the structured heuristic paths/limitations with
            # a report synthesized from unbound markers.
            if candidate.finding.taint_analysis is None:
                candidate.finding.taint_analysis = {
                    "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
                    "analysis_semantics": "heuristic_markers",
                    "dataflow_status": "unknown", "sanitization_status": "unknown",
                    "is_exploitable": False, "is_sanitized": False,
                    "limitations": ["markers_do_not_prove_value_flow"],
                }

        # Update confidence
        if result.confidence >= 0.8:
            candidate.confidence = ConfidenceLevel.HIGH
        elif result.confidence >= 0.5:
            candidate.confidence = ConfidenceLevel.MEDIUM
        else:
            candidate.confidence = ConfidenceLevel.LOW

        # Mark for verification if needed
        candidate.needs_verification = (
            result.status == ExploitabilityStatus.NEEDS_REVIEW
        )

    # =========================================================================
    # Helper Methods
    # =========================================================================

    # Note: _get_codeql_dataflow is defined at line 322 (P5-01e C1: removed duplicate)

    def _extract_codeql_dataflow_dict(self, candidate: VulnerabilityCandidate) -> dict[str, Any] | None:
        """Extract CodeQL dataflow information as a dict for the multi-dim scorer.

        Args:
            candidate: The vulnerability candidate.

        Returns:
            Dict with CodeQL dataflow info or None if not available.
        """
        codeql_finding = self._get_codeql_dataflow(candidate.finding)
        if not codeql_finding:
            return None

        verified = self._get_validated_codeql_flow(candidate.finding)
        if verified is not None:
            return verified
        # Retain legacy tool hints for prioritization, never confirmation.
        metadata = codeql_finding.metadata or {}
        return {
            "has_source": bool(metadata.get("sources")) or metadata.get("has_dataflow") is True,
            "has_sink": bool(metadata.get("sinks")) or len(metadata.get("path", [])) >= 2,
            "has_sanitizer": bool(metadata.get("sanitizers")),
            "path_length": len(metadata.get("path", [])),
            "verification_status": "unverified",
        }

    def _get_validated_codeql_flow(self, finding: Finding) -> dict[str, Any] | None:
        if finding.location is None:
            return None
        # The legacy file:line index is intentionally lossy and supports fuzzy
        # display hints. Proof lookup must inspect every exact-location result.
        results = self._codeql_results or list(self._codeql_index.values())
        matches = []
        for codeql_finding in results:
            location = codeql_finding.location
            if (
                codeql_finding.source != "codeql" or location is None
                or location.file != finding.location.file
                or location.line != finding.location.line
            ):
                continue
            metadata = codeql_finding.metadata or {}
            # Conflicting tool annotations still require review.
            if metadata.get("sanitizers"):
                continue
            records = metadata.get("flow_evidence", [])
            if not isinstance(records, list):
                continue
            for record in records:
                if (
                    is_validated_flow_evidence(record, self.source_path)
                    and record.get("rule_id") == codeql_finding.rule_id
                    and flow_matches_finding(record, codeql_finding)
                    and flow_matches_finding(record, finding)
                ):
                    matches.append(record)
        if not matches:
            return None
        # Prefer the exact rule over compatible-CWE matches, then use stable
        # content identity so result/thread ordering cannot select the proof.
        return min(matches, key=lambda record: (
            record["rule_id"] != finding.rule_id, record["rule_id"], record["evidence_id"],
        ))

    def _extract_codeql_dataflow_info(self, codeql_finding: Finding) -> dict[str, Any]:
        """Extract dataflow information from a CodeQL finding.

        Args:
            codeql_finding: CodeQL finding with dataflow info.

        Returns:
            Dict with dataflow analysis results.
        """
        info: dict[str, Any] = {
            "has_user_source": False,
            "has_dangerous_sink": True,
            "sanitizers": [],
            "source_description": "",
            "sink_description": "",
            "path_length": 0,
        }

        # Check metadata for dataflow info
        metadata = codeql_finding.metadata or {}

        # Check if CodeQL identified this as having taint flow
        if metadata.get("has_dataflow", False):
            info["has_user_source"] = True
            info["has_dangerous_sink"] = True

        # Check for specific source types in CodeQL result
        sources = metadata.get("sources", [])
        if sources:
            for source in sources:
                source_type = source.get("type", "").lower()
                if any(t in source_type for t in ["user", "input", "request", "parameter", "http", "remote"]):
                    info["has_user_source"] = True
                    info["source_description"] = source.get("description", "user input")
                    break

        # Check for sanitizers
        sanitizers = metadata.get("sanitizers", [])
        if sanitizers:
            info["sanitizers"] = sanitizers

        # Check for path information
        path = metadata.get("path", [])
        if path:
            info["path_length"] = len(path)
            # Get sink description from last path element
            if path:
                last_step = path[-1] if isinstance(path, list) else path
                if isinstance(last_step, dict):
                    info["sink_description"] = last_step.get("description", "dangerous operation")

        # Check for CodeQL-specific fields
        if metadata.get("codeql_confirmed", False):
            info["has_user_source"] = True
            info["has_dangerous_sink"] = True

        # Look for data_flow in metadata (CodeQL stores dataflow info here)
        data_flow = metadata.get("data_flow", {})
        if data_flow:
            if data_flow.get("source_type") == "user_input":
                info["has_user_source"] = True
                info["source_description"] = data_flow.get("source", "user input")
            if data_flow.get("sink_type"):
                info["has_dangerous_sink"] = True
                info["sink_description"] = data_flow.get("sink", "dangerous operation")
            if data_flow.get("sanitizers"):
                info["sanitizers"].extend(data_flow["sanitizers"])

        return info

    def _extract_function_name(self, code_snippet: str) -> str | None:
        """Extract function name from code snippet."""
        import re

        # Try to find function definition
        patterns = [
            r'def\s+(\w+)\s*\(',  # Python
            r'(?:public|private|protected)?\s*(?:static)?\s*\w+\s+(\w+)\s*\(',  # Java
            r'function\s+(\w+)\s*\(',  # JavaScript
            r'func\s+(\w+)\s*\(',  # Go
        ]

        for pattern in patterns:
            match = re.search(pattern, code_snippet)
            if match:
                return match.group(1)

        return None

    def _get_source_code(self, file_path: str) -> str | None:
        """
        Get source code for a file, using cache if available.

        Args:
            file_path: Path to the source file (relative or absolute)

        Returns:
            Source code content or None if file cannot be read.
        """
        # Check cache first
        if file_path in self._source_code_map:
            return self._source_code_map[file_path]

        # Try to resolve relative path against source_path
        try:
            if not Path(file_path).is_absolute():
                full_path = self.source_path / file_path
            else:
                full_path = Path(file_path)

            if not full_path.exists():
                # Try relative to project root
                full_path = Path.cwd() / file_path

            if full_path.exists():
                content = full_path.read_text(encoding="utf-8", errors="ignore")
                # Cache for future use
                self._source_code_map[file_path] = content
                return content
        except Exception as e:
            self.logger.debug(f"Failed to read source code for {file_path}: {e}")

        return None

    def _infer_vulnerability_type(self, finding: Finding) -> str:
        """
        Infer vulnerability type from finding metadata.

        Args:
            finding: The finding to analyze.

        Returns:
            Vulnerability type string (xss, sqli, cmdi, path_traversal, etc.)
        """
        # Check rule ID first
        if finding.rule_id:
            rule_id_lower = finding.rule_id.lower()
            if "xss" in rule_id_lower or "cross-site" in rule_id_lower:
                return "xss"
            elif "sqli" in rule_id_lower or "injection" in rule_id_lower and "sql" in rule_id_lower:
                return "sqli"
            elif "rce" in rule_id_lower or "command" in rule_id_lower and "injection" in rule_id_lower:
                return "cmdi"
            elif "path" in rule_id_lower or "traversal" in rule_id_lower:
                return "path_traversal"

        # Check CWE
        if finding.cwe:
            cwe_str = str(finding.cwe)
            if "79" in cwe_str:  # Cross-site Scripting
                return "xss"
            elif "89" in cwe_str:  # SQL Injection
                return "sqli"
            elif "78" in cwe_str:  # OS Command Injection
                return "cmdi"
            elif "22" in cwe_str:  # Path Traversal
                return "path_traversal"

        # Check OWASP category
        if finding.owasp:
            owasp_str = str(finding.owasp).lower()
            if "xss" in owasp_str:
                return "xss"
            elif "injection" in owasp_str and "sql" in owasp_str:
                return "sqli"
            elif "injection" in owasp_str and "command" in owasp_str:
                return "cmdi"

        # Check title/description
        title_lower = (finding.title or "").lower()
        desc_lower = (finding.description or "").lower()
        combined = title_lower + " " + desc_lower

        if "xss" in combined or "cross-site" in combined:
            return "xss"
        elif "sql" in combined and "injection" in combined:
            return "sqli"
        elif "command" in combined and "injection" in combined:
            return "cmdi"
        elif "path" in combined and "traversal" in combined:
            return "path_traversal"

        # Default to XSS for web vulnerabilities
        return "xss"

    def _has_user_controlled_data(self, data_flow: list[DataFlowMarker]) -> bool:
        """Check if any data flow marker indicates user-controlled input."""
        return any(m.source_type == "user_input" for m in data_flow)

    def _get_primary_data_source(self, data_flow: list[DataFlowMarker]) -> str | None:
        """Get the primary data source type."""
        if not data_flow:
            return None

        # Priority: user_input > config > trusted > internal
        priority = ["user_input", "config", "trusted", "internal"]
        for source_type in priority:
            if any(m.source_type == source_type for m in data_flow):
                return source_type

        return data_flow[0].source_type if data_flow else None

    def _has_only_config_sources(self, data_flow: list[DataFlowMarker]) -> bool:
        """Check if all data sources are configuration."""
        if not data_flow:
            return False
        return all(m.source_type in ("config", "internal") for m in data_flow)

    def _has_only_trusted_sources(self, data_flow: list[DataFlowMarker]) -> bool:
        """Check if all data sources are trusted."""
        if not data_flow:
            return False
        return all(m.source_type in ("trusted", "internal") for m in data_flow)

    def _is_entry_caller(self, caller: dict[str, str]) -> bool:
        """Check if a caller function is an entry point."""
        # Common entry point patterns
        entry_patterns = [
            "main", "handle", "process", "execute", "run",
            "onMessage", "onRequest", "doGet", "doPost",
            "controller", "handler", "endpoint",
        ]
        name = caller.get("name", "").lower()
        return any(p in name for p in entry_patterns)

    def _extract_prerequisites(
        self,
        call_chain: CallChainInfo | None,
        data_flow: list[DataFlowMarker],
    ) -> list[str]:
        """Extract prerequisites for exploitation."""
        prerequisites = []

        if call_chain and not call_chain.is_entry_point:
            prerequisites.append("Must reach internal function through call chain")

        if data_flow:
            for marker in data_flow:
                if marker.source_type == "config":
                    prerequisites.append("Must control configuration values")
                elif marker.source_type == "trusted":
                    prerequisites.append("Must compromise trusted data source")

        return prerequisites

    def _downgrade_one_level(self, severity: SeverityLevel) -> SeverityLevel:
        """Downgrade severity by one level."""
        downgrade_map = {
            SeverityLevel.CRITICAL: SeverityLevel.HIGH,
            SeverityLevel.HIGH: SeverityLevel.MEDIUM,
            SeverityLevel.MEDIUM: SeverityLevel.LOW,
            SeverityLevel.LOW: SeverityLevel.INFO,
            SeverityLevel.INFO: SeverityLevel.INFO,
        }
        return downgrade_map.get(severity, severity)

    # =========================================================================
    # P6-04: Confidence Scoring and Taint Analysis Integration
    # =========================================================================

    def _calculate_confidence_score(
        self,
        finding: Finding,
        call_chain: CallChainInfo | None,
        data_flow: list[DataFlowMarker],
        status: ExploitabilityStatus,
        confidence: float,
    ) -> ConfidenceReport:
        """
        P6-04d: Calculate confidence score using verification methodology.

        Integrates the ConfidenceScorer from code-audit verification_methodology.md.

        Args:
            finding: The vulnerability finding.
            call_chain: Call chain analysis results.
            data_flow: Data flow markers.
            status: Current exploitability status.
            confidence: Current confidence value.

        Returns:
            ConfidenceReport with score and recommendations.
        """
        scorer = ConfidenceScorer()

        # Static analysis factors
        static_factors: dict[str, bool] = {}

        # Dangerous pattern: high severity or critical
        if finding.severity in [SeverityLevel.CRITICAL, SeverityLevel.HIGH]:
            static_factors["dangerous_pattern"] = True

        # Traceable dataflow: we have data flow markers
        if data_flow and len(data_flow) > 0:
            static_factors["traceable_dataflow"] = True

        # No sanitization: check data flow for sanitizers
        has_sanitizer = any(
            getattr(m, "is_sanitized", False) for m in data_flow
        )
        if not has_sanitizer:
            static_factors["no_sanitization"] = True

        # Cross-engine validation: multiple engines detected
        if hasattr(finding, "related_engines") and len(finding.related_engines) >= 2:
            static_factors["cross_engine_validation"] = True

        # AST-level match
        if hasattr(finding, "ast_hash") and finding.ast_hash:
            static_factors["ast_level_match"] = True

        scorer.add_static_analysis(static_factors)

        # Dynamic verification factors (based on analysis results).
        # NOTE: poc_success must only be set from an actually-executed PoC
        # (written into finding.metadata by the verifier), never inferred from
        # the EXPLOITABLE label — that would be circular reasoning (using the
        # conclusion as its own evidence).
        verification_factors: dict[str, bool] = {}

        # If we have CodeQL dataflow, that's strong verification
        codeql_finding = self._get_codeql_dataflow(finding)
        if codeql_finding:
            verification_factors["multi_payload_success"] = True

        scorer.add_dynamic_verification(verification_factors)

        # Uncertainty factors
        uncertainty_factors: dict[str, bool] = {}

        # Single engine only
        if not hasattr(finding, "related_engines") or len(finding.related_engines) <= 1:
            uncertainty_factors["single_engine_only"] = True

        # Requires authentication
        if call_chain and not call_chain.is_entry_point:
            uncertainty_factors["requires_auth"] = True

        # Complex call chain
        if call_chain and call_chain.callers and len(call_chain.callers) > 3:
            uncertainty_factors["complex_call_chain"] = True

        # Speculative evidence
        if hasattr(finding, "evidence_strength"):
            strength = finding.evidence_strength
            if hasattr(strength, "value"):
                strength = strength.value
            if strength == "speculative":
                uncertainty_factors["speculative_evidence"] = True

        scorer.apply_uncertainty(uncertainty_factors)

        return scorer.generate_report()

    def _build_taint_analysis_report(
        self,
        finding: Finding,
        call_chain: CallChainInfo | None,
        data_flow: list[DataFlowMarker],
        status: ExploitabilityStatus,
    ) -> TaintAnalysisReport | None:
        """
        P6-04c: Build taint analysis report from finding context.

        Creates a standardized taint analysis report following the
        code-audit taint_analysis.md template.

        Args:
            finding: The vulnerability finding.
            call_chain: Call chain analysis results.
            data_flow: Data flow markers.
            status: Current exploitability status.

        Returns:
            TaintAnalysisReport or None if insufficient data.
        """
        # Import here to avoid circular imports
        from src.layers.l3_analysis.taint_report import (
            TaintAnalysisReport,
            TaintSource,
            TaintPropagation,
            PropagationStep,
            TaintSink,
            SanitizerCheck,
            SourceType,
            SinkType,
            Controllability,
        )

        # Build source from data flow
        source = None
        if data_flow:
            first_marker = data_flow[0]
            source_type = SourceType.HTTP_PARAM
            if first_marker.source_type == "config":
                source_type = SourceType.ENVIRONMENT
            elif first_marker.source_type == "database":
                source_type = SourceType.DATABASE

            source = TaintSource(
                location=f"{first_marker.file}:{first_marker.line}" if hasattr(first_marker, "file") else finding.location.to_display(),
                source_type=source_type,
                controllability=Controllability.FULL if first_marker.source_type == "user" else Controllability.PARTIAL,
                code_snippet=first_marker.snippet if hasattr(first_marker, "snippet") else None,
            )
        else:
            # Default source
            source = TaintSource(
                location=finding.location.to_display(),
                source_type=SourceType.HTTP_PARAM,
                controllability=Controllability.FULL,
            )

        # Build propagation from data flow
        propagation = TaintPropagation()
        for i, marker in enumerate(data_flow):
            step = PropagationStep(
                location=f"{getattr(marker, 'file', finding.location.file)}:{getattr(marker, 'line', '?')}",
                code_snippet=getattr(marker, "snippet", None),
                operation="data_flow",
                from_var=getattr(marker, "variable", None),
                to_var=getattr(marker, "variable", None),
            )
            propagation.add_step(step)

        # Add call chain steps
        if call_chain and call_chain.callers:
            for caller in call_chain.callers:
                step = PropagationStep(
                    location=f"{caller.get('file', 'unknown')}:{caller.get('line', '?')}",
                    operation="function_call",
                    function_call=caller.get("name", "unknown"),
                )
                propagation.add_step(step)

        # Build sink from finding
        sink_type = SinkType.SQL_EXEC  # Default
        if finding.rule_id:
            rule_lower = finding.rule_id.lower()
            if "xss" in rule_lower:
                sink_type = SinkType.TEMPLATE_RENDER
            elif "rce" in rule_lower or "command" in rule_lower:
                sink_type = SinkType.COMMAND_EXEC
            elif "path" in rule_lower or "traversal" in rule_lower:
                sink_type = SinkType.FILE_READ
            elif "ssrf" in rule_lower:
                sink_type = SinkType.NETWORK_REQUEST
            elif "deserial" in rule_lower:
                sink_type = SinkType.DESERIALIZE

        sink = TaintSink(
            location=finding.location.to_display(),
            sink_type=sink_type,
            code_snippet=finding.location.snippet,
            impact=finding.description,
        )

        # Build sanitizer check
        sanitizer = None
        has_sanitizer = any(
            getattr(m, "is_sanitized", False) for m in data_flow
        )
        if has_sanitizer:
            sanitizer = SanitizerCheck(
                effective=False,  # If we have a finding, sanitizer wasn't effective
                bypass_methods=["Requires manual verification"],
            )

        # Determine exploitability assessment
        exploitability = Controllability.FULL
        if status in [ExploitabilityStatus.NOT_EXPLOITABLE, ExploitabilityStatus.UNLIKELY]:
            exploitability = Controllability.NONE
        elif status == ExploitabilityStatus.CONDITIONAL:
            exploitability = Controllability.CONDITIONAL

        return TaintAnalysisReport(
            vuln_id=finding.id,
            vuln_type=finding.title,
            severity=finding.severity.value,
            cwe=finding.cwe,
            source=source,
            propagation=propagation,
            sink=sink,
            sanitizer=sanitizer,
            exploitability_assessment=exploitability,
            fix_suggestion=finding.fix_suggestion,
        )
