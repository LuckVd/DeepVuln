"""
OpenCode Agent - AI-powered security code analysis engine.

This engine uses Large Language Models (LLMs) to perform deep security audits,
complementing pattern-based tools like Semgrep and CodeQL with semantic understanding.
"""

import asyncio
import functools
import hashlib
import logging
import os
import uuid
from pathlib import Path
from typing import Any

# Global LLM concurrency manager - shared across all engines
from src.core.llm import get_global_concurrency_manager
from src.core.utils import JSONParseError, robust_json_loads
from src.layers.l3_analysis.engines.base import BaseEngine, engine_registry
from src.layers.l3_analysis.llm.client import (
    LLMClient,
    LLMEmptyResponseError,
    LLMError,
    LLMProvider,
    LLMTruncatedResponseError,
)
from src.layers.l3_analysis.llm.ollama_client import OllamaClient
from src.layers.l3_analysis.llm.openai_client import OpenAIClient
from src.layers.l3_analysis.models import (
    CodeLocation,
    Finding,
    FindingType,
    ScanResult,
    SeverityLevel,
)
from src.layers.l3_analysis.prompts.security_audit import (
    build_audit_prompt,
)

# Default models for each provider
DEFAULT_MODELS = {
    LLMProvider.OPENAI: "gpt-4",
    LLMProvider.AZURE: "gpt-4",
    LLMProvider.OLLAMA: "llama2",
    LLMProvider.CUSTOM: "unknown",
}

# Severity mapping from string to enum
SEVERITY_MAP: dict[str, SeverityLevel] = {
    "critical": SeverityLevel.CRITICAL,
    "high": SeverityLevel.HIGH,
    "medium": SeverityLevel.MEDIUM,
    "low": SeverityLevel.LOW,
    "info": SeverityLevel.INFO,
}

# File extensions to analyze
ANALYZABLE_EXTENSIONS = {
    ".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".php",
    ".cs", ".swift", ".kt", ".scala", ".c", ".cpp", ".cc", ".cxx",
    ".rs", ".lua", ".pl", ".pm", ".r", ".sql",
}

# Directories to skip
SKIP_DIRECTORIES = {
    "node_modules", "venv", ".venv", "env", ".env",
    "__pycache__", ".git", ".svn", ".hg",
    "dist", "build", "target", "out", "bin",
    "vendor", "third_party", "thirdparty",
    ".tox", ".pytest_cache", ".mypy_cache",
    "migrations", "docs", "tests", "test", "spec",
}

# Source-like extensions NOT in ANALYZABLE_EXTENSIONS. They are enumerated
# only so the ledger can record the exclusion explicitly (MERO-21: the .h
# next to conv_ops_test.py silently vanished from analysis) — "被排除≠已判安全".
SOURCE_LIKE_EXTS = {
    ".h", ".hpp", ".hh", ".hxx", ".inl", ".ipp", ".tpp",
    ".jsp", ".vue", ".svelte", ".mjs", ".cjs", ".ejs", ".erb",
}


# Module-level LRU cache for AST context extraction, keyed by file path + content hash.
_ast_cache_logger = logging.getLogger(__name__)


@functools.lru_cache(maxsize=256)
def _extract_ast_context_cached(file_path_str: str, content_hash: str) -> str | None:
    """Extract AST context for a file, cached by path and content hash.

    Returns the AST prompt section string, or None if extraction fails.
    """
    try:
        from src.layers.l3_analysis.engines.ast_engine.context import (
            ASTContextExtractor,
        )
        from src.layers.l3_analysis.engines.ast_engine.graph import (
            ASTGraphBuilder,
        )

        file_path = Path(file_path_str)
        ast_builder = ASTGraphBuilder()
        ast_graph = ast_builder.build_from_file(file_path)
        ast_extractor = ASTContextExtractor(ast_graph=ast_graph)

        code = file_path.read_text(encoding="utf-8", errors="replace")
        lines = code.split("\n")[:10]
        for line_num, line in enumerate(lines, 1):
            if line.strip():
                ast_ctx = ast_extractor.extract_for_location(
                    file_path=file_path_str,
                    line=line_num,
                    code_snippet=line.strip()[:100],
                )
                if ast_ctx.ast_structure.get("type") != "unknown":
                    return ast_ctx.to_prompt_section()
        return None
    except Exception as e:
        _ast_cache_logger.warning(f"AST context extraction failed for {file_path_str}: {e}")
        return None


class _SweepTask:
    """Duck-typed task for unassigned-sweep chunks (agent-session compatible)."""

    def __init__(
        self,
        files: list[str],
        chunk_plans: dict[str, list[dict]] | None = None,
        task_id: str = "unassigned-sweep",
    ) -> None:
        self.task_id = task_id
        self.name = "unassigned-sweep"
        self.module_dir = "."
        self.files = files
        self.vulnerability_focus: list[str] = []
        self.chunk_plans = chunk_plans or {}

    def describe(self) -> str:
        return f"Unassigned sweep over {len(self.files)} leftover file(s)"


class OpenCodeAgent(BaseEngine):
    """
    AI-powered security analysis engine.

    Uses LLMs to perform semantic code analysis for security vulnerabilities.
    Complements pattern-based tools by understanding code context and business logic.
    """

    name = "agent"
    description = "AI-powered deep security audit engine"
    supported_languages = [
        "python", "java", "javascript", "typescript", "go", "ruby", "php",
        "csharp", "swift", "kotlin", "scala", "c", "cpp", "rust",
    ]
    #: Honors ``request_stop`` between files/tasks so the orchestrator's
    #: timeout path can keep already-completed findings instead of dropping
    #: them with the cancelled coroutine.
    supports_graceful_stop = True

    def __init__(
        self,
        llm_client: LLMClient | None = None,
        provider: str = "openai",
        model: str | None = None,
        max_file_size: int = 100000,  # chunk-planning threshold (was: hard exclusion)
        max_files: int = 50,
        max_concurrent: int | None = None,  # P5-05: None = use global config
        timeout: int = 600,
        cpg_path_provider: Any | None = None,  # P9-01: Optional CPG path provider
        max_chunked_file_size: int = 2_000_000,  # hard ceiling for chunked analysis
        event_emitter: Any | None = None,  # process-ledger event callback
        **llm_options,
    ):
        """
        Initialize the OpenCode Agent.

        Args:
            llm_client: Pre-configured LLM client. If None, creates one from env.
            provider: LLM provider ("openai", "azure", "ollama").
            model: Model name. Uses provider default if not specified.
            max_file_size: Files above this size are analyzed via function/class
                chunk plans instead of being excluded (MERO-22 阶段 1).
            max_files: Maximum number of files to analyze.
            max_concurrent: Maximum concurrent LLM requests. None = use global config.
            timeout: Total scan timeout in seconds.
            max_chunked_file_size: Hard ceiling — files above it are excluded
                outright and recorded as coverage gaps.
            event_emitter: Optional sync callable ``(event_type, data)`` used to
                persist process-ledger events (scan_events via the orchestrator).
            **llm_options: Additional LLM client options.
        """
        super().__init__(timeout=timeout)

        self.max_file_size = max_file_size
        self.max_files = max_files
        self.max_chunked_file_size = max_chunked_file_size
        self._event_emitter = event_emitter

        # P9-01: Optional CPG path provider for attack path analysis
        self.cpg_provider = cpg_path_provider

        # P18: Use provided max_concurrent or default
        # Previously used config.local.toml, now expects explicit configuration
        self.max_concurrent = max_concurrent if max_concurrent is not None else 5

        self.logger = logging.getLogger(__name__)

        # Initialize LLM client
        if llm_client:
            self.llm = llm_client
        else:
            self.llm = self._create_llm_client(provider, model, **llm_options)

        # Token usage tracking
        self._total_tokens = 0
        self._files_failed = 0
        self._files_processed = 0

        # Per-scan process ledger (MERO-22 阶段 1). Reset in scan().
        self._ledger: dict[str, Any] = self._new_ledger()

    # ------------------------------------------------------------------
    # MERO-22 stage 1: process ledger
    # ------------------------------------------------------------------

    @staticmethod
    def _new_ledger() -> dict[str, Any]:
        """Fresh per-scan ledger: discovery/filter events, sessions,
        single-round analyses, parse failures, invalid candidates."""
        return {
            "contract_version": "process-ledger-v1",
            "discovery": {"queued": [], "filtered": [], "chunked": []},
            "sessions": [],
            "single_round": [],
            "parse_failures": [],
            "invalid_candidates": [],
            "llm_calls": {"total": 0, "failed": 0, "retried": 0, "tokens": 0},
        }

    def _emit(self, event_type: str, data: dict[str, Any]) -> None:
        """Fire-and-forget ledger event; never breaks the scan."""
        cb = self._event_emitter
        if cb is None:
            return
        try:
            cb(event_type, data)
        except Exception as e:  # noqa: BLE001 — telemetry must not scan-break
            self.logger.debug(f"event_emitter({event_type}) failed: {e}")

    def _ledger_raw(self) -> dict[str, Any]:
        """Ledger summary merged into every raw_output (persisted via
        engine_execution.per_engine_details.agent)."""
        discovery = self._ledger["discovery"]
        filtered_by_reason: dict[str, list[str]] = {}
        for f in discovery["filtered"]:
            filtered_by_reason.setdefault(f["reason"], []).append(f["path"])
        sessions = self._ledger["sessions"]
        coverage_gaps = []
        for s in sessions:
            for path, cov in (s.get("chunk_coverage") or {}).items():
                if cov.get("uncovered"):
                    coverage_gaps.append({"file": path, "uncovered_chunks": cov["uncovered"]})
        return {
            "process_ledger": {
                "discovery_totals": {
                    "queued": len(discovery["queued"]),
                    "filtered": len(discovery["filtered"]),
                    "chunked": len(discovery["chunked"]),
                },
                "filtered_files": filtered_by_reason,
                "chunked_files": discovery["chunked"],
                "llm_calls": dict(self._ledger["llm_calls"]),
                "sessions": sessions,
                "single_round": self._ledger["single_round"],
                "parse_failures": self._ledger["parse_failures"],
                "invalid_candidates": self._ledger["invalid_candidates"],
            },
            "coverage_summary": {
                # "被排除≠已判安全": every filtered/chunk-gap entry here is an
                # explicit non-analysis, never a "judged safe" verdict.
                "files_queued": len(discovery["queued"]),
                "files_filtered": len(discovery["filtered"]),
                "files_chunk_planned": len(discovery["chunked"]),
                "uncovered_chunks": len(coverage_gaps),
                "coverage_gaps": coverage_gaps[:50],
            },
        }

    def _record_llm_call(self, *, tokens: int = 0, failed: bool = False, retried: bool = False) -> None:
        calls = self._ledger["llm_calls"]
        calls["total"] += 1
        calls["tokens"] += tokens
        if failed:
            calls["failed"] += 1
        if retried:
            calls["retried"] += 1

    def _create_llm_client(
        self,
        provider: str,
        model: str | None,
        **options,
    ) -> LLMClient:
        """Create an LLM client based on provider configuration.

        P18: This method no longer reads from config.local.toml.
        All configuration must be provided via parameters or llm_client.
        """
        provider_lower = provider.lower()

        # Use provided model or fall back to DEFAULT_MODELS
        # Config file reading removed as part of P18 migration

        if provider_lower == "openai":
            return OpenAIClient(
                model=model or DEFAULT_MODELS[LLMProvider.OPENAI],
                max_tokens=options.get("max_tokens", 4096),
                temperature=options.get("temperature", 0.1),
                timeout=options.get("llm_timeout", 120),
                api_key=options.get("api_key"),
                base_url=options.get("base_url"),
            )

        elif provider_lower == "azure":
            return OpenAIClient(
                model=model or DEFAULT_MODELS[LLMProvider.AZURE],
                is_azure=True,
                azure_deployment=options.get("azure_deployment"),
                azure_api_version=options.get("azure_api_version", "2024-02-15-preview"),
                max_tokens=options.get("max_tokens", 4096),
                temperature=options.get("temperature", 0.1),
                timeout=options.get("llm_timeout", 120),
            )

        elif provider_lower == "ollama":
            return OllamaClient(
                model=model or DEFAULT_MODELS[LLMProvider.OLLAMA],
                base_url=options.get("base_url"),
                max_tokens=options.get("max_tokens", 4096),
                temperature=options.get("temperature", 0.1),
                timeout=options.get("llm_timeout", 300),  # Ollama may be slower
            )

        else:
            # Try OpenAI-compatible API
            base_url = options.get("base_url") or os.getenv("LLM_BASE_URL")
            api_key = options.get("api_key") or os.getenv("LLM_API_KEY")

            if base_url:
                return OpenAIClient(
                    model=model or "unknown",
                    base_url=base_url,
                    api_key=api_key,
                    max_tokens=options.get("max_tokens", 4096),
                    temperature=options.get("temperature", 0.1),
                    timeout=options.get("llm_timeout", 120),
                )

            raise ValueError(
                f"Unknown provider '{provider}'. Specify 'openai', 'azure', 'ollama', "
                "or provide base_url for OpenAI-compatible API."
            )

    def is_available(self) -> bool:
        """Check if the agent is available (LLM client is configured)."""
        return self.llm.is_available

    def normalize_language(self, language: str) -> str | None:
        """Normalize language name."""
        lang_map = {
            "py": "python",
            "js": "javascript",
            "ts": "typescript",
            "csharp": "csharp",
            "c#": "csharp",
            "cpp": "cpp",
            "c++": "cpp",
            "golang": "go",
        }
        lang_lower = language.lower()
        return lang_map.get(lang_lower, lang_lower)

    async def scan(
        self,
        source_path: Path,
        language: str | None = None,
        files: list[str] | None = None,
        vulnerability_focus: list[str] | None = None,
        severity_filter: list[SeverityLevel] | None = None,
        context: dict[str, Any] | None = None,
        task_plan: dict[str, Any] | None = None,
        resume_completed_tasks: list[str] | None = None,
        resume_findings: list[dict[str, Any]] | None = None,
        on_task_complete: Any | None = None,
        task_concurrency: int = 2,
        **options,
    ) -> ScanResult:
        """
        Execute an AI-powered security scan.

        Args:
            source_path: Path to the source code.
            language: Programming language (auto-detected if not specified).
            files: Specific files to analyze (analyzes all if not specified).
            vulnerability_focus: Vulnerability types to focus on.
            severity_filter: Only return findings at these severity levels.
            context: Additional context (framework, previous findings, etc.).
            task_plan: P-A1 serialized TaskPlan. When non-empty, the engine
                executes the plan as an isolated task pool (per-task focus,
                failure isolation, per-task completion callback) instead of
                the flat size-sorted file list. Empty/invalid plans fall back
                to the historical flat path.
            resume_completed_tasks: Task ids already completed in a prior
                (interrupted) run — skipped on resume.
            resume_findings: Serialized findings from those completed tasks,
                merged into this result (checkpoint idempotency).
            on_task_complete: Async callable ``(task_id, findings_payloads)``
                invoked after each task completes (task-level checkpointing).
            task_concurrency: Max tasks running concurrently in the pool.
            **options: Additional options.

        Returns:
            ScanResult containing all findings.
        """
        # Validate source path
        self.validate_source_path(source_path)

        # A stop request set before scan() starts (orchestrator race) is
        # honored; the flag is cleared in the finally below once this run's
        # raw_output has captured it.

        # Check LLM availability
        if not self.is_available():
            result = self.create_scan_result(source_path, [])
            return self.finalize_scan_result(
                result,
                success=False,
                error_message="LLM client is not available. Configure API key "
                "(OPENAI_API_KEY) or start Ollama server.",
            )

        # Detect language if not specified
        if not language:
            language = self._detect_language(source_path)

        if not language:
            result = self.create_scan_result(source_path, [])
            return self.finalize_scan_result(
                result,
                success=False,
                error_message="Could not detect programming language. "
                "Please specify --language option.",
            )

        # Get global LLM concurrency manager (shared across all engines)
        self._llm_manager = get_global_concurrency_manager()

        # MERO-22: process-ledger emitter (orchestrator wires it to scan_events)
        if "event_emitter" in options:
            self._event_emitter = options.get("event_emitter")

        # Create scan result
        result = self.create_scan_result(
            source_path,
            rules_used=["ai-security-audit"],
        )

        try:
            # Reset per-scan runtime stats
            self._files_failed = 0
            self._files_processed = 0
            self._ledger = self._new_ledger()

            # P-A1: attack-surface taskified execution when a non-empty plan
            # was supplied (an explicit ``files`` override always wins, since
            # it means the caller already decided the analysis surface).
            plan = self._parse_task_plan(task_plan)
            if plan is not None and not plan.is_empty and not files:
                return await self._scan_with_tasks(
                    result=result,
                    source_path=source_path,
                    language=language,
                    plan=plan,
                    context=context or {},
                    severity_filter=severity_filter,
                    resume_completed_tasks=resume_completed_tasks or [],
                    resume_findings=resume_findings or [],
                    on_task_complete=on_task_complete,
                    task_concurrency=task_concurrency,
                    options=options,
                )

            # Find files to analyze
            if files:
                # Caller-decided surface (e.g. tests/tools) — analyze as given,
                # no selection, no truncation.
                target_files = [
                    source_path / f if not Path(f).is_absolute() else Path(f)
                    for f in files
                ]

                if not target_files:
                    return self.finalize_scan_result(
                        result,
                        success=True,
                        error_message="No analyzable files found.",
                    )

                all_findings = await self._analyze_files(
                    files=target_files,
                    source_path=source_path,
                    language=language,
                    vulnerability_focus=vulnerability_focus,
                    context=context or {},
                )
                if severity_filter:
                    all_findings = [
                        f for f in all_findings
                        if f.severity in severity_filter
                    ]
                for finding in all_findings:
                    result.add_finding(finding)

                return self.finalize_scan_result(
                    result,
                    success=True,
                    raw_output={
                        "files_analyzed": max(0, self._files_processed - self._files_failed),
                        "total_files": len(target_files),
                        "files_processed": self._files_processed,
                        "files_failed": self._files_failed,
                        "total_tokens": self._total_tokens,
                        "provider": str(self.llm.provider),
                        "model": self.llm.model,
                        "analyzed_file_paths": [
                            str(f.relative_to(source_path)) for f in target_files
                        ],
                        "stopped_early": self.stop_requested,
                        **self._ledger_raw(),
                    },
                )

            # No explicit file list: iteratively audit a risk-ranked queue with
            # LLM-driven follow-ups. Replaces the historical size-ascending
            # sort truncated to max_files, which on real repositories spent
            # the whole budget on trivial files (empty __init__.py piles).
            return await self._scan_iterative(
                result=result,
                source_path=source_path,
                language=language,
                vulnerability_focus=vulnerability_focus,
                context=context or {},
                severity_filter=severity_filter,
                options=options,
            )

        except LLMError as e:
            return self.finalize_scan_result(
                result,
                success=False,
                error_message=f"LLM error: {e}",
            )
        except Exception as e:
            return self.finalize_scan_result(
                result,
                success=False,
                error_message=f"Scan failed: {e}",
            )
        finally:
            # Clear the cooperative-stop flag only after this run's
            # raw_output captured it, so a reused engine starts clean.
            self._reset_stop()

    # ------------------------------------------------------------------
    # P-A1: attack-surface task pool execution
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_task_plan(task_plan: dict[str, Any] | None) -> Any | None:
        """Deserialize a TaskPlan; anything invalid falls back to flat scan."""
        if not task_plan:
            return None
        try:
            from src.core.models.audit_task import TaskPlan

            return TaskPlan.model_validate(task_plan)
        except Exception as e:
            _ast_cache_logger.warning(f"Invalid task_plan, falling back to flat scan: {e}")
            return None

    async def _scan_with_tasks(
        self,
        result: ScanResult,
        source_path: Path,
        language: str | None,
        plan: Any,
        context: dict[str, Any],
        severity_filter: list[SeverityLevel] | None,
        resume_completed_tasks: list[str],
        resume_findings: list[dict[str, Any]],
        on_task_complete: Any | None,
        task_concurrency: int,
        options: dict[str, Any] | None = None,
    ) -> ScanResult:
        """Execute the plan as a bounded task pool.

        - Real-agent execution: each task runs one native-tool-calling
          AgentSession (the LLM reads/greps/traces on its own) instead of a
          flat per-file single-shot audit. Session failure or a budget-cap
          exit with zero yield degrades to the historical single-round
          ``_analyze_files`` for that task, so a scan never comes back
          emptier than the old engine would have.
        - Per-task focus: each task audits its own file set with its own
          ``vulnerability_focus`` (gate-filtered by the planner).
        - Failure isolation: one failed task is logged and marked ``failed``;
          the remaining tasks (and the sweep) still run.
        - Task-level checkpointing: ``on_task_complete`` fires after every
          task so the orchestrator can persist mid-engine progress.
        - Bounded volume: the unassigned sweep only consumes the leftover
          ``max_files`` budget, so total files never exceed the flat path.
        """
        options = options or {}
        all_findings: list[Finding] = []

        # Merge partial findings from checkpointed completed tasks (idempotent
        # resume — completed tasks themselves are skipped below).
        restored = 0
        for raw in resume_findings or []:
            try:
                all_findings.append(Finding.model_validate(raw))
                restored += 1
            except Exception:
                continue

        completed = set(resume_completed_tasks or [])
        pending = [t for t in plan.tasks if t.task_id not in completed]
        semaphore = asyncio.Semaphore(max(1, task_concurrency))
        task_stats: list[dict[str, Any]] = []

        async def _run_one(task: Any) -> None:
            async with semaphore:
                if self.stop_requested:
                    return
                task_context = dict(context)
                task_context["audit_task"] = task.describe()
                findings, session_meta = await self._audit_task_with_agent(
                    task=task,
                    source_path=source_path,
                    language=language,
                    context=task_context,
                    options=options,
                )
                for finding in findings:
                    finding.metadata.setdefault("task_id", task.task_id)
                task.status = "completed"
                task_stats.append(
                    {
                        "task_id": task.task_id,
                        "name": task.name,
                        "status": "completed",
                        "files": len(task.files),
                        "findings": len(findings),
                        **(session_meta or {}),
                    }
                )
                all_findings.extend(findings)
                if on_task_complete is not None:
                    try:
                        await on_task_complete(
                            task.task_id,
                            [f.model_dump(mode="json") for f in findings],
                        )
                    except Exception as e:  # noqa: BLE001 — checkpoint is best-effort
                        self.logger.warning(
                            f"on_task_complete failed for {task.task_id} "
                            f"(continuing): {e}"
                        )

        async def _run_one_safe(task: Any) -> None:
            try:
                await _run_one(task)
            except Exception as e:  # noqa: BLE001 — failure isolation
                task.status = "failed"
                self._files_failed += len(task.files)
                task_stats.append(
                    {
                        "task_id": task.task_id,
                        "name": task.name,
                        "status": "failed",
                        "files": len(task.files),
                        "findings": 0,
                        "error": str(e),
                    }
                )
                self.logger.warning(f"Task {task.task_id} failed (isolated): {e}")

        if pending:
            await asyncio.gather(*[_run_one_safe(t) for t in pending])

        # Unassigned sweep: leftover budget only, generic focus, chunked into
        # agent sessions. Skipped when a cooperative stop hit mid-pool.
        files_in_tasks = sum(s["files"] for s in task_stats if s["status"] == "completed")
        sweep_budget = max(0, self.max_files - files_in_tasks)
        sweep_files = [] if self.stop_requested else [
            source_path / f for f in plan.unassigned_files
        ][:sweep_budget]
        if sweep_files:
            chunk_size = max(1, int(options.get("agent_sweep_chunk", 10) or 10))
            rels = [f.relative_to(source_path).as_posix() for f in sweep_files]
            sweep_sessions = min(
                len(rels), (len(rels) + chunk_size - 1) // chunk_size
            )
            sweep_meta: dict[str, Any] = {}
            for i in range(0, len(rels), chunk_size):
                if self.stop_requested:
                    break
                chunk = rels[i:i + chunk_size]
                findings, meta = await self._audit_task_with_agent(
                    task=_SweepTask(files=chunk),
                    source_path=source_path,
                    language=language,
                    context=context,
                    options=options,
                )
                for finding in findings:
                    finding.metadata.setdefault("task_id", "unassigned-sweep")
                all_findings.extend(findings)
                for k, v in (meta or {}).items():
                    if isinstance(v, (int, float)):
                        sweep_meta[k] = sweep_meta.get(k, 0) + v
            sweep_meta["sessions"] = sweep_sessions
            task_stats.append(
                {
                    "task_id": "unassigned-sweep",
                    "name": "unassigned-sweep",
                    "status": "completed",
                    "files": len(sweep_files),
                    "findings": sum(
                        1 for f in all_findings
                        if f.metadata.get("task_id") == "unassigned-sweep"
                    ),
                    **sweep_meta,
                }
            )

        if severity_filter:
            all_findings = [f for f in all_findings if f.severity in severity_filter]

        for finding in all_findings:
            result.add_finding(finding)

        analyzed_paths = [f for t in plan.tasks if t.status == "completed" for f in t.files]
        analyzed_paths += [str(f.relative_to(source_path)) for f in sweep_files]

        return self.finalize_scan_result(
            result,
            success=True,
            raw_output={
                "files_analyzed": max(0, self._files_processed - self._files_failed),
                "total_files": files_in_tasks + len(sweep_files),
                "files_processed": self._files_processed,
                "files_failed": self._files_failed,
                "total_tokens": self._total_tokens,
                "provider": str(self.llm.provider),
                "model": self.llm.model,
                "analyzed_file_paths": analyzed_paths,
                "stopped_early": self.stop_requested,
                "task_summary": {
                    "tasks_total": len(plan.tasks),
                    "tasks_completed": sum(1 for s in task_stats if s["status"] == "completed"),
                    "tasks_failed": sum(1 for s in task_stats if s["status"] == "failed"),
                    "tasks_skipped_resumed": len(completed & {t.task_id for t in plan.tasks}),
                    "findings_restored_from_checkpoint": restored,
                    "sweep_files": len(sweep_files),
                    "tasks": task_stats,
                },
                "plan_meta": plan.planner_meta,
                **self._ledger_raw(),
            },
        )

    def _should_skip_file(self, file_path: Path, source_path: Path) -> bool:
        """Check if a file should be skipped based on its relative path.

        Only checks directories within the source project, not parent directories.
        This avoids false positives when the source_path itself contains
        skip directory names (e.g., /opt/target/project).
        """
        try:
            relative_path = file_path.relative_to(source_path)
            # Check each part of the relative path against skip directories
            return any(part in SKIP_DIRECTORIES for part in relative_path.parts)
        except ValueError:
            # file_path is not relative to source_path
            return True

    async def _scan_iterative(
        self,
        result: ScanResult,
        source_path: Path,
        language: str | None,
        vulnerability_focus: list[str] | None,
        context: dict[str, Any],
        severity_filter: list | None,
        options: dict[str, Any],
    ) -> ScanResult:
        """Risk-ranked, session-per-batch audit loop (replaces flat file list).

        The queue starts fully ranked by FileSelector (entry points first,
        then reference-graph PageRank and risk signals) and never truncates.
        Batches are consumed by native-tool-calling AgentSessions — the LLM
        explores the repo on its own (read_file/grep/call chains), so the old
        ``follow_up_files`` requeue mechanism is obsolete here: exploration
        now happens inside the session. The loop ends when the queue drains,
        the early-stop patience is exhausted (consecutive files with no new
        findings), a cooperative stop is requested, or the engine timeout
        fires.

        MERO-22 stage 1: oversized files enter the queue with a function/class
        chunk plan (no more silent 100KB exclusion), every session writes a
        ledger entry (calls/tokens/stop reason/coverage/invalid candidates),
        and the final raw_output carries the coverage + FN-attribution summary.
        """
        from src.layers.l3_analysis.engines.file_selector import FileSelector, FollowUpQueue

        selector = FileSelector(
            source_path=source_path,
            entry_files=set(options.get("entry_files") or []),
            logger=self.logger,
        )
        discovered, chunk_plans, _discovery = self._discover_files(source_path)
        ranked = selector.build_queue(discovered)
        if not ranked:
            return self.finalize_scan_result(
                result,
                success=True,
                error_message="No analyzable files found.",
                raw_output={**self._ledger_raw()},
            )

        queue = FollowUpQueue()
        queue.push_batch([(p, selector.last_scores.get(p, 0.0)) for p in ranked])

        batch_size = max(1, self.max_concurrent) * 2
        patience = max(0, int(options.get("early_stop_patience", 30) or 0))

        processed: set[Path] = set()
        analyzed_order: list[Path] = []
        all_findings: list[Finding] = []
        files_since_finding = 0
        early_stop_reason: str | None = None

        while queue and not self.stop_requested:
            batch = queue.pop_batch(batch_size)
            batch_rels = [p.relative_to(source_path).as_posix() for p, _ in batch]
            batch_chunk_plans = {
                p.relative_to(source_path).as_posix(): plans
                for p, plans in chunk_plans.items()
                if p in {b for b, _ in batch}
            }
            findings, _meta = await self._audit_task_with_agent(
                task=_SweepTask(files=batch_rels, chunk_plans=batch_chunk_plans),
                source_path=source_path,
                language=language,
                context=context,
                options=options,
            )
            all_findings.extend(findings)

            for path, _ in batch:
                processed.add(path)
                analyzed_order.append(path)

            if findings:
                files_since_finding = 0
            else:
                files_since_finding += len(batch)

            if patience and files_since_finding >= patience:
                early_stop_reason = "no_new_findings"
                self.logger.info(
                    f"Iterative audit early stop: {files_since_finding} consecutive "
                    f"file(s) without new findings (patience={patience})"
                )
                break

        # Files queued but never reached (stop/patience/timeout) are explicit
        # FN-attribution entries, not silent omissions.
        not_reached = [
            p.relative_to(source_path).as_posix()
            for p in discovered
            if p not in processed
        ]
        if not_reached:
            self._ledger["discovery"]["filtered"].extend(
                {"path": rel, "size": None, "reason": "not_reached", "coverage": "gap"}
                for rel in not_reached
            )
        self._emit(
            "agent_analysis_complete",
            {
                "message": (
                    f"分析完成: {len(analyzed_order)} 个文件已分析, "
                    f"{len(not_reached)} 个未到达, "
                    f"{len(all_findings)} 个候选"
                ),
                **self._ledger_raw()["coverage_summary"],
            },
        )

        if severity_filter:
            all_findings = [
                f for f in all_findings
                if f.severity in severity_filter
            ]
        for finding in all_findings:
            result.add_finding(finding)

        return self.finalize_scan_result(
            result,
            success=True,
            raw_output={
                "files_analyzed": max(0, self._files_processed - self._files_failed),
                "total_files": len(processed),
                "files_processed": self._files_processed,
                "files_failed": self._files_failed,
                "total_tokens": self._total_tokens,
                "provider": str(self.llm.provider),
                "model": self.llm.model,
                "analyzed_file_paths": [
                    p.relative_to(source_path).as_posix() for p in analyzed_order
                ],
                "stopped_early": early_stop_reason is not None or self.stop_requested,
                "early_stop_reason": early_stop_reason or (
                    "cooperative_stop" if self.stop_requested else None
                ),
                "queue_remaining": len(queue),
                "fn_attribution": self._fn_attribution(
                    source_path, discovered, processed, chunk_plans
                ),
                **self._ledger_raw(),
            },
        )

    def _fn_attribution(
        self,
        source_path: Path,
        discovered: list[Path],
        processed: set[Path],
        chunk_plans: dict[Path, list[dict]],
    ) -> dict[str, list[str]]:
        """Per-file FN-attribution classes for the whole scan (MERO-22 阶段 1).

        Engine-side classes only (file scope / candidate production / output
        validity). Judgment- and debate-rejection attribution rides the
        existing verification/adjudication events in scan_orchestrator;
        scoring mismatch is benchmark-side (scoring-v2.0).
        """
        classes: dict[str, list[str]] = {
            "analyzed_full": [],
            "analyzed_chunked": [],
            "filtered": [],
            "not_reached": [],
            "session_zero_yield": [],
            "invalid_output": [],
        }
        chunked_rels = {
            p.relative_to(source_path).as_posix() for p in chunk_plans
        }
        for p in discovered:
            rel = p.relative_to(source_path).as_posix()
            if p not in processed:
                classes["not_reached"].append(rel)
            elif rel in chunked_rels:
                classes["analyzed_chunked"].append(rel)
            else:
                classes["analyzed_full"].append(rel)
        for f in self._ledger["discovery"]["filtered"]:
            classes["filtered"].append(
                f"{f['path']} ({f['reason']})"
            )
        for s in self._ledger["sessions"]:
            if not s.get("findings") and not s.get("invalid_candidates"):
                classes["session_zero_yield"].append(
                    f"{s.get('task_id')}: files={s.get('files')}, "
                    f"stop={s.get('stop_reason')}, tokens={s.get('tokens')}"
                )
            elif s.get("invalid_candidates"):
                classes["invalid_output"].append(
                    f"{s.get('task_id')}: {len(s['invalid_candidates'])} invalid"
                )
        for entry in self._ledger["invalid_candidates"]:
            classes["invalid_output"].append(
                f"{entry.get('file') or entry.get('task_id')}: "
                f"missing={','.join(entry.get('missing_fields') or [])}"
            )
        return {k: v[:100] for k, v in classes.items()}

    def _convert_agent_session_result(
        self,
        session_result: Any,
        source_path: Path,
        fallback_file: str,
        task_id: str = "unknown",
    ) -> list[Finding]:
        """Convert an AgentSessionResult's raw dicts into Finding objects.

        MERO-22 stage 1: items failing the candidate contract are NOT
        converted (no more generic placeholder Findings) — they are recorded
        verbatim in the process ledger for FN attribution.
        """
        from src.layers.l3_analysis.engines.candidate_contract import (
            is_generic_title,
            validate_candidate,
        )

        def _normalize_rel(item_file: Any) -> str:
            file_rel = str(item_file or fallback_file).replace("\\", "/")
            if Path(file_rel).is_absolute():
                try:
                    file_rel = Path(file_rel).resolve().relative_to(
                        source_path.resolve()
                    ).as_posix()
                except (ValueError, OSError):
                    file_rel = fallback_file
            return file_rel

        findings: list[Finding] = []
        for item in session_result.findings:
            # Content-fallback answers use the single-file JSON schema, where
            # "file" is implicit (the audited file); inherit it the same way
            # the historical path did so the contract gate can check location
            # essentials without rejecting schema-conform answers.
            if not item.get("file"):
                item = {**item, "file": fallback_file}
            # Session-side contract check should have filtered these; the
            # same gate here protects the direct-conversion path (tests,
            # checkpoint-restored payloads).
            valid, missing, evidence_gaps = validate_candidate(item, strict=False)
            if not valid:
                self._ledger["invalid_candidates"].append(
                    {
                        "task_id": task_id,
                        "kind": "finding",
                        "missing_fields": missing,
                        "file": str(item.get("file") or ""),
                        "raw": item,
                    }
                )
                self.logger.info(
                    f"Dropping contract-invalid finding candidate "
                    f"(missing={','.join(missing)}): "
                    f"{str(item.get('title'))[:60]}"
                )
                continue
            file_rel = _normalize_rel(item.get("file"))
            finding = self._convert_to_finding(
                item=item, file_path=file_rel, source_path=source_path,
                evidence_gaps=evidence_gaps,
            )
            if finding:
                if session_result.summary:
                    finding.metadata.setdefault("summary", session_result.summary)
                if session_result.security_score is not None:
                    finding.metadata.setdefault(
                        "security_score", session_result.security_score
                    )
                findings.append(finding)
        for item in session_result.suspicious_code:
            if not item.get("file") and ":" not in str(item.get("location") or ""):
                # No file field and a bare-line location: inherit the audited
                # file. A "path.py:line" location keeps its own resolution
                # path inside _convert_suspicious_to_finding.
                item = {**item, "file": fallback_file}
            # Audit 2026-09-08 fix: every suspicious item used to be located
            # at fallback_file (task.files[0]); an item found in file B was
            # recorded under file A. File resolution now happens inside
            # _convert_suspicious_to_finding (item["file"] > location file
            # part > fallback).
            # MERO-22 stage 1: strict contract — a suspicious item without a
            # mechanism/location/citation becomes a ledger record, never a
            # placeholder Finding (CVE-2021-20180 / CVE-2019-11780 class).
            valid, missing, evidence_gaps = validate_candidate(item, strict=True)
            if not valid:
                self._ledger["invalid_candidates"].append(
                    {
                        "task_id": task_id,
                        "kind": "suspicious_code",
                        "missing_fields": missing,
                        "file": str(item.get("file") or ""),
                        "raw": item,
                    }
                )
                self.logger.info(
                    f"Dropping contract-invalid suspicious candidate "
                    f"(missing={','.join(missing)})"
                )
                continue
            if is_generic_title(item.get("why_suspicious")):
                # why_suspicious IS the mechanism description for suspicious
                # items; a placeholder there would recreate the generic
                # output under a new name.
                self._ledger["invalid_candidates"].append(
                    {
                        "task_id": task_id,
                        "kind": "suspicious_code",
                        "missing_fields": ["why_suspicious"],
                        "file": str(item.get("file") or ""),
                        "raw": item,
                    }
                )
                continue
            finding = self._convert_suspicious_to_finding(
                item=item, file_path=fallback_file, source_path=source_path,
                evidence_gaps=evidence_gaps,
            )
            if finding:
                findings.append(finding)
                self.logger.info(
                    f"Found suspicious code in {finding.location.file}: "
                    f"{item.get('why_suspicious', 'unknown')}"
                )
        return findings

    async def _audit_task_with_agent(
        self,
        task: Any,
        source_path: Path,
        language: str | None,
        context: dict[str, Any],
        options: dict[str, Any],
    ) -> tuple[list[Finding], dict[str, Any]]:
        """Audit one task via a native-tool-calling AgentSession.

        Returns (findings, session_meta). Degrades to the historical
        single-round per-file audit when the session errors out or exits on
        a budget cap with zero yield — a submitted empty result is a valid
        "no vulnerabilities" verdict and is trusted as-is.

        MERO-22 stage 1: chunk plans ride the brief; per-session call/tool
        logs, file coverage, stop reason and invalid candidates land in the
        process ledger and a ``agent_session_ledger`` event.
        """
        from src.layers.l3_analysis.engines.agent_session import (
            AgentSession,
            build_task_brief,
        )
        from src.layers.l3_analysis.engines.file_chunks import merge_coverage

        chunk_plans: dict[str, list[dict]] = dict(getattr(task, "chunk_plans", {}) or {})
        focus = list(task.vulnerability_focus or []) or None
        brief = build_task_brief(
            task_name=task.name,
            module_dir=getattr(task, "module_dir", ".") or ".",
            files=list(task.files),
            vulnerability_focus=focus,
            language=language,
            framework=(context or {}).get("framework"),
            chunk_plans=chunk_plans or None,
        )
        session = AgentSession(
            source_path=source_path,
            llm=self.llm,
            task_brief=brief,
            llm_manager=self._llm_manager,
            cpg_provider=getattr(self, "cpg_provider", None),
            max_steps=int(options.get("agent_max_steps", 40) or 40),
            token_budget=int(options.get("agent_token_budget", 150_000) or 150_000),
            logger=self.logger,
            stop_check=lambda: self.stop_requested,
        )

        fallback_files = [source_path / f for f in task.files]
        meta: dict[str, Any] = {}
        try:
            sr = await session.run()
            meta = {
                "session_steps": sr.steps,
                "session_tokens": sr.tokens,
                "session_tools": sr.tool_calls,
                "session_stop_reason": sr.stop_reason,
            }
            findings = self._convert_agent_session_result(
                sr, source_path,
                fallback_file=task.files[0] if task.files else ".",
                task_id=str(task.task_id),
            )

            # Chunk coverage: planned chunks vs actually-read ranges.
            chunk_coverage: dict[str, dict] = {}
            for rel, chunks in chunk_plans.items():
                ranges = [
                    (s, e)
                    for s, e in (sr.file_coverage.get(rel, {}).get("ranges") or [])
                ]
                covered, uncovered = merge_coverage(chunks, ranges)
                chunk_coverage[rel] = {
                    "chunks_total": len(chunks),
                    "covered": covered,
                    "uncovered": uncovered,
                }

            ledger_entry = {
                "task_id": str(task.task_id),
                "files": list(task.files),
                "chunk_planned": {k: len(v) for k, v in chunk_plans.items()},
                "chunk_coverage": chunk_coverage,
                "steps": sr.steps,
                "tokens": sr.tokens,
                "llm_calls": len(sr.call_log),
                "llm_retries": sum(1 for c in sr.call_log if c.get("retried")),
                "call_log": [
                    {k: v for k, v in c.items() if k != "attempts"}
                    for c in sr.call_log
                ],
                "tool_log": sr.tool_log[:60],
                "tool_calls": sr.tool_calls,
                "tool_stats": dict(sr.tool_stats),
                "read_ranges": {
                    path: cov["ranges"][:20]
                    for path, cov in sr.file_coverage.items()
                },
                "file_coverage_lines": {
                    path: cov["lines_read"] for path, cov in sr.file_coverage.items()
                },
                "stop_reason": sr.stop_reason,
                "findings": len(findings),
                "invalid_candidates": [
                    {
                        "kind": c["kind"],
                        "missing_fields": c["missing_fields"],
                        "file": str(c["raw"].get("file") or c["raw"].get("location") or ""),
                    }
                    for c in sr.invalid_candidates
                ],
                "reask_used": sr.reask_used,
            }
            self._ledger["sessions"].append(ledger_entry)
            if sr.invalid_candidates:
                for c in sr.invalid_candidates:
                    self._ledger["invalid_candidates"].append(
                        {
                            "task_id": str(task.task_id),
                            "kind": c["kind"],
                            "missing_fields": c["missing_fields"],
                            "file": str(
                                c["raw"].get("file") or c["raw"].get("location") or ""
                            ),
                            "raw": c["raw"],
                        }
                    )
            # Session-level token ledger: per-call itemization lives in
            # sr.call_log (persisted below); failures/retries counted here.
            calls = self._ledger["llm_calls"]
            calls["total"] += len(sr.call_log)
            calls["tokens"] += sr.tokens
            calls["retried"] += sum(1 for c in sr.call_log if c.get("retried"))
            self._emit(
                "agent_session_ledger",
                {
                    "message": (
                        f"Session {task.task_id}: stop={sr.stop_reason} "
                        f"steps={sr.steps} tokens={sr.tokens} "
                        f"findings={len(findings)} invalid={len(sr.invalid_candidates)}"
                    ),
                    "ledger": ledger_entry,
                },
            )

            budget_capped = sr.stop_reason in ("step_cap", "token_cap")
            if budget_capped and not findings and fallback_files:
                self.logger.warning(
                    f"AgentSession for {task.task_id} hit {sr.stop_reason} with "
                    f"zero yield — degrading to single-round audit"
                )
                findings = await self._analyze_files(
                    files=fallback_files,
                    source_path=source_path,
                    language=language,
                    vulnerability_focus=focus,
                    context=context,
                )
                meta["degraded_to_single_round"] = True
            self._total_tokens += sr.tokens
            self._files_processed += len(task.files)
            meta["session_ledger"] = ledger_entry
            return findings, meta
        except Exception as e:  # noqa: BLE001 — degrade rather than fail the task
            self.logger.warning(
                f"AgentSession for {task.task_id} failed ({type(e).__name__}: {e}) "
                f"— degrading to single-round audit"
            )
            self._ledger["sessions"].append(
                {
                    "task_id": str(task.task_id),
                    "files": list(task.files),
                    "stop_reason": "session_error",
                    "session_error": f"{type(e).__name__}: {e}",
                    "findings": 0,
                }
            )
            self._emit(
                "agent_session_ledger",
                {
                    "message": f"Session {task.task_id} failed: {e}",
                    "ledger": {"task_id": str(task.task_id), "stop_reason": "session_error"},
                },
            )
            findings = await self._analyze_files(
                files=fallback_files,
                source_path=source_path,
                language=language,
                vulnerability_focus=focus,
                context=context,
            )
            self._files_processed += len(task.files)
            return findings, {"degraded_to_single_round": True, "session_error": str(e)}

    def _detect_language(self, source_path: Path) -> str | None:
        """Detect the primary programming language of a project."""
        extensions: dict[str, int] = {}

        extension_to_lang = {
            ".py": "python",
            ".java": "java",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
            ".go": "go",
            ".rb": "ruby",
            ".php": "php",
            ".cs": "csharp",
            ".swift": "swift",
            ".kt": "kotlin",
            ".scala": "scala",
            ".c": "c",
            ".cpp": "cpp",
            ".rs": "rust",
        }

        for ext, lang in extension_to_lang.items():
            files = list(source_path.rglob(f"*{ext}"))
            # Skip files in excluded directories (only check relative path)
            files = [
                f for f in files
                if not self._should_skip_file(f, source_path)
            ]
            if files:
                extensions[lang] = extensions.get(lang, 0) + len(files)

        if not extensions:
            return None

        return max(extensions, key=extensions.get)

    def _find_analyzable_files(self, source_path: Path) -> list[Path]:
        """Find all analyzable source files in a project (ledger-recording)."""
        queued, _plans, _discovery = self._discover_files(source_path)
        return queued

    def _discover_files(
        self, source_path: Path
    ) -> tuple[list[Path], dict[Path, list[dict]], dict[str, Any]]:
        """Classify every candidate file, replacing the hard 100KB exclusion.

        Returns ``(queued, chunk_plans, discovery_record)``:

        - ``queued``: files to analyze. Files above ``max_file_size`` stay in
          the queue — they get a function/class chunk plan instead of the
          historical silent exclusion (MERO-21 diagnosed two zero-yield cases
          on exactly this path).
        - ``chunk_plans``: path -> chunks for the oversized files.
        - ``discovery_record``: per-file events for the process ledger; every
          exclusion carries its reason and counts as an explicit coverage gap
          ("被排除≠已判安全").
        """
        from src.layers.l3_analysis.engines.file_chunks import plan_file_chunks

        queued: list[Path] = []
        chunk_plans: dict[Path, list[dict]] = {}
        discovery: dict[str, Any] = {
            "queued": [],
            "filtered": [],
            "chunked": [],
        }

        seen: set[Path] = set()
        for file_path in sorted(source_path.rglob("*")):
            if not file_path.is_file():
                continue
            suffix = file_path.suffix.lower()
            if suffix not in ANALYZABLE_EXTENSIONS and suffix not in SOURCE_LIKE_EXTS:
                continue  # not source-like at all — not a ledger event
            try:
                rel = file_path.relative_to(source_path).as_posix()
            except ValueError:
                continue
            if rel in seen:
                continue
            seen.add(rel)

            try:
                size = file_path.stat().st_size
            except OSError:
                discovery["filtered"].append(
                    {"path": rel, "size": None, "reason": "stat_failed", "coverage": "gap"}
                )
                continue

            if self._should_skip_file(file_path, source_path):
                discovery["filtered"].append(
                    {"path": rel, "size": size, "reason": "skip_directory", "coverage": "gap"}
                )
                continue

            if suffix not in ANALYZABLE_EXTENSIONS:
                discovery["filtered"].append(
                    {"path": rel, "size": size, "reason": "unsupported_extension",
                     "coverage": "gap"}
                )
                continue

            if size > self.max_chunked_file_size:
                discovery["filtered"].append(
                    {"path": rel, "size": size, "reason": "oversize_hard_limit",
                     "coverage": "gap"}
                )
                continue

            if size > self.max_file_size:
                # Chunk-plan instead of excluding (MERO-22 stage 1).
                try:
                    content = file_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    discovery["filtered"].append(
                        {"path": rel, "size": size, "reason": "read_failed", "coverage": "gap"}
                    )
                    continue
                chunks = plan_file_chunks(content, is_python=(suffix == ".py"))
                if not chunks:
                    discovery["filtered"].append(
                        {"path": rel, "size": size, "reason": "empty_file", "coverage": "gap"}
                    )
                    continue
                chunk_plans[file_path] = chunks
                queued.append(file_path)
                discovery["queued"].append(rel)
                discovery["chunked"].append(
                    {
                        "path": rel,
                        "size": size,
                        "chunks": len(chunks),
                        "chunk_lines": [
                            [c["start_line"], c["end_line"]] for c in chunks
                        ],
                    }
                )
                continue

            queued.append(file_path)
            discovery["queued"].append(rel)

        self._ledger["discovery"] = discovery
        self._emit(
            "agent_file_discovery",
            {
                "message": (
                    f"文件发现: {len(discovery['queued'])} 个入队, "
                    f"{len(discovery['filtered'])} 个被过滤(记录原因), "
                    f"{len(discovery['chunked'])} 个大文件分块"
                ),
                "totals": {
                    "queued": len(discovery["queued"]),
                    "filtered": len(discovery["filtered"]),
                    "chunked": len(discovery["chunked"]),
                },
                "filtered": discovery["filtered"][:200],
                "chunked": [
                    {k: v for k, v in rec.items() if k != "chunk_lines"}
                    for rec in discovery["chunked"][:50]
                ],
            },
        )
        return queued, chunk_plans, discovery

    async def _analyze_files(
        self,
        files: list[Path],
        source_path: Path,
        language: str,
        vulnerability_focus: list[str] | None,
        context: dict[str, Any],
        collect_followups: dict[str, list[str]] | None = None,
    ) -> list[Finding]:
        """Analyze multiple files concurrently with bounded parallelism.

        When ``collect_followups`` is given, each per-file LLM response's
        ``follow_up_files`` requests are collected into it, keyed by the
        audited file's repo-relative path.
        """
        semaphore = asyncio.Semaphore(self.max_concurrent)

        async def _bounded_analyze(file_path: Path) -> list[Finding]:
            if self.stop_requested:
                return []
            async with semaphore:
                if self.stop_requested:
                    return []
                return await self._analyze_single_file(
                    file_path=file_path,
                    source_path=source_path,
                    language=language,
                    vulnerability_focus=vulnerability_focus,
                    context=context,
                    collect_followups=collect_followups,
                )

        tasks = [_bounded_analyze(fp) for fp in files]

        # Execute with concurrency limit via semaphore
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Collect all findings
        all_findings = []
        for result in results:
            if isinstance(result, list):
                all_findings.extend(result)
            # Ignore exceptions (logged in _analyze_single_file)

        return all_findings

    async def _analyze_single_file(
        self,
        file_path: Path,
        source_path: Path,
        language: str,
        vulnerability_focus: list[str] | None,
        context: dict[str, Any],
        collect_followups: dict[str, list[str]] | None = None,
    ) -> list[Finding]:
        """Analyze a single file using the LLM.

        MERO-22 stage 1: files above ``max_file_size`` are audited per
        function/class chunk with globally-numbered lines instead of being
        fed whole (which either blew small context windows or, before that,
        got silently excluded at discovery).
        """
        # Use global LLM concurrency manager (shared across all engines)
        async with self._llm_manager:  # Global concurrency limit
            try:
                self._files_processed += 1
                # Read file content
                code = file_path.read_text(encoding="utf-8", errors="replace")

                # Skip empty or very small files
                if len(code.strip()) < 20:
                    return []

                relative_path = str(file_path.relative_to(source_path))

                if len(code.encode("utf-8", errors="replace")) > self.max_file_size:
                    return await self._analyze_chunked_file(
                        file_path=file_path,
                        source_path=source_path,
                        language=language,
                        code=code,
                        relative_path=relative_path,
                        vulnerability_focus=vulnerability_focus,
                        context=context,
                    )

                return await self._analyze_full_file(
                    file_path=file_path,
                    source_path=source_path,
                    language=language,
                    code=code,
                    relative_path=relative_path,
                    vulnerability_focus=vulnerability_focus,
                    context=context,
                    collect_followups=collect_followups,
                )

            except LLMTruncatedResponseError as e:
                self._files_failed += 1
                self._record_llm_call(failed=True)
                # Response was truncated - log detailed info
                self.logger.warning(
                    f"LLM response truncated for {file_path}. "
                    f"Finish reason: {e.finish_reason}, "
                    f"Token usage: {e.token_usage}. "
                    f"Suggestion: {e.suggestion}"
                )
                return []

            except LLMEmptyResponseError as e:
                self._files_failed += 1
                self._record_llm_call(failed=True)
                # Empty response - might be temporary
                self.logger.warning(
                    f"LLM returned empty response for {file_path}. "
                    f"Context: {e.context}. "
                    f"Suggestion: {e.suggestion}"
                )
                return []

            except LLMError as e:
                self._files_failed += 1
                self._record_llm_call(failed=True)
                # Other LLM errors - log with full context
                self.logger.warning(
                    f"LLM error analyzing {file_path}: {e}. "
                    f"Is retryable: {e.is_retryable}, "
                    f"Context: {e.context}, "
                    f"Suggestion: {e.suggestion}"
                )
                return []

            except Exception as e:
                self._files_failed += 1
                self.logger.error(
                    f"Unexpected error analyzing {file_path}: {type(e).__name__}: {e}"
                )
                return []

    async def _analyze_full_file(
        self,
        file_path: Path,
        source_path: Path,
        language: str,
        code: str,
        relative_path: str,
        vulnerability_focus: list[str] | None,
        context: dict[str, Any],
        collect_followups: dict[str, list[str]] | None = None,
    ) -> list[Finding]:
        """Historical whole-file single-round audit (within the size budget)."""
        # Build enhanced context using ContextBuilder
        from src.layers.l3_analysis.task.context_builder import ContextBuilder
        context_builder = ContextBuilder()

        # Extract function names from file for per-function call chain analysis
        func_names = self._extract_function_names(code)

        # Build base enhanced context (file-level, no function filter)
        enhanced_code = context_builder.build_enhanced_context(
            source_path=source_path,
            file_path=relative_path,
            function_name=None,  # File-level analysis
            include_call_chain=False,  # We handle this per-function below
            include_dependencies=True,
            include_data_flow=False,  # Also requires function_name
        )

        # Append per-function call chain analysis
        for fname in func_names:
            chain = context_builder.analyze_call_chain(
                source_path=source_path,
                file_path=relative_path,
                function_name=fname,
            )
            if chain and chain.callers:
                enhanced_code += "\n\n" + context_builder._format_call_chain(chain)

        # P8-06: Extract AST context for enhanced AI understanding (LRU cached)
        ast_context_str = None
        try:
            content_hash = hashlib.sha256(
                file_path.read_bytes()
            ).hexdigest()[:16]
            ast_context_str = _extract_ast_context_cached(
                str(file_path), content_hash
            )
        except Exception as e:
            self.logger.debug(f"AST context cache lookup failed: {e}")

        # P9-01: Extract CPG attack paths (optional enhancement)
        cpg_paths = None
        if self.cpg_provider:
            try:
                # No sink_pattern on purpose (P19): each language provider
                # applies its own appropriate sink set.
                cpg_paths = self.cpg_provider.get_attack_paths(
                    source_path=file_path.parent,
                )
                if cpg_paths:
                    self.logger.info(
                        f"Found {len(cpg_paths)} CPG attack paths for {file_path}"
                    )
            except Exception as e:
                # CPG path analysis is optional - log and continue
                self.logger.debug(f"CPG path analysis failed: {e}")

        system_prompt, user_prompt = build_audit_prompt(
            language=language,
            code=enhanced_code,
            file_path=relative_path,
            framework=context.get("framework"),
            vulnerability_focus=vulnerability_focus,
            context=context,
            ast_context=ast_context_str,  # P8-06: Add AST context
            cpg_paths=cpg_paths,  # P9-01: Add CPG paths
        )

        # Call LLM
        response = await self.llm.complete_with_context(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
        )

        # Track token usage
        self._total_tokens += response.usage.total_tokens
        self._record_llm_call(tokens=response.usage.total_tokens)

        # Parse response (one contract re-ask on unparseable output)
        findings = self._parse_llm_response(
            response=response.content,
            file_path=relative_path,
            source_path=source_path,
        )
        if not findings and not self._response_is_valid_json(response.content):
            findings = await self._reask_valid_json(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                raw_response=response.content,
                file_path=relative_path,
                source_path=source_path,
            )

        # Collect LLM-requested follow-up files for the iterative loop
        if collect_followups is not None:
            follow_ups = self._parse_follow_ups(response.content)
            if follow_ups:
                collect_followups[relative_path] = follow_ups

        # P9-01: Attach CPG path information to findings
        if cpg_paths and findings:
            for finding in findings:
                # Match finding to most relevant CPG path
                matched_path = self._match_finding_to_cpg_path(finding, cpg_paths)
                if matched_path:
                    # Convert AttackPath to dict format for Finding
                    finding.cpg_path = {
                        "entry_point": matched_path.entry_point,
                        "sink": matched_path.sink,
                        "path": matched_path.path,
                        "confidence": matched_path.confidence,
                        "sanitizers": matched_path.sanitizers,
                        "reaches_sink": matched_path.reaches_sink,
                    }

        # Calibrate severity based on call chain analysis
        findings = self._calibrate_severity(
            findings, source_path, relative_path
        )

        return findings

    async def _analyze_chunked_file(
        self,
        file_path: Path,
        source_path: Path,
        language: str,
        code: str,
        relative_path: str,
        vulnerability_focus: list[str] | None,
        context: dict[str, Any],
    ) -> list[Finding]:
        """Chunked audit for files above ``max_file_size`` (MERO-22 阶段 1).

        Each chunk gets its own LLM call with globally-numbered lines; every
        chunk attempt (including failures) is a ledger record, so partial
        coverage is visible instead of silent. "未读≠已判安全".
        """
        from src.layers.l3_analysis.engines.file_chunks import plan_file_chunks

        chunks = plan_file_chunks(code, is_python=(file_path.suffix == ".py"))
        self.logger.info(
            f"Chunked audit for {relative_path}: {len(chunks)} chunk(s) "
            f"({len(code)} B > {self.max_file_size} B budget)"
        )

        all_findings: list[Finding] = []
        lines = code.split("\n")
        for chunk in chunks:
            record: dict[str, Any] = {
                "file": relative_path,
                "chunk_id": chunk["chunk_id"],
                "start_line": chunk["start_line"],
                "end_line": chunk["end_line"],
            }
            if self.stop_requested:
                record["error"] = "stopped_before_chunk"
                self._ledger["single_round"].append(record)
                break
            body = "\n".join(
                f"{i:>6} | {ln}"
                for i, ln in zip(
                    range(chunk["start_line"], chunk["end_line"] + 1),
                    lines[chunk["start_line"] - 1:chunk["end_line"]],
                )
            )
            chunk_code = (
                f"[NOTE: 以下为文件 {relative_path} 的全局行 "
                f"{chunk['start_line']}-{chunk['end_line']}（带行号）。"
                f"报告 line 时必须使用这些全局行号]\n{body}"
            )
            system_prompt, user_prompt = build_audit_prompt(
                language=language,
                code=chunk_code,
                file_path=relative_path,
                framework=context.get("framework"),
                vulnerability_focus=vulnerability_focus,
                context=context,
                ast_context=None,
                cpg_paths=None,
            )
            try:
                response = await self.llm.complete_with_context(
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                )
            except LLMError as e:
                record["error"] = str(e)[:200]
                self._ledger["single_round"].append(record)
                self._record_llm_call(failed=True)
                continue
            self._total_tokens += response.usage.total_tokens
            self._record_llm_call(tokens=response.usage.total_tokens)

            chunk_findings = self._parse_llm_response(
                response=response.content,
                file_path=relative_path,
                source_path=source_path,
            )
            if not chunk_findings and not self._response_is_valid_json(
                response.content
            ):
                chunk_findings = await self._reask_valid_json(
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    raw_response=response.content,
                    file_path=relative_path,
                    source_path=source_path,
                )
            for f in chunk_findings:
                f.metadata.setdefault("chunk_id", chunk["chunk_id"])
                f.metadata.setdefault(
                    "chunk_range", [chunk["start_line"], chunk["end_line"]]
                )
            record["findings"] = len(chunk_findings)
            self._ledger["single_round"].append(record)
            all_findings.extend(chunk_findings)
        return all_findings

    async def _reask_valid_json(
        self,
        system_prompt: str,
        user_prompt: str,
        raw_response: str,
        file_path: str,
        source_path: Path,
    ) -> list[Finding]:
        """One contract re-ask after an unparseable response (MERO-22 阶段 1).

        "解析失败保留原输出、可补问一次": the malformed output is kept in the
        ledger verbatim, then the model gets exactly one retry demanding the
        JSON schema.
        """
        failure_record: dict[str, Any] = {
            "file": file_path,
            "raw_response_preview": raw_response[:2000],
            "reask": True,
        }
        self._ledger["parse_failures"].append(failure_record)
        self._emit(
            "agent_parse_failure",
            {
                "message": f"响应 JSON 解析失败，已保留原输出并补问一次: {file_path}",
                "file": file_path,
                "raw_preview": raw_response[:500],
            },
        )
        retry_instruction = (
            "你上一次的输出不是合法 JSON。请重新输出，且只输出一个 JSON 对象，"
            '包含 "findings" 数组（无漏洞时为空数组）与可选的 "suspicious_code" '
            "数组。不要输出任何 JSON 以外的文字。"
        )
        try:
            response = await self.llm.complete_with_context(
                system_prompt=system_prompt,
                user_prompt=f"{user_prompt}\n\n{retry_instruction}",
            )
        except LLMError as e:
            failure_record["reask_error"] = str(e)[:200]
            self._record_llm_call(failed=True)
            return []
        self._total_tokens += response.usage.total_tokens
        self._record_llm_call(tokens=response.usage.total_tokens)
        if not self._response_is_valid_json(response.content):
            failure_record["reask_failed"] = True
            failure_record["reask_raw_preview"] = response.content[:2000]
            return []
        findings = self._parse_llm_response(
            response=response.content,
            file_path=file_path,
            source_path=source_path,
        )
        if findings:
            failure_record["reask_recovered"] = len(findings)
        return findings

    @staticmethod
    def _response_is_valid_json(response: str) -> bool:
        from src.core.utils import robust_json_loads

        try:
            data = robust_json_loads(response)
        except Exception:  # noqa: BLE001 — validity probe only
            return False
        return isinstance(data, dict)

    @staticmethod
    def _extract_function_names(code: str) -> list[str]:
        """Extract top-level and class method function names from source code."""
        import re

        names = []
        for match in re.finditer(
            r'(?:^|\n)[ \t]*(?:async\s+)?def\s+(\w+)\s*\(',
            code,
        ):
            name = match.group(1)
            # Skip dunder methods and test helpers
            if not name.startswith('__'):
                names.append(name)

        # Also match JS/TS function declarations and arrow functions
        for match in re.finditer(
            r'(?:^|\n)[ \t]*(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\(',
            code,
        ):
            names.append(match.group(1))

        return names

    def _calibrate_severity(
        self,
        findings: list[Finding],
        source_path: Path,
        file_path: str,
    ) -> list[Finding]:
        """Calibrate severity based on call chain reachability analysis.

        If a finding claims user_controlled but all callers pass hardcoded
        literals, downgrade severity to LOW and correct the metadata.
        """
        if not findings:
            return findings

        from src.layers.l3_analysis.task.context_builder import (
            ContextBuilder,
            _is_likely_dynamic_arg,
        )

        cb = ContextBuilder()

        # Build a map: func_name -> all_callers_hardcoded
        # by analyzing each function in the file
        hardcoded_funcs: set[str] = set()
        func_names = self._extract_function_names(
            (source_path / file_path).read_text(encoding="utf-8", errors="replace")
        )
        for fname in func_names:
            try:
                chain = cb.analyze_call_chain(
                    source_path=source_path,
                    file_path=file_path,
                    function_name=fname,
                )
            except Exception:
                continue
            if not chain or chain.is_entry_point or not chain.callers:
                continue
            callers_with_expr = [
                c for c in chain.callers if c.get("call_expression")
            ]
            if not callers_with_expr:
                continue
            if all(
                not _is_likely_dynamic_arg(c["call_expression"], fname)
                for c in callers_with_expr
            ):
                hardcoded_funcs.add(fname)

        # If no functions have all-hardcoded callers, nothing to calibrate
        if not hardcoded_funcs:
            return findings

        # Calibrate findings that mention hardcoded-only functions
        for finding in findings:
            if finding.severity not in (
                SeverityLevel.CRITICAL,
                SeverityLevel.HIGH,
                SeverityLevel.MEDIUM,
            ):
                continue
            if not finding.metadata.get("user_controlled"):
                continue

            # Check if finding's title or description mentions a hardcoded func
            finding_text = f"{finding.title} {finding.description}"
            matched_func = None
            for fname in hardcoded_funcs:
                if fname in finding_text:
                    matched_func = fname
                    break
            if not matched_func:
                continue

            original_severity = finding.severity.value
            finding.severity = SeverityLevel.LOW
            finding.metadata["severity_adjustment"] = {
                "original": original_severity,
                "adjusted": "low",
                "reason": (
                    f"All callers of {matched_func}() pass hardcoded literals — "
                    "parameter not user-controlled"
                ),
                "factor": "call_chain_verification",
            }
            finding.metadata["user_controlled"] = False
            finding.confidence = min(finding.confidence, 0.4)
            self.logger.info(
                f"Severity calibrated: {finding.title} "
                f"{original_severity} -> low (all callers hardcoded)"
            )

        return findings

    def _parse_llm_response(
        self,
        response: str,
        file_path: str,
        source_path: Path,
    ) -> list[Finding]:
        """Parse LLM response into Finding objects.

        Also parses suspicious_code section from the response.
        """
        findings = []

        try:
            # Use robust JSON parser to handle GLM-5's unstable JSON format
            data = robust_json_loads(response)

            # Parse findings array
            for item in data.get("findings", []):
                finding = self._convert_to_finding(
                    item=item,
                    file_path=file_path,
                    source_path=source_path,
                )
                if finding:
                    findings.append(finding)

            # Parse suspicious_code array - these are lower confidence findings
            # that need manual review or further verification
            for item in data.get("suspicious_code", []):
                finding = self._convert_suspicious_to_finding(
                    item=item,
                    file_path=file_path,
                    source_path=source_path,
                )
                if finding:
                    findings.append(finding)
                    self.logger.info(
                        f"Found suspicious code in {file_path}: "
                        f"{item.get('why_suspicious', 'unknown')}"
                    )

        except JSONParseError as e:
            # Log detailed error for debugging
            response_preview = response[:500] + "..." if len(response) > 500 else response
            self.logger.warning(
                f"Failed to parse LLM response as JSON for {file_path}. "
                f"Error: {e}. Response preview: {response_preview}"
            )
        except Exception as e:
            self.logger.error(
                f"Unexpected error parsing LLM response for {file_path}: "
                f"{type(e).__name__}: {e}"
            )

        return findings

    def _parse_follow_ups(self, response: str) -> list[str]:
        """Extract ``follow_up_files`` requests from an audit response.

        Best-effort: malformed JSON or a missing field simply yields an empty
        list — follow-ups are an enhancement, never a hard dependency.
        """
        try:
            data = robust_json_loads(response)
        except Exception:  # noqa: BLE001 — best-effort by design
            return []
        if not isinstance(data, dict):
            return []
        raw = data.get("follow_up_files")
        if not isinstance(raw, list):
            return []
        cleaned: list[str] = []
        for item in raw[:10]:
            if isinstance(item, str) and item.strip():
                cleaned.append(item.strip())
        return cleaned

    def _convert_suspicious_to_finding(
        self,
        item: dict[str, Any],
        file_path: str,
        source_path: Path,
        evidence_gaps: list[str] | None = None,
    ) -> Finding | None:
        """Convert a suspicious_code item to a Finding object.

        MERO-22 stage 1 contract: the title must carry the actual mechanism
        (potential_vulnerability + why_suspicious) — the historical default
        "Suspicious code pattern detected" produced unmatchable generic
        placeholders and is gone. CWE is filled from the structured type map
        when recognizable.
        """
        from src.layers.l3_analysis.engines.candidate_contract import (
            cwe_for_type,
            normalize_cwe,
        )

        try:
            # Line comes from the location string ("file.py:45" or "45").
            location_str = str(item.get("location") or "")
            if ":" in location_str:
                try:
                    line = int(location_str.rsplit(":", 1)[1])
                except ValueError:
                    line = int(location_str) if location_str.strip().isdigit() else 1
            elif str(item.get("line") or "").strip().isdigit():
                line = int(item["line"])
            else:
                try:
                    line = int(location_str)
                except (ValueError, TypeError):
                    line = 1

            # File precedence (audit 2026-09-08): the item's own "file" field
            # (agent-session schema) > the location string's file part > the
            # audited file (file_path param). Previously everything collapsed
            # onto the caller's file_path, so an item found in file B during a
            # task starting at file A was recorded under A.
            raw_file = item.get("file")
            if not raw_file and ":" in location_str:
                raw_file = location_str.rsplit(":", 1)[0]
            loc_file = str(raw_file or file_path).replace("\\", "/")
            if Path(loc_file).is_absolute():
                try:
                    loc_file = Path(loc_file).resolve().relative_to(
                        source_path.resolve()
                    ).as_posix()
                except (ValueError, OSError):
                    loc_file = file_path

            # Create location
            location = CodeLocation(
                file=loc_file,
                line=line,
                end_line=line,
                snippet=item.get("code_snippet"),
            )

            # Map vulnerability type (mechanism is mandatory by contract —
            # callers reject generic items before this point).
            vuln_type = str(
                item.get("potential_vulnerability")
                or item.get("type")
                or item.get("vuln_type")
                or "suspicious"
            )
            why_suspicious = str(
                item.get("why_suspicious") or item.get("description") or ""
            ).strip() or f"{vuln_type} suspicious pattern"

            # Specific title: mechanism first, then the concrete suspicion.
            title = f"[Suspicious] {vuln_type}: {why_suspicious[:70]}"

            # Build finding with LOW severity for suspicious code
            finding = Finding(
                id=f"suspicious-{uuid.uuid4().hex[:8]}",
                rule_id=f"suspicious_{vuln_type}",
                type=FindingType.VULNERABILITY,
                severity=SeverityLevel.LOW,  # Suspicious code is always LOW
                confidence=float(item.get("confidence", 0.3)),
                title=title,
                description=why_suspicious,
                fix_suggestion=item.get("recommended_action"),
                location=location,
                source="agent",
                cwe=normalize_cwe(item.get("cwe")) or cwe_for_type(vuln_type),
                owasp=None,
                metadata={
                    "is_suspicious": True,
                    "potential_vulnerability": vuln_type,
                    "recommended_action": item.get("recommended_action"),
                    "candidate_contract": "candidate-v2",
                    "evidence_missing": evidence_gaps or [],
                },
            )

            return finding

        except Exception as e:
            self.logger.debug(f"Failed to parse suspicious code item: {e}")
            return None

    def _convert_to_finding(
        self,
        item: dict[str, Any],
        file_path: str,
        source_path: Path,
        evidence_gaps: list[str] | None = None,
    ) -> Finding | None:
        """Convert a parsed finding dict to a Finding object."""
        from src.layers.l3_analysis.engines.candidate_contract import (
            cwe_for_type,
            normalize_cwe,
        )

        try:
            # Extract severity
            severity_str = str(item.get("severity", "medium")).lower()
            severity = SEVERITY_MAP.get(severity_str, SeverityLevel.MEDIUM)

            # Extract line numbers
            line = item.get("line", 1)
            end_line = item.get("end_line") or line

            # Create location
            location = CodeLocation(
                file=file_path,
                line=line,
                end_line=end_line,
                snippet=item.get("code_snippet"),
            )

            # Map vulnerability type — structured mechanism + CWE contract
            vuln_type = str(item.get("type") or item.get("vuln_type") or "unknown")
            cwe = normalize_cwe(item.get("cwe")) or cwe_for_type(vuln_type)
            owasp = item.get("owasp")

            # Build title (contract rejects generic placeholders upstream;
            # no "Security Issue" default anymore).
            title = str(item.get("title") or vuln_type).strip()
            description = str(item.get("description") or "")

            # Build finding
            finding = Finding(
                id=f"agent-{uuid.uuid4().hex[:8]}",
                rule_id=vuln_type,
                type=FindingType.VULNERABILITY,
                severity=severity,
                confidence=float(item.get("confidence", 0.7)),
                title=title,
                description=description,
                fix_suggestion=item.get("recommendation"),
                location=location,
                source="agent",
                cwe=cwe,
                owasp=owasp,
                metadata={
                    "dataflow": item.get("dataflow"),
                    "security_score": item.get("security_score"),
                    # New exploitability fields
                    "attack_surface": item.get("attack_surface"),
                    "user_controlled": item.get("user_controlled"),
                    "exploitation_conditions": item.get("exploitation_conditions"),
                    # MERO-22 stage 1 candidate contract
                    "candidate_contract": "candidate-v2",
                    "evidence_missing": evidence_gaps or [],
                },
            )

            return finding

        except Exception:
            return None

    def _match_finding_to_cpg_path(
        self,
        finding: Finding,
        cpg_paths: list[Any],
    ) -> Any | None:
        """
        Match a finding to the most relevant CPG attack path.

        Args:
            finding: The Finding object
            cpg_paths: List of AttackPath objects

        Returns:
            Best matching AttackPath or None
        """
        if not cpg_paths:
            return None

        # Find paths that match the finding's line number
        finding_line = finding.location.line
        best_path = None
        best_score = -1

        for path in cpg_paths:
            # Check if any node in the path matches the finding line
            line_match_score = 0
            for node_id in path.path:
                # Extract line number from node ID.
                # Formats: "cpg:ast:{file}:{line}:{type}" /
                # "cpg:call:{file}:{line}:{name}" (cpg/models.py:162,197) —
                # the file segment may itself contain ':' on some platforms,
                # so parse from the END. CFG block ids ("cfg:{file}:{fn}:block{i}")
                # have a function name at parts[-2] and fail int() — skipped,
                # same as before.
                # Audit 2026-09-08 fix: this previously read parts[2], which
                # is the FILE segment — int() always failed and every path
                # scored line_match=0, so findings were attached to
                # essentially arbitrary "dataflow evidence".
                parts = node_id.split(":")
                if len(parts) >= 3:
                    try:
                        node_line = int(parts[-2])
                        # Higher score for exact line match
                        if node_line == finding_line:
                            line_match_score += 10
                        # Partial score for nearby lines
                        elif abs(node_line - finding_line) <= 5:
                            line_match_score += max(5 - abs(node_line - finding_line), 1)
                    except (ValueError, IndexError):
                        pass

            # Combine with path confidence
            combined_score = line_match_score + (path.confidence * 5)

            if combined_score > best_score:
                best_score = combined_score
                best_path = path

        return best_path

    async def analyze_code_snippet(
        self,
        code: str,
        language: str,
        file_path: str = "snippet",
        context: dict[str, Any] | None = None,
    ) -> list[Finding]:
        """
        Analyze a code snippet directly.

        Args:
            code: Code to analyze.
            language: Programming language.
            file_path: Virtual file path for context.
            context: Additional context.

        Returns:
            List of findings.
        """
        if not self.is_available():
            return []

        system_prompt, user_prompt = build_audit_prompt(
            language=language,
            code=code,
            file_path=file_path,
            context=context,
            cpg_paths=None,  # CPG paths not supported for snippet analysis
        )

        try:
            response = await self.llm.complete_with_context(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
            )

            self._total_tokens += response.usage.total_tokens

            return self._parse_llm_response(
                response=response.content,
                file_path=file_path,
                source_path=Path("."),
            )

        except LLMError:
            return []

    def get_token_usage(self) -> int:
        """Get total tokens used across all analyses."""
        return self._total_tokens


# Register the engine
engine_registry.register(OpenCodeAgent())
