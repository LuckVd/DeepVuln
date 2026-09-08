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

    def __init__(self, files: list[str]) -> None:
        self.task_id = "unassigned-sweep"
        self.name = "unassigned-sweep"
        self.module_dir = "."
        self.files = files
        self.vulnerability_focus: list[str] = []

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
        max_file_size: int = 100000,  # 100KB max per file
        max_files: int = 50,
        max_concurrent: int | None = None,  # P5-05: None = use global config
        timeout: int = 600,
        cpg_path_provider: Any | None = None,  # P9-01: Optional CPG path provider
        **llm_options,
    ):
        """
        Initialize the OpenCode Agent.

        Args:
            llm_client: Pre-configured LLM client. If None, creates one from env.
            provider: LLM provider ("openai", "azure", "ollama").
            model: Model name. Uses provider default if not specified.
            max_file_size: Maximum file size to analyze (bytes).
            max_files: Maximum number of files to analyze.
            max_concurrent: Maximum concurrent LLM requests. None = use global config.
            timeout: Total scan timeout in seconds.
            **llm_options: Additional LLM client options.
        """
        super().__init__(timeout=timeout)

        self.max_file_size = max_file_size
        self.max_files = max_files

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

        # Create scan result
        result = self.create_scan_result(
            source_path,
            rules_used=["ai-security-audit"],
        )

        try:
            # Reset per-scan runtime stats
            self._files_failed = 0
            self._files_processed = 0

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
        """
        from src.layers.l3_analysis.engines.file_selector import FileSelector, FollowUpQueue

        selector = FileSelector(
            source_path=source_path,
            entry_files=set(options.get("entry_files") or []),
            logger=self.logger,
        )
        discovered = self._find_analyzable_files(source_path)
        ranked = selector.build_queue(discovered)
        if not ranked:
            return self.finalize_scan_result(
                result,
                success=True,
                error_message="No analyzable files found.",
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
            findings, _meta = await self._audit_task_with_agent(
                task=_SweepTask(files=batch_rels),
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
                "early_stop_reason": early_stop_reason,
                "queue_remaining": len(queue),
            },
        )

    def _convert_agent_session_result(
        self,
        session_result: Any,
        source_path: Path,
        fallback_file: str,
    ) -> list[Finding]:
        """Convert an AgentSessionResult's raw dicts into Finding objects."""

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
            file_rel = _normalize_rel(item.get("file"))
            finding = self._convert_to_finding(
                item=item, file_path=file_rel, source_path=source_path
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
            # Audit 2026-09-08 fix: every suspicious item used to be located
            # at fallback_file (task.files[0]); an item found in file B was
            # recorded under file A. File resolution now happens inside
            # _convert_suspicious_to_finding (item["file"] > location file
            # part > fallback).
            finding = self._convert_suspicious_to_finding(
                item=item, file_path=fallback_file, source_path=source_path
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
        """
        from src.layers.l3_analysis.engines.agent_session import (
            AgentSession,
            build_task_brief,
        )

        focus = list(task.vulnerability_focus or []) or None
        brief = build_task_brief(
            task_name=task.name,
            module_dir=getattr(task, "module_dir", ".") or ".",
            files=list(task.files),
            vulnerability_focus=focus,
            language=language,
            framework=(context or {}).get("framework"),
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
            return findings, meta
        except Exception as e:  # noqa: BLE001 — degrade rather than fail the task
            self.logger.warning(
                f"AgentSession for {task.task_id} failed ({type(e).__name__}: {e}) "
                f"— degrading to single-round audit"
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
        """Find all analyzable source files in a project."""
        files = []

        for ext in ANALYZABLE_EXTENSIONS:
            for file_path in source_path.rglob(f"*{ext}"):
                # Skip excluded directories (only check relative path)
                if self._should_skip_file(file_path, source_path):
                    continue

                # Check file size
                try:
                    if file_path.stat().st_size > self.max_file_size:
                        continue
                except OSError:
                    continue

                files.append(file_path)

        # Ordering is the FileSelector's job (risk-ranked); discovery returns
        # the candidate set only.
        return files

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
        """Analyze a single file using the LLM."""
        # Use global LLM concurrency manager (shared across all engines)
        async with self._llm_manager:  # Global concurrency limit
            try:
                self._files_processed += 1
                # Read file content
                code = file_path.read_text(encoding="utf-8", errors="replace")

                # Skip empty or very small files
                if len(code.strip()) < 20:
                    return []

                # Build prompts with enhanced context
                relative_path = str(file_path.relative_to(source_path))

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
                        # Get attack paths from CPG analysis. No sink_pattern
                        # is passed on purpose (P19): each language provider
                        # applies its own appropriate sink set — a hard-coded
                        # Python-only pattern made Go SSRF (http.Client) and
                        # Java (Runtime.exec) sinks invisible.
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

                # Parse response
                findings = self._parse_llm_response(
                    response=response.content,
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

            except LLMTruncatedResponseError as e:
                self._files_failed += 1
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
                # Empty response - might be temporary
                self.logger.warning(
                    f"LLM returned empty response for {file_path}. "
                    f"Context: {e.context}. "
                    f"Suggestion: {e.suggestion}"
                )
                return []

            except LLMError as e:
                self._files_failed += 1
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
    ) -> Finding | None:
        """Convert a suspicious_code item to a Finding object.

        Suspicious code findings have lower confidence and are marked
        for manual review.
        """
        try:
            # Line comes from the location string ("file.py:45" or "45").
            location_str = str(item.get("location") or "")
            if ":" in location_str:
                try:
                    line = int(location_str.rsplit(":", 1)[1])
                except ValueError:
                    line = 1
            else:
                try:
                    line = int(location_str)
                except ValueError:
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

            # Map vulnerability type
            vuln_type = item.get("potential_vulnerability", "suspicious")
            why_suspicious = item.get("why_suspicious", "Suspicious code pattern detected")

            # Build title - prefix with [Suspicious] to indicate needs review
            title = f"[Suspicious] {why_suspicious[:80]}"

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
                cwe=None,
                owasp=None,
                metadata={
                    "is_suspicious": True,
                    "potential_vulnerability": vuln_type,
                    "recommended_action": item.get("recommended_action"),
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
    ) -> Finding | None:
        """Convert a parsed finding dict to a Finding object."""
        try:
            # Extract severity
            severity_str = item.get("severity", "medium").lower()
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

            # Map vulnerability type
            vuln_type = item.get("type", "unknown")
            cwe = item.get("cwe")
            owasp = item.get("owasp")

            # Build title
            title = item.get("title", "Security Issue")
            description = item.get("description", "")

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
