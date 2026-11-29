"""
CodeQL Engine - GitHub CodeQL integration for deep dataflow analysis.

CodeQL is a powerful code analysis engine that enables deep dataflow analysis
to find complex vulnerabilities that pattern matching might miss.

Enhanced with Fail-Safe Degradation for production stability.
"""

import asyncio
import hashlib
import json
import os
import shlex
import shutil
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

import yaml

from rich.markup import escape

from src.core.codeql_health import (
    DEFAULT_ANALYZE_TIMEOUT,
    DEFAULT_BUILD_TIMEOUT,
    CodeQLHealthManager,
    CodeQLHealthResult,
    CodeQLStatus,
)
from src.core.logger.logger import get_logger
from src.layers.l3_analysis.engines.base import BaseEngine, engine_registry
from src.layers.l3_analysis.evidence_policy import (
    EVIDENCE_SCHEMA_VERSION,
    FLOW_RULE_CWES,
    build_codeql_flow_evidence,
)
from src.layers.l3_analysis.models import (
    CodeLocation,
    CodeQLErrorType,
    CodeQLLanguageStatus,
    CODEQL_ERROR_SUGGESTIONS,
    Finding,
    FindingType,
    ScanResult,
    SeverityLevel,
)

# Default cache directory for CodeQL databases
DEFAULT_CACHE_DIR = Path("/tmp/codeql_cache")

# Path to CodeQL rules configuration（repo 根 = src/layers/l3_analysis/engines 往上五层）
CODEQL_CONFIG_PATH = Path(__file__).parent.parent.parent.parent.parent / "rules" / "codeql" / "config.yaml"

# Path to custom CodeQL queries
CODEQL_CUSTOM_QUERIES_PATH = Path(__file__).parent.parent.parent.parent.parent / "rules" / "codeql"

logger = get_logger(__name__)


# CodeQL severity mapping to our SeverityLevel
SEVERITY_MAP: dict[str, SeverityLevel] = {
    "error": SeverityLevel.HIGH,
    "warning": SeverityLevel.MEDIUM,
    "note": SeverityLevel.INFO,
    "recommendation": SeverityLevel.LOW,
}

# CodeQL language names mapping
CODEQL_LANGUAGE_MAP: dict[str, str] = {
    "java": "java",
    "python": "python",
    "go": "go",
    "javascript": "javascript",
    "typescript": "javascript",  # TypeScript uses JavaScript analysis
    "c": "cpp",
    "cpp": "cpp",
    "c++": "cpp",
    "csharp": "csharp",
    "c#": "csharp",
    "ruby": "ruby",
    "swift": "swift",
    "kotlin": "java",  # Kotlin can be analyzed with Java
    "scala": "java",  # Scala can be analyzed with Java
}

# Default query suites for each language (using CodeQL pack names)
DEFAULT_QUERY_PACKS: dict[str, str] = {
    "java": "codeql/java-queries",
    "python": "codeql/python-queries",
    "go": "codeql/go-queries",
    "javascript": "codeql/javascript-queries",
    "cpp": "codeql/cpp-queries",
    "csharp": "codeql/csharp-queries",
    "ruby": "codeql/ruby-queries",
}

# Default query suites for each language
# Focused on security vulnerabilities only - code quality suites removed
DEFAULT_QUERY_SUITES: dict[str, list[str]] = {
    "java": ["java-security-extended"],
    "python": ["python-security-extended"],
    "go": ["go-security-extended"],
    "javascript": ["javascript-security-extended"],
    "cpp": ["cpp-security-extended"],
    "csharp": ["csharp-security-extended"],
    "ruby": ["ruby-security-extended"],
}

# Security query directory name within packs
SECURITY_QUERY_DIR = "Security"

# CodeQL security tags mapping to vulnerability types
TAG_TO_TYPE: dict[str, FindingType] = {
    "security": FindingType.VULNERABILITY,
    "correctness": FindingType.SUSPICIOUS,
    "maintainability": FindingType.INFO,
    "performance": FindingType.INFO,
}


def load_codeql_config() -> dict[str, Any]:
    """
    Load CodeQL configuration from rules/codeql/config.yaml.

    Returns:
        Configuration dictionary with default_suites, custom_queries, etc.
        Returns empty dict if config file doesn't exist or is invalid.
    """
    config: dict[str, Any] = {}

    if not CODEQL_CONFIG_PATH.exists():
        logger.debug(f"CodeQL config file not found: {CODEQL_CONFIG_PATH}")
        return config

    try:
        with open(CODEQL_CONFIG_PATH, encoding="utf-8") as f:
            config = yaml.safe_load(f) or {}
        logger.info(f"Loaded CodeQL config from: {CODEQL_CONFIG_PATH}")
    except Exception as e:
        logger.warning(f"Failed to load CodeQL config from {CODEQL_CONFIG_PATH}: {e}")

    return config


def get_custom_queries_for_language(language: str) -> list[Path]:
    """
    Get custom CodeQL query files for a specific language.

    Args:
        language: CodeQL language name (e.g., "java", "python").

    Returns:
        List of paths to custom .ql files for the language.
    """
    custom_queries: list[Path] = []
    lang_dir = CODEQL_CUSTOM_QUERIES_PATH / language

    if not lang_dir.exists():
        return custom_queries

    try:
        for ql_file in lang_dir.glob("*.ql"):
            if ql_file.is_file():
                custom_queries.append(ql_file)
        logger.debug(f"Found {len(custom_queries)} custom queries for {language}")
    except Exception as e:
        logger.warning(f"Failed to scan custom queries for {language}: {e}")

    return custom_queries


def get_effective_suites(language: str) -> list[str]:
    """
    Get effective query suites for a language, combining defaults with config.

    Args:
        language: CodeQL language name.

    Returns:
        List of query suite names to use.
    """
    # Start with default suites
    suites = DEFAULT_QUERY_SUITES.get(language, []).copy()

    # Load config and merge additional suites
    config = load_codeql_config()
    config_suites = config.get("default_suites", {}).get(language, [])

    # Add config suites that aren't already in the list
    for suite in config_suites:
        if suite not in suites:
            suites.append(suite)

    return suites


class CodeQLEngine(BaseEngine):
    """
    CodeQL static analysis engine with Fail-Safe Degradation.

    Provides deep dataflow analysis using GitHub's CodeQL engine.
    Requires CodeQL CLI to be installed separately.

    Enhanced with fail-safe mechanisms:
    - Automatic fallback on build/analysis failures
    - Timeout control for all operations
    - Language support validation
    - Health status tracking in metadata
    """

    name = "codeql"
    description = "CodeQL deep dataflow analysis engine"
    supported_languages = [
        "java",
        "python",
        "go",
        "javascript",
        "typescript",
        "c",
        "cpp",
        "csharp",
        "ruby",
        "swift",
    ]

    def __init__(
        self,
        codeql_path: str = "codeql",
        timeout: int = 600,  # CodeQL needs more time than Semgrep
        max_memory_mb: int = 8192,  # CodeQL uses more memory
        search_path: list[str] | None = None,
        auto_download_packs: bool = True,
        cache_dir: Path | str | None = None,
        enable_cache: bool = True,
        build_timeout: int = DEFAULT_BUILD_TIMEOUT,
        analyze_timeout: int = DEFAULT_ANALYZE_TIMEOUT,
    ):
        """
        Initialize the CodeQL engine.

        Args:
            codeql_path: Path to codeql binary (default: looks in PATH).
            timeout: Maximum scan duration in seconds.
            max_memory_mb: Maximum memory usage in MB.
            search_path: Additional paths to search for CodeQL packs.
            auto_download_packs: Whether to automatically download missing packs.
            cache_dir: Directory to cache CodeQL databases (default: /tmp/codeql_cache).
            enable_cache: Whether to enable database caching.
            build_timeout: Timeout for database creation (default: 30 min).
            analyze_timeout: Timeout for analysis (default: 10 min).
        """
        super().__init__(timeout=timeout, max_memory_mb=max_memory_mb)
        self.codeql_path = codeql_path
        self.search_path = search_path
        self.auto_download_packs = auto_download_packs
        self._version: str | None = None
        self._available_packs: dict[str, bool] = {}  # Cache for pack availability
        self._packs_checked: bool = False

        # Cache configuration
        self.enable_cache = enable_cache
        if cache_dir:
            self.cache_dir = Path(cache_dir) if isinstance(cache_dir, str) else cache_dir
        else:
            self.cache_dir = DEFAULT_CACHE_DIR

        # Timeout configuration
        self.build_timeout = build_timeout
        self.analyze_timeout = analyze_timeout

        # Health manager for fail-safe operations
        self.health_manager = CodeQLHealthManager()

        # Load configuration from config.yaml
        self._config = load_codeql_config()
        self._use_custom_queries: bool = self._config.get("use_custom_queries", True)

    def is_available(self) -> bool:
        """
        Check if CodeQL CLI is installed and available.

        Returns:
            True if codeql can be executed.
        """
        return self.check_binary_available(self.codeql_path)

    async def get_version(self) -> str | None:
        """
        Get the CodeQL version.

        Returns:
            Version string, or None if not available.
        """
        if self._version:
            return self._version

        if not self.is_available():
            return None

        try:
            _, stdout, _ = await self.run_command(
                [self.codeql_path, "version", "--format=json"]
            )
            version_info = json.loads(stdout)
            self._version = version_info.get("version", "unknown")
            return self._version
        except Exception:
            # Fallback to plain text version
            try:
                _, stdout, _ = await self.run_command(
                    [self.codeql_path, "version"]
                )
                self._version = stdout.strip()
                return self._version
            except Exception:
                return None

    def normalize_language(self, language: str) -> str | None:
        """
        Normalize language name to CodeQL format.

        Args:
            language: Language name (e.g., "python", "JavaScript").

        Returns:
            CodeQL language name, or None if not supported.
        """
        lang_lower = language.lower()
        return CODEQL_LANGUAGE_MAP.get(lang_lower)

    async def check_readiness(
        self,
        source_path: Path,
        language: str | None = None,
        startup_timeout: int = 15,
    ) -> dict[str, Any]:
        """Check whether CodeQL can start quickly enough for default scans."""
        readiness: dict[str, Any] = {
            "ready": False,
            "reason": None,
            "message": None,
            "language": language,
            "codeql_language": None,
            "query_pack": None,
            "pack_installed": None,
            "requires_build": None,
            "build_command": None,
        }

        try:
            self.validate_source_path(source_path)
        except Exception as e:
            readiness["reason"] = "invalid_source_path"
            readiness["message"] = str(e)
            return readiness

        if not self.is_available():
            readiness["reason"] = "codeql_unavailable"
            readiness["message"] = "CodeQL CLI is not installed or not in PATH"
            return readiness

        try:
            version = await asyncio.wait_for(self.get_version(), timeout=startup_timeout)
        except Exception:
            readiness["reason"] = "startup_timeout"
            readiness["message"] = f"CodeQL did not respond within {startup_timeout}s"
            return readiness

        if not version:
            readiness["reason"] = "version_unknown"
            readiness["message"] = "CodeQL version could not be determined quickly"
            return readiness

        if not language:
            language = await self._detect_language(source_path)
        readiness["language"] = language

        if not language:
            readiness["reason"] = "language_undetected"
            readiness["message"] = "Could not detect a supported language for CodeQL"
            return readiness

        codeql_lang = self.normalize_language(language)
        readiness["codeql_language"] = codeql_lang
        if not codeql_lang:
            readiness["reason"] = "unsupported_language"
            readiness["message"] = f"Language {language} is not supported by CodeQL"
            return readiness

        query_pack = DEFAULT_QUERY_PACKS.get(codeql_lang)
        readiness["query_pack"] = query_pack
        if query_pack:
            try:
                pack_installed = await asyncio.wait_for(
                    self._is_pack_installed(query_pack),
                    timeout=min(startup_timeout, 5),
                )
            except Exception:
                pack_installed = False
            readiness["pack_installed"] = pack_installed
            if not pack_installed:
                readiness["reason"] = "query_pack_missing"
                readiness["message"] = f"Required query pack is not installed: {query_pack}"
                return readiness

        from src.layers.l3_analysis.build import BuildSystemDetector

        config = BuildSystemDetector().detect(source_path, codeql_lang)
        readiness["requires_build"] = config.requires_build
        readiness["build_command"] = config.build_command

        if config.requires_build:
            if not config.build_command:
                readiness["reason"] = "build_command_missing"
                readiness["message"] = "No build command detected for this project"
                return readiness

            build_tool = shlex.split(config.build_command)[0]
            tool_available = False
            if build_tool.startswith("./"):
                tool_available = (source_path / build_tool[2:]).exists()
            else:
                tool_available = self.check_binary_available(build_tool)

            if not tool_available:
                readiness["reason"] = "build_tool_missing"
                readiness["message"] = f"Required build tool is not available: {build_tool}"
                return readiness

        readiness["ready"] = True
        readiness["reason"] = "ready"
        readiness["message"] = "CodeQL passed the fast readiness check"
        return readiness

    # =========================================================================
    # P6-02: Structured Error Diagnostics
    # =========================================================================

    @staticmethod
    def _map_status_to_error_type(status: CodeQLStatus) -> CodeQLErrorType:
        """
        Map CodeQLStatus from health module to CodeQLErrorType.

        Args:
            status: CodeQLStatus from health check.

        Returns:
            Corresponding CodeQLErrorType.
        """
        mapping = {
            CodeQLStatus.SUCCESS: CodeQLErrorType.UNKNOWN,  # Should not happen
            CodeQLStatus.BUILD_FAILED: CodeQLErrorType.BUILD_FAILED,
            CodeQLStatus.QUERY_FAILED: CodeQLErrorType.ANALYZE_FAILED,
            CodeQLStatus.TIMEOUT: CodeQLErrorType.TIMEOUT,
            CodeQLStatus.UNSUPPORTED_LANGUAGE: CodeQLErrorType.UNSUPPORTED_LANGUAGE,
            CodeQLStatus.RESOURCE_ERROR: CodeQLErrorType.RESOURCE_ERROR,
            CodeQLStatus.SUBPROCESS_ERROR: CodeQLErrorType.UNKNOWN,
            CodeQLStatus.NOT_INSTALLED: CodeQLErrorType.NOT_INSTALLED,
            CodeQLStatus.DATABASE_ERROR: CodeQLErrorType.DB_CREATE_FAILED,
        }
        return mapping.get(status, CodeQLErrorType.UNKNOWN)

    def _create_language_status(
        self,
        language: str,
        status: str,
        stage: str | None = None,
        error_type: CodeQLErrorType | None = None,
        error_message: str | None = None,
        findings_count: int = 0,
        duration_seconds: float | None = None,
    ) -> CodeQLLanguageStatus:
        """
        Create a CodeQLLanguageStatus instance.

        Args:
            language: Language name.
            status: Status string (success/failed/skipped).
            stage: Stage where operation stopped.
            error_type: Error type if failed.
            error_message: Error message if failed.
            findings_count: Number of findings.
            duration_seconds: Duration of the scan.

        Returns:
            CodeQLLanguageStatus instance.
        """
        suggestion = None
        if error_type and status == "failed":
            suggestion = CODEQL_ERROR_SUGGESTIONS.get(error_type)

        return CodeQLLanguageStatus(
            language=language,
            status=status,
            stage=stage,
            error_type=error_type,
            error_message=error_message,
            suggestion=suggestion,
            findings_count=findings_count,
            duration_seconds=duration_seconds,
        )

    @staticmethod
    def _merge_language_status(
        existing: dict[str, Any] | None,
        incoming: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Merge multiple subdirectory scan results into a single language summary.

        Status priority:
        failed > success > skipped
        """
        if existing is None:
            return dict(incoming)

        priority = {"failed": 3, "success": 2, "skipped": 1}
        existing_status = existing.get("status", "skipped")
        incoming_status = incoming.get("status", "skipped")

        merged = dict(existing)

        # Accumulate findings and duration across subdirectories
        merged["findings_count"] = int(existing.get("findings_count", 0)) + int(
            incoming.get("findings_count", 0)
        )

        existing_duration = existing.get("duration_seconds")
        incoming_duration = incoming.get("duration_seconds")
        if existing_duration is not None or incoming_duration is not None:
            merged["duration_seconds"] = float(existing_duration or 0.0) + float(incoming_duration or 0.0)

        # Keep the highest-priority status summary
        if priority.get(incoming_status, 0) >= priority.get(existing_status, 0):
            merged["status"] = incoming_status
            merged["stage"] = incoming.get("stage")
            merged["error_type"] = incoming.get("error_type")
            merged["error_message"] = incoming.get("error_message")
            merged["suggestion"] = incoming.get("suggestion")

        return merged

    def _create_error_result_from_health(
        self,
        source_path: Path,
        health_result: CodeQLHealthResult,
        language: str | None = None,
    ) -> ScanResult:
        """
        Create a ScanResult with structured error information.

        P6-02: This method creates a scan result with structured error diagnostics
        including language_status for multi-language projects.

        Args:
            source_path: Path to the source code.
            health_result: CodeQLHealthResult from a failed operation.
            language: Language that was being scanned (optional).

        Returns:
            ScanResult with error information.
        """
        result = self.create_scan_result(source_path, [])
        result.metadata["codeql_health"] = health_result.to_dict()

        # P6-02: Add structured error type
        error_type = self._map_status_to_error_type(health_result.status)
        result.metadata["codeql_error_type"] = error_type.value

        # P6-02: Add language status if language is specified
        if language:
            lang_status = self._create_language_status(
                language=language,
                status="failed",
                stage=health_result.operation,
                error_type=error_type,
                error_message=health_result.message,
                duration_seconds=health_result.duration,
            )
            result.metadata["language_status"] = {language: lang_status.model_dump()}

        return self.finalize_scan_result(
            result,
            success=False,
            error_message=health_result.message,
        )

    def _add_structured_error_to_result(
        self,
        result: ScanResult,
        health_result: CodeQLHealthResult,
        language: str,
    ) -> None:
        """
        P6-02: Add structured error metadata to an existing result.

        This method is used for errors that occur after the result object
        has already been created (e.g., during build or database creation).

        Args:
            result: Existing ScanResult to update.
            health_result: Health result from the failed operation.
            language: Language that was being scanned.
        """
        result.metadata["codeql_health"] = health_result.to_dict()

        # Add structured error type
        error_type = self._map_status_to_error_type(health_result.status)
        result.metadata["codeql_error_type"] = error_type.value

        # Add language status
        lang_status = self._create_language_status(
            language=language,
            status="failed",
            stage=health_result.operation,
            error_type=error_type,
            error_message=health_result.message,
            duration_seconds=health_result.duration,
        )
        result.metadata["language_status"] = {language: lang_status.model_dump()}

    def _compute_source_hash(self, source_path: Path, language: str) -> str:
        """
        Compute a hash of the source code for cache key.

        Uses file content hashes (sampled for large files) instead of mtime
        so that the cache key is stable across touch/rebuild operations.

        Args:
            source_path: Path to the source code.
            language: CodeQL language name.

        Returns:
            Hash string for the source code.
        """
        hasher = hashlib.sha256()

        # Get file extensions for this language
        extension_to_lang = {
            ".java": "java",
            ".py": "python",
            ".go": "go",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "javascript",  # TypeScript uses JavaScript analysis
            ".tsx": "javascript",
            ".c": "cpp",
            ".cpp": "cpp",
            ".cc": "cpp",
            ".cxx": "cpp",
            ".cs": "csharp",
            ".rb": "ruby",
            ".swift": "swift",
        }

        # Get extensions for this language
        target_extensions = [
            ext for ext, lang in extension_to_lang.items()
            if lang == language
        ]

        if not target_extensions:
            # Fallback to path hash
            hasher.update(str(source_path.absolute()).encode())
            return hasher.hexdigest()[:16]

        # Collect files with their relative paths for deterministic ordering
        file_paths: list[Path] = []
        for ext in target_extensions:
            for file_path in source_path.rglob(f"*{ext}"):
                # Skip common non-source directories
                if any(skip in file_path.parts for skip in [
                    "node_modules", ".git", "__pycache__", "venv", ".venv",
                    "dist", "build", "target", ".gradle", ".idea", ".vscode",
                ]):
                    continue
                file_paths.append(file_path)

        # Sort by relative path for deterministic ordering
        try:
            file_paths.sort(key=lambda p: str(p.relative_to(source_path)))
        except ValueError:
            file_paths.sort(key=str)

        # Limit to first 1000 files for performance
        SAMPLE_SIZE = 4096  # Read first 4KB of each file
        for file_path in file_paths[:1000]:
            try:
                rel_path = str(file_path.relative_to(source_path))
                hasher.update(rel_path.encode())
                # Hash file content instead of mtime
                with open(file_path, "rb") as f:
                    content_sample = f.read(SAMPLE_SIZE)
                hasher.update(hashlib.sha256(content_sample).hexdigest().encode())
            except OSError:
                # If file cannot be read, still include the path for uniqueness
                try:
                    rel_path = str(file_path.relative_to(source_path))
                except ValueError:
                    rel_path = str(file_path)
                hasher.update(rel_path.encode())
                hasher.update(b"<unreadable>")

        # Add total file count for uniqueness
        hasher.update(str(len(file_paths)).encode())

        # Add source path for additional uniqueness
        hasher.update(str(source_path.absolute()).encode())

        return hasher.hexdigest()[:16]

    def _get_cached_database_path(self, source_path: Path, language: str) -> Path:
        """
        Get the cache path for a CodeQL database.

        Args:
            source_path: Path to the source code.
            language: CodeQL language name.

        Returns:
            Path to the cached database directory.
        """
        source_hash = self._compute_source_hash(source_path, language)
        cache_key = f"{language}_{source_hash}"
        return self.cache_dir / cache_key

    def _check_cached_database(self, cache_path: Path) -> bool:
        """
        Check if a valid cached database exists.

        Args:
            cache_path: Path to the cached database.

        Returns:
            True if a valid cached database exists.
        """
        if not cache_path.exists():
            return False

        # Check for required CodeQL database files
        required_files = ["codeql-database.yml", "db-java", "db-python", "db-javascript", "db-go", "db-cpp", "db-csharp", "db-ruby"]
        db_dirs = [d for d in cache_path.iterdir() if d.is_dir() and d.name.startswith("db-")]

        if not (cache_path / "codeql-database.yml").exists():
            return False

        if not db_dirs:
            return False

        logger.info(f"Found cached CodeQL database: {cache_path}")
        return True

    def _ensure_cache_dir(self) -> None:
        """Ensure the cache directory exists."""
        if not self.cache_dir.exists():
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            logger.info(f"Created CodeQL cache directory: {self.cache_dir}")

    def clear_cache(self) -> int:
        """
        Clear all cached CodeQL databases.

        Returns:
            Number of cache entries removed.
        """
        if not self.cache_dir.exists():
            return 0

        count = 0
        for entry in self.cache_dir.iterdir():
            if entry.is_dir():
                shutil.rmtree(entry, ignore_errors=True)
                count += 1

        logger.info(f"Cleared {count} cached CodeQL databases")
        return count

    def get_cache_stats(self) -> dict[str, Any]:
        """
        Get statistics about the CodeQL database cache.

        Returns:
            Dict with cache statistics.
        """
        if not self.cache_dir.exists():
            return {
                "enabled": self.enable_cache,
                "cache_dir": str(self.cache_dir),
                "exists": False,
                "entries": 0,
                "total_size_mb": 0,
            }

        entries = 0
        total_size = 0

        for entry in self.cache_dir.iterdir():
            if entry.is_dir():
                entries += 1
                # Calculate directory size
                for root, dirs, files in os.walk(entry):
                    for f in files:
                        try:
                            total_size += os.path.getsize(os.path.join(root, f))
                        except OSError:
                            pass

        return {
            "enabled": self.enable_cache,
            "cache_dir": str(self.cache_dir),
            "exists": True,
            "entries": entries,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
        }

    async def scan(
        self,
        source_path: Path,
        language: str | None = None,
        queries: list[str] | None = None,
        query_suite: str | None = None,
        severity_filter: list[SeverityLevel] | None = None,
        database_path: Path | None = None,
        overwrite_database: bool = True,
        skip_build: bool = False,
        build_command: str | None = None,
        llm_client: Any = None,
        readiness_result: Any = None,
        **options,
    ) -> ScanResult:
        """
        Execute a CodeQL scan with fail-safe degradation.

        The scan consists of two phases:
        1. Create a CodeQL database from the source code
        2. Analyze the database with specified queries

        Fail-Safe: If any phase fails, returns an empty result with
        health status metadata. Never raises exceptions.

        P6-02: All error paths now return structured error types and language_status.
        P7-05e: Integrated Builder system for intelligent build analysis.

        Args:
            source_path: Path to the source code to scan.
            language: Programming language (auto-detected if not specified).
            queries: List of specific query files to run.
            query_suite: Query suite name (e.g., "java-security-extended").
            severity_filter: Only return findings at these severity levels.
            database_path: Path to store the CodeQL database (temp if not specified).
            overwrite_database: Whether to overwrite existing database.
            skip_build: Whether to skip the build step (use --no-build).
            build_command: Custom build command to use (overrides auto-detection).
            llm_client: LLM client for build diagnostics.
            readiness_result: ReadinessGateResult with pre-analyzed build info.
            **options: Additional options.

        Returns:
            ScanResult containing all findings (or empty if failed).
        """
        scan_start_time = time.time()
        health_result: CodeQLHealthResult | None = None

        # Validate source path
        try:
            self.validate_source_path(source_path)
        except Exception as e:
            health_result = CodeQLHealthResult(
                status=CodeQLStatus.SUBPROCESS_ERROR,
                message=f"Invalid source path: {e}",
                fallback_triggered=True,
                operation="validation",
            )
            return self._create_error_result_from_health(
                source_path, health_result, language
            )

        # Check if CodeQL is available
        if not self.is_available():
            health_result = self.health_manager.create_not_installed_result()
            logger.warning(f"CodeQL not available: {health_result.message}")
            return self._create_error_result_from_health(
                source_path, health_result, language
            )

        # Detect language if not specified
        if not language:
            language = await self._detect_language(source_path)

        if not language:
            health_result = CodeQLHealthResult(
                status=CodeQLStatus.UNSUPPORTED_LANGUAGE,
                message="Could not detect programming language",
                fallback_triggered=True,
                operation="language_detection",
            )
            result = self._create_error_result_from_health(
                source_path, health_result, None
            )
            # Add hint to error message
            result.error_message = health_result.message + ". Please specify --language option."
            return result

        # Check language support using health manager
        if not self.health_manager.is_language_supported(language):
            health_result = self.health_manager.create_unsupported_language_result(language)
            logger.info(f"Language '{language}' not supported by CodeQL: {health_result.message}")
            return self._create_error_result_from_health(
                source_path, health_result, language
            )

        # Normalize language
        codeql_lang = self.normalize_language(language)
        if not codeql_lang:
            health_result = CodeQLHealthResult(
                status=CodeQLStatus.UNSUPPORTED_LANGUAGE,
                message=f"Language '{language}' is not supported by CodeQL",
                fallback_triggered=True,
                operation="language_normalization",
            )
            return self._create_error_result_from_health(
                source_path, health_result, language
            )

        # P5-01e Fix 2: Track rules used - include ALL default suites
        rules_used = []
        if query_suite:
            rules_used.append(query_suite)
        elif queries:
            rules_used.extend(queries)
        else:
            # Use ALL default security suites (not just the first one)
            default_suites = DEFAULT_QUERY_SUITES.get(codeql_lang, [])
            rules_used.extend(default_suites)  # All suites, not just [0]

        # Create scan result
        result = self.create_scan_result(source_path, rules_used)

        # Set up database path with caching support
        cleanup_db = False
        use_cached_db = False
        cached_database_path = None

        if database_path is None:
            # Check for cached database if caching is enabled
            if self.enable_cache:
                self._ensure_cache_dir()
                cached_database_path = self._get_cached_database_path(source_path, codeql_lang)

                if self._check_cached_database(cached_database_path):
                    database_path = cached_database_path
                    use_cached_db = True
                    logger.info(
                        f"Using cached CodeQL database for {codeql_lang}: {database_path}"
                    )

            # No cache hit, create new database
            if not use_cached_db:
                if self.enable_cache:
                    # Use cache directory for new database
                    database_path = cached_database_path
                    self._ensure_cache_dir()
                    logger.info(
                        f"Creating new cached CodeQL database for {codeql_lang}: {database_path}"
                    )
                else:
                    # Create temporary database directory
                    db_temp = tempfile.mkdtemp(prefix="codeql_db_")
                    database_path = Path(db_temp)
                    cleanup_db = True

        try:
            # Phase 0: Build project (if required and not using cached DB)
            build_diagnostic = None
            build_warnings = []
            build_result = None
            if not skip_build and not use_cached_db:
                # Extract readiness_info for the current language
                readiness_info = None
                if readiness_result is not None:
                    # Try to find matching build target
                    build_targets = getattr(readiness_result, 'build_targets', []) or []
                    for target in build_targets:
                        target_lang = getattr(target, 'language', '').lower()
                        if target_lang == codeql_lang.lower():
                            # Found matching target, check build_readiness map
                            target_name = getattr(target, 'name', '')
                            if hasattr(readiness_result, 'build_warnings') and target_name in readiness_result.build_warnings:
                                build_warnings = readiness_result.build_warnings[target_name]
                            break

                    # If readiness_result has direct readiness info, use it
                    if hasattr(readiness_result, 'build_readiness'):
                        # Legacy: direct attribute
                        pass

                try:
                    build_result = await asyncio.wait_for(
                        self._execute_build(
                            source_path=source_path,
                            language=codeql_lang,
                            build_command=build_command,
                            readiness_info=readiness_info,
                            llm_client=llm_client,
                        ),
                        timeout=self.build_timeout,
                    )
                    if build_result and not build_result.get("success", True):
                        build_diagnostic = build_result.get("diagnostic")
                        # Collect warnings from build result
                        if build_result.get("warnings"):
                            build_warnings.extend(build_result["warnings"])
                        # Log build failure but continue with database creation
                        # CodeQL might still work with partial build
                        logger.warning(
                            f"Build completed with issues. Build diagnostic: "
                            f"{build_diagnostic.to_dict() if build_diagnostic else 'None'}"
                        )
                        # Smart degradation: inform user about degraded mode
                        logger.warning("")
                        logger.warning("⚠️  智能降级：构建失败，使用降级模式继续扫描")
                        logger.warning("⚠️  预计准确率降低约：")
                        logger.warning("   - Java/C#: 40-60%")
                        logger.warning("   - Go: 30-50%")
                        logger.warning("   - Python/JS: 5-10%")
                        logger.warning("💡 建议：修复构建问题后重新扫描以获得完整结果")
                        logger.warning("")
                        # Mark degraded mode in result metadata
                        result.metadata["degraded_mode"] = True
                        result.metadata["accuracy_estimate"] = 0.5
                except asyncio.TimeoutError:
                    build_duration = time.time() - scan_start_time
                    health_result = self.health_manager.create_timeout_result(
                        operation="build",
                        duration=build_duration,
                        timeout_seconds=self.build_timeout,
                    )
                    self._add_structured_error_to_result(result, health_result, codeql_lang)
                    logger.warning(f"CodeQL build timeout after {self.build_timeout}s")
                    return self.finalize_scan_result(
                        result,
                        success=False,
                        error_message=health_result.message,
                    )
                except MemoryError:
                    health_result = CodeQLHealthResult(
                        status=CodeQLStatus.RESOURCE_ERROR,
                        message="Memory exhausted during build",
                        duration=time.time() - scan_start_time,
                        fallback_triggered=True,
                        operation="build",
                    )
                    self._add_structured_error_to_result(result, health_result, codeql_lang)
                    logger.error("CodeQL build failed: memory exhausted")
                    return self.finalize_scan_result(
                        result,
                        success=False,
                        error_message=health_result.message,
                    )
                except OSError as e:
                    health_result = CodeQLHealthResult(
                        status=CodeQLStatus.SUBPROCESS_ERROR,
                        message=f"Subprocess error during build: {e}",
                        duration=time.time() - scan_start_time,
                        fallback_triggered=True,
                        error_details={"error_type": type(e).__name__},
                        operation="build",
                    )
                    self._add_structured_error_to_result(result, health_result, codeql_lang)
                    logger.error(f"CodeQL build subprocess error: {e}")
                    return self.finalize_scan_result(
                        result,
                        success=False,
                        error_message=health_result.message,
                    )

            # Phase 1: Create database (skip if using cached DB)
            db_start_time = time.time()
            if use_cached_db:
                db_success = True
                logger.info("Skipping database creation - using cached database")
            else:
                # If the build phase skipped the build (no build command detected /
                # project not buildable), database creation must use no-op extraction
                # instead of CodeQL autobuild — autobuild would fail on projects
                # without any build files (e.g. staged benchmark sources).
                build_skipped = bool(build_result and build_result.get("skipped"))
                try:
                    db_success = await asyncio.wait_for(
                        self._create_database(
                            source_path=source_path,
                            database_path=database_path,
                            language=codeql_lang,
                            overwrite=overwrite_database or self.enable_cache,
                            skip_build=build_skipped and not build_command,
                            build_command=build_command,  # Pass build_command for CodeQL to use
                        ),
                        timeout=self.build_timeout,
                    )
                except asyncio.TimeoutError:
                    db_duration = time.time() - db_start_time
                    health_result = self.health_manager.create_timeout_result(
                        operation="database_create",
                        duration=db_duration,
                        timeout_seconds=self.build_timeout,
                    )
                    self._add_structured_error_to_result(result, health_result, codeql_lang)
                    logger.warning(f"CodeQL database creation timeout after {self.build_timeout}s")
                    return self.finalize_scan_result(
                        result,
                        success=False,
                        error_message=health_result.message,
                    )
                except MemoryError:
                    health_result = CodeQLHealthResult(
                        status=CodeQLStatus.RESOURCE_ERROR,
                        message="Memory exhausted during database creation",
                        duration=time.time() - db_start_time,
                        fallback_triggered=True,
                        operation="database_create",
                    )
                    self._add_structured_error_to_result(result, health_result, codeql_lang)
                    logger.error("CodeQL database creation failed: memory exhausted")
                    return self.finalize_scan_result(
                        result,
                        success=False,
                        error_message=health_result.message,
                    )

            if not db_success:
                error_msg = "Failed to create CodeQL database. "
                if build_diagnostic:
                    error_msg += f"Build diagnostic: {build_diagnostic.root_cause}. "
                    if build_diagnostic.suggestions:
                        error_msg += f"Suggestions: {'; '.join(build_diagnostic.suggestions[:3])}"
                else:
                    error_msg += "Check if the project can be built successfully."

                health_result = CodeQLHealthResult(
                    status=CodeQLStatus.BUILD_FAILED,
                    message=error_msg,
                    duration=time.time() - scan_start_time,
                    fallback_triggered=True,
                    operation="database_create",
                )
                self._add_structured_error_to_result(result, health_result, codeql_lang)
                logger.warning(f"CodeQL database creation failed: {error_msg}")
                return self.finalize_scan_result(
                    result,
                    success=False,
                    error_message=error_msg,
                )

            # Phase 2: Analyze database
            # P5-01e Fix 2: Execute ALL default suites and merge findings
            analyze_start_time = time.time()
            all_findings: list[Finding] = []
            suites_to_run: list[str] = []

            # Determine which suites to run
            if query_suite:
                suites_to_run = [query_suite]
            elif queries:
                suites_to_run = queries
            else:
                # Use effective suites (defaults + config.yaml)
                suites_to_run = get_effective_suites(codeql_lang)

            # Run each suite and collect findings
            suite_results: list[tuple[str, dict[str, Any] | None]] = []
            for suite in suites_to_run:
                try:
                    suite_sarif = await asyncio.wait_for(
                        self._analyze_database(
                            database_path=database_path,
                            queries=None,
                            query_suite=suite,
                            language=codeql_lang,
                        ),
                        timeout=self.analyze_timeout,
                    )
                    suite_results.append((suite, suite_sarif))
                except asyncio.TimeoutError:
                    logger.warning(f"CodeQL suite '{suite}' timed out after {self.analyze_timeout}s")
                    suite_results.append((suite, None))
                except Exception as e:
                    logger.warning(f"CodeQL suite '{suite}' failed: {e}")
                    suite_results.append((suite, None))

            # Check if at least one suite succeeded
            successful_suites = [(s, r) for s, r in suite_results if r is not None]
            if not successful_suites:
                # All suites failed - check first failure for error type
                first_suite, first_result = suite_results[0]
                # Re-raise the original exception type by checking context
                # Since we caught exceptions above, create appropriate health result
                health_result = CodeQLHealthResult(
                    status=CodeQLStatus.QUERY_FAILED,
                    message=f"All CodeQL suites failed. First failure: {first_suite}",
                    duration=time.time() - analyze_start_time,
                    fallback_triggered=True,
                    operation="analyze",
                )
                self._add_structured_error_to_result(result, health_result, codeql_lang)
                logger.warning("All CodeQL analysis suites failed")
                return self.finalize_scan_result(
                    result,
                    success=False,
                    error_message=health_result.message,
                )

            # Parse and merge findings from all successful suites
            # Merge all suite SARIFs into a combined raw_output
            sarif_output = successful_suites[0][1]
            if len(successful_suites) > 1:
                combined_runs = list(sarif_output.get("runs", []))
                for _, extra_sarif in successful_suites[1:]:
                    combined_runs.extend(extra_sarif.get("runs", []))
                sarif_output = {**sarif_output, "runs": combined_runs}
            for suite_name, suite_sarif in successful_suites:
                try:
                    suite_findings = self._parse_sarif(
                        sarif_output=suite_sarif,
                        source_path=source_path,
                    )
                    # Tag findings with their source suite
                    for finding in suite_findings:
                        finding.metadata["codeql_suite"] = suite_name
                    all_findings.extend(suite_findings)
                    logger.info(f"CodeQL suite '{suite_name}' found {len(suite_findings)} findings")
                except json.JSONDecodeError as e:
                    logger.warning(f"Failed to parse SARIF from suite '{suite_name}': {e}")

            findings = all_findings

            # Apply severity filter
            if severity_filter:
                findings = [f for f in findings if f.severity in severity_filter]

            # Add findings to result
            for finding in findings:
                result.add_finding(finding)

            # Create success health result
            total_duration = time.time() - scan_start_time
            health_result = self.health_manager.create_success_result(
                operation="scan",
                duration=total_duration,
                message=f"CodeQL scan completed successfully. Found {len(findings)} findings.",
            )
            result.metadata["codeql_health"] = health_result.to_dict()

            logger.info(
                f"CodeQL scan completed: {len(findings)} findings in {total_duration:.1f}s"
            )

            # P5-03a Fix 1: Add codeql_languages metadata for single-language scan
            result.metadata["codeql_languages"] = [codeql_lang] if codeql_lang else [language]

            # P6-02: Add language_status for successful scan
            lang_status = self._create_language_status(
                language=codeql_lang,
                status="success",
                stage="scan",
                findings_count=len(findings),
                duration_seconds=total_duration,
            )
            result.metadata["language_status"] = {codeql_lang: lang_status.model_dump()}

            # P7-05e: Add build warnings from Builder system
            if build_warnings:
                result.metadata["build_warnings"] = build_warnings
                logger.info(f"Build warnings: {build_warnings}")

            return self.finalize_scan_result(
                result,
                success=True,
                raw_output=sarif_output,
            )

        except Exception as e:
            # Catch-all for any unexpected errors - NEVER raise
            total_duration = time.time() - scan_start_time
            health_result = CodeQLHealthResult(
                status=CodeQLStatus.SUBPROCESS_ERROR,
                message=f"Unexpected error during scan: {e}",
                duration=total_duration,
                fallback_triggered=True,
                error_details={"error_type": type(e).__name__, "error_message": str(e)},
                operation="scan",
            )
            # P6-02: Add structured error info if we have a language
            if "codeql_lang" in locals():
                self._add_structured_error_to_result(result, health_result, codeql_lang)
            else:
                result.metadata["codeql_health"] = health_result.to_dict()
            logger.error(f"CodeQL scan unexpected error: {type(e).__name__}: {e}")
            return self.finalize_scan_result(
                result,
                success=False,
                error_message=health_result.message,
            )
        finally:
            # Cleanup temporary database
            if cleanup_db and database_path and database_path.exists():
                try:
                    shutil.rmtree(database_path, ignore_errors=True)
                except Exception as e:
                    logger.debug(f"Failed to cleanup database: {e}")

    async def scan_multi_language(
        self,
        source_path: Path,
        languages: list[str] | None = None,
        min_file_percentage: float = 10.0,
        readiness_result: Any = None,
        **options,
    ) -> ScanResult:
        """
        Scan a multi-language project by analyzing each language separately.

        This method detects all languages in the project and creates separate
        CodeQL databases for each, combining the results.

        P6-02: Returns language_status for each language scanned.
        P7-05e: Accepts readiness_result for Builder integration.

        Args:
            source_path: Path to the source code.
            languages: Specific languages to scan (auto-detected if not specified).
            min_file_percentage: Minimum percentage for a language to be included.
            readiness_result: ReadinessGateResult with pre-analyzed build info.
            **options: Additional options passed to scan().

        Returns:
            Combined ScanResult from all language scans with language_status metadata.
        """
        self.validate_source_path(source_path)

        # Check if CodeQL is available
        if not self.is_available():
            result = self.create_scan_result(source_path, [])
            health_result = self.health_manager.create_not_installed_result()
            return self._create_error_result_from_health(
                source_path, health_result, None
            )

        # Detect languages if not specified
        if not languages:
            detected = await self.detect_all_languages(source_path, min_file_percentage)
            languages = [lang for lang, count, pct in detected]

        if not languages:
            result = self.create_scan_result(source_path, [])
            health_result = CodeQLHealthResult(
                status=CodeQLStatus.UNSUPPORTED_LANGUAGE,
                message="No supported languages detected in the project.",
                fallback_triggered=True,
                operation="language_detection",
            )
            return self._create_error_result_from_health(
                source_path, health_result, None
            )

        logger.info(f"Multi-language scan: detected languages: {languages}")

        # Create combined result
        combined_result = self.create_scan_result(source_path, [])
        successful_scans = 0
        failed_languages = []

        # P6-02: Track language status for each language
        language_status_dict: dict[str, dict[str, Any]] = {}

        for language in languages:
            codeql_lang = self.normalize_language(language)
            if not codeql_lang:
                logger.warning(f"Language '{language}' is not supported by CodeQL, skipping.")
                # P6-02: Record skipped language
                lang_status = self._create_language_status(
                    language=language,
                    status="skipped",
                    stage="language_check",
                    error_type=CodeQLErrorType.UNSUPPORTED_LANGUAGE,
                    error_message=f"Language '{language}' is not supported by CodeQL",
                )
                language_status_dict[language] = self._merge_language_status(
                    language_status_dict.get(language),
                    lang_status.model_dump(),
                )
                continue

            logger.info(f"Scanning language: {language} (CodeQL: {codeql_lang})")

            # Find subdirectories for this language
            subdirs = self._find_language_subdirectories(source_path, codeql_lang)

            # Scan each subdirectory
            for subdir in subdirs:
                try:
                    # Create a separate database for this language/subdirectory
                    result = await self.scan(
                        source_path=subdir,
                        language=codeql_lang,
                        readiness_result=readiness_result,
                        **options,
                    )

                    if result.success:
                        successful_scans += 1
                        # Combine findings
                        for finding in result.findings:
                            combined_result.add_finding(finding)
                        # P6-02: Extract language status from result
                        if "language_status" in result.metadata:
                            for lang_name, status in result.metadata["language_status"].items():
                                language_status_dict[lang_name] = self._merge_language_status(
                                    language_status_dict.get(lang_name),
                                    status,
                                )
                    else:
                        logger.warning(
                            f"Scan failed for {language} in {subdir.name}: "
                            f"{escape(str(result.error_message))}"
                        )
                        # P6-02: Extract language status from failed result
                        if "language_status" in result.metadata:
                            for lang_name, status in result.metadata["language_status"].items():
                                language_status_dict[lang_name] = self._merge_language_status(
                                    language_status_dict.get(lang_name),
                                    status,
                                )
                        failed_languages.append(f"{language} ({subdir.name})")

                except Exception as e:
                    logger.error(
                        f"Exception scanning {language} in {subdir.name}: {escape(str(e))}"
                    )
                    # P6-02: Create language status for exception
                    lang_status = self._create_language_status(
                        language=codeql_lang,
                        status="failed",
                        stage="scan",
                        error_type=CodeQLErrorType.UNKNOWN,
                        error_message=str(e),
                    )
                    language_status_dict[codeql_lang] = self._merge_language_status(
                        language_status_dict.get(codeql_lang),
                        lang_status.model_dump(),
                    )
                    failed_languages.append(f"{language} ({subdir.name})")

        # P5-03a Fix 1: Add codeql_languages metadata for tracking scanned languages
        combined_result.metadata["codeql_languages"] = languages

        # P6-02: Add language_status for multi-language scan
        combined_result.metadata["language_status"] = language_status_dict

        # P6-02: Add structured error type for overall result
        if successful_scans == 0:
            combined_result.metadata["codeql_error_type"] = CodeQLErrorType.ANALYZE_FAILED.value
        elif failed_languages:
            combined_result.metadata["codeql_error_type"] = CodeQLErrorType.ANALYZE_FAILED.value

        # Determine overall success
        if successful_scans > 0:
            combined_result.success = True
            if failed_languages:
                combined_result.error_message = (
                    f"Partial success: {successful_scans} language(s) scanned, "
                    f"failed: {', '.join(failed_languages)}"
                )
        else:
            combined_result.success = False
            combined_result.error_message = (
                f"All language scans failed. Languages attempted: {', '.join(languages)}"
            )

        return self.finalize_scan_result(
            combined_result,
            success=combined_result.success,
            error_message=combined_result.error_message,
        )

    async def _detect_language(self, source_path: Path) -> str | None:
        """
        Detect the primary programming language of a project.

        Args:
            source_path: Path to the source code.

        Returns:
            Detected language name, or None if detection fails.
        """
        # Count files by extension
        extensions: dict[str, int] = {}

        extension_to_lang = {
            ".java": "java",
            ".py": "python",
            ".go": "go",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
            ".c": "c",
            ".cpp": "cpp",
            ".cc": "cpp",
            ".cxx": "cpp",
            ".cs": "csharp",
            ".rb": "ruby",
            ".swift": "swift",
            ".kt": "kotlin",
            ".scala": "scala",
        }

        for ext, count in extension_to_lang.items():
            files = list(source_path.rglob(f"*{ext}"))
            if files:
                lang = extension_to_lang.get(ext)
                if lang:
                    extensions[lang] = extensions.get(lang, 0) + len(files)

        if not extensions:
            return None

        # Return most common language
        return max(extensions, key=extensions.get)

    async def detect_all_languages(
        self,
        source_path: Path,
        min_file_percentage: float = 5.0,
    ) -> list[tuple[str, int, float]]:
        """
        Detect all programming languages in a project.

        Args:
            source_path: Path to the source code.
            min_file_percentage: Minimum percentage of files to include a language.

        Returns:
            List of (language, file_count, percentage) tuples, sorted by file count.
        """
        extension_to_lang = {
            ".java": "java",
            ".py": "python",
            ".go": "go",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
            ".c": "c",
            ".cpp": "cpp",
            ".cc": "cpp",
            ".cxx": "cpp",
            ".cs": "csharp",
            ".rb": "ruby",
            ".swift": "swift",
            ".kt": "kotlin",
            ".scala": "scala",
        }

        # Count files by language
        lang_counts: dict[str, int] = {}
        total_files = 0

        for ext in extension_to_lang:
            files = list(source_path.rglob(f"*{ext}"))
            if files:
                lang = extension_to_lang[ext]
                lang_counts[lang] = lang_counts.get(lang, 0) + len(files)
                total_files += len(files)

        if not lang_counts:
            return []

        # Calculate percentages and filter
        result = []
        for lang, count in lang_counts.items():
            percentage = (count / total_files) * 100
            if percentage >= min_file_percentage:
                result.append((lang, count, percentage))

        # Sort by file count descending
        result.sort(key=lambda x: x[1], reverse=True)
        return result

    async def is_multi_language_project(
        self,
        source_path: Path,
        min_secondary_percentage: float = 10.0,
    ) -> bool:
        """
        Check if a project contains multiple significant languages.

        Args:
            source_path: Path to the source code.
            min_secondary_percentage: Minimum percentage for a secondary language.

        Returns:
            True if the project has multiple significant languages.
        """
        languages = await self.detect_all_languages(source_path)
        significant_languages = [
            lang for lang, count, pct in languages
            if pct >= min_secondary_percentage
        ]
        return len(significant_languages) > 1

    def _find_language_subdirectories(
        self,
        source_path: Path,
        language: str,
    ) -> list[Path]:
        """
        Find subdirectories that primarily contain a specific language.

        Args:
            source_path: Root source path.
            language: Target language to find.

        Returns:
            List of paths to subdirectories containing the language.
        """
        extension_to_lang = {
            "java": [".java"],
            "python": [".py"],
            "go": [".go"],
            "javascript": [".js", ".jsx"],
            "typescript": [".ts", ".tsx"],
            "cpp": [".c", ".cpp", ".cc", ".cxx"],
            "csharp": [".cs"],
            "ruby": [".rb"],
            "swift": [".swift"],
        }

        extensions = extension_to_lang.get(language, [])
        if not extensions:
            return [source_path]

        # Compiled and package-managed projects often require the repository
        # root build context to create a valid CodeQL database.
        root_build_markers = {
            "java": ["pom.xml", "build.gradle", "build.gradle.kts", "gradlew", "settings.gradle", "settings.gradle.kts"],
            "go": ["go.mod", "go.work", "Makefile"],
            "javascript": ["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"],
            "typescript": ["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"],
            "cpp": ["CMakeLists.txt", "Makefile"],
            "csharp": [".sln", ".csproj"],
            "swift": ["Package.swift", ".xcodeproj", ".xcworkspace"],
        }

        markers = root_build_markers.get(language, [])
        for marker in markers:
            if marker.startswith("."):
                if any(source_path.glob(f"*{marker}")):
                    return [source_path]
            elif (source_path / marker).exists():
                return [source_path]

        # Common directory patterns for different project types
        subdir_patterns = [
            "src", "lib", "app", "backend", "frontend", "server", "client",
            "api", "web", "core", "main", "pkg", "cmd",
        ]

        result_dirs = []

        # Check immediate subdirectories
        for subdir in source_path.iterdir():
            if not subdir.is_dir():
                continue
            if subdir.name.startswith("."):
                continue

            # Count files of target language in this subdirectory
            lang_file_count = 0
            for ext in extensions:
                lang_file_count += len(list(subdir.rglob(f"*{ext}")))

            if lang_file_count > 0:
                result_dirs.append(subdir)

        # If no subdirectories found, use the source path itself
        if not result_dirs:
            return [source_path]

        return result_dirs

    async def _execute_build(
        self,
        source_path: Path,
        language: str,
        build_command: str | None = None,
        readiness_info: Any = None,
        llm_client: Any = None,
    ) -> dict[str, Any] | None:
        """Execute build before CodeQL database creation.

        Uses the Builder system for intelligent build analysis, with fallback
        to BuildSystemDetector for unsupported languages.

        Args:
            source_path: Path to the source code.
            language: Programming language.
            build_command: Custom build command (overrides auto-detection).
            readiness_info: BuildReadinessInfo from ReadinessGate (pre-analyzed).
            llm_client: LLM client for build diagnostics.

        Returns:
            Dict with build result and diagnostic info, or None if build skipped.
        """
        from src.layers.l3_analysis.build import (
            BuildExecutor,
            BuildSystemDetector,
            diagnose_build_failure,
        )

        builder_output = None
        builder_warnings: list[str] = []

        # Priority 1: Use ReadinessGate's pre-analyzed result
        if readiness_info is not None:
            builder_warnings = getattr(readiness_info, 'warnings', []) or []

            # Check if build should be skipped
            skip_reason = getattr(readiness_info, 'skip_reason', None)
            if skip_reason:
                logger.info(f"Build skipped for {language}: {skip_reason}")
                return {
                    "success": True,
                    "skipped": True,
                    "reason": skip_reason,
                    "warnings": builder_warnings,
                }

            # Use Builder-provided build_command if available
            builder_build_cmd = getattr(readiness_info, 'build_command', None)
            if builder_build_cmd and not build_command:
                build_command = builder_build_cmd

            # Check if buildable
            if not getattr(readiness_info, 'buildable', True):
                logger.info(f"Project marked as not buildable for {language}")
                return {
                    "success": True,
                    "skipped": True,
                    "reason": "Project not buildable",
                    "warnings": builder_warnings,
                }

        # Priority 2: Use Builder system directly (if no readiness_info)
        if readiness_info is None:
            try:
                from src.layers.l3_analysis.build.builders import BuilderRegistry
                builder = BuilderRegistry.get(language)
                if builder:
                    builder_output = builder.analyze(source_path)
                    builder_warnings = builder_output.warnings or []

                    # Check for skip
                    if builder_output.skip_reason:
                        logger.info(f"Builder skipped for {language}: {builder_output.skip_reason}")
                        return {
                            "success": True,
                            "skipped": True,
                            "reason": builder_output.skip_reason,
                            "warnings": builder_warnings,
                        }

                    # Use Builder-provided build_command
                    if builder_output.build_command and not build_command:
                        build_command = builder_output.build_command

            except Exception as e:
                logger.warning(f"Builder analysis failed for {language}: {e}")
                builder_output = None

        # Priority 3: Fallback to BuildSystemDetector for unsupported languages
        config = None
        if not build_command:
            detector = BuildSystemDetector()
            config = detector.detect(source_path, language)

            # Use detected build_command if available
            if config and config.build_command:
                build_command = config.build_command
            elif build_command and config:
                config.build_command = build_command

        # Determine if build is required
        requires_build = language.lower() in ("java", "go", "cpp", "c", "csharp", "kotlin", "scala")

        # For Python/JavaScript/TypeScript/Ruby - no build required
        if language.lower() in ("python", "javascript", "typescript", "ruby"):
            logger.info(f"No build required for language: {language}")
            return {
                "success": True,
                "skipped": True,
                "reason": "No build required (interpreted language)",
                "warnings": builder_warnings,
                "detected_files": getattr(builder_output, 'detected_files', []) if builder_output else [],
            }

        # If build command provided or detected, execute build
        if build_command:
            logger.info(
                f"Executing build for {language}. "
                f"Command: {build_command}"
            )

            # Create config for BuildExecutor if not already set
            if config is None:
                detector = BuildSystemDetector()
                config = detector.detect(source_path, language)

            if config:
                # Ensure build_command is set on config
                if not config.build_command:
                    config.build_command = build_command
                executor = BuildExecutor(timeout=self.build_timeout)
                result = await executor.execute(config, source_path)

                # If build failed, try to diagnose
                if not result.success and not result.skipped:
                    diagnostic = diagnose_build_failure(
                        result=result,
                        config=config,
                        source_path=source_path,
                        llm_client=llm_client,
                    )
                    return {
                        "success": False,
                        "result": result,
                        "diagnostic": diagnostic,
                        "warnings": builder_warnings,
                    }

                return {
                    "success": True,
                    "result": result,
                    "diagnostic": None,
                    "warnings": builder_warnings,
                }

        # No build command available
        if requires_build:
            logger.warning(f"No build command available for {language}, proceeding without build")
            return {
                "success": True,
                "skipped": True,
                "reason": "No build command available",
                "warnings": builder_warnings,
            }

        return {
            "success": True,
            "skipped": True,
            "reason": "No build required",
            "warnings": builder_warnings,
        }

    async def _create_database(
        self,
        source_path: Path,
        database_path: Path,
        language: str,
        overwrite: bool = True,
        skip_build: bool = False,
        build_command: str | None = None,
    ) -> bool:
        """
        Create a CodeQL database from source code.

        Args:
            source_path: Path to the source code.
            database_path: Path where the database will be created.
            language: CodeQL language name.
            overwrite: Whether to overwrite existing database.
            skip_build: Whether to skip the build step (--no-build).
            build_command: Custom build command to pass via --command.

        Returns:
            True if database creation succeeded.
        """
        cmd = [
            self.codeql_path,
            "database",
            "create",
            str(database_path),
            f"--language={language}",
            f"--source-root={source_path}",
            "--overwrite" if overwrite else "--no-overwrite",
            "--quiet",  # Reduce output noise
        ]

        # Handle build mode
        if skip_build:
            # --build-mode=none extracts without any build; supported for C#,
            # Java, JavaScript/TypeScript, Python and Ruby (CodeQL >= 2.17).
            # Go/C/C++ only support autobuild/manual: fall back to a no-op
            # traced command there.
            if language.lower() in (
                "java",
                "csharp",
                "python",
                "javascript",
                "typescript",
                "ruby",
            ):
                cmd.append("--build-mode=none")
                logger.info(f"Using --build-mode=none for {language} (build step skipped)")
            else:
                # Use a no-op command for Go, C/C++, etc.
                cmd.extend(["--command", "echo 'Skipping build'"])
                logger.info("Using no-op build command (build step will be skipped)")
        elif build_command:
            # Use custom build command - CodeQL will execute and trace the build
            cmd.extend(["--command", build_command])
            logger.info(f"Using custom build command: {build_command}")
        # else: Use CodeQL's autobuild (default behavior)

        # Add search path if specified
        if self.search_path:
            for path in self.search_path:
                cmd.extend(["--search-path", path])

        try:
            returncode, stdout, stderr = await self.run_command(
                cmd,
                cwd=None,  # Don't set cwd, use absolute paths in command
            )

            # CodeQL returns 0 on success
            if returncode == 0:
                logger.info(f"CodeQL database created successfully: {database_path}")
                return True

            # Log detailed error for debugging
            error_context = {
                "language": language,
                "source_path": str(source_path),
                "database_path": str(database_path),
                "return_code": returncode,
            }

            # Parse common error patterns and provide suggestions
            suggestion = None
            if stderr:
                stderr_lower = stderr.lower()
                if "no code could be extracted" in stderr_lower:
                    suggestion = "No extractable code found. Check if the language is correct and source files exist."
                elif "out of memory" in stderr_lower:
                    suggestion = "CodeQL ran out of memory. Try increasing max_memory_mb or reducing source size."
                elif "timeout" in stderr_lower:
                    suggestion = "Database creation timed out. Try increasing timeout or reducing source size."
                elif "unsupported language" in stderr_lower:
                    suggestion = f"Language '{language}' is not supported. Check CodeQL version and extractors."
                elif "permission denied" in stderr_lower:
                    suggestion = "Permission denied. Check file permissions and database path."

            logger.warning(
                f"CodeQL database creation failed. "
                f"Command: {escape(' '.join(cmd))}. "
                f"Return code: {returncode}. "
                f"Stderr: {escape(stderr[:1000] if stderr else 'None')}. "
                f"Context: {error_context}. "
                f"Suggestion: {suggestion or 'Check CodeQL logs for details.'}"
            )
            return False

        except Exception as e:
            logger.error(
                f"CodeQL database creation exception: {type(e).__name__}: {escape(str(e))}. "
                f"Language: {language}, Source: {source_path}"
            )
            return False

    async def _analyze_database(
        self,
        database_path: Path,
        queries: list[str] | None,
        query_suite: str,
        language: str,
    ) -> dict[str, Any] | None:
        """
        Analyze a CodeQL database and return SARIF results.

        Args:
            database_path: Path to the CodeQL database.
            queries: List of specific query files to run.
            query_suite: Query suite name.
            language: CodeQL language name.

        Returns:
            Parsed SARIF output, or None if analysis failed.
        """
        # Create temp file for SARIF output
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".sarif",
            delete=False,
        ) as sarif_file:
            sarif_path = Path(sarif_file.name)

        try:
            # Ensure query pack is downloaded
            query_pack = DEFAULT_QUERY_PACKS.get(language)
            if query_pack and not queries:
                if not await self._ensure_query_pack(query_pack):
                    logger.warning(
                        f"Required CodeQL query pack is unavailable: {query_pack}"
                    )
                    return None

            cmd = [
                self.codeql_path,
                "database",
                "analyze",
                str(database_path),
                "--format=sarifv2.1.0",  # Use stable SARIF version for compatibility
                f"--output={sarif_path}",
            ]

            # Add queries or query suite
            if queries:
                for query in queries:
                    cmd.append(query)
            else:
                # Use CodeQL pack notation with search path
                # Format: codeql/<lang>-queries:<suite> (e.g., codeql/javascript-queries:Security)
                pack_name = DEFAULT_QUERY_PACKS.get(language)
                if pack_name:
                    # Extract suite name from query_suite (e.g., "javascript-security-extended" -> "Security")
                    # Or use the full suite name if it's a standard suite
                    if "-security-extended" in query_suite or "-security-and-quality" in query_suite:
                        # Use codeql-suites subdirectory
                        resolved_suite = await self._resolve_query_path(language, query_suite)
                        if resolved_suite:
                            cmd.append(resolved_suite)
                        else:
                            # Fallback to pack:suite notation
                            cmd.append(f"{pack_name}:{SECURITY_QUERY_DIR}")
                    else:
                        cmd.append(f"{pack_name}:{query_suite}")
                else:
                    cmd.append(query_suite)

            # Add custom query files if enabled
            custom_paths: list[str] = []
            if self._use_custom_queries:
                custom_queries = get_custom_queries_for_language(language)
                for custom_query in custom_queries:
                    custom_paths.append(str(custom_query))
                    cmd.append(str(custom_query))
                    logger.debug(f"Adding custom query: {custom_query}")

            # Add search path if specified
            if self.search_path:
                for path in self.search_path:
                    cmd.extend(["--search-path", path])
            else:
                # Add default search path for query packs
                pack_base = Path.home() / ".codeql" / "packages"
                if pack_base.exists():
                    cmd.extend(["--search-path", str(pack_base)])

            # Add additional options
            cmd.extend([
                "--sarif-add-baseline-file-info",  # Include baseline info
                "--sarif-add-snippets",  # Include code snippets
            ])

            returncode, stdout, stderr = await self.run_command(cmd)

            if returncode != 0 and custom_paths:
                # A broken custom query must not zero out the whole analysis:
                # retry with the standard suite alone and degrade custom coverage.
                retry_cmd = [a for a in cmd if a not in custom_paths]
                logger.warning(
                    "CodeQL analysis with custom queries failed; retrying standard suite only. "
                    f"Custom queries: {escape(', '.join(custom_paths))}. "
                    f"Stderr: {escape(stderr[:500] if stderr else 'None')}"
                )
                returncode, stdout, stderr = await self.run_command(retry_cmd)
                cmd = retry_cmd

            if returncode != 0:
                # Build error context
                error_context = {
                    "language": language,
                    "database_path": str(database_path),
                    "query_suite": query_suite,
                    "return_code": returncode,
                }

                # Parse common error patterns and provide suggestions
                suggestion = None
                if stderr:
                    stderr_lower = stderr.lower()
                    if "no queries found" in stderr_lower:
                        suggestion = f"No queries found for language '{language}'. Try downloading the query pack: codeql pack download {DEFAULT_QUERY_PACKS.get(language, 'codeql/<lang>-queries')}"
                    elif "database not found" in stderr_lower or "does not exist" in stderr_lower:
                        suggestion = "Database does not exist. Database creation may have failed."
                    elif "out of memory" in stderr_lower:
                        suggestion = "CodeQL ran out of memory during analysis. Try increasing max_memory_mb."
                    elif "timeout" in stderr_lower:
                        suggestion = "Analysis timed out. Try increasing timeout."

                logger.warning(
                    f"CodeQL analysis failed. "
                    f"Command: {escape(' '.join(cmd))}. "
                    f"Return code: {returncode}. "
                    f"Stderr: {escape(stderr[:1000] if stderr else 'None')}. "
                    f"Context: {error_context}. "
                    f"Suggestion: {suggestion or 'Check CodeQL logs for details.'}"
                )
                return None

            # Read and parse SARIF output
            if sarif_path.exists():
                with open(sarif_path, encoding="utf-8") as f:
                    return json.load(f)

            logger.warning(f"SARIF output file not found: {sarif_path}")
            return None

        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse SARIF output: {escape(str(e))}")
            return None
        except Exception as e:
            logger.error(
                f"CodeQL analysis exception: {type(e).__name__}: {escape(str(e))}. "
                f"Language: {language}, Database: {database_path}"
            )
            return None
        finally:
            # Cleanup SARIF file
            if sarif_path.exists():
                sarif_path.unlink()

    async def _ensure_query_pack(self, pack_name: str) -> bool:
        """
        Ensure a query pack is downloaded.

        Args:
            pack_name: Name of the query pack (e.g., 'codeql/python-queries').

        Returns:
            True if pack is available.
        """
        # Check cache first
        if pack_name in self._available_packs:
            return self._available_packs[pack_name]

        # Check if pack is already installed
        if await self._is_pack_installed(pack_name):
            self._available_packs[pack_name] = True
            return True

        # Auto-download if enabled
        if not self.auto_download_packs:
            logger.warning(
                f"Query pack '{pack_name}' is not installed and auto-download is disabled. "
                f"Run 'codeql pack download {pack_name}' manually."
            )
            self._available_packs[pack_name] = False
            return False

        logger.info(f"Downloading CodeQL query pack: {pack_name}")
        cmd = [
            self.codeql_path,
            "pack",
            "download",
            pack_name,
        ]

        try:
            returncode, stdout, stderr = await self.run_command(cmd)
            success = returncode == 0
            if success:
                logger.info(f"Successfully downloaded query pack: {pack_name}")
            else:
                logger.warning(
                    f"Failed to download query pack '{pack_name}': {stderr}"
                )
            self._available_packs[pack_name] = success
            return success
        except Exception as e:
            logger.error(f"Error downloading query pack '{pack_name}': {e}")
            self._available_packs[pack_name] = False
            return False

    async def _is_pack_installed(self, pack_name: str) -> bool:
        """
        Check if a query pack is already installed.

        Args:
            pack_name: Name of the query pack.

        Returns:
            True if pack is installed.
        """
        # Check default CodeQL pack installation location
        pack_base = Path.home() / ".codeql" / "packages"
        pack_dir = pack_base / pack_name.replace("/", os.sep if 'os' in dir() else "/")

        if pack_dir.exists():
            # Look for versioned directory
            versions = list(pack_dir.glob("*/"))
            return len(versions) > 0

        return False

    async def ensure_all_packs_for_language(self, language: str) -> bool:
        """
        Ensure all required packs for a language are downloaded.

        Args:
            language: CodeQL language name.

        Returns:
            True if all packs are available.
        """
        pack_name = DEFAULT_QUERY_PACKS.get(language)
        if not pack_name:
            logger.warning(f"No query pack defined for language: {language}")
            return False

        return await self._ensure_query_pack(pack_name)

    async def preload_common_packs(self) -> dict[str, bool]:
        """
        Pre-download commonly used query packs.

        Returns:
            Dict mapping pack names to download success status.
        """
        results = {}
        common_languages = ["python", "javascript", "java", "go"]

        logger.info("Preloading common CodeQL query packs...")

        for lang in common_languages:
            pack_name = DEFAULT_QUERY_PACKS.get(lang)
            if pack_name:
                success = await self._ensure_query_pack(pack_name)
                results[pack_name] = success

        successful = sum(1 for v in results.values() if v)
        total = len(results)
        logger.info(f"Preloaded {successful}/{total} CodeQL query packs")

        return results

    def get_pack_status(self) -> dict[str, bool]:
        """
        Get the cached status of query packs.

        Returns:
            Dict mapping pack names to availability status.
        """
        return self._available_packs.copy()

    async def _resolve_query_path(self, language: str, query_suite: str) -> str | None:
        """
        Resolve the path to query suite file.

        Args:
            language: CodeQL language name.
            query_suite: Query suite name (e.g., "javascript-security-extended").

        Returns:
            Resolved query suite path, or None if not found.
        """

        # Check for downloaded packs in default location
        pack_name = DEFAULT_QUERY_PACKS.get(language)
        if not pack_name:
            return None

        # Default CodeQL pack installation location
        pack_base = Path.home() / ".codeql" / "packages"

        # Find the pack directory (may have version subdirectory)
        pack_dir = pack_base / pack_name.replace("/", "/")
        if pack_dir.exists():
            # Look for versioned directory - prefer the newest installed version
            # (numeric compare: string sort would rank "1.9.0" above "1.10.0")
            def _version_key(p: Path):
                parts = []
                for seg in p.name.replace("-", ".").split("."):
                    parts.append((0, int(seg)) if seg.isdigit() else (1, seg))
                return parts

            versions = sorted(pack_dir.glob("*/"), key=_version_key, reverse=True)
            if versions:
                pack_version_dir = versions[0]
                # First, try to find the query suite file in codeql-suites directory
                suites_dir = pack_version_dir / "codeql-suites"
                if suites_dir.exists():
                    suite_file = suites_dir / f"{query_suite}.qls"
                    if suite_file.exists():
                        return str(suite_file)
                # Fallback to Security directory for individual queries
                security_dir = pack_version_dir / SECURITY_QUERY_DIR
                if security_dir.exists():
                    return str(security_dir)

        return None

    def _parse_sarif(
        self,
        sarif_output: dict[str, Any],
        source_path: Path,
    ) -> list[Finding]:
        """
        Parse SARIF output into Finding objects.

        Args:
            sarif_output: Parsed SARIF JSON.
            source_path: Path that was scanned.

        Returns:
            List of Finding objects.
        """
        findings = []

        runs = sarif_output.get("runs", [])

        for run in runs:
            tool = run.get("tool", {}).get("driver", {})
            tool_name = tool.get("name", "CodeQL")
            descriptors = {
                rule["id"]: rule for component in [tool, *run.get("tool", {}).get("extensions", [])]
                for rule in component.get("rules", []) if isinstance(rule, dict) and rule.get("id")
            }
            tool_version = tool.get("semanticVersion") or tool.get("version") or ""

            results = run.get("results", [])

            for result in results:
                finding = self._convert_sarif_result_to_finding(
                    result=result,
                    tool_name=tool_name,
                    source_path=source_path,
                )
                if finding:
                    finding.metadata["evidence_schema_version"] = EVIDENCE_SCHEMA_VERSION
                    finding.metadata["flow_evidence"] = []
                    descriptor = descriptors.get(finding.rule_id, {})
                    properties = descriptor.get("properties", {})
                    kind = properties.get("kind") or descriptor.get("kind")
                    # Some official SARIF omits query kind. In that case only
                    # explicitly allowlisted security taint rules are eligible.
                    known_taint = finding.rule_id in FLOW_RULE_CWES and (
                        kind == "path-problem" or (kind is None and "security" in properties.get("tags", []))
                    )
                    if str(tool_name).lower() == "codeql" and known_taint:
                        for thread_path in finding.metadata.get("flow_paths", []):
                            normalized = []
                            try:
                                for point in thread_path:
                                    parsed = urlparse(point["file"])
                                    if parsed.scheme not in ("", "file") or parsed.netloc:
                                        raise ValueError("Unsupported evidence URI")
                                    name = unquote(parsed.path)
                                    absolute = Path(name)
                                    if absolute.is_absolute():
                                        name = absolute.resolve().relative_to(source_path.resolve()).as_posix()
                                    normalized.append({"file": name, "line": point["line"]})
                            except (KeyError, TypeError, ValueError, OSError):
                                continue
                            record = build_codeql_flow_evidence(normalized, finding.rule_id, tool_version, source_path)
                            if record is not None and record["sink"] == {"file": finding.location.file, "line": finding.location.line}:
                                finding.metadata["flow_evidence"].append(record)
                    if not finding.metadata["flow_evidence"]:
                        finding.metadata["flow_limitations"] = ["no_validated_supported_taint_path"]
                    findings.append(finding)

        return findings

    def _convert_sarif_result_to_finding(
        self,
        result: dict[str, Any],
        tool_name: str,
        source_path: Path,
    ) -> Finding | None:
        """
        Convert a single SARIF result to a Finding.

        Args:
            result: Single result from SARIF output.
            tool_name: Name of the analysis tool.
            source_path: Path that was scanned.

        Returns:
            Finding object, or None if conversion fails.
        """
        try:
            # Extract rule ID
            rule_id = result.get("ruleId", "unknown")

            # Extract message
            message_obj = result.get("message", {})
            message = message_obj.get("text", "No description available")

            # Extract level/severity
            level = result.get("level", "warning").lower()
            severity = SEVERITY_MAP.get(level, SeverityLevel.MEDIUM)

            # Extract location
            locations = result.get("locations", [])
            if not locations:
                return None

            location_obj = locations[0].get("physicalLocation", {})
            artifact = location_obj.get("artifactLocation", {})
            region = location_obj.get("region", {})

            file_path = artifact.get("uri", "")
            if not file_path:
                return None

            # Normalize the finding sink exactly as flow-thread URIs are
            # normalized, before matching a qualified record to this location.
            parsed = urlparse(file_path)
            if parsed.scheme not in ("", "file") or parsed.netloc or parsed.query or parsed.fragment:
                return None  # Remote authorities are never local source evidence.
            file_path = unquote(parsed.path)
            if not file_path:
                return None
            if Path(file_path).is_absolute():
                try:
                    file_path = Path(file_path).resolve().relative_to(source_path.resolve()).as_posix()
                except ValueError:
                    pass  # Preserve an external alert; it cannot match local proof.

            location = CodeLocation(
                file=file_path,
                line=region.get("startLine", 1),
                column=region.get("startColumn"),
                end_line=region.get("endLine"),
                end_column=region.get("endColumn"),
                snippet=region.get("snippet", {}).get("text"),
            )

            # Extract tags and determine finding type
            properties = result.get("properties", {})
            tags = properties.get("tags", [])

            finding_type = FindingType.VULNERABILITY
            for tag in tags:
                if tag.lower() in TAG_TO_TYPE:
                    finding_type = TAG_TO_TYPE[tag.lower()]
                    break

            # Extract CWE and other references from rule metadata
            cwe = None
            owasp = None
            references = []

            related_rules = result.get("relatedRuleRules", [])
            if related_rules:
                for related in related_rules:
                    if related.get("id", "").startswith("CWE-"):
                        cwe = related["id"]

            # Extract from properties
            if "cwe" in properties:
                cwe = properties["cwe"]
            if "owasp" in properties:
                owasp = properties["owasp"]
            if "references" in properties:
                references = properties["references"]

            # Build title
            title = self._extract_title(rule_id, message)

            # Audit 2026-09 fix: extract source→sink dataflow information
            # from SARIF codeFlows. Previously the conversion dropped all
            # path data (metadata carried only sarif_level/tool_name), so
            # round_four._extract_codeql_dataflow_dict could never see
            # has_source=True — the CODEQL confirming-evidence dimension of
            # the multi-dim scorer was dead even with CodeQL installed.
            # Preserve independent threads; two single-location threads are
            # not a source->sink flow. Legacy display picks ONE thread only.
            flow_paths: list[list[dict[str, Any]]] = []
            for flow in result.get("codeFlows", []) or []:
                for thread_flow in flow.get("threadFlows", []) or []:
                    thread_path = []
                    for loc in thread_flow.get("locations", []) or []:
                        loc_obj = loc.get("location") or {}
                        phys = loc_obj.get("physicalLocation") or {}
                        region = phys.get("region") or {}
                        art = phys.get("artifactLocation") or {}
                        thread_path.append({
                            "file": art.get("uri"), "line": region.get("startLine"),
                            "message": loc_obj.get("message", {}).get("text", ""),
                        })
                    if thread_path:
                        flow_paths.append(thread_path)
            path_locations = next((p for p in flow_paths if len(p) >= 2), flow_paths[0] if flow_paths else [])
            has_dataflow = len(path_locations) >= 2
            # This is a legacy TOOL HINT; only the normalized adapter above
            # may validate semantics, locations, rule and source snapshot.
            sources = [path_locations[0]] if has_dataflow else []

            # Build finding
            finding = Finding(
                id=f"codeql-{uuid.uuid4().hex[:8]}",
                rule_id=rule_id,
                type=finding_type,
                severity=severity,
                confidence=0.85,  # CodeQL has high confidence by default
                title=title,
                description=message,
                location=location,
                source="codeql",
                cwe=cwe,
                owasp=owasp,
                references=references,
                tags=tags,
                metadata={
                    "sarif_level": level,
                    "tool_name": tool_name,
                    "has_dataflow": has_dataflow,
                    "sources": sources,
                    "path": path_locations,
                    "flow_paths": flow_paths,
                    "verification_status": "unverified",
                },
            )

            return finding

        except Exception:
            return None

    def _extract_title(self, rule_id: str, message: str) -> str:
        """Extract a short title from rule_id and message."""
        # Use the last part of rule_id as base title
        parts = rule_id.split("/")
        if len(parts) > 1:
            base_title = parts[-1]
        else:
            base_title = rule_id

        # Clean up
        base_title = base_title.replace("-", " ").replace("_", " ")
        base_title = " ".join(
            word.capitalize() for word in base_title.split()
        )

        # If message is short enough, use it directly
        if len(message) <= 80:
            return message

        return base_title

    async def resolve_queries(
        self,
        query_suite: str,
        language: str,
    ) -> list[str]:
        """
        Resolve a query suite to a list of query files.

        Args:
            query_suite: Query suite name.
            language: CodeQL language name.

        Returns:
            List of query file paths.
        """
        cmd = [
            self.codeql_path,
            "resolve",
            "queries",
            query_suite,
        ]

        try:
            returncode, stdout, stderr = await self.run_command(cmd)

            if returncode != 0:
                return []

            # Parse output - one query per line
            return [line.strip() for line in stdout.strip().split("\n") if line.strip()]

        except Exception:
            return []

    async def list_languages(self) -> list[str]:
        """
        List languages supported by the installed CodeQL version.

        Returns:
            List of supported language names.
        """
        cmd = [
            self.codeql_path,
            "resolve",
            "languages",
            "--format=json",
        ]

        try:
            returncode, stdout, stderr = await self.run_command(cmd)

            if returncode != 0:
                return self.supported_languages

            result = json.loads(stdout)
            return [lang.get("name", "").lower() for lang in result]

        except Exception:
            return self.supported_languages


# Register the engine
engine_registry.register(CodeQLEngine())
