"""Pydantic schemas for API requests and responses."""

from datetime import datetime, timezone
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic.functional_serializers import PlainSerializer

# Naive UTC datetimes are serialized with a trailing 'Z' so that JavaScript
# `new Date(...)` correctly interprets them as UTC rather than local time.
UtcDateTime = Annotated[
    datetime,
    PlainSerializer(
        lambda v: v.replace(tzinfo=timezone.utc).isoformat() if v else v,
        return_type=str,
        when_used="json",
    ),
]


# ============================================================================
# Enums
# ============================================================================

class ScanStatus(str):
    """Scan status constants."""
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanType(str):
    """Scan type constants."""
    FULL = "full"
    BASE = "base"
    INCREMENTAL = "incremental"


class SeverityLevel(str):
    """Severity level constants."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingStatus(str):
    """Finding status constants."""
    PENDING = "pending"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    CONDITIONAL = "conditional"


class PhaseName(str):
    """Scan phase names."""
    L1_PREPARATION = "L1_preparation"
    L1_ATTACK_SURFACE = "L1_attack_surface"
    L2_SEMGREP = "L2_semgrep"
    L2_CODEQL = "L2_codeql"
    L3_AGENT = "L3_agent"
    L3_ADJUDICATION = "L3_adjudication"
    REPORT_GENERATION = "report_generation"


# ============================================================================
# Scan Schemas
# ============================================================================

# Single source of truth for the default engine selection. Every code path
# that needs a fallback engine list (API schema, orchestrator fallback,
# zip-upload endpoint) must reference this constant — audit A6 found three
# divergent hardcoded copies, which silently skipped the AST engine on most
# paths.
DEFAULT_SCAN_ENGINES = ["semgrep", "codeql", "agent", "ast"]


class ScanConfig(BaseModel):
    """Scan configuration schema with all supported parameters.

    P14-01f: 添加 LLM 攻击面检测、可利用性验证、对抗性验证、增量扫描等配置参数.
    """
    # Engine selection
    engines: list[str] = Field(
        default_factory=lambda: list(DEFAULT_SCAN_ENGINES),
        description="List of engines to use"
    )

    # LLM 攻击面检测 (P14-01)
    llm_detect: bool = Field(
        default=False,
        description="Enable LLM-based attack surface detection"
    )
    static_only: bool = Field(
        default=False,
        description="Use only static detection (no LLM)"
    )

    # 可利用性验证 (P14-02)
    llm_verify: bool = Field(
        default=True,
        description="Enable exploitability verification"
    )

    # Full multi-round audit: drive the RoundController rounds 1-4
    # (recon / dataflow / evidence correlation / exploitability calibration)
    # instead of the default single Round-4 verification. Experimental:
    # rounds 1-3 additionally re-run semgrep and build their own candidates;
    # any failure falls back to the Round-4-only path.
    enable_full_rounds: bool = Field(
        default=False,
        description="Run the full 4-round audit via RoundController (experimental; falls back to Round-4 verification on failure)"
    )

    # 对抗性验证 (P14-04)
    adversarial: bool = Field(
        default=False,
        description="Enable adversarial verification"
    )
    adversarial_max_rounds: int = Field(
        default=5,
        ge=1,
        le=10,
        description="Maximum rounds for adversarial verification"
    )
    adversarial_round_timeout: int = Field(
        default=600,
        ge=30,
        le=600,
        description="Timeout per round in seconds (default: 10 minutes)"
    )

    # AI 补漏逻辑漏洞 (E5): opt-in supplement pass that asks the LLM to surface
    # logic flaws static tools miss (missing authz/auth bypass/IDOR/business
    # logic/complex injection) on entry-point-reachable code. Off by default to
    # avoid false-positive noise on existing scans.
    logic_vuln: bool = Field(
        default=False,
        description="Enable AI logic-vulnerability supplement pass (anti-FP: entry-scoped)",
    )

    # 增量扫描 (P14-06)
    incremental: bool = Field(
        default=False,
        description="Enable incremental scan mode"
    )
    base_ref: str = Field(
        default="HEAD~1",
        description="Base reference for incremental scan (e.g., HEAD~1)"
    )
    head_ref: str = Field(
        default="HEAD",
        description="Target reference for incremental scan (e.g., HEAD)"
    )

    # Agent settings
    agent_max_files: int = Field(
        default=50,
        ge=1,
        le=500,
        description="Maximum files for agent to analyze"
    )

    # P3: agent low-confidence `suspicious_code` entries are pulled out of the
    # reportable set by default (they were the bulk of false positives in the
    # first mini baseline: near-guaranteed FP, confidence 0.1-0.5). Set True
    # to keep them in the final findings as before.
    include_suspicious_findings: bool = Field(
        default=False,
        description="Report agent 'suspicious' low-confidence entries as findings (default: review queue only)",
    )

    # Phase 20 P-A1: attack-surface taskification — the L1 attack surface is
    # grouped into ≤ max_tasks risk-semantic audit tasks executed by the agent
    # engine as an isolated, checkpointable task pool. Projects without entry
    # points automatically fall back to the historical flat scan.
    task_split: bool = Field(
        default=True,
        description="Enable attack-surface taskified agent audit (P-A1, auto-fallback when no entry points)",
    )
    task_concurrency: int = Field(
        default=2,
        ge=1,
        le=8,
        description="Maximum audit tasks running concurrently in the agent task pool",
    )
    max_tasks: int = Field(
        default=8,
        ge=2,
        le=16,
        description="Maximum number of audit tasks the planner may produce",
    )

    # Agent engine hard timeout. Slow reasoning models (single LLM call can
    # run minutes) need far more than the historical 600s for a full file
    # budget; on timeout the agent now stops cooperatively and keeps its
    # already-completed findings instead of discarding them.
    agent_timeout: int = Field(
        default=600,
        ge=60,
        le=14400,
        description="Agent engine timeout in seconds (graceful stop keeps partial findings)",
    )
    agent_early_stop_patience: int = Field(
        default=30,
        ge=0,
        le=1000,
        description=(
            "Iterative audit loop: stop after N consecutive files without "
            "new findings (0 disables early stop)"
        ),
    )
    agent_max_steps: int = Field(
        default=40,
        ge=4,
        le=200,
        description="Agent session: max LLM rounds per audit task (native tool calling)",
    )
    agent_token_budget: int = Field(
        default=150000,
        ge=10000,
        le=2000000,
        description="Agent session: token budget per task (soft landing, then hard stop)",
    )
    agent_sweep_chunk: int = Field(
        default=10,
        ge=1,
        le=50,
        description="Agent session: files per unassigned-sweep session",
    )
    engine_stop_grace: int = Field(
        default=300,
        ge=30,
        le=3600,
        description="Grace window in seconds for an engine to return partial results after its timeout fires",
    )

    # Phase 20 P-A2: applicability gate — vulnerability classes without their
    # prerequisite surface (no auth mechanism, no HTTP, no crypto API probed…)
    # are cut from agent focus, merged into semgrep's rule exclusions, and
    # their findings routed to the review queue. Fail-open: uncertain classes
    # stay applicable.
    applicability_gate: bool = Field(
        default=True,
        description="Enable per-vulnerability-class applicability gating (P-A2, fail-open)",
    )
    include_gated_findings: bool = Field(
        default=False,
        description="Report findings of gate-not-applicable classes as findings (default: review queue only)",
    )

    # LLM model
    model: str = Field(
        default="deepseek-chat",
        description="LLM model to use for AI-based features"
    )

    # Test file filtering
    skip_tests: bool = Field(
        default=False,
        description="Skip test files during scanning"
    )


class TokenInfo(BaseModel):
    """Token consumption information."""
    used: int = 0
    budget: int = 100000
    percent: float = 0.0

    @classmethod
    def calculate(cls, used: int, budget: int) -> "TokenInfo":
        """Calculate token percentage."""
        return cls(used=used, budget=budget, percent=(used / budget * 100) if budget > 0 else 0)


class FindingSummary(BaseModel):
    """Summary of findings by severity."""
    total: int = 0
    verified: int = 0
    false_positive: int = 0
    by_severity: dict[str, int] = Field(default_factory=lambda: {
        "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0
    })


class PhaseInfo(BaseModel):
    """Information about a scan phase."""
    name: str
    status: str
    progress_percent: int = 0
    duration_seconds: float | None = None
    findings: int = 0
    tokens_used: int = 0


class ScanProgressResponse(BaseModel):
    """Detailed scan progress response."""
    scan_id: int
    status: str
    progress_percent: int
    current_phase: str | None = None
    current_step: str | None = None
    current_engine: str | None = None

    # File statistics
    total_files: int = 0
    indexed_files: int = 0
    analyzed_files: int = 0
    files_with_findings: int = 0

    # Engine statistics
    engines: dict[str, Any] = Field(default_factory=dict)

    # Token statistics
    tokens: TokenInfo = Field(default_factory=TokenInfo)

    # Finding statistics
    findings: FindingSummary = Field(default_factory=FindingSummary)

    # Phase details
    phases: list[PhaseInfo] = Field(default_factory=list)

    # Concurrency status (populated from latest concurrency_update events)
    concurrency: dict[str, dict[str, Any]] = Field(default_factory=dict)

    # Time information
    started_at: UtcDateTime | None = None
    estimated_completion: UtcDateTime | None = None


class AgentConversationMessage(BaseModel):
    """A single message in agent conversation."""
    turn: int
    role: str  # user, assistant, system, critic, verifier
    message: str
    reasoning: str | None = None
    action: str | None = None
    tool_name: str | None = None
    tool_input: dict | None = None
    tokens: int | None = None
    tokens_input: int | None = None
    tokens_output: int | None = None


class AdversarialStatus(BaseModel):
    """Status of adversarial verification."""
    active: bool = False
    round: int = 0
    max_rounds: int = 5
    current_findings: int = 0
    verifying_finding_id: str | None = None


class AgentConversationResponse(BaseModel):
    """Agent conversation response."""
    scan_id: int
    phase: str | None = None
    current_file: dict | None = None
    conversation: list[AgentConversationMessage] = Field(default_factory=list)
    adversarial_status: AdversarialStatus = Field(default_factory=AdversarialStatus)


class CurrentFileResponse(BaseModel):
    """Current file being scanned."""
    scan_id: int
    current_file: dict | None = None
    file_preview: dict | None = None
    agent_actions_on_file: list[dict] = Field(default_factory=list)


class ScanBase(BaseModel):
    """Base scan schema."""
    name: str = Field(..., min_length=1, max_length=255, description="Scan task name")
    source_type: str = Field(..., pattern="^(local|git|zip)$", description="Source type")
    source_path: str = Field(..., description="Source path or URL")
    branch: str | None = Field(None, description="Git branch (for git sources)")
    scan_type: str = Field(..., pattern="^(full|base|incremental)$")
    config: ScanConfig = Field(
        default_factory=ScanConfig,
        description="Scan configuration parameters"
    )

    @field_validator("source_path")
    @classmethod
    def validate_local_source_path(cls, v: str, info: ValidationInfo) -> str:
        """Audit 2026-09 fix: restrict local source_path scans.

        A security scanner that mirrors arbitrary server paths back into
        reports is itself a vulnerability. ``local`` scans must point to an
        existing directory, must not be a sensitive system path, and — when
        ``DEEPVULN_WEB_LOCAL_SCAN_ROOTS`` is configured — must resolve under
        one of the allowed roots. ``zip`` scans must point at an actual
        ``.zip`` file (the server-side upload product); a ``zip`` scan whose
        source_path is a plain directory bypassed every check below and made
        the orchestrator scan arbitrary server paths.
        """
        if info.data.get("source_type") == "zip":
            sp = v.strip()
            if not sp:
                raise ValueError("zip source_path 不能为空")
            from pathlib import Path

            if not sp.lower().endswith(".zip"):
                raise ValueError(
                    f"zip source_path 必须指向 .zip 文件（上传产物），收到: '{sp}'。"
                    f"如需扫描服务器目录请使用 local 类型（受扫描根目录约束）"
                )
            if not Path(sp).is_file():
                raise ValueError(f"zip source_path 不存在或不是文件: '{sp}'")
            return v

        if info.data.get("source_type") != "local":
            return v

        sp = v.strip()
        if not sp:
            raise ValueError("local source_path 不能为空")

        from pathlib import Path

        p = Path(sp).expanduser()
        try:
            resolved = p.resolve()
        except Exception as exc:  # pragma: no cover - OS edge cases
            raise ValueError(f"local source_path 无法解析: {sp}") from exc

        # Sensitive system paths — deny even without an allowlist. The list
        # is intentionally minimal: anything broader (/opt, /home, /var…)
        # would break legitimate self-hosted deployments; strict deployments
        # should set DEEPVULN_WEB_LOCAL_SCAN_ROOTS instead.
        denied = {
            "/etc", "/proc", "/sys", "/dev", "/boot", "/root", "/tmp",
            "/private", "/var", "/run", "/Users",
        }
        if any(str(resolved) == d or str(resolved).startswith(d + "/") for d in denied):
            raise ValueError(
                f"local source_path 指向敏感系统路径: '{sp}' 不允许扫描"
            )

        if not resolved.is_dir():
            raise ValueError(f"local source_path 不存在或不是目录: '{sp}'")

        # Optional allowlist (DEEPVULN_WEB_LOCAL_SCAN_ROOTS).
        from src.web.core.config import get_web_settings

        roots = get_web_settings().local_scan_roots_list
        if roots:
            if not any(
                resolved == Path(r).resolve() or resolved.is_relative_to(Path(r).resolve())
                for r in roots
            ):
                raise ValueError(
                    f"local source_path '{sp}' 不在允许的扫描根目录内 "
                    f"(DEEPVULN_WEB_LOCAL_SCAN_ROOTS: {', '.join(roots)})"
                )

        return v

    @model_validator(mode="after")
    def validate_git_source_path(self) -> "ScanBase":
        """当 source_type=git 时，校验 source_path 必须是有效格式。"""
        if self.source_type == "git":
            sp = self.source_path.strip()
            if sp.startswith(("http://", "https://", "git@", "ssh://")):
                return self
            # 允许 owner/repo 短格式（如 bytedance/deer-flow）
            import re
            if re.match(r"^[a-zA-Z0-9_.\-]+/[a-zA-Z0-9_.\-]+$", sp):
                return self
            raise ValueError(
                f"git source_path 必须是完整 URL（https://github.com/owner/repo）"
                f"或 owner/repo 短格式，收到: '{sp}'"
            )
        return self


class ScanCreate(ScanBase):
    """Schema for creating a scan."""
    pass


class ScanResponse(BaseModel):
    """Schema for scan response."""
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    source_type: str
    source_path: str
    branch: str | None = None
    status: str
    scan_type: str
    config: ScanConfig | None = None
    current_phase: str | None = None
    progress_percent: int = 0

    # Statistics
    total_files: int = 0
    analyzed_files: int | None = 0
    findings_count: int = 0
    tokens_used: int = 0
    token_usage: dict | None = None  # P14-05: 详细词元使用统计

    # Severity breakdown
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    verified_count: int = 0
    false_positive_count: int = 0

    # P14-01/05/06: 扩展字段
    attack_surface: dict | None = None  # P14-01: 攻击面统计
    adjudication_summary: dict | None = None  # P14-03: 仲裁摘要
    adversarial_summary: dict | None = None  # P14-04: 对抗性摘要
    incremental_stats: dict | None = None  # P14-06: 增量扫描统计

    # Agent analysis detail
    agent_analyzed_files: list[str] | None = None

    # Timestamps
    created_at: UtcDateTime
    started_at: UtcDateTime | None = None
    completed_at: UtcDateTime | None = None


class ScanListResponse(BaseModel):
    """Schema for paginated scan list."""
    items: list[ScanResponse]
    total: int
    page: int
    page_size: int


# ============================================================================
# Finding Schemas
# ============================================================================

class FindingBase(BaseModel):
    """Base finding schema."""
    vuln_type: str
    severity: str
    confidence: float | None = None
    file_path: str
    line_start: int | None = None
    line_end: int | None = None
    function_name: str | None = None
    title: str
    description: str | None = None
    evidence: str | None = None
    remediation: str | None = None


class FindingCreate(FindingBase):
    """Schema for creating a finding."""
    pass


class FindingUpdate(BaseModel):
    """Schema for updating a finding."""
    status: str
    extra_metadata: dict | None = None


class FindingResponse(FindingBase):
    """Schema for finding response."""
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    engine: str
    status: str
    cpg_path: dict | None = None
    extra_metadata: dict | None = None
    created_at: UtcDateTime


class FindingListResponse(BaseModel):
    """Schema for paginated finding list."""
    items: list[FindingResponse]
    total: int
    page: int
    page_size: int


# ============================================================================
# Event Schemas
# ============================================================================

class ScanEventResponse(BaseModel):
    """Schema for scan event response."""
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    event_type: str
    event_level: str = "info"
    message: str | None = None
    details: dict | None = None
    engine_name: str | None = None

    # Agent fields
    agent_turn: int = 0
    agent_role: str | None = None
    agent_message: str | None = None

    # File fields
    file_path: str | None = None
    file_index: int = 0
    file_total: int = 0

    # Token fields
    tokens_used: int = 0

    created_at: UtcDateTime


class ScanEventListResponse(BaseModel):
    """Schema for paginated event list."""
    items: list[ScanEventResponse]
    total: int
    page: int
    page_size: int


# ============================================================================
# Control Response Schemas
# ============================================================================

class PauseScanResponse(BaseModel):
    """Response for pause scan request."""
    scan_id: int
    status: str
    checkpoint_saved: bool
    paused_at: UtcDateTime
    current_phase: str | None = None
    can_resume: bool


class ResumeScanResponse(BaseModel):
    """Response for resume scan request."""
    scan_id: int
    status: str
    resumed_from_phase: str | None = None
    resumed_at: UtcDateTime
    task_id: str
    skip_phases: list[str] = []


class CancelScanResponse(BaseModel):
    """Response for cancel scan request."""
    scan_id: int
    status: str
    cancelled_at: UtcDateTime
    cleanup_started: bool


class ScanStatusResponse(BaseModel):
    """Response for scan status query with available actions."""
    scan_id: int
    status: str
    progress_percent: int
    current_phase: str | None = None
    available_actions: list[str]
    can_pause: bool
    can_resume: bool
    can_cancel: bool


# ============================================================================
# WebSocket Event Schemas
# ============================================================================

class WebSocketEvent(BaseModel):
    """Schema for WebSocket events."""
    type: str
    message: str | None = None
    data: dict | None = None
    tokens_used: int | None = None
    timestamp: UtcDateTime | None = None
