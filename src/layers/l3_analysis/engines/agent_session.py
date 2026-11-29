"""Native-tool-calling audit agent session — the "real agent" execution unit.

One session audits one task (a bounded file set with a vulnerability focus).
The LLM drives the whole audit through native OpenAI-style function calling:
it decides which files to read, what to grep, which call chains and attack
paths to pull, and when to submit findings. The host only executes tools
(read-only, path-validated) and enforces budget fuses.

Budget fuses (both soft and hard):
- ``max_steps``: cap on LLM rounds. Near the cap a wrap-up reminder is
  injected ("submit now"); past it the session ends with whatever findings
  the final rounds produced.
- ``token_budget``: same ladder on cumulative session tokens.

Design notes:
- All tools are read-only. Paths are resolved against ``source_path``;
  traversal, absolute-outside, and symlink escapes are rejected.
- Tool results are size-capped at the source; the oldest oversized tool
  messages are elided when history exceeds ``history_char_budget``.
- ``LLMRateLimitError`` propagates so the global concurrency manager can
  adapt; other LLM errors get one in-session retry per round, then the
  session raises and the caller degrades to the single-round path.
"""

import asyncio
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.core.exceptions.llm import LLMError, LLMRateLimitError
from src.core.logger.logger import get_logger
from src.core.utils.json_parser import robust_json_loads
from src.layers.l3_analysis.engines.file_chunks import chunk_summary

# Directory names never entered by grep/list_dir (mirrors engine discovery).
_SKIP_DIRECTORIES = {
    "node_modules", "venv", ".venv", "env", ".env",
    "__pycache__", ".git", ".svn", ".hg",
    "dist", "build", "target", "out", "bin",
    "vendor", "third_party", "thirdparty",
    ".tox", ".pytest_cache", ".mypy_cache",
}

# Text-ish suffixes grep will open; everything else is skipped as binary.
_TEXT_SUFFIXES = {
    ".py", ".go", ".java", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".rb", ".php", ".cs", ".rs", ".c", ".h", ".cpp", ".hpp", ".cc",
    ".html", ".htm", ".css", ".scss", ".vue", ".svelte",
    ".sql", ".sh", ".bash", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".json", ".xml", ".env", ".properties", ".txt", ".md", ".jsp", ".proto",
}

_MAX_READ_CHARS = 64_000
_MAX_READ_LINES = 400
_GREP_DEFAULT_MAX = 50
_GREP_HARD_MAX = 200
_ATTACK_PATH_LIMIT = 5
_HISTORY_CHAR_BUDGET = 240_000

_WRAP_UP_STEP_MARGIN = 3          # inject reminder this many steps before cap
_WRAP_UP_TOKEN_RATIO = 0.8        # ... or at this fraction of token budget
_GRACE_ROUNDS_AFTER_WRAP_UP = 3   # hard stop this many rounds after reminder
_RATE_LIMIT_MAX_BACKOFFS = 3      # rate-limit backoffs per round (MERO-22 probe)


@dataclass
class AgentSessionResult:
    """Outcome of one agent session; raw dicts, engine converts to Findings."""

    findings: list[dict[str, Any]] = field(default_factory=list)
    suspicious_code: list[dict[str, Any]] = field(default_factory=list)
    summary: str | None = None
    security_score: float | None = None
    steps: int = 0
    tokens: int = 0
    tool_calls: int = 0
    stop_reason: str = "submitted"  # submitted | step_cap | token_cap | stopped | content_fallback | submission_invalid
    tool_stats: dict[str, int] = field(default_factory=dict)
    # -- MERO-22 stage-1 process ledger -------------------------------------
    #: Per-LLM-round records: {step, prompt_tokens, completion_tokens,
    #: total_tokens, attempts, retried, error}. Failures/retries live here,
    #: so the token ledger can itemize them separately.
    call_log: list[dict[str, Any]] = field(default_factory=list)
    #: Per-tool-call records: {name, args (sanitized), output_chars}.
    tool_log: list[dict[str, Any]] = field(default_factory=list)
    #: path -> {"ranges": [[start, end], ...], "lines_read": n} reconstructed
    #: from read_file calls — the session's *actual* analysis scope.
    file_coverage: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: Raw submissions that failed the candidate contract (kept verbatim for
    #: FN attribution; never converted into placeholder Findings).
    invalid_candidates: list[dict[str, Any]] = field(default_factory=list)
    #: Whether the one-shot "complete your fields" re-ask was used.
    reask_used: bool = False


# ---------------------------------------------------------------------------
# Tool schemas (OpenAI function-calling format)
# ---------------------------------------------------------------------------

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": (
                "读取仓库内一个文件的内容（带行号）。默认返回前 400 行；"
                "大文件请用 start_line/end_line 分段读取。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "仓库相对路径，如 app/views.py"},
                    "start_line": {"type": "integer", "description": "起始行（1-based，含）"},
                    "end_line": {"type": "integer", "description": "结束行（含）"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "grep",
            "description": (
                "在仓库内正则搜索，返回 文件:行号:内容。用于找危险调用点、"
                "配置项、函数引用等。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "正则表达式"},
                    "glob": {"type": "string", "description": "可选，限定文件名后缀，如 .py"},
                    "max_results": {"type": "integer", "description": "默认 50，上限 200"},
                },
                "required": ["pattern"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_dir",
            "description": "列出仓库内一个目录的内容（单层，目录/文件/大小）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "仓库相对目录路径，默认根目录"},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_call_chain",
            "description": (
                "查询某文件中某函数的调用链（谁调用了它/它调用了谁）。"
                "判断参数是否用户可控的关键证据。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "file": {"type": "string", "description": "仓库相对路径"},
                    "function": {"type": "string", "description": "函数名"},
                },
                "required": ["file", "function"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_attack_paths",
            "description": (
                "查询 CPG 预计算的攻击路径（入口→危险函数的数据流）。"
                "可按文件范围过滤。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "file": {"type": "string", "description": "可选，仓库相对路径作为查询范围"},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_findings",
            "description": (
                "提交审计结论并结束任务。findings 数组的条目格式与单文件审计"
                "完全一致，另需带 file 字段标注漏洞所在文件（仓库相对路径）。"
                "没有发现漏洞时提交空数组。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "findings": {
                        "type": "array",
                        "description": "确认的漏洞列表",
                        "items": {"type": "object"},
                    },
                    "suspicious_code": {
                        "type": "array",
                        "description": "可疑但未确认的代码（可选）",
                        "items": {"type": "object"},
                    },
                    "summary": {"type": "string", "description": "整体评估（中文，可选）"},
                    "security_score": {"type": "number", "description": "1-10 安全评分（可选）"},
                },
                "required": ["findings"],
            },
        },
    },
]


# ---------------------------------------------------------------------------
# Tool execution
# ---------------------------------------------------------------------------

#: Args keys worth keeping in the per-tool-call ledger (bounded, no payloads).
_LEDGER_ARG_KEYS = ("path", "start_line", "end_line", "pattern", "glob",
                    "max_results", "file", "function")


def _sanitize_tool_args(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Bounded arg snapshot for the process ledger (no content payloads)."""
    out: dict[str, Any] = {"tool": name}
    for key in _LEDGER_ARG_KEYS:
        if key in args and args[key] is not None:
            val = args[key]
            out[key] = str(val)[:200]
    return out


class ToolBox:
    """Read-only, path-validated tool implementations."""

    def __init__(self, source_path: Path, cpg_provider: Any = None, logger=None) -> None:
        self.source_path = Path(source_path).resolve()
        self.cpg_provider = cpg_provider
        self.logger = logger or get_logger(__name__)

    # -- path safety ---------------------------------------------------------

    def resolve_repo_path(self, rel: str) -> Path | None:
        """Resolve a repo-relative path; None when it escapes the repo."""
        rel = (rel or "").strip().replace("\\", "/")
        if not rel or rel.startswith(("/", "~")) or ".." in rel.split("/"):
            return None
        try:
            candidate = (self.source_path / rel).resolve()
            candidate.relative_to(self.source_path)
        except (ValueError, OSError):
            return None
        return candidate

    # -- tools -----------------------------------------------------------------

    def read_file(self, path: str, start_line: int | None = None,
                  end_line: int | None = None) -> str:
        target = self.resolve_repo_path(path)
        if target is None or not target.is_file():
            return f"ERROR: 文件不存在或路径非法: {path}"
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            return f"ERROR: 读取失败: {e}"

        lines = text.splitlines()
        total = len(lines)
        start = max(1, int(start_line or 1))
        end = min(total, int(end_line or total)) if end_line else min(total, start + _MAX_READ_LINES - 1)
        end = min(end, start + _MAX_READ_LINES - 1)

        chunk = lines[start - 1:end]
        body = "\n".join(
            f"{i:>5} | {ln}" for i, ln in zip(range(start, start + len(chunk)), chunk)
        )
        if len(body) > _MAX_READ_CHARS:
            body = body[:_MAX_READ_CHARS] + "\n... [截断：超过单次读取上限]"
        footer = ""
        if end < total:
            footer = f"\n[文件共 {total} 行，本次显示 {start}-{end}；继续读请指定 start_line={end + 1}]"
        return body + footer

    def list_dir(self, path: str | None = None) -> str:
        target = self.source_path if not path else self.resolve_repo_path(path)
        if target is None or not target.is_dir():
            return f"ERROR: 目录不存在或路径非法: {path}"
        entries = []
        try:
            children = sorted(target.iterdir(), key=lambda p: (p.is_file(), p.name.lower()))
        except OSError as e:
            return f"ERROR: 列目录失败: {e}"
        for child in children[:200]:
            if child.name in _SKIP_DIRECTORIES or child.name.startswith("."):
                continue
            try:
                size = child.stat().st_size
            except OSError:
                size = 0
            entries.append(f"{'[dir] ' if child.is_dir() else '      '}{child.name}"
                           + ("" if child.is_dir() else f"  ({size} B)"))
        return "\n".join(entries) or "(空目录)"

    def grep(self, pattern: str, glob: str | None = None,
             max_results: int | None = None) -> str:
        try:
            rx = re.compile(pattern)
        except re.error as e:
            return f"ERROR: 非法正则: {e}"
        limit = min(int(max_results or _GREP_DEFAULT_MAX), _GREP_HARD_MAX)
        suffix = glob.strip().lower() if glob else None
        if suffix and not suffix.startswith("."):
            suffix = "." + suffix

        hits: list[str] = []
        scanned = 0
        for path in sorted(self.source_path.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(self.source_path).parts
            if any(p in _SKIP_DIRECTORIES for p in rel_parts):
                continue
            if path.suffix.lower() not in _TEXT_SUFFIXES:
                continue
            if suffix and path.suffix.lower() != suffix:
                continue
            scanned += 1
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = path.relative_to(self.source_path).as_posix()
            for lineno, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{rel}:{lineno}: {line.strip()[:200]}")
                    if len(hits) >= limit:
                        break
            if len(hits) >= limit:
                break
        if not hits:
            return f"（在 {scanned} 个文件中未命中）"
        more = "" if len(hits) < limit else f"\n... [已达 {limit} 条上限，可缩小范围或加 glob]"
        return "\n".join(hits) + more

    def get_call_chain(self, file: str, function: str) -> str:
        from src.layers.l3_analysis.task.context_builder import ContextBuilder

        builder = ContextBuilder()
        chain = builder.analyze_call_chain(
            source_path=self.source_path,
            file_path=file,
            function_name=function,
        )
        if chain is None:
            return f"（未找到 {file} 中的函数 {function} 或无调用信息）"
        formatted = builder._format_call_chain(chain)
        return formatted or "（该函数无调用者/被调用者信息）"

    def get_attack_paths(self, file: str | None = None) -> str:
        if self.cpg_provider is None:
            return "（CPG 分析不可用）"
        scope = self.source_path
        if file:
            target = self.resolve_repo_path(file)
            if target is None:
                return f"ERROR: 路径非法: {file}"
            scope = target.parent
        try:
            paths = self.cpg_provider.get_attack_paths(source_path=scope)
        except Exception as e:  # noqa: BLE001 — optional evidence, never fatal
            return f"（攻击路径查询失败: {e}）"
        if not paths:
            return "（该范围内无预计算攻击路径）"
        out = [f"共 {len(paths)} 条攻击路径，显示前 {_ATTACK_PATH_LIMIT} 条："]
        for p in paths[:_ATTACK_PATH_LIMIT]:
            out.append(f"- {getattr(p, 'description', '') or getattr(p, 'path', p)}"
                       f"（confidence={getattr(p, 'confidence', '?')}）")
        return "\n".join(out)

    def execute(self, name: str, args: dict[str, Any]) -> str:
        """Dispatch one tool call; unknown names return an error string."""
        try:
            if name == "read_file":
                return self.read_file(args.get("path", ""),
                                      args.get("start_line"), args.get("end_line"))
            if name == "grep":
                return self.grep(args.get("pattern", ""), args.get("glob"),
                                 args.get("max_results"))
            if name == "list_dir":
                return self.list_dir(args.get("path"))
            if name == "get_call_chain":
                return self.get_call_chain(args.get("file", ""), args.get("function", ""))
            if name == "get_attack_paths":
                return self.get_attack_paths(args.get("file"))
            return f"ERROR: 未知工具 {name}"
        except Exception as e:  # noqa: BLE001 — tool errors feed back to the LLM
            self.logger.warning(f"Agent tool {name} failed: {e}")
            return f"ERROR: 工具执行失败: {e}"


# ---------------------------------------------------------------------------
# The session loop
# ---------------------------------------------------------------------------

class AgentSession:
    """One tool-calling audit session over one task."""

    def __init__(
        self,
        source_path: Path,
        llm: Any,
        task_brief: str,
        llm_manager: Any = None,
        cpg_provider: Any = None,
        max_steps: int = 40,
        token_budget: int = 150_000,
        logger=None,
        stop_check: Callable[[], bool] | None = None,
    ) -> None:
        self.source_path = Path(source_path)
        self.llm = llm
        self.llm_manager = llm_manager
        self.task_brief = task_brief
        self.max_steps = max(4, max_steps)
        self.token_budget = max(10_000, token_budget)
        self.logger = logger or get_logger(__name__)
        self.stop_check = stop_check or (lambda: False)
        self.toolbox = ToolBox(source_path=source_path, cpg_provider=cpg_provider,
                               logger=self.logger)

    async def run(self) -> AgentSessionResult:
        from src.layers.l3_analysis.prompts.security_audit import (
            build_agent_system_prompt,
        )

        result = AgentSessionResult()
        system_prompt = build_agent_system_prompt()
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": self.task_brief},
        ]
        wrap_up_injected = False
        rounds_since_wrap_up = 0
        # MERO-22: set after a re-ask; the next submit_findings then REPLACES
        # the merged result instead of appending to it (idempotent resubmit).
        awaiting_resubmission = False

        while result.steps < self.max_steps:
            if self.stop_check():
                result.stop_reason = "stopped"
                break

            # Soft landing: near either fuse, demand submission once.
            near_step_cap = result.steps >= self.max_steps - _WRAP_UP_STEP_MARGIN
            near_token_cap = result.tokens >= int(self.token_budget * _WRAP_UP_TOKEN_RATIO)
            if (near_step_cap or near_token_cap) and not wrap_up_injected:
                wrap_up_injected = True
                messages.append({
                    "role": "user",
                    "content": (
                        "⚠️ 预算即将耗尽。请立即基于已获取的信息调用 submit_findings "
                        "提交结论（没有发现就提交空数组），不要再发起新的探索。"
                    ),
                })
            if wrap_up_injected:
                rounds_since_wrap_up += 1
                if rounds_since_wrap_up > _GRACE_ROUNDS_AFTER_WRAP_UP:
                    result.stop_reason = (
                        "token_cap" if near_token_cap else "step_cap"
                    )
                    break

            call_record: dict[str, Any] = {"step": result.steps + 1, "attempts": []}
            response = await self._call_llm(messages, call_record)
            result.steps += 1
            result.tokens += response.usage.total_tokens
            usage = response.usage
            call_record.update(
                {
                    "prompt_tokens": getattr(usage, "prompt_tokens", 0),
                    "completion_tokens": getattr(usage, "completion_tokens", 0),
                    "total_tokens": getattr(usage, "total_tokens", 0),
                    "retried": any(a.get("error") for a in call_record["attempts"]),
                }
            )
            call_record.pop("attempts")
            result.call_log.append(call_record)

            if response.tool_calls:
                messages.append({
                    "role": "assistant",
                    "content": response.content or "",
                    "tool_calls": response.tool_calls,
                })
                submitted = False
                for tc in response.tool_calls:
                    result.tool_calls += 1
                    fn = tc["function"]
                    name = fn.get("name", "")
                    args = self._parse_args(fn.get("arguments", "{}"))
                    if args is None:
                        # Malformed JSON arguments must never be executed or
                        # (for submit_findings) trusted as an empty
                        # submission — a parse failure used to end the
                        # session as "submitted 0 findings", i.e. a silent
                        # false-negative verdict. Feed the error back instead.
                        messages.append({
                            "role": "tool",
                            "tool_call_id": tc.get("id", ""),
                            "content": (
                                "错误：工具参数不是合法 JSON，未执行。"
                                "请用有效的 JSON 参数重新调用。"
                            ),
                        })
                        continue
                    if name == "submit_findings":
                        submitted = self._handle_submission(
                            result, args, messages, tc.get("id", ""),
                            awaiting_resubmission,
                        )
                        awaiting_resubmission = (
                            result.reask_used and not submitted
                        )
                        if submitted:
                            if result.stop_reason != "submission_invalid":
                                result.stop_reason = "submitted"
                            break
                        # Re-ask in flight: keep looping (the tool response
                        # message was appended by _handle_submission).
                        continue
                    output = self.toolbox.execute(name, args)
                    result.tool_stats[name] = result.tool_stats.get(name, 0) + 1
                    result.tool_log.append(
                        {"name": name, "args": _sanitize_tool_args(name, args),
                         "output_chars": len(output)}
                    )
                    self._record_coverage(result, name, args)
                    self.logger.debug(
                        f"AgentSession tool {name}({str(args)[:120]}) -> "
                        f"{len(output)} chars"
                    )
                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc.get("id", ""),
                        "content": output,
                    })
                if submitted:
                    break
                self._compact_history(messages)
                continue

            # Plain content without tool calls: treat as the final answer.
            findings, suspicious, summary, score = self._parse_content_answer(
                response.content or ""
            )
            if findings is not None:
                result.findings.extend(findings)
                result.suspicious_code.extend(suspicious)
                result.summary = result.summary or summary
                result.security_score = result.security_score or score
                result.stop_reason = "content_fallback"
                break

            # Unparseable plain content: nudge once, then give up gracefully.
            messages.append({"role": "assistant", "content": response.content or ""})
            messages.append({
                "role": "user",
                "content": "请调用 submit_findings 工具提交结论（JSON 格式）。",
            })
        else:
            result.stop_reason = "step_cap"

        self.logger.info(
            f"AgentSession done: reason={result.stop_reason} steps={result.steps} "
            f"tokens={result.tokens} tools={result.tool_calls} "
            f"findings={len(result.findings)} stats={result.tool_stats}"
        )
        return result

    # -- internals -----------------------------------------------------------

    def _handle_submission(
        self,
        result: AgentSessionResult,
        args: dict[str, Any],
        messages: list[dict[str, Any]],
        tool_call_id: str,
        awaiting_resubmission_flag: bool,
    ) -> bool:
        """Merge a submit_findings call, enforcing the candidate contract.

        Returns True when the session may end ("submitted"). Invalid
        candidates trigger exactly one re-ask (fields completed on the next
        submission); when no re-ask budget remains they stay only in
        ``invalid_candidates`` (raw output preserved for FN attribution) and
        the session still ends as submitted — never inventing findings from
        placeholders.
        """
        from src.layers.l3_analysis.engines.candidate_contract import (
            validate_candidate,
        )

        findings = [i for i in (args.get("findings") or []) if isinstance(i, dict)]
        suspicious = [i for i in (args.get("suspicious_code") or []) if isinstance(i, dict)]

        ok_findings: list[dict] = []
        bad_findings: list[tuple[dict, list[str]]] = []
        for item in findings:
            valid, missing, _ev = validate_candidate(item, strict=False)
            (ok_findings if valid else bad_findings).append(
                item if valid else (item, missing)
            )
        ok_susp: list[dict] = []
        bad_susp: list[tuple[dict, list[str]]] = []
        for item in suspicious:
            valid, missing, _ev = validate_candidate(item, strict=True)
            (ok_susp if valid else bad_susp).append(
                item if valid else (item, missing)
            )

        if awaiting_resubmission_flag:
            # Resubmission replaces the previous partial merge wholesale.
            result.findings = ok_findings
            result.suspicious_code = ok_susp
            result.invalid_candidates = []
        else:
            result.findings.extend(ok_findings)
            result.suspicious_code.extend(ok_susp)

        for item, missing in bad_findings:
            result.invalid_candidates.append(
                {"kind": "finding", "missing_fields": missing, "raw": item}
            )
        for item, missing in bad_susp:
            result.invalid_candidates.append(
                {"kind": "suspicious_code", "missing_fields": missing, "raw": item}
            )

        if args.get("summary"):
            result.summary = args["summary"]
        if args.get("security_score") is not None:
            try:
                result.security_score = float(args["security_score"])
            except (TypeError, ValueError):
                pass

        all_bad = bad_findings + bad_susp
        if not all_bad:
            return True

        # One re-ask, only while budget allows it. After the re-ask budget is
        # gone, invalid candidates are final (recorded, not fabricated).
        can_reask = (
            not result.reask_used
            and result.steps < self.max_steps - 1
            and result.tokens < int(self.token_budget * 0.95)
        )
        if can_reask:
            result.reask_used = True
            missing_union = sorted({m for _, m in all_bad for m in m})
            messages.append({
                "role": "tool",
                "tool_call_id": tool_call_id,
                "content": (
                    f"提交已接收，但有 {len(all_bad)} 条候选未通过输出契约检查"
                    f"（缺字段: {', '.join(missing_union)}）。"
                    "请立即重新调用 submit_findings，完整提交全部结论，"
                    "每条候选必须带 file（仓库相对路径）、type（漏洞机制）、"
                    "line（正整数行号）"
                    + ("、code_snippet（引用的漏洞代码）" if "code_snippet" in missing_union else "")
                    + "。无法补全字段的条目请直接放弃，不要编造。"
                ),
            })
            return False

        result.stop_reason = "submission_invalid"
        return True

    def _record_coverage(
        self, result: AgentSessionResult, name: str, args: dict[str, Any]
    ) -> None:
        """Track actually-read line ranges from read_file calls."""
        if name != "read_file":
            return
        path = str(args.get("path") or "").replace("\\", "/")
        if not path:
            return
        start = args.get("start_line")
        try:
            start = max(1, int(start)) if start is not None else 1
        except (TypeError, ValueError):
            start = 1
        try:
            end = int(args.get("end_line")) if args.get("end_line") is not None else start + _MAX_READ_LINES - 1
        except (TypeError, ValueError):
            end = start + _MAX_READ_LINES - 1
        entry = result.file_coverage.setdefault(
            path, {"ranges": [], "lines_read": 0}
        )
        entry["ranges"].append([start, min(end, start + _MAX_READ_LINES - 1)])
        entry["lines_read"] += min(end, start + _MAX_READ_LINES - 1) - start + 1

    async def _call_llm(
        self, messages: list[dict[str, Any]], call_record: dict[str, Any] | None = None
    ) -> Any:
        """One LLM round through the global concurrency manager, one retry.

        When ``call_record`` is given, each attempt (including the failing
        ones — retries are itemized in the token ledger) is appended as
        ``{"attempt": n, "error": str}``.
        """
        last_error: Exception | None = None
        normal_attempts = 0
        rate_limit_backoffs = 0
        while normal_attempts < 2:
            try:
                if self.llm_manager is not None:
                    async with self.llm_manager:
                        return await self.llm.complete_with_messages(
                            messages, tools=TOOL_DEFINITIONS
                        )
                return await self.llm.complete_with_messages(
                    messages, tools=TOOL_DEFINITIONS
                )
            except LLMRateLimitError as e:
                last_error = e
                rate_limit_backoffs += 1
                if rate_limit_backoffs > _RATE_LIMIT_MAX_BACKOFFS:
                    raise  # let the concurrency manager / caller adapt
                # Honor the endpoint's backoff contract (Agent Plan throttles
                # in 60s windows; a 2s retry burned whole sessions in the
                # MERO-22 probe). Backoffs don't consume the normal retry.
                wait = min(max(int(getattr(e, "retry_after", 0) or 0), 15), 90)
                if call_record is not None:
                    call_record["attempts"].append(
                        {"attempt": normal_attempts + 1, "rate_limited": True,
                         "backoff_s": wait, "error": str(e)}
                    )
                self.logger.warning(
                    f"Rate limited; backing off {wait}s "
                    f"(backoff {rate_limit_backoffs}/{_RATE_LIMIT_MAX_BACKOFFS})"
                )
                await asyncio.sleep(wait)
            except LLMError as e:
                last_error = e
                normal_attempts += 1
                if call_record is not None:
                    call_record["attempts"].append(
                        {"attempt": normal_attempts, "error": str(e)}
                    )
                if normal_attempts < 2:
                    await asyncio.sleep(2)
        raise last_error  # type: ignore[misc]

    @staticmethod
    def _parse_args(raw: str) -> dict[str, Any] | None:
        """Parse tool-call arguments.

        Returns ``None`` when the payload is not valid JSON (the caller must
        feed an error back to the model), a dict otherwise — an empty dict
        means the model legitimately submitted/concluded with nothing.
        """
        try:
            data = robust_json_loads(raw)
        except Exception:  # noqa: BLE001 — malformed args feed back as errors
            return None
        return data if isinstance(data, dict) else None

    def _merge_submission(self, result: AgentSessionResult, args: dict[str, Any]) -> None:
        """Raw merge without contract validation (kept for callers that
        pre-validated items; the session loop uses _handle_submission)."""
        for item in args.get("findings") or []:
            if isinstance(item, dict):
                result.findings.append(item)
        for item in args.get("suspicious_code") or []:
            if isinstance(item, dict):
                result.suspicious_code.append(item)
        if args.get("summary"):
            result.summary = args["summary"]
        if args.get("security_score") is not None:
            try:
                result.security_score = float(args["security_score"])
            except (TypeError, ValueError):
                pass

    def _merge_submission(self, result: AgentSessionResult, args: dict[str, Any]) -> None:
        for item in args.get("findings") or []:
            if isinstance(item, dict):
                result.findings.append(item)
        for item in args.get("suspicious_code") or []:
            if isinstance(item, dict):
                result.suspicious_code.append(item)
        if args.get("summary"):
            result.summary = args["summary"]
        if args.get("security_score") is not None:
            try:
                result.security_score = float(args["security_score"])
            except (TypeError, ValueError):
                pass

    def _parse_content_answer(self, content: str):
        """Final-answer fallback: parse the single-file JSON schema."""
        try:
            data = robust_json_loads(content)
        except Exception:  # noqa: BLE001
            return None, None, None, None
        if not isinstance(data, dict) or "findings" not in data:
            return None, None, None, None
        findings = [i for i in (data.get("findings") or []) if isinstance(i, dict)]
        suspicious = [i for i in (data.get("suspicious_code") or []) if isinstance(i, dict)]
        return findings, suspicious, data.get("summary"), data.get("security_score")

    def _compact_history(self, messages: list[dict[str, Any]]) -> None:
        """Elide oldest oversized tool results when history grows too big."""
        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        total = sum(len(m.get("content", "")) for m in tool_msgs)
        if total <= _HISTORY_CHAR_BUDGET:
            return
        for m in tool_msgs:
            if total <= _HISTORY_CHAR_BUDGET:
                break
            content = m.get("content", "")
            if len(content) > 200:
                total -= len(content) - 24
                m["content"] = "[内容过长已省略]"


def build_task_brief(
    task_name: str,
    module_dir: str,
    files: list[str],
    vulnerability_focus: list[str] | None,
    language: str | None = None,
    framework: str | None = None,
    chunk_plans: dict[str, list[dict]] | None = None,
) -> str:
    """First user message: what to audit, where to start, what to focus on.

    ``chunk_plans`` maps a repo-relative file path to its planned chunks
    (from ``file_chunks.plan_file_chunks``). Oversized files are no longer
    excluded from analysis — the brief tells the session exactly which global
    line ranges to read, and unaudited chunks become recorded coverage gaps.
    """
    parts = [
        f"## 审计任务: {task_name}",
        f"**模块目录:** `{module_dir}`",
    ]
    if language:
        parts.append(f"**语言:** {language}")
    if framework:
        parts.append(f"**框架:** {framework}")
    if vulnerability_focus:
        parts.append(f"**重点关注漏洞类:** {', '.join(vulnerability_focus)}")
    parts.append("")
    parts.append("**本任务的文件范围（仓库相对路径，优先审计入口文件）:**")
    for f in files[:30]:
        parts.append(f"- {f}")
    if len(files) > 30:
        parts.append(f"- ...（共 {len(files)} 个）")
    if chunk_plans:
        parts.append("")
        parts.append(
            "**大文件分块计划（以下文件超过单次可读规模，已按函数/类分块，"
            "行号为全局行号；请逐块用 read_file(start_line, end_line) 读取并审查，"
            "确保每个块都被覆盖）:**"
        )
        for rel, chunks in chunk_plans.items():
            parts.append(f"- `{rel}`（{len(chunks)} 块）:")
            parts.append(chunk_summary(chunks))
    parts.append("")
    parts.append(
        "请自主决定审计路径：先读入口文件，按需用 grep/调用链/攻击路径追查证据，"
        "确认或排除每个疑点。可以查看范围外的仓库文件作为证据（如调用方、配置）。"
        "完成后调用 submit_findings 提交结论；每个 finding 必须带 file（仓库相对路径）。"
        "title/description/recommendation 使用中文。依据实际调用证据判断 user_controlled，"
        "不要凭空假设。"
    )
    if chunk_plans:
        parts.append(
            "对分块文件：无法完成读取的块必须在 summary 中明确列出"
            "（块 id 与行范围）——未读不等于已判定安全。"
        )
    return "\n".join(parts)
