"""MERO-22 阶段 1 回归测试：分块、候选输出契约、过程台账、会话补问。

Covers the stage-1 acceptance criteria at unit level:
- 大文件按函数/类分块（保留全局行号），替换 100KB 硬排除；
- 候选输出契约：泛型占位输出不再产生 Finding（保留原台账），结构化 CWE；
- AgentSession 逐次 LLM 调用台账（失败/重试单列）、文件覆盖、提交校验+一次补问；
- 引擎过程台账（discovery 过滤原因、session ledger、FN 归因）进入 raw_output；
- orchestrator 事件发射桥接。
"""

import asyncio
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from src.layers.l3_analysis.engines.agent_session import (
    AgentSession,
    AgentSessionResult,
    build_task_brief,
)
from src.layers.l3_analysis.engines.candidate_contract import (
    cwe_for_type,
    is_generic_title,
    normalize_cwe,
    validate_candidate,
)
from src.layers.l3_analysis.engines.file_chunks import (
    merge_coverage,
    plan_file_chunks,
)
from src.layers.l3_analysis.llm.client import LLMResponse, TokenUsage


def _resp(content="", tool_calls=None, total_tokens=100):
    return LLMResponse(
        content=content,
        model="test",
        provider=MagicMock(),
        usage=TokenUsage(prompt_tokens=10, completion_tokens=total_tokens - 10,
                         total_tokens=total_tokens),
        finish_reason="tool_calls" if tool_calls else "stop",
        tool_calls=tool_calls,
    )


def _tc(name, args_json, call_id="c1"):
    return {"id": call_id, "type": "function",
            "function": {"name": name, "arguments": args_json}}


# ---------------------------------------------------------------------------
# file_chunks
# ---------------------------------------------------------------------------

class TestPlanFileChunks:
    def test_small_file_is_single_full_chunk(self):
        code = "x = 1\ny = 2\n"
        chunks = plan_file_chunks(code)
        assert len(chunks) == 1
        assert chunks[0]["start_line"] == 1
        assert chunks[0]["end_line"] == 2
        assert chunks[0]["label"] == "full-file"

    def test_python_ast_spans_preserve_global_lines(self):
        funcs = "\n\n".join(
            f"def fn_{i}():\n    'doc'\n    value = {i}\n    return value"
            for i in range(60)
        )
        code = "import os\n\n" + funcs + "\n"
        chunks = plan_file_chunks(code, max_chunk_chars=800)
        assert len(chunks) > 1
        # Global line numbers: first chunk starts at 1, contiguous coverage.
        assert chunks[0]["start_line"] == 1
        for prev, cur in zip(chunks, chunks[1:]):
            assert cur["start_line"] > prev["start_line"]
        assert chunks[-1]["end_line"] == len(code.rstrip("\n").split("\n"))
        assert any("def fn_" in c["label"] or "FunctionDef" in c["label"] for c in chunks)

    def test_java_declaration_chunking(self):
        klass = "\n\n".join(
            f"public void method{i}() {{\n    int x = {i};\n    // pad\n    // pad\n}}"
            for i in range(80)
        )
        code = "public class Big {\n" + klass + "\n}\n"
        chunks = plan_file_chunks(code, max_chunk_chars=600, is_python=False)
        assert len(chunks) > 1
        assert chunks[0]["start_line"] == 1
        assert chunks[-1]["end_line"] == len(code.rstrip("\n").split("\n"))

    def test_window_fallback_for_unparseable(self):
        code = "\n".join(f"line {i}" for i in range(500))
        chunks = plan_file_chunks(code, max_chunk_lines=100, is_python=False)
        assert len(chunks) == 5
        assert [c["start_line"] for c in chunks] == [1, 101, 201, 301, 401]

    def test_merge_coverage_sixty_percent_rule(self):
        chunks = [
            {"chunk_id": "c1", "start_line": 1, "end_line": 100, "lines": 100,
             "label": "", "chars": 0},
            {"chunk_id": "c2", "start_line": 101, "end_line": 200, "lines": 100,
             "label": "", "chars": 0},
        ]
        covered, uncovered = merge_coverage(chunks, [(1, 95)])
        assert covered == ["c1"]  # 95% >= 60%
        assert uncovered == ["c2"]
        covered2, uncovered2 = merge_coverage(chunks, [(1, 50)])
        assert covered2 == []  # 50% < 60%
        assert uncovered2 == ["c1", "c2"]

    def test_brief_includes_chunk_plan(self):
        chunks = [{"chunk_id": "chunk-001", "start_line": 1, "end_line": 50,
                   "label": "class A", "lines": 50, "chars": 100}]
        brief = build_task_brief(
            "t", ".", ["big.py"], None, chunk_plans={"big.py": chunks},
        )
        assert "big.py" in brief
        assert "全局行 1-50" in brief


# ---------------------------------------------------------------------------
# candidate_contract
# ---------------------------------------------------------------------------

class TestCandidateContract:
    def test_generic_titles_detected(self):
        assert is_generic_title("Suspicious code pattern detected")
        assert is_generic_title("[Suspicious] suspicious code pattern detected")
        assert is_generic_title("Security Issue")
        assert not is_generic_title("SQL 注入：uid 直接拼接")

    def test_path_injection_maps_to_cwe22(self):
        assert cwe_for_type("path_injection") == "CWE-22"
        assert cwe_for_type("path_traversal") == "CWE-22"
        assert cwe_for_type("sql_injection") == "CWE-89"

    def test_normalize_cwe(self):
        assert normalize_cwe("89") == "CWE-89"
        assert normalize_cwe("cwe-79") == "CWE-79"
        assert normalize_cwe("CWE-79") == "CWE-79"
        assert normalize_cwe("not-a-cwe") is None
        assert normalize_cwe(None) is None

    def test_validate_finding_needs_location_and_mechanism(self):
        ok, missing, _ = validate_candidate({
            "file": "a.py", "type": "sqli", "line": 5, "title": "SQL 注入",
            "description": "拼接",
        })
        assert ok
        assert "code_snippet" not in missing  # findings: snippet is evidence gap

    def test_validate_finding_rejects_generic_placeholder(self):
        ok, missing, _ = validate_candidate({
            "file": "a.py", "line": 5,
            "title": "Suspicious code pattern detected",
        })
        assert not ok
        assert "type" in missing

    def test_validate_suspicious_strict_requires_snippet(self):
        ok, missing, _ = validate_candidate({
            "file": "a.py", "type": "xss", "line": 3,
            "why_suspicious": "reflectie output",
        }, strict=True)
        assert not ok
        assert "code_snippet" in missing

    def test_line_from_location_string(self):
        ok, missing, _ = validate_candidate({
            "file": "a.py", "type": "xss",
            "location": "a.py:42", "code_snippet": "x",
        }, strict=True)
        assert ok


# ---------------------------------------------------------------------------
# AgentSession: ledger + submission contract
# ---------------------------------------------------------------------------

GOOD_FINDING = {
    "file": "app/views.py", "type": "sql_injection", "line": 3,
    "code_snippet": "q = 'SELECT' + uid", "title": "SQL 注入",
    "description": "拼接用户输入", "confidence": 0.8, "severity": "high",
}


class TestSessionLedger:
    @pytest.mark.asyncio
    async def test_call_log_and_tool_log_recorded(self, tmp_path):
        (tmp_path / "views.py").write_text("x = 1\n" * 30)
        scripted = ScriptedSessionLLM([
            _resp(tool_calls=[_tc("read_file", '{"path": "views.py", "start_line": 1, "end_line": 10}')]),
            _resp(tool_calls=[_tc("submit_findings", json.dumps({"findings": [GOOD_FINDING]}))]),
        ])
        session = AgentSession(
            source_path=tmp_path, llm=scripted, task_brief="b", max_steps=6,
        )
        result = await session.run()
        assert result.stop_reason == "submitted"
        assert len(result.call_log) == 2
        assert all(c["total_tokens"] > 0 for c in result.call_log)
        reads = [t for t in result.tool_log if t["name"] == "read_file"]
        assert reads and reads[0]["args"]["path"] == "views.py"
        assert result.file_coverage["views.py"]["ranges"] == [[1, 10]]

    @pytest.mark.asyncio
    async def test_invalid_submission_reask_once_then_accepted(self, tmp_path):
        bad = {"title": "Suspicious code pattern detected", "line": 1}
        fixed = dict(GOOD_FINDING)
        scripted = ScriptedSessionLLM([
            _resp(tool_calls=[_tc("submit_findings", json.dumps({"findings": [bad]}), "s1")]),
            _resp(tool_calls=[_tc("submit_findings", json.dumps({"findings": [fixed]}))]),
        ])
        session = AgentSession(
            source_path=tmp_path, llm=scripted, task_brief="b", max_steps=6,
        )
        result = await session.run()
        assert result.reask_used is True
        assert len(result.findings) == 1
        assert result.findings[0]["type"] == "sql_injection"
        assert result.invalid_candidates == []  # resubmission replaced them

    @pytest.mark.asyncio
    async def test_invalid_submission_without_reask_budget_preserved(self, tmp_path):
        bad = {"title": "Suspicious code pattern detected", "line": 1}
        # Burn two rounds on unparseable plain content so the submission lands
        # at the last step: re-asking would exceed max_steps, so the invalid
        # candidates must be preserved verbatim instead of fabricated.
        nudge = _resp(content="plain text, not JSON")
        scripted = ScriptedSessionLLM([
            nudge,
            nudge,
            _resp(tool_calls=[_tc("submit_findings", json.dumps({"findings": [bad]}))]),
        ])
        session = AgentSession(
            source_path=tmp_path, llm=scripted, task_brief="b", max_steps=4,
        )
        result = await session.run()
        assert result.stop_reason == "submission_invalid"
        assert len(result.invalid_candidates) == 1
        assert {"file", "type"} <= set(result.invalid_candidates[0]["missing_fields"])
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_retry_itemized_in_call_log(self, tmp_path):
        class RetryLLM:
            def __init__(self):
                self.calls = 0

            async def complete_with_messages(self, messages, **options):
                self.calls += 1
                if self.calls == 1:
                    from src.core.exceptions.llm import LLMError
                    raise LLMError("transient")
                return _resp(tool_calls=[
                    _tc("submit_findings", json.dumps({"findings": [GOOD_FINDING]})),
                ])

        session = AgentSession(
            source_path=tmp_path, llm=RetryLLM(), task_brief="b", max_steps=6,
        )
        result = await session.run()
        assert len(result.call_log) == 1
        assert result.call_log[0]["retried"] is True


class ScriptedSessionLLM:
    """Queued responses for AgentSession (records messages)."""

    def __init__(self, responses):
        self.responses = list(responses)

    async def complete_with_messages(self, messages, **options):
        if not self.responses:
            raise AssertionError("scripted LLM exhausted")
        return self.responses.pop(0)


# ---------------------------------------------------------------------------
# Engine: placeholder ban + ledger in raw_output
# ---------------------------------------------------------------------------

class _NullManager:
    """Async-context-manager stand-in for the global LLM manager."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeScanLLM:
    """complete_with_context returning queued payloads (single-round path)."""

    provider = "fake"
    model = "fake"
    is_available = True

    def __init__(self, payloads):
        self.payloads = list(payloads)
        self.calls: list[dict] = []

    async def complete_with_context(self, system_prompt=None, user_prompt=None, **kw):
        self.calls.append({"system": system_prompt, "user": user_prompt})
        if not self.payloads:
            raise AssertionError("fake LLM exhausted")
        item = self.payloads.pop(0)
        if isinstance(item, Exception):
            raise item
        content, tokens = item
        return LLMResponse(
            content=content, model="fake", provider=MagicMock(),
            usage=TokenUsage(prompt_tokens=tokens, completion_tokens=0,
                             total_tokens=tokens),
            finish_reason="stop",
        )


def _finding_payload(cve_style=True):
    return json.dumps({
        "findings": [{
            "type": "command_injection", "severity": "high", "confidence": 0.9,
            "title": "命令注入", "description": "os.system 拼接",
            "line": 4, "code_snippet": "os.system(cmd)",
        }],
        "suspicious_code": [],
    })


class TestEngineOutputContract:
    def _engine(self, llm):
        from src.layers.l3_analysis.engines.opencode_agent import OpenCodeAgent

        eng = OpenCodeAgent(llm_client=llm, max_concurrent=1)
        eng._llm_manager = _NullManager()
        return eng

    @pytest.mark.asyncio
    async def test_generic_suspicious_becomes_ledger_record_not_finding(self, tmp_path):
        llm = FakeScanLLM([])
        eng = self._engine(llm)
        eng._ledger = eng._new_ledger()
        from src.layers.l3_analysis.engines.agent_session import AgentSessionResult

        sr = AgentSessionResult(
            suspicious_code=[{
                "location": "a.py:5",
                "why_suspicious": "Suspicious code pattern detected",
                "potential_vulnerability": "suspicious",
            }],
        )
        findings = eng._convert_agent_session_result(sr, tmp_path, "a.py")
        assert findings == []
        assert len(eng._ledger["invalid_candidates"]) == 1

    @pytest.mark.asyncio
    async def test_specific_suspicious_converts_with_structured_cwe(self, tmp_path):
        llm = FakeScanLLM([])
        eng = self._engine(llm)
        eng._ledger = eng._new_ledger()
        from src.layers.l3_analysis.engines.agent_session import AgentSessionResult

        sr = AgentSessionResult(
            suspicious_code=[{
                "file": "a.py", "location": "a.py:5",
                "why_suspicious": "拼接路径直接 open",
                "potential_vulnerability": "path_traversal",
                "code_snippet": "open(base + name)",
            }],
        )
        findings = eng._convert_agent_session_result(sr, tmp_path, "a.py")
        assert len(findings) == 1
        f = findings[0]
        assert f.cwe == "CWE-22"
        assert "path_traversal" in f.title
        assert f.metadata["candidate_contract"] == "candidate-v2"

    @pytest.mark.asyncio
    async def test_single_round_chunked_analysis_global_lines(self, tmp_path):
        # A >100KB python file with many functions: chunked single-round audit.
        funcs = "\n\n".join(
            f"def run_{i}(cmd):\n    os.system(cmd)" for i in range(3000)
        )
        big = tmp_path / "big.py"
        big.write_text("import os\n\n" + funcs + "\n")
        assert big.stat().st_size > 100_000

        payloads = [(_finding_payload(), 900)] * 30
        llm = FakeScanLLM(payloads)
        eng = self._engine(llm)
        findings = await eng._analyze_single_file(
            file_path=big, source_path=tmp_path, language="python",
            vulnerability_focus=None, context={},
        )
        assert findings, "chunked audit must produce findings"
        assert len(llm.calls) > 1, "multiple chunk calls expected"
        assert all(f.metadata.get("chunk_id") for f in findings)
        # Global line numbering appears in the prompt scaffolding.
        assert "全局行" in llm.calls[0]["user"]
        assert eng._ledger["single_round"], "per-chunk ledger records required"

    @pytest.mark.asyncio
    async def test_parse_failure_keeps_raw_and_reasks_once(self, tmp_path):
        (tmp_path / "ok.py").write_text("x = 1\n" * 30)
        garbage = "这不是 JSON <<<>>>"
        llm = FakeScanLLM([
            (garbage, 50),
            (_finding_payload(), 50),
        ])
        eng = self._engine(llm)
        findings = await eng._analyze_single_file(
            file_path=tmp_path / "ok.py", source_path=tmp_path,
            language="python", vulnerability_focus=None, context={},
        )
        assert len(findings) == 1
        assert len(eng._ledger["parse_failures"]) == 1
        assert eng._ledger["parse_failures"][0]["raw_response_preview"].startswith("这不是")
        assert eng._ledger["parse_failures"][0]["reask_recovered"] == 1


class TestEngineDiscoveryLedger:
    @pytest.mark.asyncio
    async def test_iterative_scan_raw_output_carries_ledger(self, tmp_path):
        (tmp_path / "mod.py").write_text(
            "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n"
        )
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "t.py").write_text("x = 1\n")
        # A helper header so the source-like ext is also exercised.
        (tmp_path / "util.h").write_text("#define X 1\n")

        class SessionLLM:
            provider = "fake"
            model = "fake"
            is_available = True

            async def complete_with_messages(self, messages, **options):
                return _resp(tool_calls=[
                    _tc("submit_findings", json.dumps({"findings": []})),
                ])

        from src.layers.l3_analysis.engines.opencode_agent import OpenCodeAgent

        agent = OpenCodeAgent(llm_client=SessionLLM(), max_concurrent=1)
        result = await agent.scan(source_path=tmp_path, language="python")

        assert result.success is True
        raw = result.raw_output
        assert "process_ledger" in raw
        ledger = raw["process_ledger"]
        reasons = ledger["filtered_files"]
        assert any("skip_directory" in r for r in reasons), reasons
        assert any("unsupported_extension" in r for r in reasons)
        assert raw["coverage_summary"]["files_filtered"] >= 2
        assert "fn_attribution" in raw
        assert raw["fn_attribution"]["analyzed_full"] == ["mod.py"]
        assert raw["fn_attribution"]["filtered"]

    def test_event_emitter_receives_discovery_and_completion(self, tmp_path):
        from src.layers.l3_analysis.engines.opencode_agent import OpenCodeAgent

        (tmp_path / "mod.py").write_text("x = 1\n")
        events: list[tuple[str, dict]] = []
        agent = OpenCodeAgent(
            llm_client=MagicMock(), max_concurrent=1,
            event_emitter=lambda t, d: events.append((t, d)),
        )
        agent._ledger = agent._new_ledger()
        agent._discover_files(tmp_path)
        assert any(t == "agent_file_discovery" for t, _ in events)

    def test_emit_swallows_emitter_failure(self):
        from src.layers.l3_analysis.engines.opencode_agent import OpenCodeAgent

        def bad_emitter(t, d):
            raise RuntimeError("telemetry down")

        agent = OpenCodeAgent(llm_client=MagicMock(), event_emitter=bad_emitter)
        agent._emit("agent_file_discovery", {})  # must not raise


class TestOrchestratorEmitterBridge:
    def test_emit_agent_ledger_event_schedules_broadcast(self):
        from src.web.services.scan_orchestrator import ScanOrchestrator

        orch = ScanOrchestrator.__new__(ScanOrchestrator)
        orch.scan_id = 1
        sent: list[dict] = []

        class FakePC:
            async def broadcast_event(self, event_type, data):
                sent.append({"event_type": event_type, "data": data})

        orch.progress_callback = FakePC()

        async def main():
            orch._emit_agent_ledger_event("agent_session_ledger", {"message": "m"})
            await asyncio.sleep(0.01)

        asyncio.run(main())
        assert sent and sent[0]["event_type"] == "agent_session_ledger"

    def test_emit_agent_ledger_event_noop_without_loop_or_callback(self):
        from src.web.services.scan_orchestrator import ScanOrchestrator

        orch = ScanOrchestrator.__new__(ScanOrchestrator)
        orch.scan_id = 1
        orch.progress_callback = None
        # No running loop → returns silently.
        orch._emit_agent_ledger_event("agent_file_discovery", {})
