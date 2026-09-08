"""Real-agent mode unit tests.

Covers:
- OpenAIClient native tool calling (request body / tool_calls parsing /
  empty-content-with-tool_calls is not an error)
- ToolBox path safety (traversal, symlink escape, size caps, grep limits)
- AgentSession loop with scripted LLM (happy path / content fallback /
  step cap wrap-up / token cap / cooperative stop / error propagation /
  history compaction)
- Task-pool integration (session results tagged, sweep chunking, degradation
  to single-round on session failure)
"""

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.core.exceptions.llm import LLMError
from src.layers.l3_analysis.engines.agent_session import (
    AgentSession,
    AgentSessionResult,
    ToolBox,
    build_task_brief,
)
from src.layers.l3_analysis.llm.client import LLMResponse, TokenUsage
from src.layers.l3_analysis.llm.openai_client import OpenAIClient

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _resp(content="", tool_calls=None, total_tokens=100, finish=None):
    return LLMResponse(
        content=content,
        model="test",
        provider=MagicMock(),
        usage=TokenUsage(prompt_tokens=10, completion_tokens=total_tokens - 10,
                         total_tokens=total_tokens),
        finish_reason=finish or ("tool_calls" if tool_calls else "stop"),
        tool_calls=tool_calls,
    )


def _tc(name, args_json, call_id="c1"):
    return {"id": call_id, "type": "function",
            "function": {"name": name, "arguments": args_json}}


class ScriptedLLM:
    """Returns queued responses; records every request's messages."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls: list[list[dict]] = []

    async def complete_with_messages(self, messages, **options):
        self.calls.append(list(messages))
        if not self.responses:
            raise AssertionError("scripted LLM exhausted")
        return self.responses.pop(0)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "views.py").write_text(
        "import sqlite3\n"
        "def get_user(uid):\n"
        "    q = 'SELECT * FROM users WHERE id = ' + uid\n"
        "    return q\n" * 40  # make it long enough to exercise windows
    )
    (tmp_path / "app" / "util.py").write_text("def helper():\n    return 1\n")
    (tmp_path / "README.md").write_text("# x\n")
    return tmp_path


# ---------------------------------------------------------------------------
# OpenAIClient native tool calling
# ---------------------------------------------------------------------------

class TestClientToolCalling:
    def test_parse_response_extracts_tool_calls(self):
        client = OpenAIClient(api_key="k", model="m", base_url="https://x/v1")
        data = {
            "choices": [{
                "message": {
                    "content": "",
                    "tool_calls": [_tc("read_file", '{"path": "a.py"}')],
                },
                "finish_reason": "tool_calls",
            }],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            "model": "m",
        }
        resp = client._parse_response(data, 0.1)
        assert resp.tool_calls and resp.tool_calls[0]["function"]["name"] == "read_file"
        assert resp.finish_reason == "tool_calls"

    def test_empty_content_with_tool_calls_does_not_raise(self):
        client = OpenAIClient(api_key="k", model="m", base_url="https://x/v1")
        data = {
            "choices": [{
                "message": {"content": None, "tool_calls": [_tc("grep", "{}")]},
                "finish_reason": "tool_calls",
            }],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }
        resp = client._parse_response(data, 0.1)
        assert resp.tool_calls is not None

    @pytest.mark.asyncio
    async def test_body_contains_tools_when_passed(self):
        client = OpenAIClient(api_key="k", model="m", base_url="https://x/v1")
        captured = {}

        class FakeHttp:
            async def post(self, url, json=None, timeout=None):
                captured["body"] = json
                r = MagicMock()
                r.status_code = 200

                class Data:
                    def json(self):
                        return {
                            "choices": [{"message": {"content": "ok"},
                                         "finish_reason": "stop"}],
                            "usage": {"prompt_tokens": 1, "completion_tokens": 1,
                                      "total_tokens": 2},
                            "model": "m",
                        }

                r.json = Data().json
                return r

            async def aclose(self):
                pass

        with patch.object(client, "_get_client", return_value=FakeHttp()):
            await client.complete_with_messages(
                [{"role": "user", "content": "hi"}],
                tools=[{"type": "function", "function": {"name": "f",
                                                         "parameters": {}}}],
            )
        body = captured["body"]
        assert body["tools"][0]["function"]["name"] == "f"
        assert body["tool_choice"] == "auto"
        assert "response_format" not in body


# ---------------------------------------------------------------------------
# ToolBox safety
# ---------------------------------------------------------------------------

class TestToolBox:
    def test_path_traversal_rejected(self, repo):
        box = ToolBox(source_path=repo)
        assert box.resolve_repo_path("../outside.py") is None
        assert box.resolve_repo_path("a/../../etc/passwd") is None
        assert box.resolve_repo_path("/etc/passwd") is None
        assert box.resolve_repo_path("~/x") is None
        assert box.resolve_repo_path("app/views.py") is not None

    def test_symlink_escape_rejected(self, repo):
        outside = repo.parent / "outside.txt"
        outside.write_text("secret")
        link = repo / "app" / "link.txt"
        link.symlink_to(outside)
        box = ToolBox(source_path=repo)
        assert box.resolve_repo_path("app/link.txt") is None

    def test_read_file_missing(self, repo):
        box = ToolBox(source_path=repo)
        assert "ERROR" in box.read_file("nope.py")

    def test_read_file_line_window(self, repo):
        box = ToolBox(source_path=repo)
        out = box.read_file("app/views.py", start_line=2, end_line=4)
        lines = [l for l in out.splitlines() if l.strip()]
        assert any(l.strip().startswith("2") for l in lines)
        assert "[文件共" in out  # window footer on long files

    def test_grep_finds_and_limits(self, repo):
        box = ToolBox(source_path=repo)
        out = box.grep("sqlite3")
        assert "app/views.py:1:" in out
        limited = box.grep("def|return", max_results=2)
        assert limited.count("\n") <= 3

    def test_grep_invalid_regex(self, repo):
        box = ToolBox(source_path=repo)
        assert "ERROR" in box.grep("([unclosed")

    def test_list_dir_skips_junk(self, repo):
        (repo / "node_modules").mkdir()
        (repo / "node_modules" / "x.js").write_text("x")
        box = ToolBox(source_path=repo)
        out = box.list_dir()
        assert "app" in out
        assert "node_modules" not in out

    def test_get_attack_paths_no_provider(self, repo):
        box = ToolBox(source_path=repo, cpg_provider=None)
        assert "不可用" in box.get_attack_paths("app/views.py")


# ---------------------------------------------------------------------------
# AgentSession loop
# ---------------------------------------------------------------------------

BRIEF = build_task_brief("t", "app", ["app/views.py"], ["sqli"], "python")


class TestAgentSessionLoop:
    @pytest.mark.asyncio
    async def test_happy_path_tool_then_submit(self, repo):
        llm = ScriptedLLM([
            _resp(tool_calls=[_tc("read_file", '{"path": "app/views.py"}')]),
            _resp(tool_calls=[_tc("submit_findings", json.dumps({
                "findings": [{"type": "sql_injection", "file": "app/views.py",
                              "line": 3, "severity": "high", "confidence": 0.9,
                              "title": "SQL注入", "description": "拼接",
                              "recommendation": "参数化"}],
                "summary": "ok", "security_score": 3,
            }))]),
        ])
        s = AgentSession(source_path=repo, llm=llm, task_brief=BRIEF, max_steps=10)
        r = await s.run()
        assert r.stop_reason == "submitted"
        assert r.findings and r.findings[0]["type"] == "sql_injection"
        assert r.summary == "ok" and r.security_score == 3.0
        assert r.tool_stats.get("read_file") == 1
        # second request carried the tool result message
        assert any(m.get("role") == "tool" for m in llm.calls[1])

    @pytest.mark.asyncio
    async def test_content_fallback_parse(self, repo):
        import json as _json
        llm = ScriptedLLM([
            _resp(content=_json.dumps({
                "findings": [{"type": "xss", "file": "app/views.py", "line": 2}],
                "suspicious_code": [], "summary": "s",
            })),
        ])
        s = AgentSession(source_path=repo, llm=llm, task_brief=BRIEF, max_steps=5)
        r = await s.run()
        assert r.findings[0]["type"] == "xss"
        assert r.stop_reason == "content_fallback"

    @pytest.mark.asyncio
    async def test_step_cap_soft_landing(self, repo):
        # LLM never submits: keeps calling read_file forever.
        endless = _resp(tool_calls=[_tc("read_file", '{"path": "app/util.py"}',
                                        call_id="cx")])
        llm = ScriptedLLM([endless] * 50)
        s = AgentSession(source_path=repo, llm=llm, task_brief=BRIEF,
                         max_steps=8, token_budget=10**9)
        r = await s.run()
        assert r.stop_reason == "step_cap"
        assert r.steps <= 8
        # wrap-up reminder was injected before the cap
        assert any("预算即将耗尽" in str(m.get("content", ""))
                   for m in llm.calls[-1] if m.get("role") == "user")

    @pytest.mark.asyncio
    async def test_token_cap_hard_stop(self, repo):
        big = _resp(tool_calls=[_tc("read_file", '{"path": "app/util.py"}')],
                    total_tokens=90_000)
        llm = ScriptedLLM([big] * 10)
        s = AgentSession(source_path=repo, llm=llm, task_brief=BRIEF,
                         max_steps=30, token_budget=100_000)
        r = await s.run()
        assert r.stop_reason == "token_cap"
        assert r.tokens >= 100_000 * 0.8

    @pytest.mark.asyncio
    async def test_cooperative_stop(self, repo):
        llm = ScriptedLLM([_resp(tool_calls=[_tc("read_file", '{"path": "app/util.py"}')])] * 5)
        s = AgentSession(source_path=repo, llm=llm, task_brief=BRIEF,
                         stop_check=lambda: True)
        r = await s.run()
        assert r.stop_reason == "stopped"
        assert r.steps == 0

    @pytest.mark.asyncio
    async def test_llm_error_propagates_after_retry(self, repo):
        class FailingLLM:
            async def complete_with_messages(self, messages, **options):
                raise LLMError("boom")

        s = AgentSession(source_path=repo, llm=FailingLLM(), task_brief=BRIEF)
        with pytest.raises(LLMError):
            await s.run()

    @pytest.mark.asyncio
    async def test_history_compaction_elides_oldest(self, repo):
        big = _resp(tool_calls=[_tc("read_file", '{"path": "app/views.py"}',
                                    call_id="c")],
                    total_tokens=10)
        llm = ScriptedLLM([big] * 30)
        s = AgentSession(source_path=repo, llm=llm, task_brief=BRIEF,
                         max_steps=25, token_budget=10**9)
        with patch("src.layers.l3_analysis.engines.agent_session"
                   "._HISTORY_CHAR_BUDGET", 2_000):
            # lower the budget so compaction kicks in during the run
            import src.layers.l3_analysis.engines.agent_session as mod
            mod._HISTORY_CHAR_BUDGET = 2_000
            try:
                r = await s.run()
            finally:
                mod._HISTORY_CHAR_BUDGET = 240_000
        elided = sum(
            1 for call in llm.calls[-1]
            if call.get("role") == "tool" and call.get("content") == "[内容过长已省略]"
        )
        assert elided > 0
        assert r.steps >= 4


# ---------------------------------------------------------------------------
# Task pool integration
# ---------------------------------------------------------------------------

class TestTaskPoolAgentIntegration:
    def _agent(self):
        from src.layers.l3_analysis.engines.opencode_agent import OpenCodeAgent
        llm = MagicMock()
        llm.is_available = True
        llm.provider = "openai"
        llm.model = "test-model"
        return OpenCodeAgent(llm_client=llm, max_files=50)

    def _plan(self, repo: Path):
        return {
            "tasks": [{
                "task_id": "task-01-app",
                "name": "app-sqli",
                "module_dir": "app",
                "files": ["app/views.py", "app/util.py"],
                "entry_point_indexes": [],
                "vulnerability_focus": ["sqli"],
                "priority": 1,
                "status": "pending",
            }],
            "unassigned_files": [],
            "planner_meta": {},
        }

    @pytest.mark.asyncio
    async def test_session_findings_flow_through_pool(self, repo):
        agent = self._agent()
        plan = self._plan(repo)
        from src.layers.l3_analysis.models import CodeLocation, Finding, FindingType, SeverityLevel

        fake = Finding(
            id="agent-x", rule_id="sql_injection",
            type=FindingType.VULNERABILITY, severity=SeverityLevel.HIGH,
            confidence=0.9, title="t", description="d",
            location=CodeLocation(file="app/views.py", line=3), source="agent",
        )
        meta = {"session_steps": 3, "session_tokens": 900, "session_tools": 2,
                "session_stop_reason": "submitted"}

        async def fake_audit(task, source_path, language, context, options):
            return [fake.model_copy(deep=True)], dict(meta)

        with patch.object(agent, "_audit_task_with_agent", side_effect=fake_audit):
            result = await agent.scan(repo, task_plan=plan)
        assert len(result.findings) == 1
        assert result.findings[0].metadata["task_id"] == "task-01-app"
        summary = result.raw_output["task_summary"]
        assert summary["tasks"][0]["session_steps"] == 3
        assert summary["tasks"][0]["session_tokens"] == 900

    @pytest.mark.asyncio
    async def test_sweep_chunking_groups_files(self, repo):
        agent = self._agent()
        plan = self._plan(repo)
        for i in range(25):
            (repo / f"f{i:02d}.py").write_text("x = 1\n")
        plan["unassigned_files"] = [f"f{i:02d}.py" for i in range(25)]
        seen_chunks: list[list[str]] = []

        async def fake_audit(task, source_path, language, context, options):
            seen_chunks.append(list(task.files))
            return [], {"session_steps": 1}

        with patch.object(agent, "_audit_task_with_agent", side_effect=fake_audit):
            await agent.scan(repo, task_plan=plan, agent_sweep_chunk=10)
        # chunk 0 = the task's own file set; the rest are sweep chunks
        assert seen_chunks[0] == ["app/views.py", "app/util.py"]
        sweep_chunks = seen_chunks[1:]
        assert sweep_chunks and all(len(c) <= 10 for c in sweep_chunks)
        assert sum(len(c) for c in sweep_chunks) == 25

    @pytest.mark.asyncio
    async def test_session_failure_degrades_to_single_round(self, repo):
        agent = self._agent()
        plan = self._plan(repo)

        class FailingSession:
            def __init__(self, **kwargs):
                pass

            async def run(self):
                raise LLMError("session blew up")

        failing_session = FailingSession

        single = AsyncMock(return_value=[])
        with patch("src.layers.l3_analysis.engines.agent_session.AgentSession",
                   failing_session), \
             patch.object(agent, "_analyze_files", single):
            result = await agent.scan(repo, task_plan=plan)
        assert single.await_count == 1  # degraded exactly once for the task
        assert result.success
        summary = result.raw_output["task_summary"]
        assert summary["tasks"][0].get("degraded_to_single_round") is True

    @pytest.mark.asyncio
    async def test_budget_cap_zero_yield_degrades(self, repo):
        agent = self._agent()
        plan = self._plan(repo)


        capped = AgentSessionResult(stop_reason="step_cap", steps=10, tokens=5_000)

        async def capped_session(task, source_path, language, context, options):
            # simulate the inner conversion+degrade path by calling the real
            # method with a patched session
            return [], {"session_stop_reason": "step_cap"}

        # Directly exercise the branch via the real method with a stub session
        class StubSession:
            def __init__(self, **kw):
                pass

            async def run(self):
                return capped

        single = AsyncMock(return_value=[])
        with patch("src.layers.l3_analysis.engines.agent_session.AgentSession",
                   StubSession), \
             patch.object(agent, "_analyze_files", single):
            result = await agent.scan(repo, task_plan=plan)
        assert single.await_count == 1
        assert result.raw_output["task_summary"]["tasks"][0].get(
            "degraded_to_single_round") is True

    @pytest.mark.asyncio
    async def test_submitted_empty_result_trusted(self, repo):
        """A submitted empty findings list is a valid 'no vulns' verdict."""
        agent = self._agent()
        plan = self._plan(repo)


        class StubSession:
            def __init__(self, **kw):
                pass

            async def run(self):
                return AgentSessionResult(stop_reason="submitted", steps=2,
                                          tokens=1_000)

        single = AsyncMock(return_value=[])
        with patch("src.layers.l3_analysis.engines.agent_session.AgentSession",
                   StubSession), \
             patch.object(agent, "_analyze_files", single):
            result = await agent.scan(repo, task_plan=plan)
        assert single.await_count == 0  # no degradation
        assert result.findings == []


class TestMalformedSubmissionHandling:
    """Audit 2026-09-08 fix: a submit_findings call with malformed JSON args
    used to be merged as an empty submission and end the session as
    "submitted" with zero findings — a trusted false-negative verdict. It
    must instead be fed back as an error and the session continues."""

    @pytest.mark.asyncio
    async def test_malformed_submit_does_not_end_session(self, repo):
        llm = ScriptedLLM([
            _resp(tool_calls=[_tc("submit_findings", '{findings: [BROKEN')]),
            _resp(tool_calls=[_tc("submit_findings", json.dumps({
                "findings": [{"type": "xss", "file": "app/views.py",
                              "line": 2, "severity": "medium",
                              "confidence": 0.8, "title": "XSS",
                              "description": "d", "recommendation": "r"}],
                "summary": "ok",
            }))]),
        ])
        s = AgentSession(source_path=repo, llm=llm, task_brief=BRIEF, max_steps=10)
        r = await s.run()
        assert r.stop_reason == "submitted"
        assert len(r.findings) == 1
        # the error was fed back as a tool message before the retry
        assert any("合法 JSON" in str(m.get("content")) for m in llm.calls[1]
                   if m.get("role") == "tool")

    @pytest.mark.asyncio
    async def test_valid_empty_submit_still_trusted(self, repo):
        llm = ScriptedLLM([
            _resp(tool_calls=[_tc("submit_findings", json.dumps({
                "findings": [], "suspicious_code": [], "summary": "clean",
            }))]),
        ])
        s = AgentSession(source_path=repo, llm=llm, task_brief=BRIEF, max_steps=5)
        r = await s.run()
        assert r.stop_reason == "submitted"
        assert r.findings == []  # legitimate "no vulns" conclusion

    @pytest.mark.asyncio
    async def test_malformed_tool_args_not_executed(self, repo):
        llm = ScriptedLLM([
            _resp(tool_calls=[_tc("grep", '{"pattern": BROKEN')]),
            _resp(tool_calls=[_tc("submit_findings", json.dumps({
                "findings": [], "summary": "done",
            }))]),
        ])
        s = AgentSession(source_path=repo, llm=llm, task_brief=BRIEF, max_steps=10)
        r = await s.run()
        assert r.stop_reason == "submitted"
        assert "grep" not in r.tool_stats  # malformed call never executed
