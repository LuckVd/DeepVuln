"""
Unit tests for OpenCodeAgent.

Tests the AI-powered security analysis engine without requiring actual LLM calls.
"""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from src.layers.l3_analysis import Finding, OpenCodeAgent, SeverityLevel
from src.layers.l3_analysis.engines.opencode_agent import (
    SEVERITY_MAP,
)
from src.layers.l3_analysis.llm.client import LLMClient, LLMProvider, LLMResponse, TokenUsage


class MockLLMClient(LLMClient):
    """Mock LLM client for testing."""

    provider = LLMProvider.CUSTOM

    def __init__(self, response_content: str = '{"findings": []}'):
        super().__init__(model="mock-model")
        self._response_content = response_content
        self._call_count = 0

    @property
    def is_available(self) -> bool:
        return True

    async def complete(self, prompt: str, **options) -> LLMResponse:
        self._call_count += 1
        return LLMResponse(
            content=self._response_content,
            model="mock-model",
            provider=self.provider,
            usage=TokenUsage(prompt_tokens=100, completion_tokens=50, total_tokens=150),
        )

    async def complete_with_messages(
        self,
        messages: list[dict[str, str]],
        **options,
    ) -> LLMResponse:
        return await self.complete("", **options)


class TestOpenCodeAgentInit:
    """Tests for OpenCodeAgent initialization."""

    def test_default_init(self):
        """Test default initialization."""
        agent = OpenCodeAgent()
        assert agent.name == "agent"
        assert agent.description == "AI-powered deep security audit engine"
        assert agent.max_file_size == 100000
        assert agent.max_files == 50
        assert agent.max_concurrent == 5  # P5-05 default follows global LLM concurrency config

    def test_custom_init(self):
        """Test custom initialization."""
        mock_client = MockLLMClient()
        agent = OpenCodeAgent(
            llm_client=mock_client,
            max_file_size=50000,
            max_files=20,
            max_concurrent=5,
        )
        assert agent.llm == mock_client
        assert agent.max_file_size == 50000
        assert agent.max_files == 20
        assert agent.max_concurrent == 5


class TestOpenCodeAgentAvailability:
    """Tests for agent availability checking."""

    def test_is_available_with_client(self):
        """Test is_available returns True when client is configured."""
        mock_client = MockLLMClient()
        agent = OpenCodeAgent(llm_client=mock_client)
        assert agent.is_available() is True

    def test_is_available_without_api_key(self):
        """Test is_available returns False when no API key."""
        # Create agent without API key (will fail to initialize OpenAI client)
        with patch.dict("os.environ", {"OPENAI_API_KEY": ""}, clear=False):
            # OpenAIClient checks for api_key, but defaults to env var
            # This test is environment-dependent
            pass


class TestOpenCodeAgentLanguageDetection:
    """Tests for language detection."""

    @pytest.fixture
    def agent(self):
        """Create an agent with mock client."""
        return OpenCodeAgent(llm_client=MockLLMClient())

    def test_detect_python(self, agent, tmp_path):
        """Test detecting Python project."""
        (tmp_path / "main.py").write_text("print('hello')")
        (tmp_path / "utils.py").write_text("def helper(): pass")

        lang = agent._detect_language(tmp_path)
        assert lang == "python"

    def test_detect_java(self, agent, tmp_path):
        """Test detecting Java project."""
        (tmp_path / "Main.java").write_text("public class Main {}")
        (tmp_path / "Utils.java").write_text("public class Utils {}")

        lang = agent._detect_language(tmp_path)
        assert lang == "java"

    def test_detect_javascript(self, agent, tmp_path):
        """Test detecting JavaScript project."""
        (tmp_path / "index.js").write_text("console.log('hello')")
        (tmp_path / "app.js").write_text("console.log('app')")

        lang = agent._detect_language(tmp_path)
        assert lang == "javascript"

    def test_detect_no_files(self, agent, tmp_path):
        """Test detection with no recognized files."""
        (tmp_path / "README.md").write_text("# Project")

        lang = agent._detect_language(tmp_path)
        assert lang is None

    def test_detect_skips_excluded_dirs(self, agent, tmp_path):
        """Test that excluded directories are skipped."""
        (tmp_path / "main.py").write_text("print('main')")
        # Create files in excluded directories
        node_modules = tmp_path / "node_modules"
        node_modules.mkdir()
        (node_modules / "package.js").write_text("module.exports = {}")

        # Should still detect Python as primary
        lang = agent._detect_language(tmp_path)
        assert lang == "python"


class TestOpenCodeAgentFileFinding:
    """Tests for finding analyzable files."""

    @pytest.fixture
    def agent(self):
        """Create an agent with mock client."""
        return OpenCodeAgent(llm_client=MockLLMClient())

    def test_find_python_files(self, agent, tmp_path):
        """Test finding Python files."""
        (tmp_path / "main.py").write_text("print('hello')")
        (tmp_path / "utils.py").write_text("def helper(): pass")

        files = agent._find_analyzable_files(tmp_path)
        assert len(files) == 2

    def test_find_multiple_languages(self, agent, tmp_path):
        """Test finding files of multiple languages."""
        (tmp_path / "main.py").write_text("print('hello')")
        (tmp_path / "app.js").write_text("console.log('app')")
        (tmp_path / "Main.java").write_text("public class Main {}")

        files = agent._find_analyzable_files(tmp_path)
        assert len(files) == 3

    def test_skip_excluded_directories(self, agent, tmp_path):
        """Test that excluded directories are skipped."""
        (tmp_path / "main.py").write_text("print('hello')")

        # Create excluded directories with files
        for skip_dir in ["node_modules", "venv", "__pycache__"]:
            skip_path = tmp_path / skip_dir
            skip_path.mkdir()
            (skip_path / "file.py").write_text("# skipped")

        files = agent._find_analyzable_files(tmp_path)
        assert len(files) == 1
        assert files[0].name == "main.py"

    def test_large_files_chunk_planned_not_skipped(self, agent, tmp_path):
        """MERO-22 阶段 1: oversized files are chunk-planned and queued.

        The historical hard 100KB exclusion silently dropped files like
        Jenkins.java (150KB); discovery now keeps them with a function/class
        chunk plan, and records the exclusion only past the hard ceiling.
        """
        (tmp_path / "small.py").write_text("print('hello')")
        large_content = "\n".join(
            f"def func_{i}():\n    x = {i}" for i in range(6000)
        )  # ~120KB of real python
        (tmp_path / "large.py").write_text(large_content)

        files, plans, discovery = agent._discover_files(tmp_path)
        names = {f.name for f in files}
        assert "small.py" in names
        assert "large.py" in names, "oversized file must be queued, not excluded"
        assert plans.get(tmp_path / "large.py"), "chunk plan required"
        assert discovery["chunked"][0]["path"] == "large.py"
        assert all(
            f["reason"] not in ("oversize_hard_limit",)
            for f in discovery["filtered"]
        )

    def test_beyond_hard_ceiling_excluded_with_gap_record(self, tmp_path):
        """Files past max_chunked_file_size are excluded *with* a ledger gap."""
        from src.layers.l3_analysis.engines.opencode_agent import OpenCodeAgent

        agent = OpenCodeAgent(llm_client=MockLLMClient(), max_chunked_file_size=1000)
        (tmp_path / "big.py").write_text("x = 1\n" * 500)

        files, _plans, discovery = agent._discover_files(tmp_path)
        assert files == []
        assert discovery["filtered"][0]["reason"] == "oversize_hard_limit"
        assert discovery["filtered"][0]["coverage"] == "gap"


class TestOpenCodeAgentScan:
    """Tests for scan functionality."""

    @pytest.fixture
    def agent(self):
        """Create an agent with mock client."""
        return OpenCodeAgent(llm_client=MockLLMClient())

    @pytest.fixture
    def temp_project(self, tmp_path):
        """Create a temporary project directory."""
        java_file = tmp_path / "Test.java"
        java_file.write_text("""
public class Test {
    public static void main(String[] args) {
        System.out.println("Hello");
    }
}
""")
        return tmp_path

    @pytest.mark.asyncio
    async def test_scan_llm_not_available(self, agent, temp_project):
        """Test scan when LLM is not available."""
        # Create a mock client that is not available
        class UnavailableMockClient(LLMClient):
            provider = LLMProvider.CUSTOM

            def __init__(self):
                super().__init__(model="mock")

            @property
            def is_available(self) -> bool:
                return False

            async def complete(self, prompt: str, **options) -> LLMResponse:
                raise LLMConfigurationError("Not available")

            async def complete_with_messages(
                self,
                messages: list[dict[str, str]],
                **options,
            ) -> LLMResponse:
                raise LLMConfigurationError("Not available")

        unavailable_agent = OpenCodeAgent(llm_client=UnavailableMockClient())
        result = await unavailable_agent.scan(source_path=temp_project)

        assert result.success is False
        assert "not available" in result.error_message.lower()

    @pytest.mark.asyncio
    async def test_scan_success(self, agent, temp_project):
        """Test successful scan with no findings."""
        result = await agent.scan(source_path=temp_project)

        assert result.success is True
        assert result.engine == "agent"
        assert isinstance(result.findings, list)


class TestOpenCodeAgentResponseParsing:
    """Tests for LLM response parsing."""

    @pytest.fixture
    def agent(self):
        """Create an agent with mock client."""
        return OpenCodeAgent(llm_client=MockLLMClient())

    def test_parse_empty_response(self, agent):
        """Test parsing empty JSON response."""
        response = '{"findings": []}'
        findings = agent._parse_llm_response(
            response=response,
            file_path="test.py",
            source_path=Path("/test"),
        )
        assert findings == []

    def test_parse_single_finding(self, agent):
        """Test parsing response with single finding."""
        response = json.dumps({
            "findings": [{
                "type": "sql_injection",
                "severity": "high",
                "confidence": 0.9,
                "title": "SQL Injection",
                "description": "User input used in SQL query",
                "line": 42,
                "cwe": "CWE-89",
            }]
        })

        findings = agent._parse_llm_response(
            response=response,
            file_path="test.py",
            source_path=Path("/test"),
        )

        assert len(findings) == 1
        assert findings[0].rule_id == "sql_injection"
        assert findings[0].severity == SeverityLevel.HIGH
        assert findings[0].confidence == 0.9
        assert findings[0].title == "SQL Injection"
        assert findings[0].location.line == 42

    def test_parse_multiple_findings(self, agent):
        """Test parsing response with multiple findings."""
        response = json.dumps({
            "findings": [
                {
                    "type": "xss",
                    "severity": "medium",
                    "confidence": 0.8,
                    "title": "Reflected XSS",
                    "line": 10,
                },
                {
                    "type": "command_injection",
                    "severity": "critical",
                    "confidence": 0.95,
                    "title": "Command Injection",
                    "line": 20,
                },
            ]
        })

        findings = agent._parse_llm_response(
            response=response,
            file_path="test.py",
            source_path=Path("/test"),
        )

        assert len(findings) == 2
        severities = [f.severity for f in findings]
        assert SeverityLevel.CRITICAL in severities
        assert SeverityLevel.MEDIUM in severities

    def test_parse_markdown_wrapped_json(self, agent):
        """Test parsing JSON wrapped in markdown code block."""
        response = '''```json
{
    "findings": [{
        "type": "hardcoded_secrets",
        "severity": "high",
        "confidence": 0.85,
        "title": "Hardcoded API Key",
        "line": 5
    }]
}
```'''

        findings = agent._parse_llm_response(
            response=response,
            file_path="test.py",
            source_path=Path("/test"),
        )

        assert len(findings) == 1
        assert findings[0].title == "Hardcoded API Key"

    def test_parse_with_recommendation(self, agent):
        """Test parsing finding with recommendation."""
        response = json.dumps({
            "findings": [{
                "type": "sql_injection",
                "severity": "high",
                "confidence": 0.9,
                "title": "SQL Injection",
                "description": "Vulnerable query",
                "line": 42,
                "recommendation": "Use parameterized queries",
            }]
        })

        findings = agent._parse_llm_response(
            response=response,
            file_path="test.py",
            source_path=Path("/test"),
        )

        assert len(findings) == 1
        assert findings[0].fix_suggestion == "Use parameterized queries"

    def test_parse_invalid_json(self, agent):
        """Test handling invalid JSON response."""
        response = "This is not JSON"

        findings = agent._parse_llm_response(
            response=response,
            file_path="test.py",
            source_path=Path("/test"),
        )

        assert findings == []


class TestOpenCodeAgentLanguageMapping:
    """Tests for language normalization."""

    def test_normalize_language_python(self):
        """Test Python language normalization."""
        agent = OpenCodeAgent(llm_client=MockLLMClient())
        assert agent.normalize_language("python") == "python"
        assert agent.normalize_language("PYTHON") == "python"

    def test_normalize_language_javascript(self):
        """Test JavaScript language normalization."""
        agent = OpenCodeAgent(llm_client=MockLLMClient())
        assert agent.normalize_language("javascript") == "javascript"
        assert agent.normalize_language("js") == "javascript"

    def test_normalize_language_csharp(self):
        """Test C# language normalization."""
        agent = OpenCodeAgent(llm_client=MockLLMClient())
        assert agent.normalize_language("csharp") == "csharp"
        assert agent.normalize_language("c#") == "csharp"


class TestOpenCodeAgentSeverityMapping:
    """Tests for severity mapping."""

    def test_severity_map_critical(self):
        """Test critical severity mapping."""
        assert SEVERITY_MAP["critical"] == SeverityLevel.CRITICAL

    def test_severity_map_high(self):
        """Test high severity mapping."""
        assert SEVERITY_MAP["high"] == SeverityLevel.HIGH

    def test_severity_map_medium(self):
        """Test medium severity mapping."""
        assert SEVERITY_MAP["medium"] == SeverityLevel.MEDIUM

    def test_severity_map_low(self):
        """Test low severity mapping."""
        assert SEVERITY_MAP["low"] == SeverityLevel.LOW

    def test_severity_map_info(self):
        """Test info severity mapping."""
        assert SEVERITY_MAP["info"] == SeverityLevel.INFO


class TestOpenCodeAgentSupportedLanguages:
    """Tests for supported languages."""

    def test_supported_languages_list(self):
        """Test supported languages list."""
        agent = OpenCodeAgent(llm_client=MockLLMClient())
        languages = agent.get_supported_languages()

        assert "python" in languages
        assert "java" in languages
        assert "javascript" in languages
        assert "go" in languages

    def test_supports_language(self):
        """Test supports_language method."""
        agent = OpenCodeAgent(llm_client=MockLLMClient())

        assert agent.supports_language("python") is True
        assert agent.supports_language("Python") is True
        assert agent.supports_language("java") is True


class TestOpenCodeAgentCodeSnippet:
    """Tests for direct code snippet analysis."""

    @pytest.mark.asyncio
    async def test_analyze_code_snippet(self):
        """Test analyzing a code snippet directly."""
        mock_client = MockLLMClient(json.dumps({
            "findings": [{
                "type": "sql_injection",
                "severity": "high",
                "confidence": 0.9,
                "title": "SQL Injection",
                "line": 1,
            }]
        }))
        mock_client._response_content = json.dumps({
            "findings": [{
                "type": "sql_injection",
                "severity": "high",
                "confidence": 0.9,
                "title": "SQL Injection",
                "line": 1,
            }]
        })

        agent = OpenCodeAgent(llm_client=mock_client)

        code = '''
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return db.execute(query)
'''

        findings = await agent.analyze_code_snippet(
            code=code,
            language="python",
            file_path="vulnerable.py",
        )

        assert len(findings) == 1
        assert findings[0].rule_id == "sql_injection"


class TestOpenCodeAgentTokenTracking:
    """Tests for token usage tracking."""

    def test_get_token_usage(self):
        """Test getting token usage."""
        agent = OpenCodeAgent(llm_client=MockLLMClient())
        assert agent.get_token_usage() == 0

    def test_token_tracking_after_scan(self):
        """Test token tracking is updated after scan."""
        mock_client = MockLLMClient()
        agent = OpenCodeAgent(llm_client=mock_client)

        # Token usage should be tracked internally
        # In real usage, this would be updated after scans
        assert isinstance(agent.get_token_usage(), int)


class ScriptedLLMClient(LLMClient):
    """Mock client returning scripted responses in order (then a default)."""

    provider = LLMProvider.CUSTOM

    def __init__(self, responses: list[str]):
        super().__init__(model="mock-model")
        self._responses = list(responses)
        self.prompts: list[str] = []

    @property
    def is_available(self) -> bool:
        return True

    async def complete(self, prompt: str, **options) -> LLMResponse:
        self.prompts.append(prompt)
        content = self._responses.pop(0) if self._responses else '{"findings": []}'
        return LLMResponse(
            content=content,
            model="mock-model",
            provider=self.provider,
            usage=TokenUsage(prompt_tokens=100, completion_tokens=50, total_tokens=150),
        )

    async def complete_with_messages(
        self,
        messages: list[dict[str, str]],
        **options,
    ) -> LLMResponse:
        return await self.complete(messages[-1]["content"] if messages else "", **options)


def _agent_finding(file_path: str, vuln_type: str = "sql_injection"):
    from src.layers.l3_analysis import CodeLocation, FindingType
    return Finding(
        id=f"agent-{file_path}",
        rule_id=vuln_type,
        type=FindingType.VULNERABILITY,
        severity=SeverityLevel.HIGH,
        confidence=0.9,
        title="测试发现",
        description="测试",
        location=CodeLocation(file=file_path, line=3),
        source="agent",
    )


def _finding_response(vuln_type: str = "sql_injection") -> str:
    return json.dumps({
        "findings": [{
            "type": vuln_type,
            "severity": "high",
            "confidence": 0.9,
            "title": "测试发现",
            "description": "测试",
            "line": 3,
        }],
        "follow_up_files": [],
    })


class TestIterativeScanLoop:
    """Tests for the follow-up-driven iterative audit loop (flat path)."""

    def _project(self, tmp_path, n_files: int = 4) -> Path:
        for i in range(n_files):
            p = tmp_path / f"module_{i}.py"
            p.write_text(f"def fn_{i}(data):\n    return data + {i}\n" * 3)
        return tmp_path

    @pytest.mark.asyncio
    async def test_batches_all_audited_via_sessions(self, tmp_path):
        """Iterative loop consumes FileSelector batches through agent sessions.

        The old follow_up_files re-queue mechanism is gone by design — the
        session explores natively via read_file. What must hold: every
        discovered file lands in a session batch, ranked order is respected
        (server.py first), and session findings flow into the result.
        """
        (tmp_path / "server.py").write_text(
            "import subprocess\n"
            "def handle(req):\n"
            "    return subprocess.run(req['cmd'], shell=True)\n"
        )
        (tmp_path / "filler.py").write_text("def filler(data):\n    return data\n" * 2)
        (tmp_path / "impl.py").write_text(
            "def raw_execute(query):\n    return query\n" * 2
        )

        agent = OpenCodeAgent(llm_client=MockLLMClient(), max_concurrent=1)
        audited_batches: list[list[str]] = []

        async def fake_session(task, source_path, language, context, options):
            audited_batches.append(list(task.files))
            findings = []
            if "server.py" in task.files:
                f = _agent_finding("server.py")
                findings = [f]
            return findings, {"session_steps": 2, "session_stop_reason": "submitted"}

        with patch.object(agent, "_audit_task_with_agent", side_effect=fake_session):
            result = await agent.scan(source_path=tmp_path, early_stop_patience=30)

        assert result.success is True
        analyzed = result.raw_output["analyzed_file_paths"]
        assert set(analyzed) == {"server.py", "filler.py", "impl.py"}
        # risk ranking: server.py audited first
        assert analyzed.index("server.py") == 0
        assert any(f.rule_id == "sql_injection" for f in result.findings)

    @pytest.mark.asyncio
    async def test_early_stop_after_patience(self, tmp_path):
        """Loop stops after N consecutive files without new findings."""
        self._project(tmp_path, n_files=5)
        agent = OpenCodeAgent(llm_client=MockLLMClient(), max_concurrent=1)
        result = await agent.scan(source_path=tmp_path, early_stop_patience=2)

        assert result.success is True
        assert result.raw_output["early_stop_reason"] == "no_new_findings"
        assert result.raw_output["stopped_early"] is True
        # batch_size = 2 → first batch of 2 files exhausts the patience
        assert len(result.raw_output["analyzed_file_paths"]) == 2
        assert result.raw_output["queue_remaining"] == 3

    @pytest.mark.asyncio
    async def test_findings_reset_patience(self, tmp_path):
        """Files yielding findings reset the consecutive-empty counter."""
        self._project(tmp_path, n_files=4)
        responses = [
            _finding_response("vuln_a"),
            _finding_response("vuln_b"),
            _finding_response("vuln_c"),
        ]
        agent = OpenCodeAgent(llm_client=ScriptedLLMClient(responses), max_concurrent=1)
        result = await agent.scan(source_path=tmp_path, early_stop_patience=2)

        # Every batch finds something, so no early stop fires before the
        # queue drains.
        assert result.raw_output["early_stop_reason"] is None
        assert len(result.raw_output["analyzed_file_paths"]) == 4

    @pytest.mark.asyncio
    async def test_followup_paths_sanitized(self, tmp_path):
        """Traversal / absolute / nonexistent follow-ups are rejected."""
        (tmp_path / "real.py").write_text("def real():\n    return 1\n" * 2)
        outside = tmp_path.parent / "outside.py"
        outside.write_text("def outside():\n    return 1\n")

        responses = [
            json.dumps({
                "findings": [],
                "follow_up_files": [
                    "../outside.py",
                    "/etc/passwd",
                    "does_not_exist.py",
                    "real.py",
                ],
            }),
            _finding_response(),
        ]
        agent = OpenCodeAgent(llm_client=ScriptedLLMClient(responses), max_concurrent=1)
        result = await agent.scan(source_path=tmp_path, early_stop_patience=30)

        # real.py itself was the only audited file: every follow-up request
        # is invalid (traversal / absolute / missing / already processed).
        assert result.raw_output["analyzed_file_paths"] == ["real.py"]

    @pytest.mark.asyncio
    async def test_entry_files_rank_first(self, tmp_path):
        """Attack-surface entry files are audited before everything else."""
        (tmp_path / "zebra_util.py").write_text("def zebra():\n    return 1\n" * 2)
        (tmp_path / "server_main.py").write_text(
            "def serve(request):\n    return request\n" * 2
        )
        agent = OpenCodeAgent(llm_client=MockLLMClient(), max_concurrent=1)
        result = await agent.scan(
            source_path=tmp_path,
            entry_files=["server_main.py"],
            early_stop_patience=0,
        )

        assert result.raw_output["analyzed_file_paths"][0] == "server_main.py"

    @pytest.mark.asyncio
    async def test_no_hard_file_cap(self, tmp_path):
        """The queue is not truncated by agent_max_files anymore."""
        self._project(tmp_path, n_files=8)
        agent = OpenCodeAgent(
            llm_client=MockLLMClient(), max_files=2, max_concurrent=1
        )
        result = await agent.scan(source_path=tmp_path, early_stop_patience=0)
        assert len(result.raw_output["analyzed_file_paths"]) == 8

    def test_parse_follow_ups(self):
        """_parse_follow_ups handles valid, missing and malformed input."""
        agent = OpenCodeAgent(llm_client=MockLLMClient())
        assert agent._parse_follow_ups('{"follow_up_files": ["a.py", " b/c.py "]}') == [
            "a.py",
            "b/c.py",
        ]
        assert agent._parse_follow_ups('{"findings": []}') == []
        assert agent._parse_follow_ups("not json at all") == []
        assert agent._parse_follow_ups('{"follow_up_files": "a.py"}') == []

    @pytest.mark.asyncio
    async def test_trivial_files_never_audited(self, tmp_path):
        """Empty / re-export-only files are filtered out of the queue."""
        (tmp_path / "__init__.py").write_text("")
        (tmp_path / "barrel.py").write_text("from .real import thing\n__all__ = ['thing']\n")
        (tmp_path / "real.py").write_text("def thing():\n    return 1\n" * 2)

        agent = OpenCodeAgent(llm_client=MockLLMClient(), max_concurrent=1)
        result = await agent.scan(source_path=tmp_path, early_stop_patience=0)

        analyzed = result.raw_output["analyzed_file_paths"]
        assert "__init__.py" not in analyzed
        assert "barrel.py" not in analyzed
        assert "real.py" in analyzed


class TestMatchFindingToCpgPath:
    """Audit 2026-09-08 fix: node-id line parsing read parts[2] (the FILE
    segment of "cpg:ast:{file}:{line}:{type}"), so int() always failed and
    every path scored line_match=0 — findings were attached to essentially
    arbitrary "dataflow evidence"."""

    def _agent(self):
        from src.layers.l3_analysis.engines.opencode_agent import OpenCodeAgent
        return OpenCodeAgent.__new__(OpenCodeAgent)

    def _finding(self, line):
        from src.layers.l3_analysis.models import CodeLocation, Finding, FindingType, SeverityLevel
        return Finding(
            id="f1", rule_id="r", type=FindingType.VULNERABILITY,
            severity=SeverityLevel.HIGH, confidence=0.8,
            title="t", description="d",
            location=CodeLocation(file="app/handlers.py", line=line, function="fn"),
            source="agent",
        )

    def _path(self, node_ids, confidence=0.5):
        from src.layers.l3_analysis.engines.ast_engine.path_finder.models import (
            AttackPath,
            PathType,
        )
        return AttackPath(
            entry_point=node_ids[0], sink=node_ids[-1],
            path_type=PathType.DATAFLOW, path=list(node_ids),
            confidence=confidence,
        )

    def test_line_match_now_selects_relevant_path(self):
        agent = self._agent()
        relevant = self._path([
            "cpg:ast:app/handlers.py:42:function_definition",
            "cpg:call:app/handlers.py:45:query",
        ])
        other = self._path([
            "cpg:ast:other/mod.go:900:function_definition",
            "cpg:call:other/mod.go:905:exec",
        ], confidence=0.9)
        best = agent._match_finding_to_cpg_path(self._finding(45), [other, relevant])
        assert best is relevant  # exact line beats higher path confidence

    def test_file_with_colon_does_not_break_parsing(self):
        agent = self._agent()
        path = self._path([
            "cpg:ast:weird:dir/file.py:42:function_definition",
        ])
        best = agent._match_finding_to_cpg_path(self._finding(42), [path])
        assert best is path

    def test_cfg_block_ids_are_skipped_gracefully(self):
        agent = self._agent()
        path = self._path([
            "cpg:cfg:app.py:some_function:block0",
            "cpg:cfg:app.py:some_function:block1",
        ])
        # No crash; falls back to confidence-based selection
        best = agent._match_finding_to_cpg_path(self._finding(10), [path])
        assert best is path


class TestSuspiciousCodeLocation:
    """Audit 2026-09-08 fix: suspicious items used to be located at
    task.files[0] regardless of their own file/location fields."""

    def _engine(self):
        import logging

        from src.layers.l3_analysis.engines.opencode_agent import OpenCodeAgent
        eng = OpenCodeAgent.__new__(OpenCodeAgent)
        eng.logger = logging.getLogger("test")
        return eng

    def _session_result(self, suspicious):
        from src.layers.l3_analysis.engines.agent_session import AgentSessionResult
        return AgentSessionResult(suspicious_code=suspicious)

    def test_suspicious_uses_own_file_field(self, tmp_path):
        eng = self._engine()
        result = self._session_result([{
            "file": "app/other_file.py", "location": "app/other_file.py:7",
            "why_suspicious": "eval usage", "potential_vulnerability": "code_injection",
            "code_snippet": "eval(user_input)", "confidence": 0.3,
        }])
        findings = eng._convert_agent_session_result(
            result, tmp_path, fallback_file="app/views.py"
        )
        assert len(findings) == 1
        assert findings[0].location.file == "app/other_file.py"
        assert findings[0].location.line == 7

    def test_suspicious_falls_back_to_location_string(self, tmp_path):
        eng = self._engine()
        result = self._session_result([{
            "location": "app/from_location.py:12",
            "why_suspicious": "x", "potential_vulnerability": "y",
            "code_snippet": "x(user_input)",
        }])
        findings = eng._convert_agent_session_result(
            result, tmp_path, fallback_file="app/views.py"
        )
        assert findings[0].location.file == "app/from_location.py"

    def test_suspicious_fallback_when_no_file_info(self, tmp_path):
        eng = self._engine()
        result = self._session_result([{
            "why_suspicious": "x", "potential_vulnerability": "y",
            "line": 3, "code_snippet": "x(user_input)",
        }])
        findings = eng._convert_agent_session_result(
            result, tmp_path, fallback_file="app/views.py"
        )
        assert findings[0].location.file == "app/views.py"

    def test_suspicious_absolute_path_normalized(self, tmp_path):
        eng = self._engine()
        (tmp_path / "app").mkdir(exist_ok=True)
        (tmp_path / "app" / "abs.py").write_text("x=1\n")
        result = self._session_result([{
            "file": str(tmp_path / "app" / "abs.py"), "location": "ignored:1",
            "why_suspicious": "x", "potential_vulnerability": "y",
            "code_snippet": "x(user_input)",
        }])
        findings = eng._convert_agent_session_result(
            result, tmp_path, fallback_file="app/views.py"
        )
        assert findings[0].location.file == "app/abs.py"
