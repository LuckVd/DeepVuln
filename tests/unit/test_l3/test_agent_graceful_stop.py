"""Unit tests for the agent engine's cooperative (graceful) stop.

The orchestrator's engine timeout path calls ``request_stop`` on engines that
advertise ``supports_graceful_stop``; the agent must then stop starting new
file analyses and return the already-completed findings instead of having the
cancelled coroutine discard them.
"""

import asyncio
import json
from pathlib import Path

import pytest

from src.layers.l3_analysis import OpenCodeAgent
from src.layers.l3_analysis.engines.base import BaseEngine
from src.layers.l3_analysis.engines.opencode_agent import OpenCodeAgent as AgentImpl
from src.layers.l3_analysis.llm.client import (
    LLMClient,
    LLMProvider,
    LLMResponse,
    TokenUsage,
)

FINDING_JSON = json.dumps(
    {
        "findings": [
            {
                "type": "command_injection",
                "severity": "high",
                "confidence": 0.9,
                "title": "t",
                "description": "d",
                "line": 1,
            }
        ],
        "suspicious_code": [],
    }
)


class StopAwareLLMClient(LLMClient):
    """LLM stub that requests a cooperative stop after N completed calls."""

    provider = LLMProvider.CUSTOM

    def __init__(self, engine, stop_after: int, call_delay: float = 0.05):
        super().__init__(model="mock-model")
        self._engine = engine
        self._stop_after = stop_after
        self._call_delay = call_delay
        self._calls = 0

    @property
    def is_available(self) -> bool:
        return True

    async def complete(self, prompt: str, **options) -> LLMResponse:
        self._calls += 1
        await asyncio.sleep(self._call_delay)
        if self._calls >= self._stop_after and not self._engine.stop_requested:
            self._engine.request_stop()
        return LLMResponse(
            content=FINDING_JSON,
            model="mock-model",
            provider=self.provider,
            usage=TokenUsage(prompt_tokens=10, completion_tokens=5, total_tokens=15),
        )

    async def complete_with_messages(
        self, messages: list[dict[str, str]], **options
    ) -> LLMResponse:
        return await self.complete("", **options)


def _make_project(tmp_path: Path, file_count: int = 4) -> Path:
    for i in range(file_count):
        (tmp_path / f"mod{i}.py").write_text(
            f"import os\n\n\ndef run_{i}(cmd):\n    os.system(cmd)\n",
            encoding="utf-8",
        )
    return tmp_path


class TestGracefulStopFlags:
    def test_agent_supports_graceful_stop(self):
        assert OpenCodeAgent.supports_graceful_stop is True

    def test_base_engine_default_off(self):
        assert BaseEngine.supports_graceful_stop is False

    def test_request_stop_roundtrip(self):
        agent = OpenCodeAgent(llm_client=StopAwareLLMClient(None, stop_after=10**9))
        assert agent.stop_requested is False
        agent.request_stop()
        assert agent.stop_requested is True

    def test_reset_stop_clears_flag(self):
        agent = OpenCodeAgent(llm_client=StopAwareLLMClient(None, stop_after=10**9))
        agent.request_stop()
        agent._reset_stop()
        assert agent.stop_requested is False


class TestGracefulStopScan:
    @pytest.mark.asyncio
    async def test_stop_before_scan_returns_empty_success(self, tmp_path):
        client = StopAwareLLMClient(None, stop_after=10**9)
        agent = OpenCodeAgent(llm_client=client, max_concurrent=2)
        agent.request_stop()

        result = await agent.scan(source_path=_make_project(tmp_path), language="python")

        assert result.success is True
        assert result.findings == []
        assert client._calls == 0
        assert result.raw_output.get("stopped_early") is True

    @pytest.mark.asyncio
    async def test_mid_scan_stop_keeps_completed_findings(self, tmp_path):
        project = _make_project(tmp_path, file_count=4)
        client = StopAwareLLMClient(None, stop_after=10**9)
        agent = OpenCodeAgent(llm_client=client, max_concurrent=1)
        # A client that flips the stop flag once the first file is done.
        client._engine = agent
        client._stop_after = 1

        result = await agent.scan(source_path=project, language="python")

        assert result.success is True
        assert len(result.findings) >= 1, "findings completed before the stop must survive"
        assert len(result.findings) < 4, "files after the stop must be skipped"
        assert client._calls < 4
        assert result.raw_output.get("stopped_early") is True
