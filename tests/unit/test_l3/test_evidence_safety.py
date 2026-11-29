"""R03/R04 regressions across fallback, final adjudication and API boundaries."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from src.layers.l3_analysis.adjudication import apply_exploitability_override, get_final_status
from src.layers.l3_analysis.call_graph.models import TaintTraceResult
from src.layers.l3_analysis.models import CodeLocation, Finding, SeverityLevel
from src.layers.l3_analysis.reporting import map_to_report_status
from src.layers.l3_analysis.rounds.models import VulnerabilityCandidate
from src.layers.l3_analysis.rounds.round_four import ExploitabilityStatus, RoundFourExecutor
from src.layers.l3_analysis.task.context_builder import CallChainInfo, DataFlowMarker
from src.layers.l3_analysis.verification.verification_gatekeeper import (
    AutoDecision,
    VerificationGatekeeper,
)
from src.web.services.verification_service import VerificationService


def finding(**overrides):
    values = {
        "id": "evidence-safety",
        "title": "Code injection",
        "description": "Review required",
        "severity": SeverityLevel.HIGH,
        "confidence": 0.95,
        "source": "agent",
        "rule_id": "py/code-injection",
        "location": CodeLocation(file="app.py", line=3, function="handler", snippet="eval(x)"),
    }
    values.update(overrides)
    return Finding(**values)


@pytest.mark.parametrize("label", ["exploitable", "confirmed", "not_exploitable", "safe"])
def test_legacy_labels_cannot_decide_without_qualified_evidence(label):
    item = finding(exploitability=label, metadata={"dataflow_backed": True})
    result = apply_exploitability_override(item)
    assert result.final_status.value == "conditional"


@pytest.mark.parametrize(
    "metadata",
    [
        {"dataflow_backed": True},
        {"working_poc": True},
        {"exploit_proven": True},
        {"poc": {"payload": "example", "result": "claimed success"}},
    ],
)
def test_metadata_claims_cannot_skip_verification(metadata):
    item = finding(exploitability="exploitable", metadata=metadata)
    assert VerificationGatekeeper().should_verify(item).decision != AutoDecision.CONFIRMED


@pytest.mark.parametrize("label", ["exploitable", "not_exploitable"])
def test_cached_verdict_accessors_do_not_bypass_gate(label):
    item = finding(final_status=label)
    assert get_final_status(item).value == "conditional"
    assert map_to_report_status(item).value == "conditional"


def test_text_only_safe_claim_cannot_exclude():
    item = finding(
        description="not called, no actual execution",
        location=CodeLocation(file="app.py", line=3, snippet='return "prefix" + user_input'),
    )
    assert VerificationGatekeeper().should_verify(item).decision != AutoDecision.FALSE_POSITIVE


@pytest.mark.parametrize(
    "status", [ExploitabilityStatus.NEEDS_REVIEW, ExploitabilityStatus.UNLIKELY]
)
def test_api_does_not_map_uncertainty_to_safe(status):
    service = object.__new__(VerificationService)
    assert service._map_status_to_rating(status) != "not_exploitable"


@pytest.mark.parametrize(
    "origin,label",
    [
        ("adversarial_verification", "confirmed"),
        ("adversarial_verification", "rejected"),
        ("adjudication", "exploitable"),
        ("adjudication", "not_exploitable"),
    ],
)
def test_database_status_does_not_promote_unverified_metadata(origin, label):
    from src.web.services.scan_orchestrator import ScanOrchestrator

    key = "status" if origin == "adversarial_verification" else "final_status"
    item = finding(metadata={origin: {key: label}})
    orchestrator = object.__new__(ScanOrchestrator)
    assert orchestrator._derive_finding_status(item) == "conditional"


@pytest.mark.asyncio
@pytest.mark.parametrize("claim", ["confirmed", "false_positive"])
async def test_adversarial_service_treats_model_verdict_as_proposal(tmp_path, claim):
    from src.layers.l3_analysis.verification.models import AdversarialVerdict, VerdictType
    from src.web.services.adversarial_service import AdversarialService

    progress = MagicMock()
    service = AdversarialService(MagicMock(), progress_callback=progress)
    service._run_verification_with_callbacks = AsyncMock(
        return_value={
            "verdict": AdversarialVerdict(
                verdict=VerdictType(claim),
                confidence=0.99,
                summary="model claim",
                reasoning="unverified",
            ),
            "confidence": 0.99,
        }
    )
    result = await service.verify_finding(finding(), tmp_path)
    assert result["status"] == "uncertain"
    assert result["verdict"]["verdict"] == "needs_review"
    assert result["model_assessment"]["verdict"] == claim
    progress.assert_called_once_with(
        "finding_verified",
        {
            "finding_id": "evidence-safety",
            "status": "uncertain",
            "evidence_schema_version": 2,
        },
    )


@pytest.mark.parametrize("consumer", ["round4", "adversarial"])
def test_llm_prompts_do_not_describe_heuristic_traces_as_proof(consumer):
    trace = {
        "is_reachable": True,
        "is_exploitable": True,
        "is_sanitized": True,
        "path": ["entry", "sink"],
        "sanitizers": ["escape"],
    }
    if consumer == "round4":
        from src.layers.l3_analysis.prompts.exploitability import build_exploitability_prompt

        system, prompt = build_exploitability_prompt({"title": "Test"}, taint_analysis=trace)
        assert "lean towards NOT_EXPLOITABLE" not in system
        assert "NEEDS_REVIEW" in system
    else:
        from src.layers.l3_analysis.prompts.adversarial import _format_taint_evidence

        prompt = _format_taint_evidence({"taint_analysis": trace})
    assert "unverified value flow" in prompt
    assert "OBJECTIVE" not in prompt
    assert "legacy" in prompt.lower()


def test_entrypoint_and_input_markers_are_not_flow_proof(tmp_path):
    executor = RoundFourExecutor(tmp_path, enable_llm_assessment=False)
    chain = CallChainInfo("handler", "app.py", [], True, "HTTP")
    marker = DataFlowMarker("x", "user_input", "app.py:2", "unbound source hint")
    status, _, _ = executor._assess_exploitability(chain, [marker], finding())
    assert status not in (ExploitabilityStatus.EXPLOITABLE, ExploitabilityStatus.NOT_EXPLOITABLE)


@pytest.mark.asyncio
@pytest.mark.parametrize("sanitized", [False, True])
async def test_tracker_fallback_is_never_a_strong_verdict(tmp_path, sanitized):
    executor = RoundFourExecutor(tmp_path, enable_llm_assessment=False)
    executor._multi_dim_scorer = None
    executor._get_call_graph = MagicMock(return_value=object())
    executor._call_graph_analyzer = None
    executor._context_builder = MagicMock()
    executor._context_builder.analyze_call_chain.return_value = None
    executor._context_builder.analyze_data_flow.return_value = []
    executor._taint_tracker = MagicMock()
    executor._taint_tracker.trace_from_sink.return_value = TaintTraceResult(
        sink_id="app.py:handler",
        source_id="entry",
        is_reachable=True,
        is_sanitized=sanitized,
        path=["sink", "entry"],
        confidence=0.95,
    )
    result = await executor._verify_exploitability(
        VulnerabilityCandidate(id="candidate-safety", finding=finding(), discovered_in_round=1)
    )
    assert result.status not in (
        ExploitabilityStatus.EXPLOITABLE,
        ExploitabilityStatus.NOT_EXPLOITABLE,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("claim", ["exploitable", "not_exploitable"])
async def test_llm_strong_claim_is_gated_before_return(tmp_path, claim):
    executor = RoundFourExecutor(tmp_path, llm_client=MagicMock())
    executor._multi_dim_scorer = None
    executor._get_call_graph = MagicMock(return_value=None)
    executor._context_builder = MagicMock()
    executor._context_builder.analyze_call_chain.return_value = None
    executor._context_builder.analyze_data_flow.return_value = []
    executor._llm_assisted_assessment = AsyncMock(
        return_value={
            "status": claim,
            "confidence": 0.99,
            "reasoning": "LLM claim without evidence",
        }
    )
    result = await executor._verify_exploitability(
        VulnerabilityCandidate(id="candidate-safety", finding=finding(), discovered_in_round=1)
    )
    assert result.status not in (
        ExploitabilityStatus.EXPLOITABLE,
        ExploitabilityStatus.NOT_EXPLOITABLE,
    )
