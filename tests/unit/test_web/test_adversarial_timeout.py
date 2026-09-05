"""Adversarial verification timeout/error semantics (unit tests).

Pins the behaviour of AdversarialService.verify_findings_batch when an
individual finding's debate times out or raises. Previously a timeout was
stamped as ``status="uncertain"`` with ``confidence=0.1`` and no reasoning,
which the UI rendered as a misleading "UNCERTAIN (10% confidence) / did not
produce a full multi-round debate" card — indistinguishable from a real
low-confidence verdict. Timeouts must now carry the honest ``status="timeout"``
plus an explanatory ``reasoning``, while genuine exceptions stay ``uncertain``.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.web.services.adversarial_service import (
    AdversarialService,
    AdversarialStatus,
)


def _make_service(per_finding_timeout: int = 120) -> AdversarialService:
    # verify_finding is replaced per-test, so the LLM client + role verifiers
    # are never actually exercised — a MagicMock is enough to satisfy __init__.
    return AdversarialService(
        llm_client=MagicMock(),
        max_rounds=1,
        round_timeout=1,
        per_finding_timeout=per_finding_timeout,
    )


@pytest.mark.asyncio
async def test_timeout_is_stamped_as_timeout_not_uncertain() -> None:
    """A timed-out finding must be distinguishable from a finished-but-unsure one."""
    service = _make_service(per_finding_timeout=120)

    async def fake_verify(finding, source_path):  # noqa: ANN001
        if finding.id == "f-timeout":
            raise asyncio.TimeoutError()
        if finding.id == "f-error":
            raise RuntimeError("boom")
        return {"finding_id": finding.id, "status": "rejected", "confidence": 0.9}

    service.verify_finding = fake_verify  # type: ignore[assignment]

    findings = [
        SimpleNamespace(id="f-timeout"),
        SimpleNamespace(id="f-error"),
        SimpleNamespace(id="f-ok"),
    ]
    # High max_concurrent so all three run together and the test stays fast.
    results = await service.verify_findings_batch(findings, source_path=".", max_concurrent=10)

    timeout_res = results["f-timeout"]
    assert timeout_res["status"] == AdversarialStatus.TIMEOUT.value
    assert timeout_res["timeout"] is True
    # reasoning must be populated so the UI shows a real explanation instead of
    # the generic "did not produce a full multi-round debate" fallback.
    assert timeout_res["reasoning"]
    assert "120" in timeout_res["reasoning"]


@pytest.mark.asyncio
async def test_non_timeout_exception_stays_uncertain() -> None:
    """A genuine exception is still UNCERTAIN (finished-but-failed), not TIMEOUT."""
    service = _make_service()

    async def fake_verify(finding, source_path):  # noqa: ANN001
        raise RuntimeError("LLM exploded")

    service.verify_finding = fake_verify  # type: ignore[assignment]

    results = await service.verify_findings_batch(
        [SimpleNamespace(id="f-err")], source_path=".", max_concurrent=10
    )
    err_res = results["f-err"]
    assert err_res["status"] == AdversarialStatus.UNCERTAIN.value
    assert err_res["timeout"] is False
    assert "LLM exploded" in err_res["reasoning"]


@pytest.mark.asyncio
async def test_successful_result_passes_through_unchanged() -> None:
    """A completed finding's result dict is stored verbatim."""
    service = _make_service()
    payload = {"finding_id": "f-ok", "status": "rejected", "confidence": 0.95, "rounds": []}

    async def fake_verify(finding, source_path):  # noqa: ANN001
        return payload

    service.verify_finding = fake_verify  # type: ignore[assignment]

    results = await service.verify_findings_batch(
        [SimpleNamespace(id="f-ok")], source_path=".", max_concurrent=10
    )
    assert results["f-ok"] is payload


def test_per_finding_timeout_is_configurable_and_raised_from_default() -> None:
    """The old hard-coded 300s default is gone; constructor controls the budget."""
    assert AdversarialService.DEFAULT_PER_FINDING_TIMEOUT == 900
    custom = _make_service(per_finding_timeout=600)
    assert custom._per_finding_timeout == 600
