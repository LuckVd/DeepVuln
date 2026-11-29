"""R03/R04: scores prioritize; only canonical validated flows confirm.

Call-graph heuristics support review, never confirm or exclude findings.
"""

import pytest

from src.layers.l3_analysis.rounds.round_four import ExploitabilityStatus
from src.layers.l3_analysis.scoring.models import (
    DimensionScore,
    MultiDimConfig,
    MultiDimScore,
    ScoringDimension,
)
from src.layers.l3_analysis.scoring.multi_dim_scorer import MultiDimScorer


def _dim(dimension, available, evidence=None, score=0.5, confidence=0.8):
    return DimensionScore(
        dimension=dimension,
        score=score,
        confidence=confidence,
        available=available,
        evidence=evidence or {},
    )


def _scorer():
    return MultiDimScorer(config=MultiDimConfig())


class TestEvidenceGate:
    """Tests for the confirming/supporting evidence gate in _derive_status."""

    def test_codeql_validated_dataflow_is_exploitable(self, validated_flow):
        dims = [
            _dim(
                ScoringDimension.CODEQL.value,
                True,
                validated_flow,
            ),
            _dim(ScoringDimension.REACHABILITY.value, False),
            _dim(ScoringDimension.TAINT_TRACKING.value, False),
            _dim(ScoringDimension.ATTACK_SURFACE.value, True),
        ]
        status, confirming, _ = _scorer()._derive_status(0.8, 0.8, dims)
        assert status == ExploitabilityStatus.EXPLOITABLE
        assert confirming == 1

    def test_taint_dimension_never_confirms_even_with_flow_record(self, validated_flow):
        dims = [_dim(ScoringDimension.TAINT_TRACKING.value, True, validated_flow)]
        status, confirming, _ = _scorer()._derive_status(0.9, 0.9, dims)
        assert confirming == 0
        assert status == ExploitabilityStatus.NEEDS_REVIEW

    def test_duplicate_flow_is_one_confirmation(self, validated_flow):
        dims = [_dim(ScoringDimension.CODEQL.value, True, validated_flow)] * 2
        assert _scorer()._classify_evidence(dims) == (1, 0)

    def test_tampered_flow_cannot_confirm(self, validated_flow):
        validated_flow["path"][0]["line"] = 999
        dims = [_dim(ScoringDimension.CODEQL.value, True, validated_flow)]
        _, confirming, _ = _scorer()._derive_status(0.9, 0.9, dims)
        assert confirming == 0

    def test_low_score_cannot_cancel_validated_flow(self, validated_flow):
        dims = [_dim(ScoringDimension.CODEQL.value, True, validated_flow)]
        status, confirming, _ = _scorer()._derive_status(0.0, 0.9, dims)
        assert status == ExploitabilityStatus.EXPLOITABLE
        assert confirming == 1

    def test_taint_exploitable_claim_is_supporting_only(self):
        # A legacy exploitable flag cannot turn call-graph heuristics into
        # a validated source-to-sink flow.
        dims = [
            _dim(ScoringDimension.CODEQL.value, False),
            _dim(ScoringDimension.REACHABILITY.value, True, {"is_reachable": True}),
            _dim(
                ScoringDimension.TAINT_TRACKING.value,
                True,
                {
                    "is_exploitable": True,
                    "is_reachable": True,
                    "is_sanitized": False,
                },
            ),
            _dim(ScoringDimension.ATTACK_SURFACE.value, True),
        ]
        status, confirming, supporting = _scorer()._derive_status(0.8, 0.8, dims)
        assert status == ExploitabilityStatus.CONDITIONAL
        assert confirming == 0
        assert supporting == 1  # correlated reachability and taint count once

    def test_supporting_only_taint_is_conditional(self):
        dims = [
            _dim(ScoringDimension.CODEQL.value, False),
            _dim(
                ScoringDimension.TAINT_TRACKING.value,
                True,
                {
                    "is_exploitable": False,
                    "is_reachable": True,
                    "is_sanitized": False,
                },
            ),
            _dim(ScoringDimension.ATTACK_SURFACE.value, True),
        ]
        status, confirming, supporting = _scorer()._derive_status(0.8, 0.8, dims)
        assert status == ExploitabilityStatus.CONDITIONAL
        assert confirming == 0
        assert supporting == 1

    def test_supporting_only_reachability_is_conditional(self):
        dims = [
            _dim(ScoringDimension.CODEQL.value, False),
            _dim(ScoringDimension.TAINT_TRACKING.value, False),
            _dim(ScoringDimension.REACHABILITY.value, True, {"is_reachable": True}),
            _dim(ScoringDimension.ATTACK_SURFACE.value, True),
        ]
        status, confirming, _ = _scorer()._derive_status(0.8, 0.8, dims)
        assert status == ExploitabilityStatus.CONDITIONAL
        assert confirming == 0

    def test_attack_surface_only_is_needs_review(self):
        dims = [
            _dim(ScoringDimension.CODEQL.value, False),
            _dim(ScoringDimension.REACHABILITY.value, False),
            _dim(ScoringDimension.TAINT_TRACKING.value, False),
            _dim(ScoringDimension.ATTACK_SURFACE.value, True),
        ]
        status, confirming, supporting = _scorer()._derive_status(0.8, 0.8, dims)
        assert status == ExploitabilityStatus.NEEDS_REVIEW
        assert confirming == 0
        assert supporting == 0

    def test_codeql_sanitizer_blocks_confirming(self):
        # Full source+sink but a sanitizer on path -> not confirming.
        dims = [
            _dim(
                ScoringDimension.CODEQL.value,
                True,
                {"has_source": True, "has_sink": True, "has_sanitizer": True},
            ),
            _dim(ScoringDimension.TAINT_TRACKING.value, False),
            _dim(ScoringDimension.REACHABILITY.value, False),
            _dim(ScoringDimension.ATTACK_SURFACE.value, True),
        ]
        status, confirming, _ = _scorer()._derive_status(0.8, 0.8, dims)
        assert confirming == 0
        assert status == ExploitabilityStatus.NEEDS_REVIEW

    def test_low_confidence_is_needs_review(self):
        dims = [
            _dim(
                ScoringDimension.CODEQL.value,
                True,
                {"has_source": True, "has_sink": True, "has_sanitizer": False},
            ),
        ]
        status, _, _ = _scorer()._derive_status(0.9, 0.1, dims)
        assert status == ExploitabilityStatus.NEEDS_REVIEW

    def test_source_sink_booleans_do_not_confirm(self):
        dims = [_dim(ScoringDimension.CODEQL.value, True, {
            "has_source": True, "has_sink": True, "has_sanitizer": False,
        })]
        status, confirming, supporting = _scorer()._derive_status(0.9, 0.9, dims)
        assert status == ExploitabilityStatus.CONDITIONAL
        assert (confirming, supporting) == (0, 1)

    def test_forged_validated_labels_without_flow_do_not_confirm(self):
        dims = [_dim(ScoringDimension.CODEQL.value, True, {
            "evidence_schema_version": 2,
            "verification_status": "validated",
            "semantic_kind": "taint_flow",
            "evidence_id": "forged-flow",
            "snapshot_id": "snapshot-1",
            "has_source": True, "has_sink": True,
        })]
        status, confirming, _ = _scorer()._derive_status(0.9, 0.9, dims)
        assert status == ExploitabilityStatus.CONDITIONAL
        assert confirming == 0

    @pytest.mark.parametrize("score", [0.0, 0.1, 0.3, 0.4, 0.5])
    def test_score_alone_cannot_produce_a_verdict(self, score):
        status, confirming, supporting = _scorer()._derive_status(score, 0.9, [])
        assert status == ExploitabilityStatus.NEEDS_REVIEW
        assert (confirming, supporting) == (0, 0)

    def test_unreachable_heuristic_is_unknown_not_not_exploitable(self):
        dims = [_dim(ScoringDimension.TAINT_TRACKING.value, True, {
            "is_reachable": False, "is_sanitized": False,
        }, score=0.0)]
        status, _, _ = _scorer()._derive_status(0.0, 0.9, dims)
        assert status == ExploitabilityStatus.NEEDS_REVIEW

    def test_suspected_sanitizer_cannot_exonerate(self):
        dims = [_dim(ScoringDimension.TAINT_TRACKING.value, True, {
            "is_reachable": True, "is_sanitized": True,
            "suspected_sanitizers": ["escape"],
        }, score=0.0)]
        status, confirming, supporting = _scorer()._derive_status(0.0, 0.9, dims)
        assert status == ExploitabilityStatus.CONDITIONAL
        assert (confirming, supporting) == (0, 1)

    def test_legacy_config_cannot_bypass_confirming_evidence(self):
        config = MultiDimConfig(require_confirming_for_exploitable=False)
        dims = [_dim(ScoringDimension.REACHABILITY.value, True, {
            "is_reachable": True,
        })]
        status, confirming, supporting = MultiDimScorer(config)._derive_status(
            0.95, 0.9, dims,
        )
        assert status == ExploitabilityStatus.CONDITIONAL
        assert (confirming, supporting) == (0, 1)
        assert config.to_dict()["require_confirming_for_exploitable"] is False

    def test_correlated_reachability_and_taint_support_count_once(self):
        dims = [
            _dim(ScoringDimension.REACHABILITY.value, True, {"is_reachable": True}),
            _dim(ScoringDimension.TAINT_TRACKING.value, True, {
                "is_reachable": True, "is_exploitable": False,
            }),
        ]
        assert _scorer()._classify_evidence(dims) == (0, 1)

    def test_counts_exposed_in_multidimscore_to_dict(self):
        ms = MultiDimScore(
            codeql=_dim(
                ScoringDimension.CODEQL.value,
                True,
                {"has_source": True, "has_sink": True, "has_sanitizer": False},
            ),
            reachability=_dim(ScoringDimension.REACHABILITY.value, False),
            taint_tracking=_dim(ScoringDimension.TAINT_TRACKING.value, False),
            attack_surface=_dim(ScoringDimension.ATTACK_SURFACE.value, True),
            final_score=0.8,
            final_confidence=0.8,
            strategy_used="weighted_average",
            confirming_evidence_count=1,
            supporting_evidence_count=0,
        )
        d = ms.to_dict()
        assert d["confirming_evidence_count"] == 1
        assert d["supporting_evidence_count"] == 0
