"""
Taint tracking scorer.

Prioritizes review using heuristic call-graph reachability and sanitizer hints.
"""

from src.core.logger.logger import get_logger
from src.layers.l3_analysis.call_graph.models import TaintTraceResult
from src.layers.l3_analysis.scoring.models import DimensionScore, ScoringDimension

logger = get_logger(__name__)


class TaintTrackingScorer:
    """Score based on taint tracking analysis."""

    def score(
        self,
        taint_trace_result: TaintTraceResult | None = None,
    ) -> DimensionScore:
        """
        Score based on taint tracking evidence.

        Call-graph reachability contributes a heuristic priority score only.
        Neither legacy exploitable flags nor suspected sanitizer names prove
        data flow or safety. Unreachable means no path was found, not safety.
        """
        if not taint_trace_result:
            return DimensionScore(
                dimension=ScoringDimension.TAINT_TRACKING,
                score=0.0,
                confidence=0.0,
                available=False,
                evidence={"reason": "No taint tracking result available"},
            )

        # Audit 2026-09 fix: distinguish "tracking could not analyze this
        # sink" from a genuine "not reachable" verdict. The failure
        # signature (trace_from_sink's no-sink-node fallback) is an empty
        # path with zero confidence — a real BFS verdict always carries at
        # least the sink node in ``path``. Counting the failure as an
        # available 0.0-score dimension dragged the weighted-average fusion
        # and confidence down even when the tracker never actually ran on
        # this sink.
        if (
            not taint_trace_result.is_reachable
            and not taint_trace_result.path
            and taint_trace_result.confidence <= 0.0
        ):
            return DimensionScore(
                dimension=ScoringDimension.TAINT_TRACKING,
                score=0.0,
                confidence=0.0,
                available=False,
                evidence={
                    "reason": (
                        "Taint tracking could not analyze this sink "
                        "(no call-graph node and source unavailable)"
                    )
                },
            )

        # Preserve suspected sanitizer/source hints for review, but never
        # promote heuristic tracker fields to positive or negative proof.
        evidence = taint_trace_result.to_dict()
        evidence.update({
            "semantic_kind": "heuristic_reachability",
            "is_sanitized": False,
            "is_exploitable": False,
            "sanitizer_count": len(taint_trace_result.sanitizers),
        })

        if taint_trace_result.is_reachable:
            score = 0.6
            confidence = taint_trace_result.confidence * 0.8
        else:
            score = 0.0
            confidence = taint_trace_result.confidence

        evidence["score"] = score
        evidence["confidence"] = confidence

        logger.debug(
            f"Taint tracking scoring: reachable={taint_trace_result.is_reachable}, "
            f"sanitized={taint_trace_result.is_sanitized}, "
            f"exploitable={taint_trace_result.is_exploitable} → score={score:.2f}"
        )

        return DimensionScore(
            dimension=ScoringDimension.TAINT_TRACKING,
            score=score,
            confidence=confidence,
            available=True,
            evidence=evidence,
        )
