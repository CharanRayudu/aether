"""Confidence Scoring + Promotion Gates.

Findings flow through gates based on confidence:
  >= 80 (PROMOTION): Auto-proceed to report generation
  50-79 (REVIEW): Queue for human review [ASK]
  < 50 (DISCARD): Log for learning, do not report
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class FindingGate(Enum):
    PROMOTE = "promote"      # Confidence >= 80 → auto-report
    REVIEW = "review"        # Confidence 50-79 → human review
    DISCARD = "discard"      # Confidence < 50 → learn & discard


@dataclass
class ConfidenceScore:
    raw_score: int
    factors: dict[str, int]
    gate: FindingGate
    explanation: str


class ConfidenceScorer:
    """Calculates confidence scores for findings based on multiple factors."""

    def __init__(self, promotion_threshold: int = 80, review_threshold: int = 50):
        self.promotion_threshold = promotion_threshold
        self.review_threshold = review_threshold

    def score(self, finding: dict) -> ConfidenceScore:
        factors: dict[str, int] = {}

        # Factor 1: PoC reproducibility (0-30)
        poc_score = self._score_poc(finding)
        factors["poc_reproducibility"] = poc_score

        # Factor 2: Consensus agreement (0-25)
        consensus_score = self._score_consensus(finding)
        factors["consensus_agreement"] = consensus_score

        # Factor 3: Evidence quality (0-20)
        evidence_score = self._score_evidence(finding)
        factors["evidence_quality"] = evidence_score

        # Factor 4: Impact severity (0-15)
        impact_score = self._score_impact(finding)
        factors["impact_severity"] = impact_score

        # Factor 5: False positive indicators (0 to -20)
        fp_penalty = self._score_fp_indicators(finding)
        factors["fp_penalty"] = fp_penalty

        # Factor 6: Validation success (0-10)
        validation_score = self._score_validation(finding)
        factors["validation"] = validation_score

        raw = sum(factors.values())
        raw = max(0, min(100, raw))

        gate = self._determine_gate(raw)
        explanation = self._build_explanation(factors, gate)

        return ConfidenceScore(
            raw_score=raw,
            factors=factors,
            gate=gate,
            explanation=explanation,
        )

    def _score_poc(self, finding: dict) -> int:
        poc = finding.get("poc", "")
        if not poc:
            return 0
        score = 10  # Has a PoC
        if finding.get("poc_reproduced"):
            score += 15  # Reproduced successfully
        if finding.get("poc_from_clean_state"):
            score += 5  # Reproduced from clean state
        return min(score, 30)

    def _score_consensus(self, finding: dict) -> int:
        agreement = finding.get("consensus_agreement", 0)
        total = finding.get("consensus_total", 6)
        if total == 0:
            return 0
        ratio = agreement / total
        return int(ratio * 25)

    def _score_evidence(self, finding: dict) -> int:
        score = 0
        if finding.get("http_evidence"):
            score += 8
        if finding.get("screenshot"):
            score += 7
        if finding.get("response_diff"):
            score += 5
        return min(score, 20)

    def _score_impact(self, finding: dict) -> int:
        severity = finding.get("severity", "").lower()
        severity_map = {"critical": 15, "high": 12, "medium": 8, "low": 4, "info": 1}
        return severity_map.get(severity, 5)

    def _score_fp_indicators(self, finding: dict) -> int:
        penalty = 0
        if finding.get("waf_interference"):
            penalty -= 5
        if finding.get("inconsistent_responses"):
            penalty -= 10
        if finding.get("generic_error_only"):
            penalty -= 8
        if finding.get("skeptic_rejected"):
            penalty -= 15
        return max(penalty, -20)

    def _score_validation(self, finding: dict) -> int:
        if finding.get("validated_clean_state"):
            return 10
        if finding.get("validated"):
            return 6
        return 0

    def _determine_gate(self, score: int) -> FindingGate:
        if score >= self.promotion_threshold:
            return FindingGate.PROMOTE
        elif score >= self.review_threshold:
            return FindingGate.REVIEW
        return FindingGate.DISCARD

    def _build_explanation(self, factors: dict[str, int], gate: FindingGate) -> str:
        parts = [f"{k}: {v:+d}" for k, v in factors.items()]
        return f"Gate: {gate.value} | Factors: {', '.join(parts)}"
