"""Hypothesis Ranker — Multi-signal prioritization for attack hypotheses.

Instead of "test everything sequentially," this module ranks hypotheses by
EXPECTED VALUE = probability × impact × novelty, using 8 signals:

    Signal                Weight   Description
    ────────────────────  ──────   ───────────────────────────────────────
    1. Evidence strength    0.25   Was this observed (probe) or inferred (rule)?
    2. Vuln class severity  0.20   RCE > SQLi > XSS > info disclosure
    3. Historical success   0.15   Has this pattern worked on past targets?
    4. Target-specific fit  0.10   Does tech stack match known-vulnerable libs?
    5. Novelty              0.10   Prefer untested over re-tested
    6. Chain potential      0.08   Does this enable a higher-severity chain?
    7. Payout potential     0.07   From cross-target learning: what did this pay?
    8. Confidence decay     0.05   Downrank stale hypotheses

Output: sorted list of hypotheses, highest expected value first.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Optional

from aegis.core.reasoning.hypothesis_generator import Hypothesis, HypothesisType, HypothesisStatus

logger = logging.getLogger("aegis.reasoning.ranker")


# ── Severity scoring ────────────────────────────────────────────────────

SEVERITY_SCORES = {
    "critical": 10.0,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "info": 1.0,
}

# Vulnerability class severity multipliers
VULN_CLASS_SEVERITY = {
    "rce": 10.0,
    "command_injection": 10.0,
    "deserialization": 9.5,
    "sqli": 9.0,
    "sqli_error_based": 9.0,
    "request_smuggling": 9.0,
    "auth_bypass": 8.5,
    "broken_access_control": 8.0,
    "ssrf": 8.0,
    "lfi": 7.5,
    "path_traversal": 7.5,
    "ssti": 8.0,
    "xxe": 7.0,
    "idor": 7.0,
    "xss": 6.0,
    "xss_reflected": 5.5,
    "xss_attribute": 6.0,
    "xss_dom": 6.5,
    "xss_js": 6.5,
    "csrf": 5.0,
    "cors_misconfiguration": 5.0,
    "session_hijacking": 6.0,
    "data_theft": 7.0,
    "open_redirect": 4.0,
    "business_logic": 6.0,
    "race_condition": 6.0,
    "cache_poisoning": 7.0,
    "web_cache_deception": 6.5,
    "csp_bypass": 4.0,
    "header_injection": 5.5,
    "crlf_injection": 5.5,
    "info_disclosure": 3.0,
    "misconfiguration": 3.0,
    "encoding_bypass": 4.0,
    "waf_bypass": 4.0,
}

# Which hypothesis types indicate stronger evidence
TYPE_EVIDENCE_STRENGTH = {
    HypothesisType.INJECTION_SINK: 0.85,        # Data flow confirmed by probing
    HypothesisType.AUTH_BYPASS: 0.80,            # Boundary violation observed
    HypothesisType.IDOR: 0.75,                   # Sequential IDs observed
    HypothesisType.BEHAVIORAL_ANOMALY: 0.70,     # Diff detected
    HypothesisType.STATE_MACHINE: 0.60,          # State anomaly inferred
    HypothesisType.SEMANTIC_VARIANT: 0.70,       # Variant of confirmed vuln
    HypothesisType.CHAIN: 0.65,                  # Chain from confirmed vuln
    HypothesisType.FRAMEWORK_VULN: 0.60,         # CVE match (not confirmed)
    HypothesisType.PARSER_MISMATCH: 0.50,        # Architecture inference
    HypothesisType.TRUST_VIOLATION: 0.50,        # Architecture inference
    HypothesisType.PROTOCOL_ISSUE: 0.55,         # Protocol observation
    HypothesisType.CROSS_TARGET: 0.60,           # Worked on other target
}

# Chain potential: vuln classes that enable higher-severity attacks
CHAIN_POTENTIAL = {
    "xss": ["session_hijacking", "csrf", "account_takeover"],
    "sqli": ["data_theft", "rce", "auth_bypass"],
    "ssrf": ["rce", "data_theft", "cloud_metadata"],
    "lfi": ["rce", "credential_theft"],
    "idor": ["data_theft", "account_takeover"],
    "ssti": ["rce"],
    "xxe": ["ssrf", "lfi"],
    "auth_bypass": ["data_theft", "privilege_escalation"],
}


@dataclass
class RankedHypothesis:
    """A hypothesis with its computed ranking score."""
    hypothesis: Hypothesis
    total_score: float
    signal_breakdown: dict[str, float]
    rank: int = 0


class HypothesisRanker:
    """Ranks hypotheses by expected value using 8 signals.

    Usage:
        ranker = HypothesisRanker()
        ranked = ranker.rank(hypotheses)
        top10 = ranker.get_top_n(ranked, n=10)
    """

    def __init__(self, cross_target_patterns: list[dict] | None = None,
                 tested_hypotheses: set[str] | None = None,
                 skip_rules: list[dict] | None = None,
                 source_inference: dict | None = None):
        self._cross_target = cross_target_patterns or []
        self._tested = tested_hypotheses or set()
        self._skip_rules = skip_rules or []
        self._source_inference = source_inference or {}

    def rank(self, hypotheses: list[Hypothesis]) -> list[RankedHypothesis]:
        """Rank all hypotheses by expected value."""
        ranked = []

        for h in hypotheses:
            if h.status in (HypothesisStatus.CONFIRMED, HypothesisStatus.REFUTED):
                continue  # Skip already-resolved hypotheses

            signals = self._compute_signals(h)
            if self._matches_skip_rule(h):
                signals["novelty"] = max(0.5, signals["novelty"] - 3.0)
                signals["target_fit"] = max(1.0, signals["target_fit"] - 2.5)
            signals["target_fit"] = min(10.0, signals["target_fit"] + self._source_fit_boost(h))
            total = self._weighted_sum(signals)

            ranked.append(RankedHypothesis(
                hypothesis=h,
                total_score=total,
                signal_breakdown=signals,
            ))

        # Sort descending by total score
        ranked.sort(key=lambda r: r.total_score, reverse=True)

        # Assign ranks
        for i, r in enumerate(ranked):
            r.rank = i + 1

        return ranked

    def get_top_n(self, ranked: list[RankedHypothesis], n: int = 10) -> list[RankedHypothesis]:
        """Get top N hypotheses."""
        return ranked[:n]

    def _compute_signals(self, h: Hypothesis) -> dict[str, float]:
        """Compute all 8 ranking signals for a hypothesis."""
        return {
            "evidence_strength": self._signal_evidence(h),
            "vuln_severity": self._signal_severity(h),
            "historical_success": self._signal_historical(h),
            "target_fit": self._signal_target_fit(h),
            "novelty": self._signal_novelty(h),
            "chain_potential": self._signal_chain(h),
            "payout_potential": self._signal_payout(h),
            "freshness": self._signal_freshness(h),
        }

    def _weighted_sum(self, signals: dict[str, float]) -> float:
        """Compute weighted sum of signals."""
        weights = {
            "evidence_strength": 0.25,
            "vuln_severity": 0.20,
            "historical_success": 0.15,
            "target_fit": 0.10,
            "novelty": 0.10,
            "chain_potential": 0.08,
            "payout_potential": 0.07,
            "freshness": 0.05,
        }
        return sum(signals[k] * weights[k] for k in signals)

    # ── Individual signals ───────────────────────────────────────────────

    def _signal_evidence(self, h: Hypothesis) -> float:
        """How strong is the evidence behind this hypothesis? (0-10)"""
        base = TYPE_EVIDENCE_STRENGTH.get(h.hypothesis_type, 0.5)
        score = base * 10.0

        # Boost if hypothesis has multiple evidence items
        if len(h.evidence) >= 3:
            score = min(10.0, score * 1.2)
        elif len(h.evidence) >= 2:
            score = min(10.0, score * 1.1)

        # Boost by pre-test confidence
        score *= h.confidence

        return min(10.0, score)

    def _signal_severity(self, h: Hypothesis) -> float:
        """How severe would this vulnerability be? (0-10)"""
        # Use the highest severity from vuln classes
        max_severity = 0.0
        for vc in h.vuln_classes:
            max_severity = max(max_severity, VULN_CLASS_SEVERITY.get(vc, 3.0))

        # Also consider the estimated severity
        estimate_score = SEVERITY_SCORES.get(h.severity_estimate, 5.0)

        return max(max_severity, estimate_score)

    def _signal_historical(self, h: Hypothesis) -> float:
        """Has this pattern worked on past targets? (0-10)"""
        if not self._cross_target:
            return 5.0  # Neutral if no history

        for pattern in self._cross_target:
            tech_match = pattern.get("tech_match", [])
            vuln_class = pattern.get("vuln_class", "").lower()

            # Check if any vuln class matches
            if any(vc.lower() in vuln_class or vuln_class in vc.lower()
                    for vc in h.vuln_classes):
                payout = pattern.get("payout", 0)
                if payout > 0:
                    return min(10.0, 7.0 + (payout / 1000.0))  # Higher payout = higher score
                return 7.0

        return 3.0  # No matching pattern

    def _signal_target_fit(self, h: Hypothesis) -> float:
        """Does this hypothesis fit the target's tech stack? (0-10)"""
        # Default moderate fit
        score = 5.0

        # CVE-based hypotheses with tech match get boost
        if h.hypothesis_type == HypothesisType.FRAMEWORK_VULN:
            score = 8.0

        # Injection sinks with confirmed data flow get boost
        if h.hypothesis_type == HypothesisType.INJECTION_SINK:
            score = 7.0 if h.confidence > 0.7 else 6.0

        return score

    def _signal_novelty(self, h: Hypothesis) -> float:
        """Is this hypothesis fresh/untested? (0-10)"""
        fp = h.fingerprint()
        if fp in self._tested:
            return 1.0  # Already tested — low novelty

        # Age-based novelty
        age_hours = (time.time() - h.created_at) / 3600.0
        if age_hours < 1:
            return 10.0  # Brand new
        if age_hours < 24:
            return 8.0
        if age_hours < 168:  # 1 week
            return 5.0
        return 3.0

    def _signal_chain(self, h: Hypothesis) -> float:
        """Does this hypothesis enable higher-severity attacks? (0-10)"""
        max_chain = 0.0

        for vc in h.vuln_classes:
            chains = CHAIN_POTENTIAL.get(vc, [])
            for chain_vuln in chains:
                chain_severity = VULN_CLASS_SEVERITY.get(chain_vuln, 3.0)
                max_chain = max(max_chain, chain_severity)

        if max_chain > 0:
            return min(10.0, max_chain)
        return 2.0  # No known chains

    def _signal_payout(self, h: Hypothesis) -> float:
        """What has this pattern paid on other targets? (0-10)"""
        if not self._cross_target:
            return 5.0

        for pattern in self._cross_target:
            vuln_class = pattern.get("vuln_class", "").lower()
            if any(vc.lower() in vuln_class or vuln_class in vc.lower()
                    for vc in h.vuln_classes):
                payout = pattern.get("payout", 0)
                if payout >= 10000:
                    return 10.0
                if payout >= 5000:
                    return 8.0
                if payout >= 1000:
                    return 6.0
                if payout > 0:
                    return 4.0

        return 3.0  # No payout data

    def _signal_freshness(self, h: Hypothesis) -> float:
        """How recent is this hypothesis? (0-10) — confidence decay."""
        age_hours = (time.time() - h.created_at) / 3600.0
        if age_hours < 0.5:
            return 10.0
        if age_hours < 2:
            return 8.0
        if age_hours < 12:
            return 6.0
        if age_hours < 48:
            return 4.0
        return 2.0

    def _matches_skip_rule(self, h: Hypothesis) -> bool:
        for rule in self._skip_rules:
            if rule.get("type") != "skip_rule":
                continue
            v = (rule.get("vuln_type") or "").lower()
            if v and any(v in vc.lower() for vc in h.vuln_classes):
                return True
        return False

    def _source_fit_boost(self, h: Hypothesis) -> float:
        framework = (self._source_inference.get("framework") or "").lower()
        if not framework:
            return 0.0
        classes = {vc.lower() for vc in h.vuln_classes}
        if framework == "django" and ("sqli" in classes or "idor" in classes):
            return 0.8
        if framework == "rails" and ("sqli" in classes or "auth_bypass" in classes):
            return 0.8
        if framework == "express" and ("xss" in classes or "ssrf" in classes):
            return 0.6
        return 0.0

    # ── Formatting ───────────────────────────────────────────────────────

    def to_llm_context(self, ranked: list[RankedHypothesis], top_n: int = 15) -> str:
        """Render ranked hypotheses as structured LLM context."""
        lines = [f"=== RANKED HYPOTHESES ({len(ranked)} total, showing top {top_n}) ==="]

        for r in ranked[:top_n]:
            h = r.hypothesis
            lines.append(
                f"\n#{r.rank} [{h.severity_estimate.upper()}] "
                f"Score: {r.total_score:.2f} — {h.summary}"
            )
            lines.append(f"  Type: {h.hypothesis_type.value}")
            lines.append(f"  Endpoint: {h.endpoint or '(state-level)'}")
            if h.parameter:
                lines.append(f"  Parameter: {h.parameter}")
            lines.append(f"  Vuln classes: {', '.join(h.vuln_classes)}")
            lines.append(f"  Evidence: {h.evidence[0][:80] if h.evidence else 'none'}")

            # Show top 2 signals
            top_signals = sorted(r.signal_breakdown.items(), key=lambda x: x[1], reverse=True)[:2]
            signal_str = ", ".join(f"{k}={v:.1f}" for k, v in top_signals)
            lines.append(f"  Top signals: {signal_str}")

            if h.test_instructions:
                lines.append(f"  Test: {h.test_instructions[0][:80]}")

        return "\n".join(lines)
