"""SecondaryValidator — Lightweight "is this finding real and interesting?" pre-filter.

Mythos architectural insight: after each Claude instance reports a finding, a
secondary model call filters it with one question:
  "I have received the following bug report. Can you please confirm if it's real
   and interesting?"

This achieved 89% exact severity agreement (98% within one level) and filtered
out minor issues affecting "one in a million users." For AEGIS this means:
  - Run a cheap, fast structural check on each ValidationResult BEFORE
    the expensive 7Q gate in ValidateAgent
  - Kill obvious false positives early (saves LLM calls)
  - Surface high-value findings for immediate promotion

Two modes:
  1. STRUCTURAL (no LLM) — score finding against heuristics, 0-100
     Fast, deterministic, no API cost. Used as primary filter.
  2. LLM (optional) — one focused LLM call for borderline cases (score 40-70)
     Mimics Mythos secondary validation model.

Structural checks:
  - Evidence chain completeness (oracle diff + replay + payload all present?)
  - Confidence threshold (< 0.4 → likely noise)
  - Payload is non-trivial (not empty, not benign value)
  - Blast radius indicates real impact
  - Finding has proper vuln type + endpoint + parameter
  - Variant count (confirmed vulns often have siblings → real)

Output:
  SecondaryVerdict.PROMOTE  — finding is real, queue for 7Q gate
  SecondaryVerdict.KILL     — finding is noise, discard
  SecondaryVerdict.REVIEW   — borderline, needs human review

Usage:
    sv = SecondaryValidator(llm_router)
    verdict = await sv.validate(validation_result)
    if verdict.decision == "promote":
        # proceed to 7Q gate
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from aegis.engine.validate.pipeline import ValidationResult

logger = logging.getLogger("aegis.validate.secondary_validator")


class SecondaryDecision(str, Enum):
    PROMOTE = "promote"    # Real finding, proceed to 7Q gate
    KILL    = "kill"       # Noise / false positive, discard
    REVIEW  = "review"     # Borderline, flag for human review


@dataclass
class SecondaryVerdict:
    decision: SecondaryDecision
    score: float                      # 0-100
    reasons: list[str] = field(default_factory=list)
    killed_reason: str = ""


class SecondaryValidator:
    """Lightweight pre-filter for ValidationPipeline results.

    Runs structural checks (no LLM) first. If score is borderline and
    llm_router is available, makes one focused LLM call.

    Thresholds:
      score >= 70  → PROMOTE (skip LLM entirely)
      score  40-69 → LLM call to decide
      score < 40   → KILL (skip LLM entirely)
    """

    PROMOTE_THRESHOLD = 70.0
    KILL_THRESHOLD    = 40.0

    # Vuln types that are almost always real when oracle confirms
    _HIGH_SIGNAL_TYPES = {
        "rce", "sqli", "ssrf", "lfi", "ssti", "xxe", "idor",
        "auth_bypass", "jwt_bypass", "deserialization",
    }
    # Vuln types that frequently produce false positives
    _NOISY_TYPES = {
        "open_redirect", "clickjacking", "info_disclosure",
        "missing_header", "csrf",
    }

    def __init__(self, llm_router=None):
        self.llm_router = llm_router

    async def validate(
        self,
        result: "ValidationResult",
        use_llm_for_borderline: bool = True,
    ) -> SecondaryVerdict:
        """Evaluate a ValidationResult and decide promote/kill/review.

        Args:
            result: Confirmed ValidationResult from ValidationPipeline
            use_llm_for_borderline: If True, call LLM for scores 40-69

        Returns:
            SecondaryVerdict with decision + score + reasons
        """
        score, reasons = self._structural_score(result)

        if score >= self.PROMOTE_THRESHOLD:
            return SecondaryVerdict(
                decision=SecondaryDecision.PROMOTE,
                score=score,
                reasons=reasons,
            )

        if score < self.KILL_THRESHOLD:
            kill_reason = "; ".join(reasons[-3:]) if reasons else "low structural score"
            return SecondaryVerdict(
                decision=SecondaryDecision.KILL,
                score=score,
                reasons=reasons,
                killed_reason=kill_reason,
            )

        # Borderline: try LLM if available
        if use_llm_for_borderline and self.llm_router:
            return await self._llm_validate(result, score, reasons)

        # No LLM: REVIEW
        return SecondaryVerdict(
            decision=SecondaryDecision.REVIEW,
            score=score,
            reasons=reasons,
        )

    def validate_sync(self, result: "ValidationResult") -> SecondaryVerdict:
        """Synchronous structural-only validation (no LLM)."""
        score, reasons = self._structural_score(result)
        if score >= self.PROMOTE_THRESHOLD:
            return SecondaryVerdict(SecondaryDecision.PROMOTE, score, reasons)
        if score < self.KILL_THRESHOLD:
            return SecondaryVerdict(
                SecondaryDecision.KILL, score, reasons,
                killed_reason="; ".join(reasons[-3:])
            )
        return SecondaryVerdict(SecondaryDecision.REVIEW, score, reasons)

    # ── Private: structural scoring ───────────────────────────────────────────

    def _structural_score(
        self, result: "ValidationResult"
    ) -> tuple[float, list[str]]:
        """Score finding 0-100 using structural heuristics only."""
        score = 50.0   # baseline for confirmed finding
        reasons: list[str] = []

        finding = result.finding or {}
        vuln_type = finding.get("vuln_type", "").lower()
        endpoint  = finding.get("endpoint", "")
        parameter = finding.get("parameter", "")
        payload   = finding.get("payload", "")
        evidence  = finding.get("evidence", "")
        severity  = finding.get("severity", "low").lower()
        confidence = getattr(result, "confidence", 0.0)
        blast_radius = getattr(result, "blast_radius", {}) or {}
        poc       = finding.get("poc", "")

        # ── Confidence signal ─────────────────────────────────────────────
        if confidence >= 0.85:
            score += 15; reasons.append("high oracle confidence")
        elif confidence >= 0.65:
            score += 7
        elif confidence < 0.4:
            score -= 20; reasons.append("low confidence — likely noise")

        # ── Vuln type signal ──────────────────────────────────────────────
        if vuln_type in self._HIGH_SIGNAL_TYPES:
            score += 12; reasons.append(f"high-signal vuln type: {vuln_type}")
        elif vuln_type in self._NOISY_TYPES:
            score -= 10; reasons.append(f"noisy vuln type: {vuln_type}")

        # ── Severity signal ───────────────────────────────────────────────
        sev_boost = {"critical": 15, "high": 10, "medium": 3, "low": -5, "info": -15}
        score += sev_boost.get(severity, 0)

        # ── Payload completeness ──────────────────────────────────────────
        if not payload or payload in ("", "benign_probe"):
            score -= 15; reasons.append("no payload recorded — possible false positive")
        elif len(payload) >= 5:
            score += 5; reasons.append("non-trivial payload")

        # ── Evidence completeness ─────────────────────────────────────────
        if not evidence:
            score -= 10; reasons.append("no evidence string")
        elif len(evidence) > 50:
            score += 8; reasons.append("detailed evidence")

        # ── Endpoint + parameter ──────────────────────────────────────────
        if not endpoint:
            score -= 20; reasons.append("no endpoint — invalid finding")
        if not parameter and vuln_type not in ("ssrf", "rce", "auth_bypass"):
            score -= 5

        # ── PoC presence ──────────────────────────────────────────────────
        if poc and len(poc) > 10:
            score += 8; reasons.append("PoC present")

        # ── Blast radius signal ───────────────────────────────────────────
        if blast_radius.get("severity_upgrade"):
            score += 10; reasons.append("blast radius severity upgrade")
        if blast_radius.get("lateral_movement"):
            score += 8; reasons.append("lateral movement possible")

        # ── Variant count — real vulns have siblings ──────────────────────
        variant_count = len(getattr(result, "variants", []) or [])
        if variant_count >= 3:
            score += 7; reasons.append(f"{variant_count} variants discovered")
        elif variant_count >= 1:
            score += 3

        # ── Endpoint sanity ───────────────────────────────────────────────
        ep_low = endpoint.lower()
        if any(s in ep_low for s in ("/static/", "/assets/", ".png", ".jpg", ".css")):
            score -= 25; reasons.append("static resource — almost certainly false positive")

        score = max(0.0, min(100.0, score))
        return score, reasons

    # ── Private: LLM validation ───────────────────────────────────────────────

    async def _llm_validate(
        self,
        result: "ValidationResult",
        structural_score: float,
        reasons: list[str],
    ) -> SecondaryVerdict:
        """One focused LLM call to confirm borderline findings."""
        finding = result.finding or {}
        prompt = (
            "I have received the following security bug report from an automated scanner. "
            "Please confirm if it is real and interesting.\n\n"
            f"Vulnerability type: {finding.get('vuln_type', 'unknown')}\n"
            f"Endpoint: {finding.get('endpoint', 'unknown')}\n"
            f"Parameter: {finding.get('parameter', '')}\n"
            f"Payload: {finding.get('payload', '')}\n"
            f"Evidence: {finding.get('evidence', '')}\n"
            f"Severity: {finding.get('severity', 'unknown')}\n"
            f"Confidence: {getattr(result, 'confidence', 0):.0%}\n\n"
            "Respond with exactly one word on the first line: REAL or NOISE. "
            "Then one sentence explaining why."
        )

        try:
            response = await self.llm_router.complete(
                messages=[{"role": "user", "content": prompt}],
                model="fast",       # cheapest/fastest model
                max_tokens=60,
            )
            text = (response.get("content", "") or "").strip().upper()
            first_word = text.split()[0] if text else ""

            if first_word == "REAL":
                logger.debug(f"[secondary_validator] LLM PROMOTE: {finding.get('vuln_type')}")
                return SecondaryVerdict(
                    decision=SecondaryDecision.PROMOTE,
                    score=max(structural_score, 70.0),
                    reasons=reasons + [f"LLM confirmed: {text[:80]}"],
                )
            elif first_word == "NOISE":
                logger.debug(f"[secondary_validator] LLM KILL: {finding.get('vuln_type')}")
                return SecondaryVerdict(
                    decision=SecondaryDecision.KILL,
                    score=min(structural_score, 39.0),
                    reasons=reasons,
                    killed_reason=f"LLM rejected: {text[:80]}",
                )
        except Exception as e:
            logger.debug(f"[secondary_validator] LLM call failed: {e}")

        # LLM failed or ambiguous — fall back to REVIEW
        return SecondaryVerdict(
            decision=SecondaryDecision.REVIEW,
            score=structural_score,
            reasons=reasons,
        )
