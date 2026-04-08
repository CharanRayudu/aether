"""Experiment Runner — Controlled A/B experiment framework for hypothesis testing.

The scientific method applied to security testing:

    ┌─────────────────────────────────────────────────────┐
    │  EXPERIMENT                                         │
    │                                                     │
    │  Hypothesis: "Parameter X is injectable"            │
    │                                                     │
    │  Control group:   N requests with benign values     │
    │  Treatment group: N requests with exploit payloads  │
    │                                                     │
    │  Measurement:     Semantic diff significance        │
    │  Decision:        Statistical test                  │
    │                                                     │
    │  Result:          CONFIRMED / REFUTED / INCONCLUSIVE│
    └─────────────────────────────────────────────────────┘

This wraps the DifferentialOracle in a higher-level experiment framework
that handles multiple hypotheses, batching, and result aggregation.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

from aegis.core.reasoning.hypothesis_generator import Hypothesis, HypothesisStatus
from aegis.core.validation.differential_oracle import (
    DifferentialOracle, OracleResult, OracleVerdict,
)
from aegis.core.validation.replay_harness import ReplayHarness, ReplayResult, ReplayStep

logger = logging.getLogger("aegis.validation.experiment")


@dataclass
class ExperimentResult:
    """Result of a controlled experiment on a hypothesis."""
    experiment_id: str
    hypothesis_id: str
    hypothesis_summary: str
    verdict: str                    # "confirmed", "refuted", "inconclusive"
    confidence: float               # 0.0-1.0
    oracle_results: list[dict] = field(default_factory=list)
    replay_result: Optional[dict] = None
    payloads_tested: int = 0
    payloads_confirmed: int = 0
    duration_ms: float = 0.0
    evidence: list[str] = field(default_factory=list)
    recommendation: str = ""        # What to do next

    def to_dict(self) -> dict:
        return {
            "experiment_id": self.experiment_id,
            "hypothesis_id": self.hypothesis_id,
            "summary": self.hypothesis_summary,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 3),
            "payloads_tested": self.payloads_tested,
            "payloads_confirmed": self.payloads_confirmed,
            "duration_ms": round(self.duration_ms, 1),
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }


class ExperimentRunner:
    """Runs controlled experiments to confirm or refute hypotheses.

    Usage:
        runner = ExperimentRunner(tool_runner, config)
        result = await runner.test_hypothesis(hypothesis)
        if result.verdict == "confirmed":
            # Add to findings
    """

    def __init__(self, tool_runner, config=None):
        self.tool_runner = tool_runner
        self.config = config
        self.oracle = DifferentialOracle(tool_runner, config)
        self.replay = ReplayHarness(tool_runner, config)

    async def test_hypothesis(self, hypothesis: Hypothesis,
                                max_payloads: int = 5) -> ExperimentResult:
        """Run a full experiment on a hypothesis.

        1. Run differential oracle with suggested payloads
        2. If any confirm, run replay harness for validation
        3. Return aggregated result
        """
        experiment_id = f"exp-{uuid.uuid4().hex[:8]}"
        start = time.time()

        result = ExperimentResult(
            experiment_id=experiment_id,
            hypothesis_id=hypothesis.hypothesis_id,
            hypothesis_summary=hypothesis.summary,
        )

        # Step 1: Prepare payloads
        payloads = hypothesis.suggested_payloads[:max_payloads]
        if not payloads:
            payloads = self._default_payloads(hypothesis)

        if not payloads:
            result.verdict = "inconclusive"
            result.confidence = 0.0
            result.recommendation = "No suitable payloads available for this hypothesis type"
            return result

        # Step 2: Run differential oracle
        endpoint = hypothesis.endpoint
        parameter = hypothesis.parameter
        method = hypothesis.method

        if not endpoint or not parameter:
            result.verdict = "inconclusive"
            result.confidence = 0.0
            result.recommendation = "Hypothesis lacks specific endpoint/parameter"
            return result

        benign = self._get_benign_value(hypothesis)

        try:
            oracle_results = await self.oracle.test_batch(
                endpoint=endpoint,
                parameter=parameter,
                benign_value=benign,
                exploit_values=payloads,
                method=method,
            )
        except Exception as e:
            logger.error(f"Oracle testing failed for {hypothesis.hypothesis_id}: {e}")
            result.verdict = "inconclusive"
            result.confidence = 0.0
            result.recommendation = f"Oracle test failed: {str(e)[:100]}"
            return result

        result.payloads_tested = len(oracle_results)
        result.oracle_results = [r.to_dict() for r in oracle_results]

        # Count confirmed payloads
        confirmed = [r for r in oracle_results if r.verdict == OracleVerdict.CONFIRMED]
        result.payloads_confirmed = len(confirmed)

        # Step 3: If any payload confirmed, run replay for extra validation
        if confirmed:
            best = max(confirmed, key=lambda r: r.confidence)
            best_payload_idx = oracle_results.index(best)
            best_payload = payloads[best_payload_idx] if best_payload_idx < len(payloads) else payloads[0]

            try:
                # Build replay steps from the confirmed exploit
                steps = [ReplayStep(
                    step_number=1,
                    method=method,
                    url=endpoint,
                    description=f"Replay confirmed {hypothesis.vuln_classes[0] if hypothesis.vuln_classes else 'exploit'}",
                )]
                if method.upper() == "GET":
                    sep = "&" if "?" in endpoint else "?"
                    steps[0].url = f"{endpoint}{sep}{parameter}={best_payload}"
                else:
                    steps[0].body = f"{parameter}={best_payload}"
                    steps[0].headers["Content-Type"] = "application/x-www-form-urlencoded"

                replay_result = await self.replay.replay(
                    steps,
                    finding_id=hypothesis.hypothesis_id,
                    n_trials=3,
                )
                result.replay_result = replay_result.to_dict()
            except Exception as e:
                logger.debug(f"Replay failed: {e}")

        # Step 4: Determine final verdict
        result.duration_ms = (time.time() - start) * 1000
        self._determine_verdict(result, oracle_results)

        logger.info(
            f"Experiment {experiment_id}: {hypothesis.summary} → "
            f"{result.verdict} (confidence={result.confidence:.2f})"
        )

        return result

    async def test_batch(self, hypotheses: list[Hypothesis],
                           max_concurrent: int = 3) -> list[ExperimentResult]:
        """Test multiple hypotheses with concurrency control."""
        semaphore = asyncio.Semaphore(max_concurrent)
        results = []

        async def run_one(h: Hypothesis) -> ExperimentResult:
            async with semaphore:
                return await self.test_hypothesis(h)

        tasks = [run_one(h) for h in hypotheses]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        return [
            r if isinstance(r, ExperimentResult) else ExperimentResult(
                experiment_id="error",
                hypothesis_id="error",
                hypothesis_summary=str(r),
                verdict="inconclusive",
                confidence=0.0,
            )
            for r in results
        ]

    def _determine_verdict(self, result: ExperimentResult,
                            oracle_results: list[OracleResult]) -> None:
        """Determine final experiment verdict from oracle + replay results."""
        confirmed_count = result.payloads_confirmed
        total_tested = result.payloads_tested

        if confirmed_count == 0:
            result.verdict = "refuted"
            result.confidence = 0.8 if total_tested >= 3 else 0.5
            result.evidence.append(f"0/{total_tested} payloads triggered unique signals")
            result.recommendation = "Hypothesis refuted — mark as tested, deprioritize"
            return

        confirmation_rate = confirmed_count / total_tested if total_tested else 0

        # Check replay result if available
        replay_confirmed = False
        if result.replay_result:
            replay_confirmed = result.replay_result.get("is_confirmed", False)

        if replay_confirmed and confirmation_rate >= 0.3:
            result.verdict = "confirmed"
            result.confidence = min(0.95, 0.7 + confirmation_rate * 0.25)
            result.evidence.append(f"{confirmed_count}/{total_tested} payloads confirmed by oracle")
            result.evidence.append("Exploit replay validated")
            result.recommendation = "High-confidence finding — proceed to blast radius analysis"
        elif replay_confirmed:
            result.verdict = "confirmed"
            result.confidence = 0.7
            result.evidence.append("Replay confirmed but low oracle confirmation rate")
            result.recommendation = "Confirmed but may require specific payload — document payload used"
        elif confirmation_rate >= 0.5:
            result.verdict = "confirmed"
            result.confidence = 0.6 + confirmation_rate * 0.2
            result.evidence.append(f"{confirmed_count}/{total_tested} payloads confirmed")
            result.recommendation = "Multiple payloads confirm — likely real finding"
        elif confirmation_rate > 0:
            result.verdict = "inconclusive"
            result.confidence = 0.3 + confirmation_rate * 0.3
            result.evidence.append(f"Only {confirmed_count}/{total_tested} payloads triggered unique signals")
            result.recommendation = "Inconclusive — may need more targeted payloads or manual review"
        else:
            result.verdict = "refuted"
            result.confidence = 0.6
            result.recommendation = "No conclusive evidence"

    def _get_benign_value(self, hypothesis: Hypothesis) -> str:
        """Get an appropriate benign value for the baseline."""
        # Use a completely harmless value that won't trigger anything
        return "test12345"

    def _default_payloads(self, hypothesis: Hypothesis) -> list[str]:
        """Generate default payloads based on hypothesis vuln class."""
        vuln_classes = hypothesis.vuln_classes

        for vc in vuln_classes:
            vc_lower = vc.lower()
            if "sqli" in vc_lower or "sql" in vc_lower:
                return ["' OR 1=1-- -", "' AND SLEEP(3)-- -", "1 UNION SELECT NULL-- -"]
            if "xss" in vc_lower:
                return ["<script>alert(1)</script>", '"><img src=x onerror=alert(1)>', "<svg onload=alert(1)>"]
            if "ssti" in vc_lower or "template" in vc_lower:
                return ["{{7*7}}", "${7*7}", "<%= 7*7 %>"]
            if "command" in vc_lower or "rce" in vc_lower:
                return ["; id", "| id", "$(id)"]
            if "lfi" in vc_lower or "path" in vc_lower:
                return ["../../../etc/passwd", "....//....//etc/passwd"]
            if "redirect" in vc_lower:
                return ["//evil.com", "https://evil.com"]
            if "header" in vc_lower or "crlf" in vc_lower:
                return ["value%0d%0aX-Injected: true"]

        return []
