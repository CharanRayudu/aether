"""Hypothesis Executor — Makes hypotheses the primary execution driver.

This is the critical bridge between "brain exists" and "brain drives the system."

Instead of:  LLM picks tools → shells out → hopes for the best
Now:          Ranked hypotheses → controlled experiments → learn from every outcome

The executor iterates the hypothesis queue:

    ┌─────────────────────────────────────────────────────────────────┐
    │  HYPOTHESIS EXECUTOR                                           │
    │                                                                │
    │  for each ranked hypothesis:                                   │
    │    1. Check failure taxonomy → should we skip?                 │
    │    2. Select payloads from technique genealogy (not static)    │
    │    3. Run differential oracle (benign vs exploit)              │
    │    4. If confirmed → replay harness for validation             │
    │    5. Record episode (win or lose) in episodic memory          │
    │    6. If confirmed → variant discovery → re-queue variants     │
    │    7. If blocked → technique genealogy → suggest siblings      │
    │    8. If refuted → failure taxonomy → learn why                │
    │                                                                │
    │  Outcome: confirmed findings + enriched learning memory        │
    └─────────────────────────────────────────────────────────────────┘
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from aegis.core.reasoning.hypothesis_generator import (
    Hypothesis, HypothesisType, HypothesisStatus,
)
from aegis.core.reasoning.hypothesis_ranker import RankedHypothesis

if TYPE_CHECKING:
    from aegis.core.http_engine import HTTPEngine
    from aegis.core.reasoning.variant_discovery import VariantDiscoveryEngine
    from aegis.core.reasoning.semantic_differ import SemanticDiffer
    from aegis.memory.episodic_memory import EpisodicMemory
    from aegis.memory.failure_taxonomy import FailureTaxonomy, FailureLevel
    from aegis.memory.technique_genealogy import TechniqueGenealogy

logger = logging.getLogger("aegis.reasoning.executor")


@dataclass
class ExecutionResult:
    """Result of executing one hypothesis."""
    hypothesis_id: str
    hypothesis_summary: str
    verdict: str                # "confirmed", "refuted", "blocked", "skipped", "error"
    confidence: float = 0.0
    finding: dict = field(default_factory=dict)  # Populated if confirmed
    episode_id: str = ""
    failure_id: str = ""
    variants_generated: int = 0
    payloads_tested: int = 0
    duration_ms: float = 0.0


@dataclass
class BatchExecutionResult:
    """Result of executing a batch of hypotheses."""
    total_tested: int = 0
    confirmed: list[ExecutionResult] = field(default_factory=list)
    refuted: list[ExecutionResult] = field(default_factory=list)
    blocked: list[ExecutionResult] = field(default_factory=list)
    skipped: list[ExecutionResult] = field(default_factory=list)
    errors: list[ExecutionResult] = field(default_factory=list)
    variants_queued: list[Hypothesis] = field(default_factory=list)
    duration_ms: float = 0.0

    @property
    def confirmed_count(self) -> int:
        return len(self.confirmed)

    def get_findings(self) -> list[dict]:
        """Get all confirmed findings."""
        return [r.finding for r in self.confirmed if r.finding]

    def to_dict(self) -> dict:
        return {
            "total_tested": self.total_tested,
            "confirmed": self.confirmed_count,
            "refuted": len(self.refuted),
            "blocked": len(self.blocked),
            "skipped": len(self.skipped),
            "errors": len(self.errors),
            "variants_queued": len(self.variants_queued),
            "duration_ms": round(self.duration_ms, 1),
        }


class HypothesisExecutor:
    """Executes hypotheses as the primary attack path.

    This replaces the LLM-driven exploit agent as the main execution loop.
    The LLM exploit agent becomes the fallback for complex/multi-step attacks.

    Usage:
        executor = HypothesisExecutor(
            http_engine=engine,
            episodic_memory=memory,
            failure_taxonomy=taxonomy,
            technique_genealogy=genealogy,
            variant_engine=variants,
            semantic_differ=differ,
        )
        
        result = await executor.execute_batch(ranked_hypotheses[:20])
        confirmed = result.get_findings()
    """

    def __init__(self,
                 http_engine: HTTPEngine,
                 episodic_memory: EpisodicMemory,
                 failure_taxonomy: FailureTaxonomy,
                 technique_genealogy: TechniqueGenealogy,
                 variant_engine: VariantDiscoveryEngine,
                 semantic_differ: SemanticDiffer,
                 max_concurrent: int = 1,
                 max_payloads_per_hyp: int = 5):
        self.http = http_engine
        self.memory = episodic_memory
        self.failures = failure_taxonomy
        self.techniques = technique_genealogy
        self.variants = variant_engine
        self.differ = semantic_differ
        self._max_concurrent = max_concurrent
        self._max_payloads = max_payloads_per_hyp

    # ── Main entry point ─────────────────────────────────────────────────

    async def execute_batch(self, ranked: list[RankedHypothesis],
                              known_endpoints: list[str] = None,
                              known_params: dict[str, list[str]] = None,
                              roles: list[str] = None) -> BatchExecutionResult:
        """Execute a batch of ranked hypotheses.

        Args:
            ranked: sorted hypotheses from HypothesisRanker
            known_endpoints: all known endpoints (for variant discovery)
            known_params: endpoint → params map (for variant discovery)
            roles: available auth roles (for variant discovery)
        """
        batch = BatchExecutionResult()
        start = time.time()
        known_endpoints = known_endpoints or []
        known_params = known_params or {}
        roles = roles or self.http.sessions.get_roles()

        for r in ranked:
            try:
                result = await self._execute_one(r.hypothesis)
                batch.total_tested += 1

                if result.verdict == "confirmed":
                    batch.confirmed.append(result)

                    # Variant discovery on confirmed findings
                    try:
                        ep_params = known_params.get(r.hypothesis.endpoint, [])
                        variants = self.variants.discover_all(
                            vuln=result.finding,
                            known_endpoints=known_endpoints,
                            known_params=ep_params,
                            roles=roles,
                        )
                        result.variants_generated = len(variants)
                        batch.variants_queued.extend(variants)
                    except Exception as e:
                        logger.debug(f"Variant discovery failed: {e}")

                elif result.verdict == "refuted":
                    batch.refuted.append(result)
                elif result.verdict == "blocked":
                    batch.blocked.append(result)
                elif result.verdict == "skipped":
                    batch.skipped.append(result)
                else:
                    batch.errors.append(result)

            except Exception as e:
                logger.error(f"Hypothesis execution failed: {e}")
                batch.errors.append(ExecutionResult(
                    hypothesis_id=r.hypothesis.hypothesis_id,
                    hypothesis_summary=r.hypothesis.summary,
                    verdict="error",
                ))

        batch.duration_ms = (time.time() - start) * 1000

        logger.info(
            f"Hypothesis executor: {batch.total_tested} tested, "
            f"{batch.confirmed_count} confirmed, {len(batch.refuted)} refuted, "
            f"{len(batch.blocked)} blocked, {len(batch.variants_queued)} variants queued"
        )

        return batch

    # ── Single hypothesis execution ──────────────────────────────────────

    async def _execute_one(self, hypothesis: Hypothesis) -> ExecutionResult:
        """Execute a single hypothesis through the full pipeline."""
        from aegis.memory.episodic_memory import ActionType, OutcomeType
        from aegis.memory.failure_taxonomy import FailureLevel

        start = time.time()
        h = hypothesis

        result = ExecutionResult(
            hypothesis_id=h.hypothesis_id,
            hypothesis_summary=h.summary,
        )

        # Start episode
        episode = self.memory.start_episode(
            title=h.summary,
            target=h.endpoint,
            vuln_type=h.vuln_classes[0] if h.vuln_classes else "",
            endpoint=h.endpoint,
            parameter=h.parameter,
            hypothesis_id=h.hypothesis_id,
        )

        # Step 1: Check failure taxonomy
        should_skip, reason = self.failures.should_skip_hypothesis(
            vuln_type=h.vuln_classes[0] if h.vuln_classes else "",
            endpoint=h.endpoint,
        )
        if should_skip:
            episode.add_step(ActionType.OBSERVE, f"Skipped: {reason}")
            episode.close(OutcomeType.REFUTED, insights=[f"Skip rule: {reason}"])
            self.memory.save_episode(episode)
            result.verdict = "skipped"
            result.duration_ms = (time.time() - start) * 1000
            return result

        episode.add_step(ActionType.OBSERVE, f"Testing: {h.summary}")

        # Step 2: Skip if no endpoint or parameter
        if not h.endpoint or not h.parameter:
            episode.add_step(ActionType.OBSERVE, "No specific endpoint/parameter — needs LLM fallback")
            episode.close(OutcomeType.ERROR, insights=["Missing endpoint/parameter"])
            self.memory.save_episode(episode)
            result.verdict = "skipped"
            result.duration_ms = (time.time() - start) * 1000
            return result

        # Step 3: Select payloads from technique genealogy
        payloads = self._select_payloads(h)
        episode.add_step(
            ActionType.HYPOTHESIZE,
            f"Selected {len(payloads)} payloads for {h.vuln_classes}",
            payloads=payloads[:3],
        )

        if not payloads:
            episode.close(OutcomeType.ERROR, insights=["No suitable payloads"])
            self.memory.save_episode(episode)
            result.verdict = "error"
            result.duration_ms = (time.time() - start) * 1000
            return result

        # Step 4: Run differential oracle for each payload
        confirmed_payload = None
        benign_value = "test12345"

        for i, payload in enumerate(payloads[:self._max_payloads]):
            episode.add_step(ActionType.TEST, f"Payload {i+1}: {payload[:50]}", payload=payload)

            try:
                benign_resp, exploit_resp = await self.http.send_differential(
                    endpoint=h.endpoint,
                    parameter=h.parameter,
                    benign_value=benign_value,
                    exploit_value=payload,
                    method=h.method,
                )

                result.payloads_tested += 1

                # Check for WAF block
                if exploit_resp.status_code in (403, 406, 429) and benign_resp.status_code == 200:
                    episode.add_step(ActionType.ADAPT, f"WAF blocked (status {exploit_resp.status_code})")
                    self.techniques.record_use(
                        self._find_technique_id(h.vuln_classes, payload),
                        success=False, blocked=True,
                        context=self._detect_waf(exploit_resp),
                    )
                    continue

                # Semantic diff
                b_resp = benign_resp.to_semantic_differ_response()
                e_resp = exploit_resp.to_semantic_differ_response()
                diff = self.differ.compare(b_resp, e_resp, payload=payload)

                if diff.anomaly_detected and diff.security_implications:
                    confirmed_payload = payload
                    episode.add_step(
                        ActionType.VALIDATE,
                        f"Anomaly detected: {diff.security_implications[0]}",
                        significance=diff.overall_significance,
                    )
                    break

            except Exception as e:
                episode.add_step(ActionType.ADAPT, f"Error: {str(e)[:80]}")
                logger.debug(f"Payload test failed: {e}")

        # Step 5: Determine outcome
        if confirmed_payload:
            # Replay for confirmation
            replay_confirmed = await self._replay_confirm(h, confirmed_payload, episode)

            if replay_confirmed:
                h.status = HypothesisStatus.CONFIRMED
                result.verdict = "confirmed"
                result.confidence = 0.85
                result.finding = {
                    "vuln_type": h.vuln_classes[0] if h.vuln_classes else "unknown",
                    "endpoint": h.endpoint,
                    "method": h.method,
                    "parameter": h.parameter,
                    "payload": confirmed_payload,
                    "severity": h.severity_estimate,
                    "hypothesis_id": h.hypothesis_id,
                    "evidence": h.evidence,
                    "confidence": 85,
                    "source": "hypothesis_executor",
                }

                # Record success
                tech_id = self._find_technique_id(h.vuln_classes, confirmed_payload)
                self.techniques.record_use(tech_id, success=True)

                episode.close(
                    OutcomeType.CONFIRMED,
                    severity=h.severity_estimate,
                    insights=[f"Payload: {confirmed_payload[:60]}"],
                )

            else:
                h.status = HypothesisStatus.REFUTED
                result.verdict = "refuted"
                result.confidence = 0.3

                episode.close(
                    OutcomeType.PARTIAL,
                    insights=["Anomaly detected but replay failed"],
                )

                self.failures.record_failure(
                    hypothesis_id=h.hypothesis_id,
                    hypothesis_type=h.hypothesis_type.value,
                    vuln_type=h.vuln_classes[0] if h.vuln_classes else "",
                    endpoint=h.endpoint,
                    parameter=h.parameter,
                    level=FailureLevel.L3_WRONG_HYPOTHESIS,
                    description="Differential detected anomaly but replay failed",
                    root_cause="Possible transient behavior or false differential",
                    prevention_rule="Re-test with more baseline samples",
                )

        elif result.payloads_tested > 0:
            # All payloads tested, none confirmed
            h.status = HypothesisStatus.REFUTED
            result.verdict = "refuted"

            self.failures.record_failure(
                hypothesis_id=h.hypothesis_id,
                hypothesis_type=h.hypothesis_type.value,
                vuln_type=h.vuln_classes[0] if h.vuln_classes else "",
                endpoint=h.endpoint,
                parameter=h.parameter,
                level=FailureLevel.L4_WRONG_APPROACH,
                description=f"0/{result.payloads_tested} payloads triggered anomaly",
                root_cause="No differential signal between benign and exploit",
                prevention_rule="Endpoint may sanitize all input or use safe APIs",
            )

            episode.close(
                OutcomeType.REFUTED,
                insights=[f"0/{result.payloads_tested} payloads effective"],
            )

        else:
            result.verdict = "error"
            episode.close(OutcomeType.ERROR, insights=["No payloads could be tested"])

        # Save episode
        self.memory.save_episode(episode)
        result.episode_id = episode.episode_id
        result.duration_ms = (time.time() - start) * 1000

        return result

    # ── Replay confirmation ──────────────────────────────────────────────

    async def _replay_confirm(self, hypothesis: Hypothesis,
                                payload: str,
                                episode) -> bool:
        """Replay a confirmed payload to validate it's not transient."""
        from aegis.memory.episodic_memory import ActionType

        episode.add_step(ActionType.VALIDATE, "Replay confirmation (3 trials)")

        success_count = 0
        for trial in range(3):
            try:
                benign_resp, exploit_resp = await self.http.send_differential(
                    endpoint=hypothesis.endpoint,
                    parameter=hypothesis.parameter,
                    benign_value="replay_test_12345",
                    exploit_value=payload,
                    method=hypothesis.method,
                )

                b_resp = benign_resp.to_semantic_differ_response()
                e_resp = exploit_resp.to_semantic_differ_response()
                diff = self.differ.compare(b_resp, e_resp, payload=payload)

                if diff.anomaly_detected:
                    success_count += 1

            except Exception as e:
                logger.debug(f"Replay trial {trial+1} failed: {e}")

        confirmed = success_count >= 2  # 2/3 or better
        episode.add_step(
            ActionType.VALIDATE,
            f"Replay: {success_count}/3 trials confirmed → {'PASS' if confirmed else 'FAIL'}",
        )

        return confirmed

    # ── Payload selection ────────────────────────────────────────────────

    def _select_payloads(self, hypothesis: Hypothesis) -> list[str]:
        """Select payloads from technique genealogy, falling back to hypothesis defaults."""
        payloads = []

        # First: try hypothesis-suggested payloads
        if hypothesis.suggested_payloads:
            payloads.extend(hypothesis.suggested_payloads)

        # Second: get payloads from technique genealogy by vuln class
        for vc in hypothesis.vuln_classes:
            vc_lower = vc.lower()
            family = self.techniques.get_family(vc_lower)
            if not family:
                # Try common aliases
                aliases = {
                    "xss_reflected": "xss", "xss_attribute": "xss", "xss_dom": "xss",
                    "sqli_error_based": "sqli", "sqli": "sqli",
                    "command_injection": "cmdi", "rce": "cmdi",
                    "path_traversal": "lfi", "lfi": "lfi",
                }
                family = self.techniques.get_family(aliases.get(vc_lower, vc_lower))

            for tech in family:
                if tech.payload and tech.payload not in payloads:
                    payloads.append(tech.payload)

        # Third: default payloads by vuln class
        if not payloads:
            payloads = self._default_payloads(hypothesis.vuln_classes)

        return payloads[:self._max_payloads * 2]  # Double to allow for WAF blocks

    def _default_payloads(self, vuln_classes: list[str]) -> list[str]:
        """Last-resort default payloads."""
        for vc in vuln_classes:
            vc_lower = vc.lower()
            if "sql" in vc_lower:
                return ["' OR 1=1-- -", "' AND SLEEP(3)-- -", "1 UNION SELECT NULL-- -"]
            if "xss" in vc_lower:
                return ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>',
                        '<svg onload=alert(1)>']
            if "ssti" in vc_lower or "template" in vc_lower:
                return ["{{7*7}}", "${7*7}", "<%= 7*7 %>"]
            if "cmdi" in vc_lower or "command" in vc_lower or "rce" in vc_lower:
                return ["; id", "| id", "$(id)"]
            if "lfi" in vc_lower or "path" in vc_lower:
                return ["../../../etc/passwd", "....//....//etc/passwd"]
            if "ssrf" in vc_lower:
                return ["http://127.0.0.1", "http://169.254.169.254/latest/meta-data/"]
            if "redirect" in vc_lower:
                return ["//evil.com", "https://evil.com"]
        return []

    # ── Helpers ──────────────────────────────────────────────────────────

    def _find_technique_id(self, vuln_classes: list[str], payload: str) -> str:
        """Find the technique ID for a payload. Falls back to category-base."""
        # Search all techniques for matching payload
        for vc in vuln_classes:
            family = self.techniques.get_family(vc.lower())
            for tech in family:
                if tech.payload == payload:
                    return tech.technique_id

        # Fallback to base technique for the category
        for vc in vuln_classes:
            base = self.techniques.get_technique(f"{vc.lower()}-base")
            if base:
                return base.technique_id

        return "unknown"

    def _detect_waf(self, response) -> str:
        """Detect WAF from response headers."""
        headers = response.headers if hasattr(response, "headers") else {}
        for key, value in headers.items():
            key_lower = key.lower()
            val_lower = str(value).lower()
            if "cloudflare" in val_lower:
                return "cloudflare"
            if "akamai" in val_lower:
                return "akamai"
            if key_lower == "server" and "cloudfront" in val_lower:
                return "cloudfront"
            if "x-sucuri" in key_lower:
                return "sucuri"
            if "x-mod-security" in key_lower:
                return "modsecurity"
        return ""
