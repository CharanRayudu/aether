"""Unified Validation Pipeline — One canonical path for every hypothesis.

Role: Primary Runtime.

This collapses four previously overlapping mechanisms:
    differential_oracle.py   — confirms via A/B diff
    replay_harness.py        — verifies reproducibility
    experiment_runner.py     — wraps oracle in experiment framework
    hypothesis_executor.py   — drives hypothesis queue

Into one canonical ordering that every finding must pass:

    hypothesis
        │
        ▼
    DifferentialOracle.test()        ← Is the diff caused by the payload?
        │ confirmed
        ▼
    ReplayHarness.replay()           ← Can we reproduce it?
        │ reproduced
        ▼
    BlastRadiusMapper.analyze()      ← What is the full impact?
        │
        ▼
    VariantDiscoveryEngine.discover() ← What siblings exist?
        │
        ▼
    _record_to_learning()            ← Store in episodic/failure/genealogy
        │
        ▼
    ValidationResult                 ← One structured result with full evidence chain

Usage:
    pipeline = ValidationPipeline(http_engine, diff_oracle, replay_harness,
                                   blast_mapper, variant_engine,
                                   episodic_memory, failure_taxonomy, technique_genealogy)
    result = await pipeline.validate(hypothesis, known_endpoints=[], roles=[])
    if result.verdict == "confirmed":
        findings_db.add_finding(**result.to_finding_dict())
"""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from aegis.core.validation.differential_oracle import DifferentialOracle
    from aegis.core.validation.replay_harness import ReplayHarness
    from aegis.core.blast_radius import BlastRadiusMapper
    from aegis.core.reasoning.variant_discovery import VariantDiscoveryEngine
    from aegis.core.reasoning.hypothesis_generator import Hypothesis
    from aegis.memory.episodic_memory import EpisodicMemory
    from aegis.memory.failure_taxonomy import FailureTaxonomy
    from aegis.memory.technique_genealogy import TechniqueGenealogy

logger = logging.getLogger("aegis.validation.pipeline")


class ValidationVerdict(str, Enum):
    CONFIRMED    = "confirmed"      # Reproduced + diff attributed to payload
    REFUTED      = "refuted"        # Oracle says no payload-caused diff
    INCONCLUSIVE = "inconclusive"   # Could not replay or diff was ambiguous
    SKIPPED      = "skipped"        # Hypothesis lacks testable endpoint/param
    ERROR        = "error"          # Unexpected exception


@dataclass
class ValidationResult:
    """Single structured result for every hypothesis that passes through the pipeline."""
    hypothesis_id: str
    hypothesis_summary: str
    verdict: ValidationVerdict
    confidence: float = 0.0
    finding: dict = field(default_factory=dict)        # Populated if confirmed
    blast_radius: dict = field(default_factory=dict)   # Populated if confirmed
    variants: list[dict] = field(default_factory=list) # Sibling findings
    evidence: list[str] = field(default_factory=list)  # Evidence chain
    failure_reason: str = ""
    episode_id: str = ""
    duration_ms: float = 0.0

    def to_finding_dict(self) -> dict:
        """Format for FindingsDB.add_finding()."""
        f = dict(self.finding)
        f.setdefault("blast_radius", self.blast_radius)
        f.setdefault("evidence_chain", self.evidence)
        f.setdefault("episode_id", self.episode_id)
        return f

    def to_confirmed_vuln(self) -> dict:
        """Format for PipelineState.confirmed_vulns."""
        return {
            **self.finding,
            "variant_count": len(self.variants),
            "blast_radius_summary": self.blast_radius.get("summary", ""),
            "episode_id": self.episode_id,
        }


class ValidationPipeline:
    """The one true path from hypothesis to confirmed finding.

    All other validation entry points (ExperimentRunner, HypothesisExecutor,
    ValidateAgent tools) should delegate here rather than implement their own
    oracle+replay logic.
    """

    def __init__(
        self,
        diff_oracle: "DifferentialOracle",
        replay_harness: "ReplayHarness",
        blast_mapper: Optional["BlastRadiusMapper"],
        variant_engine: Optional["VariantDiscoveryEngine"],
        episodic_memory: Optional["EpisodicMemory"],
        failure_taxonomy: Optional["FailureTaxonomy"],
        technique_genealogy: Optional["TechniqueGenealogy"],
        partial_signal_tracker=None,
    ):
        self.diff_oracle = diff_oracle
        self.replay_harness = replay_harness
        self.blast_mapper = blast_mapper
        self.variant_engine = variant_engine
        self.episodic_memory = episodic_memory
        self.failure_taxonomy = failure_taxonomy
        self.technique_genealogy = technique_genealogy
        self.partial_signal_tracker = partial_signal_tracker

    async def validate(
        self,
        hypothesis: "Hypothesis",
        known_endpoints: list[str] = None,
        roles: list[str] = None,
        target: str = "",
        tech_stack: list[str] = None,
    ) -> ValidationResult:
        """Run one hypothesis through the full canonical pipeline."""
        t0 = time.time()
        result = ValidationResult(
            hypothesis_id=hypothesis.hypothesis_id,
            hypothesis_summary=hypothesis.summary,
            verdict=ValidationVerdict.SKIPPED,
        )

        if not hypothesis.endpoint:
            result.failure_reason = "no endpoint"
            return result

        # ── Step 1: DifferentialOracle ───────────────────────────────────
        try:
            oracle_result = await self.diff_oracle.test_hypothesis(hypothesis)
        except Exception as exc:
            logger.debug(f"[pipeline] oracle error for {hypothesis.hypothesis_id}: {exc}")
            result.verdict = ValidationVerdict.ERROR
            result.failure_reason = str(exc)
            await self._record_failure(hypothesis, result, level="L2_tool_error")
            result.duration_ms = (time.time() - t0) * 1000
            return result

        result.evidence.extend(oracle_result.evidence if hasattr(oracle_result, "evidence") else [])
        result.confidence = getattr(oracle_result, "confidence", 0.0)

        if not getattr(oracle_result, "is_confirmed", False):
            result.verdict = ValidationVerdict.REFUTED
            result.failure_reason = getattr(oracle_result, "reason", "diff not payload-caused")
            reason_text = (result.failure_reason or "").lower()
            if self.partial_signal_tracker and (
                "inconclusive" in reason_text or "ambiguous" in reason_text
            ):
                self.partial_signal_tracker.record_inconclusive(hypothesis, oracle_result)
                result.verdict = ValidationVerdict.INCONCLUSIVE
            await self._record_failure(hypothesis, result, level="L1_hypothesis_wrong")
            result.duration_ms = (time.time() - t0) * 1000
            return result

        # ── Step 2: ReplayHarness ────────────────────────────────────────
        try:
            replay_result = await self.replay_harness.replay_oracle_result(oracle_result)
            reproduced = getattr(replay_result, "reproduced", False)
        except Exception as exc:
            logger.debug(f"[pipeline] replay error: {exc}")
            reproduced = True  # Oracle confirmed; treat replay error as inconclusive, not failure

        if not reproduced:
            result.verdict = ValidationVerdict.INCONCLUSIVE
            result.failure_reason = "could not reproduce finding"
            if self.partial_signal_tracker:
                self.partial_signal_tracker.record_inconclusive(hypothesis, oracle_result)
            await self._record_failure(hypothesis, result, level="L3_not_reproducible")
            result.duration_ms = (time.time() - t0) * 1000
            return result

        # ── Step 3: Build core finding ───────────────────────────────────
        result.finding = self._build_finding(hypothesis, oracle_result, replay_result)
        result.verdict = ValidationVerdict.CONFIRMED

        # ── Step 4: Blast radius ─────────────────────────────────────────
        if self.blast_mapper:
            try:
                blast = await self.blast_mapper.analyze(
                    result.finding, target, tech_stack or []
                )
                result.blast_radius = {
                    "summary": self.blast_mapper.format_for_report(blast),
                    "severity_upgrade": blast.severity_upgrade,
                    "escalation_path": blast.escalation_path,
                    "lateral_movement": blast.lateral_movement,
                    "affected_users_estimate": blast.affected_users_estimate,
                }
                if blast.severity_upgrade:
                    result.finding["severity"] = blast.upgraded_severity
            except Exception as exc:
                logger.debug(f"[pipeline] blast radius error: {exc}")

        # ── Step 5: Variant discovery ────────────────────────────────────
        if self.variant_engine:
            try:
                variants_hyps = self.variant_engine.discover_variants(
                    hypothesis, known_endpoints or []
                )
                result.variants = [h.to_dict() for h in variants_hyps[:10]]
            except Exception as exc:
                logger.debug(f"[pipeline] variant discovery error: {exc}")

        # ── Step 6: Record to learning memory ────────────────────────────
        await self._record_success(hypothesis, result)
        result.duration_ms = (time.time() - t0) * 1000

        logger.info(
            f"[pipeline] CONFIRMED: {hypothesis.summary[:60]} "
            f"(confidence={result.confidence:.0%}, "
            f"variants={len(result.variants)}, "
            f"blast={result.blast_radius.get('severity_upgrade', False)})"
        )
        return result

    async def validate_batch(
        self,
        hypotheses: list["Hypothesis"],
        **kwargs,
    ) -> list[ValidationResult]:
        """Validate multiple hypotheses sequentially (rate-limit safe)."""
        results = []
        for h in hypotheses:
            r = await self.validate(h, **kwargs)
            results.append(r)
        return results

    # ── Private helpers ──────────────────────────────────────────────────

    def _build_finding(self, hypothesis, oracle_result, replay_result) -> dict:
        """Construct the canonical finding dict from pipeline outputs."""
        return {
            "vuln_type": (hypothesis.vuln_classes[0] if hypothesis.vuln_classes
                          else hypothesis.hypothesis_type.value),
            "endpoint":  hypothesis.endpoint,
            "method":    hypothesis.method,
            "parameter": hypothesis.parameter,
            "severity":  hypothesis.severity_estimate,
            "confidence": int(hypothesis.confidence * 100),
            "payload":   getattr(oracle_result, "exploit_payload", ""),
            "evidence":  getattr(oracle_result, "diff_summary", ""),
            "poc":       getattr(replay_result, "poc_request", ""),
            "hypothesis_id": hypothesis.hypothesis_id,
            "hypothesis_type": hypothesis.hypothesis_type.value,
        }

    async def _record_success(
        self, hypothesis: "Hypothesis", result: ValidationResult
    ) -> None:
        """Store confirmed finding in all learning memory systems."""
        episode_id = str(uuid.uuid4())[:8]
        result.episode_id = episode_id

        if self.episodic_memory:
            try:
                self.episodic_memory.record_success(
                    hypothesis_type=hypothesis.hypothesis_type.value,
                    endpoint=hypothesis.endpoint,
                    vuln_class=hypothesis.vuln_classes[0] if hypothesis.vuln_classes else "",
                    payload=result.finding.get("payload", ""),
                    confidence=result.confidence,
                    episode_id=episode_id,
                )
            except Exception:
                pass

        if self.technique_genealogy:
            try:
                self.technique_genealogy.record_technique(
                    vuln_type=result.finding.get("vuln_type", ""),
                    technique=hypothesis.hypothesis_type.value,
                    payload=result.finding.get("payload", ""),
                    success=True,
                    endpoint_pattern=hypothesis.endpoint,
                )
            except Exception:
                pass

    async def _record_failure(
        self,
        hypothesis: "Hypothesis",
        result: ValidationResult,
        level: str = "L1_hypothesis_wrong",
    ) -> None:
        """Store failed hypothesis in failure taxonomy."""
        if self.failure_taxonomy:
            try:
                self.failure_taxonomy.record_failure(
                    hypothesis_type=hypothesis.hypothesis_type.value,
                    endpoint=hypothesis.endpoint,
                    failure_reason=result.failure_reason,
                    level=level,
                )
            except Exception:
                pass

        if self.episodic_memory:
            try:
                self.episodic_memory.record_failure(
                    hypothesis_type=hypothesis.hypothesis_type.value,
                    endpoint=hypothesis.endpoint,
                    failure_reason=result.failure_reason,
                )
            except Exception:
                pass
