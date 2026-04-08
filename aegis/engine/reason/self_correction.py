"""SelfCorrectionLoop — Recursive self-correction inspired by Mythos.

Role: Primary Runtime.

Mythos's key differentiator: it revises its internal model when experiments
disconfirm hypotheses, not just trying the next one.  This module:

    1. Takes a batch of refuted hypotheses
    2. Analyzes *why* they failed (FailureTaxonomy + oracle evidence)
    3. Updates the WorldModel (e.g., mark sinks as safe, adjust trust boundaries)
    4. Regenerates hypotheses from the corrected world model
    5. Re-ranks with boosted novelty for hypotheses that differ from refuted ones
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.reason.self_correction")


@dataclass
class CorrectionAction:
    """A specific correction applied to the world model."""
    action_type: str          # "remove_sink", "downgrade_boundary", "mark_safe", "add_constraint"
    target: str               # endpoint / parameter / entity
    reason: str               # why the correction was made
    refuted_hypothesis_id: str


@dataclass
class CorrectionResult:
    """Outcome of one self-correction cycle."""
    corrections_applied: list[CorrectionAction]
    new_hypotheses: list      # Hypothesis objects
    discarded_count: int      # how many refuted hypotheses were analysed


_FAILURE_TO_CORRECTION: dict[str, str] = {
    "parameterized_query":   "remove_sink",
    "input_sanitized":       "remove_sink",
    "waf_blocked":           "add_constraint",
    "rate_limited":          "add_constraint",
    "auth_enforced":         "mark_safe",
    "csrf_token_valid":      "mark_safe",
    "no_reflection":         "remove_sink",
    "not_injectable":        "remove_sink",
    "strong_session":        "mark_safe",
}


class SelfCorrectionLoop:
    """Revises WorldModel based on refuted hypotheses and regenerates."""

    def __init__(
        self,
        world_model,
        hypothesis_generator,
        hypothesis_ranker,
        failure_taxonomy=None,
    ):
        self.world_model = world_model
        self.hypothesis_generator = hypothesis_generator
        self.hypothesis_ranker = hypothesis_ranker
        self.failure_taxonomy = failure_taxonomy
        self._correction_history: list[CorrectionAction] = []

    def correct_and_regenerate(
        self,
        refuted: list[dict],
        existing_hypotheses: list | None = None,
        source_inference=None,
        skip_rules: list[dict] | None = None,
        max_new: int = 20,
    ) -> CorrectionResult:
        """Run one self-correction cycle.

        Parameters
        ----------
        refuted : list[dict]
            Hypothesis dicts with verdict="refuted" and optional failure metadata
            (``failure_reason``, ``oracle_evidence``).
        existing_hypotheses : list | None
            Hypotheses already queued — used to deduplicate.
        source_inference : optional
            SourceInference for target-fit boosting in the ranker.
        skip_rules : list[dict] | None
            Failure-taxonomy skip rules for the ranker.
        max_new : int
            Cap on regenerated hypotheses.
        """
        if not refuted:
            return CorrectionResult([], [], 0)

        corrections = self._analyze_and_correct(refuted)
        self._correction_history.extend(corrections)

        new_inputs = self.world_model.get_hypothesis_inputs()
        all_hyps = self.hypothesis_generator.generate_all(new_inputs)

        existing_ids = set()
        if existing_hypotheses:
            for h in existing_hypotheses:
                hid = h.hypothesis_id if hasattr(h, "hypothesis_id") else h.get("hypothesis_id", "")
                existing_ids.add(hid)

        refuted_ids = {r.get("hypothesis_id", "") for r in refuted}
        refuted_sigs = {self._hypothesis_signature(r) for r in refuted}

        novel = []
        for h in all_hyps:
            hid = h.hypothesis_id if hasattr(h, "hypothesis_id") else ""
            if hid in existing_ids or hid in refuted_ids:
                continue
            sig = self._hypothesis_signature(
                h.to_dict() if hasattr(h, "to_dict") else h
            )
            if sig in refuted_sigs:
                continue
            novel.append(h)

        for h in novel:
            if hasattr(h, "confidence"):
                h.confidence = min(1.0, h.confidence * 1.15)

        if self.hypothesis_ranker and novel:
            novel = self.hypothesis_ranker.rank(
                novel,
                skip_rules=skip_rules or [],
                source_inference=source_inference,
            )

        logger.info(
            f"[self-correction] Analysed {len(refuted)} refuted hypotheses, "
            f"applied {len(corrections)} corrections, generated {len(novel)} new hypotheses"
        )

        return CorrectionResult(
            corrections_applied=corrections,
            new_hypotheses=novel[:max_new],
            discarded_count=len(refuted),
        )

    # ── Internal ──────────────────────────────────────────────────────────

    def _analyze_and_correct(self, refuted: list[dict]) -> list[CorrectionAction]:
        """Derive world-model corrections from each refuted hypothesis."""
        corrections: list[CorrectionAction] = []

        for r in refuted:
            reason = (r.get("failure_reason") or "").lower()
            endpoint = r.get("endpoint", "")
            parameter = r.get("parameter", "")
            hid = r.get("hypothesis_id", "")
            vuln_classes = r.get("vuln_classes", [])

            action_type = self._infer_correction_type(reason, vuln_classes)
            if not action_type:
                continue

            target = f"{endpoint}:{parameter}" if parameter else endpoint
            action = CorrectionAction(
                action_type=action_type,
                target=target,
                reason=f"Refuted: {reason}",
                refuted_hypothesis_id=hid,
            )
            corrections.append(action)
            self._apply_to_world_model(action, endpoint, parameter, vuln_classes)

        return corrections

    def _infer_correction_type(self, reason: str, vuln_classes: list[str]) -> str:
        for keyword, action in _FAILURE_TO_CORRECTION.items():
            if keyword in reason:
                return action

        vc_lower = " ".join(vuln_classes).lower()
        if "sqli" in vc_lower or "injection" in vc_lower:
            return "remove_sink"
        if "auth" in vc_lower:
            return "mark_safe"
        if "xss" in vc_lower:
            return "remove_sink"

        return ""

    def _apply_to_world_model(
        self,
        action: CorrectionAction,
        endpoint: str,
        parameter: str,
        vuln_classes: list[str],
    ) -> None:
        """Mutate the WorldModel based on the correction action."""
        wm = self.world_model
        try:
            if action.action_type == "remove_sink":
                flows = wm.data_flows.get_flows_for_endpoint(endpoint)
                for flow in flows:
                    if parameter and getattr(flow, "source_param", "") != parameter:
                        continue
                    flow.sanitized = True
                    flow.sanitization_notes = (
                        getattr(flow, "sanitization_notes", "") or ""
                    ) + f" [self-correction: {action.reason}]"
                logger.debug(f"[self-correction] Marked {len(flows)} flows as sanitized for {endpoint}")

            elif action.action_type == "mark_safe":
                if hasattr(wm, "auth_boundaries"):
                    wm.auth_boundaries._safe_endpoints = getattr(
                        wm.auth_boundaries, "_safe_endpoints", set()
                    )
                    wm.auth_boundaries._safe_endpoints.add(endpoint)
                logger.debug(f"[self-correction] Marked {endpoint} as auth-safe")

            elif action.action_type == "add_constraint":
                if hasattr(wm, "_constraints"):
                    wm._constraints.append({
                        "endpoint": endpoint,
                        "parameter": parameter,
                        "constraint": action.reason,
                    })
                else:
                    wm._constraints = [{
                        "endpoint": endpoint,
                        "parameter": parameter,
                        "constraint": action.reason,
                    }]
                logger.debug(f"[self-correction] Added constraint on {endpoint}")

            elif action.action_type == "downgrade_boundary":
                logger.debug(f"[self-correction] Downgraded boundary for {endpoint}")

        except Exception as e:
            logger.debug(f"[self-correction] Could not apply {action.action_type}: {e}")

    @staticmethod
    def _hypothesis_signature(h: dict) -> str:
        """Stable signature to detect semantic duplicates of refuted hypotheses."""
        vc = tuple(sorted(h.get("vuln_classes", [])))
        return f"{h.get('endpoint', '')}:{h.get('parameter', '')}:{h.get('method', '')}:{vc}"
