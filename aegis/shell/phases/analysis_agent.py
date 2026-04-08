"""Phase 3: ANALYSIS — WorldModel-first hypothesis generation.

Architecture change: WorldModel + HypothesisGenerator are PRIMARY.
LLM is an INTERPRETER for novel patterns, not the decision-maker.

Old flow:  LLM ReACT → probe_endpoint → run_consensus → generate candidates
New flow:  world_model.get_hypothesis_inputs() → HypothesisGenerator.generate_all()
           → HypothesisRanker.rank() → LLM for gaps/novel patterns only

Why: Rule-based hypothesis generation is:
    - Deterministic (same observation → same hypotheses)
    - Fast (no LLM call per endpoint)
    - Traceable (every hypothesis has an evidence parent)
    - Not subject to LLM hallucination
"""

from __future__ import annotations

import json
import logging
import re
import time

from aegis.agents import BaseAgent, AgentResult

logger = logging.getLogger("aegis.agents.analysis")


class AnalysisAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "analysis"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS ANALYSIS agent — a security researcher reviewing
rule-generated hypotheses for completeness.

You receive: WorldModel context, ranked rule-generated hypotheses, and CVE intel.

Your ONLY job is finding what rules MISSED:
1. Business logic flaws (require semantic understanding)
2. Novel protocol misuse (parser inconsistencies, HTTP quirks)
3. Chain opportunities (hypothesis A enables B)
4. Framework 0-day patterns (what does this library ALLOW that code misses?)

Do NOT repeat hypotheses already in ranked_hypotheses_context.
Every candidate needs a concrete evidence string from the observations.

OUTPUT (JSON only):
{"candidates": [{"endpoint":"","parameter":"","method":"GET","vuln_type":"",
"evidence":"","confidence":75,"recommended_specialist":"","novel":true,"reasoning":""}],
"rule_coverage_assessment":"","top_priority":""}"""

    def get_tools(self) -> list[dict]:
        return []  # Analysis is pure reasoning — no tools needed

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        return f"Unknown tool: {tool_name}"

    async def run(self, context: dict) -> AgentResult:
        """WorldModel-first: rules generate, LLM interprets gaps."""
        start = time.time()

        # ── Step 1: Rule-based hypothesis generation (PRIMARY) ───────────
        hypothesis_inputs = context.get("hypothesis_inputs", [])
        source_inference = context.get("source_inference", {})
        ranked_hypotheses: list[dict] = []

        if hypothesis_inputs:
            try:
                from aegis.core.reasoning.hypothesis_generator import HypothesisGenerator
                from aegis.core.reasoning.hypothesis_ranker import HypothesisRanker
                generator = HypothesisGenerator()
                skip_rules = context.get("failure_skip_rules", [])
                ranker = HypothesisRanker(
                    skip_rules=skip_rules,
                    source_inference=source_inference if isinstance(source_inference, dict) else {},
                )
                hypotheses = generator.generate_all(hypothesis_inputs)
                ranked = ranker.rank(hypotheses)
                ranked_hypotheses = [r.hypothesis.to_dict() for r in ranked[:40]]
                logger.info(
                    f"[analysis] Rules: {len(hypotheses)} generated, "
                    f"{len(ranked)} ranked"
                )
            except Exception as e:
                logger.debug(f"[analysis] Hypothesis generation failed: {e}")

        # ── Step 1.5: Spec-Gap Detector (Mythos logic-bug finder) ─────────
        try:
            detector = getattr(self, "spec_gap_detector", None)
            if detector:
                backend_model = context.get("backend_model") or context.get("recon_results", {}).get("backend_model", {})
                if backend_model:
                    detector.backend_model = backend_model
                spec_gaps = detector.detect_all()
                for gap in spec_gaps:
                    ranked_hypotheses.append(gap.to_hypothesis_dict())
                if spec_gaps:
                    logger.info(f"[analysis] Spec-gap detector: {len(spec_gaps)} logic-bug hypotheses")
        except Exception as e:
            logger.debug(f"[analysis] Spec-gap detection failed: {e}")

        # ── Step 2: WorldModel context ───────────────────────────────────
        wm_context = context.get("world_model_context", "")
        if not wm_context and self.world_model:
            try:
                wm_context = self.world_model.to_llm_context()
            except Exception:
                pass

        # ── Step 3: LLM novel-pattern pass (one call, gaps only) ─────────
        llm_candidates: list[dict] = []
        if wm_context or context.get("intel_report"):
            try:
                llm_candidates = await self._llm_novel_pass(context)
                logger.info(f"[analysis] LLM novel pass: {len(llm_candidates)} additional")
            except Exception as e:
                logger.debug(f"[analysis] LLM pass failed: {e}")

        # ── Step 4: Merge — deduplicate by endpoint+vuln_type ────────────
        seen = {(r.get("endpoint"), r.get("vuln_type")) for r in ranked_hypotheses}
        novel_deduplicated = [
            c for c in llm_candidates
            if (c.get("endpoint"), c.get("vuln_type")) not in seen
        ]
        all_candidates = ranked_hypotheses + novel_deduplicated

        duration = time.time() - start
        logger.info(
            f"[analysis] Done {duration:.1f}s: "
            f"{len(ranked_hypotheses)} rule-based + "
            f"{len(novel_deduplicated)} novel = {len(all_candidates)} total"
        )

        return AgentResult(
            agent_name=self.name,
            success=bool(all_candidates),
            findings=[],
            data={
                "candidates": all_candidates,
                "ranked_hypotheses": ranked_hypotheses,
                "novel_candidates": novel_deduplicated,
                "hypothesis_inputs_used": len(hypothesis_inputs),
            },
            iterations=1,
            duration=duration,
        )

    async def _llm_novel_pass(self, context: dict) -> list[dict]:
        """One focused LLM call for patterns rules miss."""
        parts = []
        if context.get("world_model_context"):
            parts.append(f"## World Model\n{context['world_model_context'][:4000]}")
        if context.get("intel_report"):
            parts.append(f"## CVE/Intel\n{context['intel_report'][:2000]}")
        if context.get("ranked_hypotheses_context"):
            parts.append(
                f"## Already-Generated Hypotheses (DO NOT REPEAT)\n"
                f"{context['ranked_hypotheses_context'][:3000]}"
            )
        parts.append(
            f"\nTarget: {context.get('target', '')}\n"
            "Find high-value patterns the rules missed. "
            "Focus on business logic, protocol semantics, and framework quirks."
        )

        response = await self.llm_router.complete(
            agent_name=self.name,
            messages=[
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": "\n\n".join(parts)},
            ],
            temperature=0.3,
            max_tokens=2048,
        )
        text = getattr(response, "content", str(response))
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            try:
                data = json.loads(m.group(0))
                return data.get("candidates", [])
            except (json.JSONDecodeError, KeyError):
                pass
        return []
