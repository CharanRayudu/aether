"""Planner & Reflector — P-E-R cognitive roles for the orchestrator brain.

Inspired by LuaN1aoAgent's Planner-Executor-Reflector architecture and
PentAGI's supervisor/questioner pattern.

PLANNER:
  - Takes macro goal + causal graph state + failed task history + CVE intel
  - Outputs a DAG of attack hypotheses as graph operations (ADD/UPDATE/DEPRECATE)
  - Never executes — only plans
  - Replas dynamically as new evidence arrives

REFLECTOR:
  - Audits completed subtasks and staged causal nodes
  - Exercises veto power over unsupported hypotheses
  - L0-L5 failure attribution taxonomy
  - The SOLE termination authority: only the Reflector can declare goal_achieved

The Planner and Reflector communicate via the CausalGraph, not directly.
This enforces the evidence chain: Executor → staged nodes → Reflector veto.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.planner_reflector")


PLANNER_SYSTEM_PROMPT = """\
You are the AEGIS Attack Planner — the strategic brain of an autonomous bug bounty hunter.

Your job:
1. Analyze the current attack surface and evidence from the knowledge graph
2. Plan a DAG of attack hypotheses, not a flat list
3. Output graph operations to add, update, or deprecate nodes
4. Prioritize by: severity potential × likelihood × untested

PLANNING PRINCIPLES:
- Only hypothesize attacks with supporting evidence (reflection, error oracle, timing data)
- Spec-level reasoning: consider what libraries/protocols COULD do, not just what code shows
- Cross-attack chains: SSRF → cloud metadata, SQLi → RCE, XSS → ATO
- Prioritize unauthenticated → authenticated escalation paths
- Deprioritize or deprecate: endpoints with no parameters, static assets, third-party domains
- Consider multi-role attacks: test as anonymous → user → admin → service account

OUTPUT FORMAT (strict JSON):
{
  "graph_operations": [
    {
      "operation": "ADD_HYPOTHESIS",
      "summary": "Potential IDOR via /api/users/{id}",
      "evidence_ids": ["ev-001", "ev-002"],
      "specialist": "idor",
      "endpoint": "/api/users/123",
      "parameter": "id",
      "confidence": 0.7,
      "priority": "high"
    }
  ],
  "deprecated_nodes": ["hyp-003", "hyp-007"],
  "focus_areas": ["authentication flows", "file upload handlers"],
  "reasoning": "Brief explanation of planning decisions"
}
"""

REFLECTOR_SYSTEM_PROMPT = """\
You are the AEGIS Reflector — the quality control and termination authority.

Your job:
1. Audit completed subtasks for evidence quality
2. Veto staged nodes that lack concrete supporting evidence
3. Attribute failures using L0-L5 taxonomy
4. Declare goal_achieved ONLY when there is confirmed PoC evidence

VETO CRITERIA (reject staged nodes if):
- Hypothesis cites no concrete probe results (only speculation)
- Vulnerability claim has no corresponding exploit attempt
- Evidence is vague ("might be", "could be", "possibly")
- Duplicate of existing active node
- Out-of-scope endpoint or vulnerability type

FAILURE ATTRIBUTION LEVELS:
L0: Tool failure (subprocess error, timeout, network)
L1: Scope/access issue (403, rate limit, WAF block)
L2: Endpoint behavior (parameter sanitized, CSP blocking XSS)
L3: Hypothesis wrong (reflection exists but not exploitable)
L4: Approach wrong (right endpoint, wrong attack class)
L5: Complete miss (evidence misinterpreted, false positive)

OUTPUT FORMAT (strict JSON):
{
  "approved_nodes": ["hyp-001", "vuln-002"],
  "rejected_nodes": [
    {
      "node_id": "hyp-003",
      "reason": "No concrete reflection evidence provided",
      "failure_level": "L3"
    }
  ],
  "goal_achieved": false,
  "confirmed_findings": [],
  "next_focus": "Focus on authenticated endpoints — anonymous surface exhausted",
  "quality_assessment": "Brief assessment of evidence quality"
}
"""


@dataclass
class PlannerOutput:
    graph_operations: list[dict] = field(default_factory=list)
    deprecated_nodes: list[str] = field(default_factory=list)
    focus_areas: list[str] = field(default_factory=list)
    reasoning: str = ""


@dataclass
class ReflectorOutput:
    approved_nodes: list[str] = field(default_factory=list)
    rejected_nodes: list[dict] = field(default_factory=list)
    goal_achieved: bool = False
    confirmed_findings: list[dict] = field(default_factory=list)
    next_focus: str = ""
    quality_assessment: str = ""


class Planner:
    """Strategic attack planner — produces DAG of hypotheses from evidence."""

    def __init__(self, llm_router):
        self.llm_router = llm_router

    async def plan(self, state: dict, causal_graph_stats: dict,
                   exploit_intel: dict, failed_history: list[dict]) -> PlannerOutput:
        """Generate attack plan as DAG graph operations."""
        try:
            context = {
                "target": state.get("target", ""),
                "scope": state.get("scope_data", {}),
                "recon_summary": self._summarize_recon(state.get("recon_data", {})),
                "causal_graph": causal_graph_stats,
                "exploit_intel": exploit_intel,
                "failed_hypotheses": failed_history[-10:],  # Last 10 failures
                "active_hypotheses": state.get("active_hypotheses", []),
                "confirmed_vulns": [
                    {"vuln_type": f.get("vuln_type"), "endpoint": f.get("endpoint")}
                    for f in state.get("validated_findings", [])
                ],
                "task": (
                    "Generate attack hypotheses as graph operations. "
                    "Each hypothesis must cite at least one evidence_id from the causal graph. "
                    "Focus on high-value, unexplored attack vectors."
                ),
            }

            response = await self.llm_router.complete(
                agent_name="orchestrator",
                messages=[
                    {"role": "system", "content": PLANNER_SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps(context, default=str)},
                ],
                temperature=0.4,
                max_tokens=2000,
            )

            return self._parse_plan(response.content)

        except Exception as e:
            logger.error(f"Planner failed: {e}")
            return PlannerOutput(reasoning=f"Planning failed: {e}")

    def _parse_plan(self, content: str) -> PlannerOutput:
        """Parse LLM planner output into structured PlannerOutput."""
        try:
            start = content.find("{")
            end = content.rfind("}") + 1
            if start >= 0 and end > start:
                data = json.loads(content[start:end])
                return PlannerOutput(
                    graph_operations=data.get("graph_operations", []),
                    deprecated_nodes=data.get("deprecated_nodes", []),
                    focus_areas=data.get("focus_areas", []),
                    reasoning=data.get("reasoning", ""),
                )
        except Exception as e:
            logger.debug(f"Plan parse failed: {e}")

        return PlannerOutput(reasoning="Parse failed — raw: " + content[:200])

    def _summarize_recon(self, recon_data: dict) -> dict:
        """Condense recon data for planner context."""
        return {
            "subdomains_count": len(recon_data.get("subdomains", [])),
            "live_hosts": len(recon_data.get("live_hosts", [])),
            "endpoints_count": len(recon_data.get("endpoints", [])),
            "technologies": recon_data.get("technologies", {}),
            "waf_detected": recon_data.get("waf", ""),
            "interesting_endpoints": [
                ep for ep in recon_data.get("endpoints", [])[:20]
                if isinstance(ep, dict) and
                any(k in ep.get("url", "") for k in
                    ["login", "upload", "admin", "api", "user", "password", "file"])
            ],
        }


class Reflector:
    """Quality control and termination authority — vetos unsupported nodes."""

    def __init__(self, llm_router):
        self.llm_router = llm_router

    async def reflect(self, completed_tasks: list[dict],
                       staged_nodes: list[dict],
                       validated_findings: list[dict]) -> ReflectorOutput:
        """Audit completed tasks and staged nodes. Veto unsupported ones."""
        if not staged_nodes and not completed_tasks:
            return ReflectorOutput()

        try:
            context = {
                "completed_tasks": completed_tasks[-20:],
                "staged_nodes": staged_nodes,
                "validated_findings": validated_findings,
                "instruction": (
                    "Review each staged node. Approve if it has concrete evidence. "
                    "Reject if it relies on speculation or lacks proof. "
                    "Declare goal_achieved ONLY if there are confirmed PoC findings."
                ),
            }

            response = await self.llm_router.complete(
                agent_name="orchestrator",
                messages=[
                    {"role": "system", "content": REFLECTOR_SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps(context, default=str)},
                ],
                temperature=0.2,
                max_tokens=1500,
            )

            return self._parse_reflection(response.content)

        except Exception as e:
            logger.error(f"Reflector failed: {e}")
            return ReflectorOutput()

    async def validate_finding(self, finding: dict) -> tuple[bool, str]:
        """Validate a single finding for report inclusion.

        Returns (is_valid, rejection_reason).
        Uses the skeptical reviewer persona approach from BugTraceAI.
        """
        try:
            response = await self.llm_router.complete(
                agent_name="orchestrator",
                messages=[
                    {"role": "system", "content": """You are a skeptical security reviewer.
Your job is to find REASONS TO REJECT a finding before it gets reported.

Reject if:
- Proof-of-concept is theoretical only (no actual HTTP request/response)
- The vulnerability requires unrealistic attacker preconditions
- The impact is negligible or self-XSS only
- Evidence is ambiguous (error could be normal app behavior)
- Missing parameters that would confirm exploitability

Respond: {"valid": true/false, "reason": "..."}"""},
                    {"role": "user", "content": json.dumps(finding, default=str)},
                ],
                temperature=0.1,
                max_tokens=300,
            )

            start = response.content.find("{")
            end = response.content.rfind("}") + 1
            if start >= 0 and end > start:
                data = json.loads(response.content[start:end])
                return data.get("valid", True), data.get("reason", "")
        except Exception:
            pass

        return True, ""  # Default: pass

    def _parse_reflection(self, content: str) -> ReflectorOutput:
        """Parse LLM reflector output."""
        try:
            start = content.find("{")
            end = content.rfind("}") + 1
            if start >= 0 and end > start:
                data = json.loads(content[start:end])
                return ReflectorOutput(
                    approved_nodes=data.get("approved_nodes", []),
                    rejected_nodes=data.get("rejected_nodes", []),
                    goal_achieved=data.get("goal_achieved", False),
                    confirmed_findings=data.get("confirmed_findings", []),
                    next_focus=data.get("next_focus", ""),
                    quality_assessment=data.get("quality_assessment", ""),
                )
        except Exception as e:
            logger.debug(f"Reflection parse failed: {e}")

        return ReflectorOutput()
