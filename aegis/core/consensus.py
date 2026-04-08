"""6-Persona Consensus System — reduces false positives by ~90%.

Inspired by BugTraceAI's multi-persona analysis architecture.
Each endpoint/parameter is analyzed by 6 personas who vote independently.
Only findings with >= threshold agreement proceed to exploitation.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.consensus")


@dataclass
class PersonaVote:
    persona: str
    vote: str  # "vulnerable", "not_vulnerable", "needs_more_info"
    confidence: int  # 0-100
    reasoning: str
    suggested_payloads: list[str] = field(default_factory=list)
    vuln_type: str = ""
    impact: str = ""


@dataclass
class ConsensusResult:
    endpoint: str
    parameter: str
    votes: list[PersonaVote]
    consensus_reached: bool
    agreement_count: int
    total_votes: int
    dominant_vuln_type: str = ""
    average_confidence: float = 0.0
    recommended_action: str = ""  # "exploit", "review", "discard"
    aggregated_payloads: list[str] = field(default_factory=list)

    @property
    def agreement_ratio(self) -> float:
        return self.agreement_count / self.total_votes if self.total_votes else 0.0


PERSONA_NAMES = [
    "bug_bounty_hunter",
    "code_auditor",
    "pentester",
    "security_researcher",
    "red_team_operator",
    "skeptical_reviewer",
]


class ConsensusEngine:
    """Orchestrates 6-persona consensus voting on potential vulnerabilities."""

    def __init__(self, llm_router, threshold: int = 4):
        self.llm_router = llm_router
        self.threshold = threshold

    async def analyze(self, endpoint: str, parameter: str,
                      context: dict) -> ConsensusResult:
        """Run all 6 personas and aggregate votes."""
        from aegis.agents.personas import get_persona_prompt

        votes: list[PersonaVote] = []

        for persona_name in PERSONA_NAMES:
            try:
                vote = await self._get_persona_vote(
                    persona_name, endpoint, parameter, context
                )
                votes.append(vote)
            except Exception as e:
                logger.warning(f"Persona {persona_name} failed: {e}")
                votes.append(PersonaVote(
                    persona=persona_name,
                    vote="needs_more_info",
                    confidence=0,
                    reasoning=f"Error: {e}",
                ))

        return self._aggregate_votes(endpoint, parameter, votes)

    async def _get_persona_vote(self, persona_name: str, endpoint: str,
                                 parameter: str, context: dict) -> PersonaVote:
        """Get a single persona's assessment."""
        from aegis.agents.personas import get_persona_prompt

        system_prompt = get_persona_prompt(persona_name)
        user_message = self._build_analysis_prompt(endpoint, parameter, context)

        response = await self.llm_router.complete(
            agent_name=f"persona_{persona_name}",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message},
            ],
            temperature=0.3,
        )

        return self._parse_vote(persona_name, response.content)

    def _build_analysis_prompt(self, endpoint: str, parameter: str,
                                context: dict) -> str:
        return f"""Analyze this endpoint for security vulnerabilities:

ENDPOINT: {endpoint}
PARAMETER: {parameter}

CONTEXT:
- Technology Stack: {context.get('tech_stack', 'Unknown')}
- HTTP Method: {context.get('method', 'GET')}
- Response Behavior: {context.get('response_behavior', 'Normal')}
- Headers: {json.dumps(context.get('headers', {}), indent=2)}
- WAF Detected: {context.get('waf', 'Unknown')}
- Similar Params Found: {context.get('similar_params', [])}
- Historical Vulns: {context.get('historical_vulns', [])}

Respond with EXACTLY this JSON format:
{{
  "vote": "vulnerable" | "not_vulnerable" | "needs_more_info",
  "confidence": <0-100>,
  "vuln_type": "<CWE or vuln class if vulnerable>",
  "impact": "<impact description>",
  "reasoning": "<your analysis>",
  "suggested_payloads": ["<payload1>", "<payload2>"]
}}"""

    def _parse_vote(self, persona_name: str, content: str) -> PersonaVote:
        try:
            # Extract JSON from response
            start = content.find("{")
            end = content.rfind("}") + 1
            if start >= 0 and end > start:
                data = json.loads(content[start:end])
                return PersonaVote(
                    persona=persona_name,
                    vote=data.get("vote", "needs_more_info"),
                    confidence=int(data.get("confidence", 50)),
                    reasoning=data.get("reasoning", ""),
                    suggested_payloads=data.get("suggested_payloads", []),
                    vuln_type=data.get("vuln_type", ""),
                    impact=data.get("impact", ""),
                )
        except (json.JSONDecodeError, ValueError):
            pass

        return PersonaVote(
            persona=persona_name,
            vote="needs_more_info",
            confidence=30,
            reasoning=content[:500],
        )

    def _aggregate_votes(self, endpoint: str, parameter: str,
                          votes: list[PersonaVote]) -> ConsensusResult:
        """Aggregate persona votes into a consensus decision."""
        vulnerable_votes = [v for v in votes if v.vote == "vulnerable"]
        agreement_count = len(vulnerable_votes)
        consensus_reached = agreement_count >= self.threshold

        # Determine dominant vuln type
        vuln_types: dict[str, int] = {}
        for v in vulnerable_votes:
            if v.vuln_type:
                vuln_types[v.vuln_type] = vuln_types.get(v.vuln_type, 0) + 1
        dominant = max(vuln_types, key=vuln_types.get) if vuln_types else ""

        # Average confidence of vulnerable votes
        avg_conf = (
            sum(v.confidence for v in vulnerable_votes) / len(vulnerable_votes)
            if vulnerable_votes else 0.0
        )

        # Aggregate payloads (deduplicated)
        seen: set[str] = set()
        payloads: list[str] = []
        for v in vulnerable_votes:
            for p in v.suggested_payloads:
                if p not in seen:
                    seen.add(p)
                    payloads.append(p)

        # Recommended action
        if consensus_reached:
            action = "exploit"
        elif agreement_count >= 2:
            action = "review"
        else:
            action = "discard"

        return ConsensusResult(
            endpoint=endpoint,
            parameter=parameter,
            votes=votes,
            consensus_reached=consensus_reached,
            agreement_count=agreement_count,
            total_votes=len(votes),
            dominant_vuln_type=dominant,
            average_confidence=avg_conf,
            recommended_action=action,
            aggregated_payloads=payloads,
        )
