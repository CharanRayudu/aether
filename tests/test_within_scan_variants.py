import asyncio
from types import SimpleNamespace

from aegis.agents.phases.exploit_agent import ExploitAgent


class _Cfg:
    max_agent_iterations = 2
    targets = []


class _Pipeline:
    def __init__(self):
        self.calls = 0

    async def validate(self, hypothesis, **kwargs):
        self.calls += 1
        is_seed = getattr(hypothesis, "hypothesis_id", "") == "h1"
        variants = [{
            "hypothesis_id": "h2",
            "hypothesis_type": "idor",
            "summary": "variant",
            "description": "variant",
            "endpoint": "/api/users/2",
            "method": "GET",
            "parameter": "id",
            "vuln_classes": ["idor"],
            "confidence": 0.6,
            "severity_estimate": "high",
            "test_instructions": [],
            "suggested_payloads": [],
        }] if is_seed else []
        finding = {"vuln_type": "idor", "endpoint": hypothesis.endpoint}
        return SimpleNamespace(
            verdict=SimpleNamespace(value="confirmed"),
            variants=variants,
            finding=finding,
            to_confirmed_vuln=lambda: finding,
        )


def test_variants_are_requeued_same_scan():
    agent = ExploitAgent(llm_router=None, tool_runner=None, config=_Cfg())
    agent.validation_pipeline = _Pipeline()
    agent._secondary_validator = False  # bypass SecondaryValidator for unit test
    context = {
        "ranked_hypotheses": [{
            "hypothesis_id": "h1",
            "hypothesis_type": "idor",
            "summary": "seed",
            "description": "seed",
            "endpoint": "/api/users/1",
            "method": "GET",
            "parameter": "id",
            "vuln_classes": ["idor"],
            "confidence": 0.6,
            "severity_estimate": "high",
            "test_instructions": [],
            "suggested_payloads": [],
        }],
        "endpoints": [],
    }
    result = asyncio.run(agent.run(context))
    assert result.success
    assert len(result.findings) >= 2
