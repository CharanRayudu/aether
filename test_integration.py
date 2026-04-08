"""Integration test for the closed-loop reasoning system."""

from aegis.core.http_engine import HTTPEngine, HTTPRequest, HTTPResponse
from aegis.core.session_manager import SessionManager, Session
from aegis.core.reasoning.hypothesis_executor import HypothesisExecutor
from aegis.core.reasoning.hypothesis_generator import Hypothesis, HypothesisType
from aegis.core.reasoning.hypothesis_ranker import HypothesisRanker
from aegis.core.reasoning.variant_discovery import VariantDiscoveryEngine
from aegis.core.reasoning.semantic_differ import SemanticDiffer
from aegis.core.scope import ScopeEnforcer
from aegis.core.world_model import WorldModel
from aegis.memory.episodic_memory import EpisodicMemory
from aegis.memory.failure_taxonomy import FailureTaxonomy
from aegis.memory.technique_genealogy import TechniqueGenealogy
from aegis.agents import BaseAgent

def test_all():
    # 1. Session manager
    sm = SessionManager()
    sm.create_session("admin", token="Bearer admin-token-123")
    sm.create_session("user", cookies={"session": "user-sess-456"})
    assert len(sm.get_roles()) == 3
    assert sm.get_session("admin").headers.get("Authorization") == "Bearer admin-token-123"
    print("1. SessionManager OK:", sm.get_roles())

    # 2. HTTP Engine
    scope = ScopeEnforcer(["example.com"])
    wm = WorldModel()
    engine = HTTPEngine(scope, world_model=wm)
    engine.sessions.create_session("admin", token="Bearer test")
    assert len(engine._on_exchange) == 1
    print("2. HTTPEngine OK:", engine.get_stats())

    # 3. Hypothesis Executor
    executor = HypothesisExecutor(
        http_engine=engine,
        episodic_memory=EpisodicMemory(),
        failure_taxonomy=FailureTaxonomy(),
        technique_genealogy=TechniqueGenealogy(),
        variant_engine=VariantDiscoveryEngine(),
        semantic_differ=SemanticDiffer(),
    )
    print("3. HypothesisExecutor OK")

    # 4. Payload selection from genealogy
    h = Hypothesis(
        hypothesis_id="test-h1",
        hypothesis_type=HypothesisType.INJECTION_SINK,
        summary="XSS via q param",
        description="Test XSS",
        endpoint="https://example.com/search",
        method="GET",
        parameter="q",
        vuln_classes=["xss"],
    )
    payloads = executor._select_payloads(h)
    assert len(payloads) > 0, "No payloads found!"
    print(f"4. Payload selection: {len(payloads)} payloads for xss")
    for p in payloads[:3]:
        print(f"   - {p}")

    # 5. Hypothesis ranking
    ranker = HypothesisRanker()
    ranked = ranker.rank([h])
    assert len(ranked) == 1
    print(f"5. Ranking OK: score={ranked[0].total_score:.2f}")

    # 6. BaseAgent integration
    class MockConfig:
        max_agent_iterations = 5
        targets = []
        data_dir = ""

    class TestAgent(BaseAgent):
        @property
        def name(self): return "test"
        @property
        def system_prompt(self): return "test"
        def get_tools(self): return []
        async def execute_tool(self, n, a): return ""

    agent = TestAgent(None, None, MockConfig())
    assert hasattr(agent, "http_engine")
    assert hasattr(agent, "world_model")
    print("6. BaseAgent http_engine + world_model OK")

    # 7. Variant discovery
    vde = VariantDiscoveryEngine()
    variants = vde.discover_all(
        vuln={"vuln_type": "sqli", "endpoint": "/api/v1/users",
              "method": "GET", "parameter": "id", "severity": "high"},
        known_endpoints=["/api/v1/orders", "/api/v1/users/profile"],
        roles=["admin", "user"],
    )
    print(f"7. Variant discovery: {len(variants)} variants")
    for v in variants[:3]:
        print(f"   - {v.summary}")

    # 8. Session extraction
    session = sm.extract_session_from_response(
        "test_user",
        response_headers={"Set-Cookie": "session=abc123; Path=/; HttpOnly"},
        response_body='{"token": "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.abc123"}',
    )
    assert session is not None
    assert "session" in session.cookies
    print(f"8. Session extraction OK: role={session.role}, cookies={session.cookies}")

    # 9. Failure taxonomy should_skip
    ft = FailureTaxonomy()
    skip, reason = ft.should_skip_hypothesis("xss", "/search")
    assert not skip  # No failures recorded yet
    print(f"9. Failure taxonomy skip check: skip={skip}")

    # 10. Episodic memory
    from aegis.memory.episodic_memory import ActionType, OutcomeType
    em = EpisodicMemory()
    ep = em.start_episode("Test XSS", "example.com", vuln_type="xss", endpoint="/search")
    ep.add_step(ActionType.OBSERVE, "Found reflection")
    ep.add_step(ActionType.TEST, "Sent payload")
    ep.close(OutcomeType.CONFIRMED, severity="high", insights=["SVG bypasses WAF"])
    em.save_episode(ep)
    assert len(em.get_all_episodes()) == 1
    strategies = em.get_winning_strategies(vuln_type="xss")
    assert len(strategies) == 1
    print(f"10. Episodic memory: {em.get_stats()}")

    # 11. Technique genealogy
    tg = TechniqueGenealogy()
    tg.record_use("xss-svg", success=True, context="cloudflare")
    tg.record_use("xss-base", success=False, blocked=True, context="cloudflare")
    alts = tg.suggest_alternatives("xss-base", waf="cloudflare")
    print(f"11. Technique genealogy: {len(alts)} alternatives to basic XSS")
    for alt in alts[:3]:
        print(f"    - {alt.name}: {alt.payload}")

    print()
    print("=" * 60)
    print("ALL 11 INTEGRATION TESTS PASSED")
    print("=" * 60)

if __name__ == "__main__":
    test_all()
