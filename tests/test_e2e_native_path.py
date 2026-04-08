"""End-to-end native path integration tests.

Prove the full pipeline: crawl → world_model → hypothesis_generator
→ validation_pipeline → finding — without any external tool subprocess.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from unittest.mock import AsyncMock, MagicMock


# ── Fake HTTP engine shared across tests ─────────────────────────────────────

def _make_http_engine(responses: dict):
    """Fake HTTPEngine returning pre-canned responses keyed by URL substring."""

    @dataclass
    class FakeResp:
        status_code: int = 200
        body: str = ""
        headers: dict = field(default_factory=dict)
        url: str = ""
        method: str = "GET"
        elapsed_ms: float = 10.0
        error: str = ""

    class FakeHTTPEngine:
        def __init__(self, resp_map):
            self._map = resp_map
            self.sessions = {}

        async def send(self, request):
            for pattern, resp_data in self._map.items():
                if pattern in request.url:
                    r = FakeResp(**resp_data)
                    r.url = request.url
                    r.method = request.method
                    return r
            return FakeResp(status_code=404, body="Not found",
                            url=request.url, method=request.method)

    return FakeHTTPEngine(responses)


def _make_scope(host: str):
    from aegis.core.scope import ScopeEnforcer
    s = ScopeEnforcer.__new__(ScopeEnforcer)
    s._allowed_hosts = {host}
    s._allowed_paths = []
    s._blocked_paths = []
    s.is_url_allowed = lambda url: host in url
    return s


# ── Tests ─────────────────────────────────────────────────────────────────────

class TestNativePathE2E:

    def test_crawl_feeds_world_model(self):
        """NativeCrawler must call world_model.observe_exchange for each request."""
        from aegis.observe.native_crawler import NativeCrawler

        observed = []

        class TrackingWorldModel:
            def observe_exchange(self, exchange):
                observed.append(getattr(exchange, "url", str(exchange)))
            def get_endpoint_profile(self, *a, **kw): return None
            def get_hypothesis_inputs(self, *a, **kw): return []

        engine = _make_http_engine({
            "example.com": {
                "status_code": 200,
                "body": '<a href="/api/users/1">user</a><a href="/about">about</a>',
                "headers": {"content-type": "text/html"},
            }
        })
        scope = _make_scope("example.com")
        wm = TrackingWorldModel()

        crawler = NativeCrawler(
            http_engine=engine,
            world_model=wm,
            scope_enforcer=scope,
            max_concurrent=1,
            request_delay_ms=0.0,
        )
        result = asyncio.run(crawler.crawl("http://example.com", max_depth=1, max_urls=10))

        assert len(observed) >= 1, "WorldModel must receive at least one exchange"
        assert len(result.endpoints) >= 1

    def test_auth_matrix_violations_produce_hypothesis_inputs(self):
        """PermissionMatrix.to_hypothesis_inputs must emit structured dicts
        that analysis_agent can consume directly as pre-computed hypotheses."""
        from aegis.observe.auth_matrix import BoundaryViolation, PermissionMatrix

        pm = PermissionMatrix(roles_tested=["user", "admin"])
        pm.violations = [
            BoundaryViolation(
                violation_type="idor",
                role="user",
                endpoint="/api/users/42",
                method="GET",
                description="user role accessed resource owned by another user",
                evidence="body matches admin fingerprint",
                severity="high",
                hypothesis_type="idor",
                hypothesis_text="User can access /api/users/42 without owning it",
            )
        ]

        inputs = pm.to_hypothesis_inputs()
        assert len(inputs) == 1
        inp = inputs[0]
        assert inp["endpoint"] == "/api/users/42"
        assert inp["confidence"] == 0.85
        assert inp["severity_estimate"] == "high"
        # type field must be set (used by analysis_agent as pre-computed hypothesis)
        assert "type" in inp

    def test_validation_pipeline_confirmed_verdict_produces_finding(self):
        """ValidationPipeline must return a confirmed finding when oracle confirms."""
        from aegis.core.validation.pipeline import ValidationPipeline, ValidationVerdict
        from aegis.core.reasoning.hypothesis_generator import Hypothesis, HypothesisType

        oracle = MagicMock()
        oracle.test_hypothesis = AsyncMock(return_value=MagicMock(
            is_confirmed=True,
            confidence=0.9,
            evidence=["response diff detected"],
            request_sent="GET /api/users/1",
            response_received="200 OK {id:1}",
        ))

        replay = MagicMock()
        replay.replay_oracle_result = AsyncMock(return_value=MagicMock(
            reproduced=True,
            replay_count=3,
        ))

        blast = MagicMock()
        blast.analyze = AsyncMock(return_value=MagicMock(
            affected_endpoints=["/api/users/1", "/api/users/2"],
            affected_count=2,
            blast_evidence=[],
        ))

        variants = MagicMock()
        variants.discover_variants = AsyncMock(return_value=MagicMock(
            confirmed_variants=[],
        ))

        pipeline = ValidationPipeline.__new__(ValidationPipeline)
        pipeline.diff_oracle = oracle
        pipeline.replay_harness = replay
        pipeline.blast_mapper = blast
        pipeline.variant_engine = variants
        pipeline.episodic_memory = None
        pipeline.failure_taxonomy = None
        pipeline.technique_genealogy = None

        hyp = Hypothesis(
            hypothesis_id="e2e-test-1",
            hypothesis_type=HypothesisType.IDOR,
            summary="IDOR on /api/users/{id}",
            description="user can fetch another user's data",
            endpoint="/api/users/1",
            method="GET",
            parameter="id",
            vuln_classes=["idor"],
            evidence=["response diff detected"],
            confidence=0.85,
            severity_estimate="high",
        )

        result = asyncio.run(pipeline.validate(hyp, known_endpoints=["/api/users/1"]))

        assert result.verdict == ValidationVerdict.CONFIRMED
        finding = result.to_confirmed_vuln()
        assert finding["endpoint"] == "/api/users/1"
        assert "evidence" in finding

    def test_episodic_memory_get_successful_patterns(self):
        """get_successful_patterns must return pattern dicts from confirmed episodes."""
        from aegis.memory.episodic_memory import EpisodicMemory, OutcomeType

        mem = EpisodicMemory()
        ep = mem.start_episode(
            title="IDOR on /api/users/42",
            target="example.com",
            vuln_type="idor",
            endpoint="/api/users/42",
        )
        ep.close(OutcomeType.CONFIRMED, severity="high",
                 insights=["numeric ID in path is IDOR vector"])
        mem.save_episode(ep)

        patterns = mem.get_successful_patterns(limit=10)
        assert len(patterns) == 1
        p = patterns[0]
        assert p["vuln_type"] == "idor"
        assert "{id}" in p["endpoint_pattern"]
        assert p["source"] == "episodic_memory"

    def test_full_native_chain_no_subprocess(self):
        """Crawl → world_model observations → hypothesis inputs chain must not
        call any subprocess (i.e. no external tool required end-to-end)."""
        import subprocess as _sp
        from aegis.observe.native_crawler import NativeCrawler
        from aegis.core.world_model import WorldModel
        from aegis.core.reasoning.hypothesis_generator import HypothesisGenerator

        original_run = _sp.run
        calls = []

        def _spy(*a, **kw):
            calls.append(a)
            return original_run(*a, **kw)

        import subprocess
        subprocess.run = _spy  # type: ignore[attr-defined]

        try:
            engine = _make_http_engine({
                "testapp.local": {
                    "status_code": 200,
                    "body": (
                        '<form action="/login" method="POST">'
                        '<input name="user"><input name="pass"></form>'
                        '<a href="/api/orders/99">order</a>'
                    ),
                    "headers": {"content-type": "text/html"},
                },
            })
            scope = _make_scope("testapp.local")
            wm = WorldModel()

            crawler = NativeCrawler(
                http_engine=engine,
                world_model=wm,
                scope_enforcer=scope,
                max_concurrent=1,
                request_delay_ms=0.0,
            )
            result = asyncio.run(crawler.crawl("http://testapp.local", max_depth=1, max_urls=20))

            # Generate hypotheses from crawl result
            recon_data = result.to_recon_data()
            hyp_inputs = recon_data.get("hypothesis_inputs", [])

            gen = HypothesisGenerator()
            hyps = gen.generate_all(hyp_inputs) if hyp_inputs else []

            # Core assertions
            assert len(result.endpoints) >= 1, "crawler must find at least one endpoint"
            assert len(calls) == 0, (
                f"subprocess.run was called {len(calls)} time(s) — "
                "native path must not spawn external tools"
            )
        finally:
            subprocess.run = original_run  # type: ignore[attr-defined]
