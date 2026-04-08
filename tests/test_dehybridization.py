"""De-hybridization proof tests.

Proves three things:
1. Core phases (recon, analysis, validate) don't require subprocess fallbacks.
2. Specialists use the shared _native_request / HTTPEngine model.
3. External tool adapters are skipped gracefully when tools are absent.

Mental model being tested: observe → model → hypothesize → validate → learn
"""
from __future__ import annotations

import asyncio
import json
import subprocess as _real_subprocess
from dataclasses import dataclass, field
from unittest.mock import AsyncMock, MagicMock, patch


# ── Shared fakes ─────────────────────────────────────────────────────────────

@dataclass
class FakeResp:
    status_code: int = 200
    body: str = ""
    headers: dict = field(default_factory=dict)
    url: str = ""
    method: str = "GET"
    elapsed_ms: float = 5.0
    response_time_ms: float = 5.0
    error: str = ""


def make_engine(responses: dict):
    """Fake HTTPEngine keyed by URL substring."""
    class FakeEngine:
        def __init__(self):
            self.sessions = {}
            self._map = responses

        async def send(self, req):
            for pat, data in self._map.items():
                if pat in req.url:
                    r = FakeResp(**data)
                    r.url = req.url
                    r.method = req.method
                    return r
            return FakeResp(status_code=404, body="not found",
                            url=req.url, method=req.method)

    return FakeEngine()


def subprocess_spy():
    """Context manager: patches subprocess.run and records any calls."""
    calls = []
    original = _real_subprocess.run

    def _spy(*a, **kw):
        calls.append(a)
        return original(*a, **kw)

    return calls, _spy


# ── 1. Core phases don't call subprocess ─────────────────────────────────────

class TestNativeReconNoSubprocess:

    def test_native_crawler_no_subprocess(self):
        """NativeCrawler must not spawn any subprocess during a crawl."""
        from aegis.observe.native_crawler import NativeCrawler
        from aegis.core.scope import ScopeEnforcer

        scope = ScopeEnforcer.__new__(ScopeEnforcer)
        scope.is_url_allowed = lambda url: "target.test" in url

        engine = make_engine({
            "target.test": {
                "status_code": 200,
                "body": '<a href="/api/items/1">item</a><a href="/login">login</a>',
                "headers": {"content-type": "text/html"},
            }
        })

        class TrackingWM:
            def __init__(self):
                self.observations = []
            def observe_exchange(self, ex):
                self.observations.append(ex.url)
            def get_endpoint_profile(self, *a, **kw): return None
            def get_hypothesis_inputs(self, *a, **kw): return []

        wm = TrackingWM()
        calls, spy = subprocess_spy()

        with patch("subprocess.run", spy):
            crawler = NativeCrawler(
                http_engine=engine, world_model=wm,
                scope_enforcer=scope, max_concurrent=1, request_delay_ms=0.0,
            )
            result = asyncio.run(crawler.crawl("http://target.test", max_depth=1, max_urls=10))

        assert len(calls) == 0, f"subprocess.run called {len(calls)} time(s)"
        assert len(result.endpoints) >= 1
        assert len(wm.observations) >= 1, "WorldModel received no observations"

    def test_auth_matrix_no_subprocess(self):
        """AuthMatrixBuilder probes must use HTTPEngine, never subprocess."""
        from aegis.observe.auth_matrix import AuthMatrixBuilder
        from aegis.core.scope import ScopeEnforcer

        scope = ScopeEnforcer.__new__(ScopeEnforcer)
        scope.is_url_allowed = lambda url: True

        engine = make_engine({
            "/api/users/1": {"status_code": 200, "body": '{"id":1,"role":"user"}',
                              "headers": {"content-type": "application/json"}},
        })

        calls, spy = subprocess_spy()

        from aegis.core.world_model import WorldModel
        from aegis.observe.native_crawler import DiscoveredEndpoint
        wm = WorldModel()
        ep = DiscoveredEndpoint(url="http://target.test/api/users/1", method="GET", source="test")
        with patch("subprocess.run", spy):
            builder = AuthMatrixBuilder(http_engine=engine, world_model=wm, scope_enforcer=scope)
            builder.add_role("anonymous")
            builder.add_role("user", token="tok123")
            asyncio.run(builder.build([ep]))

        assert len(calls) == 0, f"subprocess.run called {len(calls)} time(s)"


# ── 2. Specialists use _native_request ────────────────────────────────────────

class TestSpecialistsUseNativeRequest:

    def _make_agent(self, agent_class, responses: dict):
        """Instantiate an agent with a fake http_engine injected."""
        agent = agent_class.__new__(agent_class)
        agent.tool_runner = MagicMock()
        agent.tool_runner.is_tool_available = MagicMock(return_value=False)
        agent.http_engine = make_engine(responses)
        agent.world_model = None
        return agent

    def test_lfi_uses_native_request(self):
        from aegis.agents.specialists.lfi_agent import LFIAgent
        agent = self._make_agent(LFIAgent, {
            "/files": {"status_code": 200, "body": "root:x:0:0:root:/root:/bin/bash"}
        })
        result = asyncio.run(agent.execute_tool("test_lfi", {
            "url": "http://app.test/files",
            "parameter": "path",
            "payload": "../../../etc/passwd",
        }))
        data = json.loads(result)
        assert data["file_read_detected"] is True
        agent.tool_runner.run.assert_not_called()

    def test_csrf_uses_native_request(self):
        from aegis.agents.specialists.csrf_agent import CSRFAgent
        agent = self._make_agent(CSRFAgent, {
            "/transfer": {
                "status_code": 200,
                "body": "OK",
                "headers": {"access-control-allow-origin": "https://evil.com"},
            }
        })
        result = asyncio.run(agent.execute_tool("test_csrf", {
            "url": "http://app.test/transfer",
            "method": "POST",
        }))
        data = json.loads(result)
        assert data["csrf_likely"] is True
        agent.tool_runner.run.assert_not_called()

    def test_open_redirect_uses_native_request(self):
        from aegis.agents.specialists.open_redirect_agent import OpenRedirectAgent
        agent = self._make_agent(OpenRedirectAgent, {
            "/go": {
                "status_code": 302,
                "body": "",
                "headers": {"location": "https://evil.com/steal"},
            }
        })
        result = asyncio.run(agent.execute_tool("test_redirect", {
            "url": "http://app.test/go",
            "parameter": "url",
            "redirect_target": "https://evil.com/steal",
        }))
        data = json.loads(result)
        assert data["confirmed"] is True
        agent.tool_runner.run.assert_not_called()

    def test_xxe_uses_native_request(self):
        from aegis.agents.specialists.xxe_agent import XXEAgent
        agent = self._make_agent(XXEAgent, {
            "/xml": {"status_code": 200, "body": "root:x:0:0:root:/root:/bin/bash"}
        })
        payload = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY f SYSTEM "file:///etc/passwd">]><x>&f;</x>'
        result = asyncio.run(agent.execute_tool("test_xxe", {
            "url": "http://app.test/xml",
            "xml_payload": payload,
        }))
        data = json.loads(result)
        assert data["file_read_detected"] is True
        agent.tool_runner.run.assert_not_called()

    def test_xxe_status_code_returned(self):
        from aegis.agents.specialists.xxe_agent import XXEAgent
        agent = self._make_agent(XXEAgent, {
            "/xml": {"status_code": 403, "body": "Forbidden"}
        })
        result = asyncio.run(agent.execute_tool("test_xxe", {
            "url": "http://app.test/xml",
            "xml_payload": "<x/>",
        }))
        data = json.loads(result)
        assert data["status_code"] == 403

    def test_race_condition_uses_asyncio_concurrency(self):
        """Race condition test must use asyncio gather, not xargs/curl subprocess."""
        from aegis.agents.specialists.race_condition_agent import RaceConditionAgent
        call_count = 0

        class CountingEngine:
            sessions = {}
            async def send(self, req):
                nonlocal call_count
                call_count += 1
                return FakeResp(status_code=200, body="OK", url=req.url)

        agent = RaceConditionAgent.__new__(RaceConditionAgent)
        agent.tool_runner = MagicMock()
        agent.tool_runner.is_tool_available = MagicMock(return_value=False)
        agent.http_engine = CountingEngine()
        agent.world_model = None

        result = asyncio.run(agent.execute_tool("test_race_condition", {
            "url": "http://app.test/buy",
            "method": "POST",
            "body": "item=1",
            "concurrency": 5,
        }))
        data = json.loads(result)
        assert data["concurrent_requests"] == 5
        assert call_count == 5, f"Expected 5 native requests, got {call_count}"
        agent.tool_runner.run.assert_not_called()


# ── 3. External tool adapters skip gracefully when unavailable ───────────────

class TestExternalToolAdaptersOptional:

    def _make_agent_no_tools(self, agent_class):
        agent = agent_class.__new__(agent_class)
        agent.tool_runner = MagicMock()
        agent.tool_runner.is_tool_available = MagicMock(return_value=False)
        agent.http_engine = make_engine({})
        agent.world_model = None
        return agent

    def test_sqlmap_skips_gracefully(self):
        from aegis.agents.specialists.sqli_agent import SQLiAgent
        agent = self._make_agent_no_tools(SQLiAgent)
        result = asyncio.run(agent.execute_tool("run_sqlmap", {"url": "http://app.test/search"}))
        data = json.loads(result)
        assert data["skipped"] is True
        agent.tool_runner.run.assert_not_called()

    def test_dalfox_skips_gracefully(self):
        from aegis.agents.specialists.xss_agent import XSSAgent
        agent = self._make_agent_no_tools(XSSAgent)
        result = asyncio.run(agent.execute_tool("run_dalfox", {"url": "http://app.test/search"}))
        data = json.loads(result)
        assert data["skipped"] is True

    def test_commix_skips_gracefully(self):
        from aegis.agents.specialists.rce_agent import RCEAgent
        agent = self._make_agent_no_tools(RCEAgent)
        result = asyncio.run(agent.execute_tool("run_commix", {"url": "http://app.test/cmd"}))
        data = json.loads(result)
        assert data["skipped"] is True

    def test_nuclei_validate_skips_gracefully(self):
        from aegis.core.nuclei_template_gen import NucleiTemplateGen, GeneratedTemplate
        gen = NucleiTemplateGen.__new__(NucleiTemplateGen)
        gen.tool_runner = MagicMock()
        gen.tool_runner.is_tool_available = MagicMock(return_value=False)
        template = GeneratedTemplate(
            template_id="t1", yaml_content="id: t1", vuln_type="xss",
            target="app.test", endpoint="http://app.test/search", severity="medium",
        )
        result = asyncio.run(gen.validate_template(template))
        assert result is False
        gen.tool_runner.run.assert_not_called()

    def test_nuclei_sweep_skips_gracefully(self):
        from aegis.core.nuclei_template_gen import NucleiTemplateGen, GeneratedTemplate
        import tempfile
        from pathlib import Path
        gen = NucleiTemplateGen.__new__(NucleiTemplateGen)
        gen.tool_runner = MagicMock()
        gen.tool_runner.is_tool_available = MagicMock(return_value=False)
        gen.templates_dir = Path(tempfile.mkdtemp())
        template = GeneratedTemplate(
            template_id="t2", yaml_content="id: t2", vuln_type="sqli",
            target="app.test", endpoint="http://app.test/api", severity="high",
        )
        template.path = str(gen.templates_dir / "t2.yaml")
        result = asyncio.run(gen.sweep_scope(template, ["app.test", "api.app.test"]))
        assert result == []
        gen.tool_runner.run.assert_not_called()


# ── 4. Validate phase uses ValidationPipeline, not LLM loop ──────────────────

class TestValidatePipelinePath:

    def test_validate_agent_uses_pipeline_not_llm(self):
        """ValidateAgent.run() must call pipeline.validate, not llm_router.complete."""
        from aegis.agents.phases.validate_agent import ValidateAgent
        from aegis.core.validation.pipeline import ValidationVerdict

        pipeline = MagicMock()
        mock_result = MagicMock()
        mock_result.verdict = MagicMock()
        mock_result.verdict.value = "refuted"
        mock_result.failure_reason = "oracle refuted"
        mock_result.confidence = 0.1
        mock_result.evidence = []
        pipeline.validate = AsyncMock(return_value=mock_result)

        agent = ValidateAgent.__new__(ValidateAgent)
        agent.validation_pipeline = pipeline
        agent.llm_router = MagicMock()
        agent.llm_router.complete = AsyncMock()
        agent.http_engine = make_engine({})
        agent.world_model = None
        agent.tool_runner = None
        agent.config = MagicMock()
        agent.config.output_dir = "/tmp"

        context = {
            "target": "app.test",
            "hypotheses": [{
                "hypothesis_id": "h1",
                "vuln_type": "idor",
                "summary": "IDOR on /api/users/{id}",
                "endpoint": "/api/users/1",
                "method": "GET",
                "confidence": 0.7,
            }],
        }

        result = asyncio.run(agent.run(context))

        pipeline.validate.assert_called_once()
        agent.llm_router.complete.assert_not_called()
        assert result.data["rejected_findings"][0]["reason"] in ("oracle refuted", "refuted")
