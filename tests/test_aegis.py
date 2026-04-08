"""AEGIS Hunter — Test Suite.

Tests for core infrastructure, memory systems, and agent framework.
"""

import asyncio
import json
import os
import shutil
import tomllib
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest


TEST_TMP_ROOT = Path(__file__).resolve().parents[1] / ".tmp_test_runs"


@contextmanager
def workspace_tempdir():
    """Create a temporary directory inside the writable workspace."""
    TEST_TMP_ROOT.mkdir(exist_ok=True)
    tmpdir = TEST_TMP_ROOT / f"tmp-{uuid4().hex}"
    tmpdir.mkdir()
    try:
        yield str(tmpdir)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

# ============================================
# Configuration Tests
# ============================================


class TestConfig:
    def test_model_config_defaults(self):
        from aegis.core import ModelConfig
        cfg = ModelConfig()
        assert "claude" in cfg.orchestrator
        assert "claude" in cfg.analysis
        assert "haiku" in cfg.persona_skeptic

    def test_model_config_from_env(self, monkeypatch):
        from aegis.core import ModelConfig
        monkeypatch.setenv("AEGIS_MODEL_RECON", "custom/model")
        cfg = ModelConfig.from_env()
        assert cfg.recon == "custom/model"

    def test_target_scope(self):
        from aegis.core import TargetScope
        scope = TargetScope(
            domains=["example.com"],
            excluded_paths=["/admin"],
            platform="hackerone",
        )
        assert "example.com" in scope.domains
        assert scope.platform == "hackerone"


# ============================================
# Scope Enforcer Tests
# ============================================


class TestScopeEnforcer:
    def setup_method(self):
        from aegis.core.scope import ScopeEnforcer
        self.scope = ScopeEnforcer(
            allowed_domains=["example.com", "*.test.com"],
            excluded_paths=["/admin", "/internal"],
            wildcard_scopes=["test.com"],
        )

    def test_exact_domain_allowed(self):
        assert self.scope.is_domain_allowed("example.com")

    def test_unknown_domain_blocked(self):
        assert not self.scope.is_domain_allowed("evil.com")

    def test_subdomain_of_wildcard(self):
        assert self.scope.is_domain_allowed("sub.test.com")
        assert self.scope.is_domain_allowed("deep.sub.test.com")

    def test_url_allowed(self):
        assert self.scope.is_url_allowed("https://example.com/api/users")

    def test_url_excluded_path(self):
        assert not self.scope.is_url_allowed("https://example.com/admin/config")

    def test_command_validation(self):
        assert self.scope.validate_command("nmap example.com")
        assert not self.scope.validate_command("nmap evil.com")

    def test_url_in_command(self):
        assert self.scope.validate_command('curl "https://example.com/api"')
        assert not self.scope.validate_command('curl "https://evil.com/secret"')


# ============================================
# Tool Runner Tests
# ============================================


class TestToolRunner:
    def test_circuit_breaker(self):
        from aegis.core.tool_runner import CircuitBreaker
        cb = CircuitBreaker(failure_threshold=3, cooldown=0.1)

        assert not cb.is_open("host1")
        cb.record_failure("host1")
        cb.record_failure("host1")
        assert not cb.is_open("host1")
        cb.record_failure("host1")
        assert cb.is_open("host1")

    def test_circuit_breaker_reset(self):
        from aegis.core.tool_runner import CircuitBreaker
        cb = CircuitBreaker(failure_threshold=2)

        cb.record_failure("host1")
        cb.record_success("host1")
        cb.record_failure("host1")
        assert not cb.is_open("host1")

    def test_rate_limiter(self):
        from aegis.core.tool_runner import RateLimiter
        rl = RateLimiter(default_interval=0.1)
        rl.set_interval("fast", 0.01)
        assert rl._intervals["fast"] == 0.01


# ============================================
# Confidence Scoring Tests
# ============================================


class TestConfidenceScorer:
    def test_promote_gate(self):
        from aegis.core.confidence import ConfidenceScorer, FindingGate
        scorer = ConfidenceScorer()
        result = scorer.score({
            "poc": "alert(1)",
            "poc_reproduced": True,
            "poc_from_clean_state": True,
            "consensus_agreement": 5,
            "consensus_total": 6,
            "http_evidence": True,
            "screenshot": True,
            "severity": "high",
            "validated_clean_state": True,
        })
        assert result.gate == FindingGate.PROMOTE
        assert result.raw_score >= 80

    def test_discard_gate(self):
        from aegis.core.confidence import ConfidenceScorer, FindingGate
        scorer = ConfidenceScorer()
        result = scorer.score({
            "severity": "low",
            "skeptic_rejected": True,
            "inconsistent_responses": True,
        })
        assert result.gate == FindingGate.DISCARD
        assert result.raw_score < 50

    def test_review_gate(self):
        from aegis.core.confidence import ConfidenceScorer, FindingGate
        scorer = ConfidenceScorer()
        result = scorer.score({
            "poc": "something",
            "poc_reproduced": True,
            "consensus_agreement": 4,
            "consensus_total": 6,
            "http_evidence": True,
            "screenshot": True,
            "severity": "medium",
            "validated": True,
        })
        assert result.gate in (FindingGate.REVIEW, FindingGate.PROMOTE)


# ============================================
# WAF Evasion Engine Tests
# ============================================


class TestWAFEvasion:
    def test_seed_payloads(self):
        from aegis.core.waf_evasion import WAFEvasionEngine
        engine = WAFEvasionEngine()
        seeds = engine.get_seed_payloads("xss")
        assert len(seeds) > 0
        assert any("script" in s.lower() for s in seeds)

    def test_mutate(self):
        from aegis.core.waf_evasion import WAFEvasionEngine
        engine = WAFEvasionEngine()
        mutations = engine.mutate("<script>alert(1)</script>", "xss", count=5)
        assert len(mutations) == 5
        assert mutations[0].category == "xss"

    def test_generate_for_category(self):
        from aegis.core.waf_evasion import WAFEvasionEngine
        engine = WAFEvasionEngine()
        payloads = engine.generate_for_category("sqli", count=10)
        assert len(payloads) >= 5  # May produce fewer due to dedup after shuffle
        assert all(p.category == "sqli" for p in payloads)

    def test_waf_specific_mutations(self):
        from aegis.core.waf_evasion import WAFEvasionEngine
        engine = WAFEvasionEngine()
        mutations = engine.mutate("' OR 1=1--", "sqli", count=15, waf_target="cloudflare")
        encodings = {m.encoding for m in mutations}
        assert len(encodings) > 1  # Multiple encoding types used


# ============================================
# Response Analyzer Tests
# ============================================


class TestResponseAnalyzer:
    def test_detect_sql_error(self):
        from aegis.core.response_analyzer import ResponseAnalyzer
        analyzer = ResponseAnalyzer()
        insights = analyzer.analyze("You have an error in your SQL syntax near 'test'")
        assert any(i.category == "database" for i in insights)

    def test_detect_jwt(self):
        from aegis.core.response_analyzer import ResponseAnalyzer
        analyzer = ResponseAnalyzer()
        body = 'token: "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.signature"'
        insights = analyzer.analyze(body)
        assert any(i.category == "data_leak" for i in insights)

    def test_detect_reflection(self):
        from aegis.core.response_analyzer import ResponseAnalyzer
        analyzer = ResponseAnalyzer()
        result = analyzer.detect_reflection("<html><script>alert(1)</script></html>", "<script>alert(1)</script>")
        assert result is not None
        assert result.category == "reflection"

    def test_missing_security_headers(self):
        from aegis.core.response_analyzer import ResponseAnalyzer
        analyzer = ResponseAnalyzer()
        insights = analyzer.analyze("OK", {"Server": "Apache/2.4.41"})
        header_issues = [i for i in insights if i.category == "security_header"]
        assert len(header_issues) > 0


# ============================================
# Knowledge Graph Tests
# ============================================


class TestKnowledgeGraph:
    def test_add_and_query(self):
        from aegis.memory.knowledge_graph import KnowledgeGraph, NodeType
        with workspace_tempdir() as tmpdir:
            kg = KnowledgeGraph(tmpdir)
            kg.add_domain("example.com")
            kg.add_host("www.example.com", "example.com")
            kg.add_endpoint("/api/users", "www.example.com")
            kg.add_technology("nginx", "www.example.com")

            stats = kg.get_stats()
            assert stats["domains"] == 1
            assert stats["hosts"] == 1
            assert stats["endpoints"] == 1
            assert stats["technologies"] == 1

    def test_persistence(self):
        from aegis.memory.knowledge_graph import KnowledgeGraph
        with workspace_tempdir() as tmpdir:
            kg = KnowledgeGraph(tmpdir)
            kg.add_domain("test.com")
            kg.save()

            kg2 = KnowledgeGraph(tmpdir)
            assert kg2.get_stats()["domains"] == 1

    def test_relationships(self):
        from aegis.memory.knowledge_graph import KnowledgeGraph
        with workspace_tempdir() as tmpdir:
            kg = KnowledgeGraph(tmpdir)
            kg.add_relationship("example.com", "has_vuln", "XSS in /search")
            assert kg.graph.has_edge("example.com", "XSS in /search")


# ============================================
# Findings DB Tests
# ============================================


class TestFindingsDB:
    def test_add_and_retrieve(self):
        from aegis.memory.findings_db import FindingsDB
        with workspace_tempdir() as tmpdir:
            db = FindingsDB(tmpdir)
            fid = db.add_finding(
                target="example.com", vuln_type="XSS", severity="high",
                endpoint="/search", parameter="q", payload="<script>alert(1)</script>",
                confidence=90, poc="GET /search?q=<script>alert(1)</script>",
            )
            assert fid is not None

            findings = db.get_findings(target="example.com")
            assert len(findings) == 1
            assert findings[0].vuln_type == "XSS"
            db.close()

    def test_deduplication(self):
        from aegis.memory.findings_db import FindingsDB
        with workspace_tempdir() as tmpdir:
            db = FindingsDB(tmpdir)
            id1 = db.add_finding(target="t", vuln_type="XSS", severity="high", endpoint="/a", parameter="q")
            id2 = db.add_finding(target="t", vuln_type="XSS", severity="high", endpoint="/a", parameter="q")
            assert id1 is not None
            assert id2 is None  # Duplicate
            db.close()

    def test_state_update(self):
        from aegis.memory.findings_db import FindingsDB
        with workspace_tempdir() as tmpdir:
            db = FindingsDB(tmpdir)
            fid = db.add_finding(target="t", vuln_type="SQLi", severity="critical", endpoint="/login")
            db.update_state(fid, "reported")
            finding = db.get_finding(fid)
            assert finding.state == "reported"
            db.close()

    def test_fts_search(self):
        from aegis.memory.findings_db import FindingsDB
        with workspace_tempdir() as tmpdir:
            db = FindingsDB(tmpdir)
            db.add_finding(target="example.com", vuln_type="SSRF", severity="high",
                           endpoint="/fetch", parameter="url", poc="curl http://169.254.169.254")
            results = db.search("SSRF")
            assert len(results) >= 1
            db.close()


# ============================================
# Hunt Journal Tests
# ============================================


class TestHuntJournal:
    def test_log_and_retrieve(self):
        from aegis.memory.hunt_journal import HuntJournal
        with workspace_tempdir() as tmpdir:
            journal = HuntJournal(tmpdir)
            journal.log_action("recon", "subdomain_enum", {"found": 15}, session_id="s1")
            journal.log_action("exploit", "xss_confirmed", {"endpoint": "/search"})

            recent = journal.get_recent(10)
            assert len(recent) == 2
            assert recent[0]["agent"] == "recon"

    def test_search(self):
        from aegis.memory.hunt_journal import HuntJournal
        with workspace_tempdir() as tmpdir:
            journal = HuntJournal(tmpdir)
            journal.log_action("exploit", "sqli_found", {"target": "example.com"})
            journal.log_action("recon", "scan_complete", {"target": "test.com"})

            results = journal.search("sqli")
            assert len(results) == 1


# ============================================
# Skill Store Tests
# ============================================


class TestSkillStore:
    def test_save_and_find(self):
        from aegis.memory.skill_store import SkillStore
        with workspace_tempdir() as tmpdir:
            store = SkillStore(tmpdir)
            skill_id = store.save_skill(
                name="react_xss",
                vuln_class="XSS",
                description="XSS in React search components via dangerouslySetInnerHTML",
                tech_stack=["React", "Express"],
                payload='<img src=x onerror=alert(1)>',
            )
            assert skill_id

            skills = store.find_skills(vuln_class="XSS")
            assert len(skills) == 1
            assert skills[0]["name"] == "react_xss"

            skills_by_tech = store.find_skills(tech="React")
            assert len(skills_by_tech) == 1

    def test_usage_tracking(self):
        from aegis.memory.skill_store import SkillStore
        with workspace_tempdir() as tmpdir:
            store = SkillStore(tmpdir)
            sid = store.save_skill(name="test", vuln_class="SQLi", description="test skill")
            store.record_usage(sid)
            skill = store.get_skill(sid)
            assert skill["usage_count"] == 1


# ============================================
# Vector Store Tests
# ============================================


class TestVectorStore:
    def test_add_and_search(self):
        from aegis.memory.vector_store import VectorStore
        with workspace_tempdir() as tmpdir:
            store = VectorStore(tmpdir)
            store.add("doc1", "SQL injection in login endpoint using union-based technique",
                       {"vuln": "sqli"})
            store.add("doc2", "XSS reflected in search parameter via script tag",
                       {"vuln": "xss"})
            store.add("doc3", "SSRF via URL parameter fetching internal metadata",
                       {"vuln": "ssrf"})

            results = store.search("SQL injection union")
            assert len(results) > 0
            assert results[0].id == "doc1"

    def test_persistence(self):
        from aegis.memory.vector_store import VectorStore
        with workspace_tempdir() as tmpdir:
            store = VectorStore(tmpdir)
            store.add("d1", "test document content")

            store2 = VectorStore(tmpdir)
            assert store2.get_count() == 1


# ============================================
# Consensus System Tests
# ============================================


class TestConsensus:
    def test_consensus_result_aggregation(self):
        from aegis.core.consensus import ConsensusResult, PersonaVote

        votes = [
            PersonaVote("hunter", "vulnerable", 80, "looks vulnerable", ["<script>"], "XSS"),
            PersonaVote("auditor", "vulnerable", 75, "response patterns match", [], "XSS"),
            PersonaVote("pentester", "vulnerable", 85, "standard xss", ["<img onerror>"], "XSS"),
            PersonaVote("researcher", "vulnerable", 70, "novel context", [], "XSS"),
            PersonaVote("redteam", "not_vulnerable", 60, "no real impact"),
            PersonaVote("skeptic", "not_vulnerable", 90, "WAF might interfere"),
        ]

        result = ConsensusResult(
            endpoint="/search", parameter="q", votes=votes,
            consensus_reached=True, agreement_count=4, total_votes=6,
            dominant_vuln_type="XSS", average_confidence=77.5,
            recommended_action="exploit",
            aggregated_payloads=["<script>", "<img onerror>"],
        )

        assert result.consensus_reached
        assert result.agreement_count == 4
        assert result.agreement_ratio == 4 / 6


# ============================================
# Agent Framework Tests
# ============================================


class TestAgentFramework:
    def test_loop_detector(self):
        from aegis.agents import LoopDetector
        ld = LoopDetector(max_repeats=3, window=4)
        ld.record("action_a")
        ld.record("action_a")
        ld.record("action_b")
        assert not ld.is_looping()
        ld.record("action_a")  # now window=4 reached, action_a appears 3x
        assert ld.is_looping()

    def test_loop_detector_reset(self):
        from aegis.agents import LoopDetector
        ld = LoopDetector(max_repeats=2, window=3)
        ld.record("a")
        ld.record("a")
        ld.record("a")  # fill the window
        assert ld.is_looping()
        ld.reset()
        assert not ld.is_looping()


# ============================================
# Specialist Registry Tests
# ============================================


class TestSpecialistRegistry:
    def test_get_unknown_specialist(self):
        from aegis.agents.specialists import get_specialist_agent
        agent = get_specialist_agent("nonexistent", None, None, None)
        assert agent is None


# ============================================
# Personas Tests
# ============================================


class TestPersonas:
    def test_all_personas_have_prompts(self):
        from aegis.agents.personas import get_persona_prompt, PERSONA_PROMPTS
        assert len(PERSONA_PROMPTS) == 6

        for name in ["bug_bounty_hunter", "code_auditor", "pentester",
                      "security_researcher", "red_team_operator", "skeptical_reviewer"]:
            prompt = get_persona_prompt(name)
            assert len(prompt) > 100


# ============================================
# Primitives Tests
# ============================================


class TestPrimitives:
    def test_gate_controller(self):
        from aegis.core.primitives import GateController
        gate = GateController()
        assert gate.check("unknown", default=True)
        gate.set_gate("waf_detected", True)
        assert gate.check("waf_detected")
        assert gate.consensus_gate(4, 4)
        assert not gate.consensus_gate(3, 4)

    def test_audit_log(self):
        from aegis.core.primitives import AuditLog
        log = AuditLog()
        log.log("ACT", "recon", "run_subfinder", {"domain": "example.com"})
        assert len(log.entries) == 1
        assert log.entries[0].primitive == "ACT"

    def test_context_manager(self):
        from aegis.core.primitives import ContextManager
        ctx = ContextManager(max_context_tokens=100)
        messages = [
            {"role": "system", "content": "You are a bot"},
            {"role": "user", "content": "Hello " * 200},
        ]
        optimized = ctx.update_context("test", messages)
        assert len(optimized) >= 1


# ============================================
# SafeMethodPolicy Tests
# ============================================


class TestSafeMethodPolicy:
    def test_readonly_command_allowed(self):
        import asyncio
        from aegis.core.tool_runner import SafeMethodPolicy
        policy = SafeMethodPolicy(autonomous=True)
        assert asyncio.run(
            policy.check('curl -s "https://example.com/api/users"')
        )

    def test_post_blocked_without_callback(self):
        import asyncio
        from aegis.core.tool_runner import SafeMethodPolicy
        policy = SafeMethodPolicy(autonomous=True)
        result = asyncio.run(
            policy.check('curl -s -X POST "https://example.com/api/users" -d \'{"x":1}\'')
        )
        assert result is False
        assert len(policy.blocked_commands) == 1

    def test_post_approved_with_callback(self):
        import asyncio
        from aegis.core.tool_runner import SafeMethodPolicy
        policy = SafeMethodPolicy(autonomous=True)
        policy.set_approval_callback(lambda cmd: True)
        result = asyncio.run(
            policy.check('curl -X PUT "https://example.com/api/item/1" -d \'{}\'')
        )
        assert result is True
        assert len(policy.approved_commands) == 1

    def test_mutation_not_blocked_in_interactive_mode(self):
        import asyncio
        from aegis.core.tool_runner import SafeMethodPolicy
        policy = SafeMethodPolicy(autonomous=False)
        result = asyncio.run(
            policy.check('curl -X DELETE "https://example.com/api/item/1"')
        )
        assert result is True

    def test_delete_detected(self):
        from aegis.core.tool_runner import SafeMethodPolicy
        policy = SafeMethodPolicy(autonomous=True)
        assert policy._is_mutation('curl -X DELETE "https://example.com/x"')
        assert policy._is_mutation('curl --request PATCH "https://example.com/x"')
        assert not policy._is_mutation('curl -s "https://example.com/x"')

    def test_audit_summary(self):
        import asyncio
        from aegis.core.tool_runner import SafeMethodPolicy
        policy = SafeMethodPolicy(autonomous=True)
        policy.set_approval_callback(lambda cmd: True)
        asyncio.run(
            policy.check('curl -X POST "https://example.com/x"')
        )
        summary = policy.get_audit_summary()
        assert summary["approved"] == 1
        assert summary["blocked"] == 0


# ============================================
# ReconRanker Tests
# ============================================


class TestReconRanker:
    def test_graphql_autopromote(self):
        from aegis.core.recon_ranker import ReconRanker
        ranker = ReconRanker()
        results = ranker.rank([{"url": "https://api.example.com/graphql", "method": "POST"}])
        assert len(results) == 1
        assert results[0].priority == "P1"
        assert results[0].auto_promoted
        assert results[0].score >= 90

    def test_admin_autopromote(self):
        from aegis.core.recon_ranker import ReconRanker
        ranker = ReconRanker()
        results = ranker.rank([{"url": "https://example.com/admin/users"}])
        assert results[0].priority == "P1"
        assert results[0].score >= 85

    def test_idor_param_signal(self):
        from aegis.core.recon_ranker import ReconRanker
        ranker = ReconRanker()
        results = ranker.rank([{"url": "https://api.example.com/users?user_id=123&token=abc"}])
        ep = results[0]
        assert ep.score > 20
        assert any("param:" in s for s in ep.signals)

    def test_404_endpoints_filtered(self):
        from aegis.core.recon_ranker import ReconRanker
        ranker = ReconRanker()
        endpoints = [
            {"url": "https://example.com/exists", "status": 200},
            {"url": "https://example.com/gone", "status": 404},
        ]
        results = ranker.rank(endpoints)
        assert len(results) == 1
        assert "exists" in results[0].url

    def test_high_risk_tech_stack(self):
        from aegis.core.recon_ranker import ReconRanker
        ranker = ReconRanker()
        results = ranker.rank(
            [{"url": "https://example.com/app"}],
            tech_stack=["Apache Struts 2.5"],
        )
        ep = results[0]
        assert ep.score >= 20
        assert "struts" in ep.tech_stack

    def test_priority_order(self):
        from aegis.core.recon_ranker import ReconRanker
        ranker = ReconRanker()
        endpoints = [
            {"url": "https://example.com/graphql"},         # auto P1
            {"url": "https://example.com/users?id=1"},      # medium
            {"url": "https://example.com/about"},           # low
        ]
        results = ranker.rank(endpoints)
        # graphql should come first
        assert "graphql" in results[0].url

    def test_get_top_n(self):
        from aegis.core.recon_ranker import ReconRanker
        ranker = ReconRanker()
        endpoints = [{"url": "https://example.com/graphql"}] + [
            {"url": f"https://example.com/page{i}"} for i in range(30)
        ]
        results = ranker.rank(endpoints)
        top5 = ranker.get_top_n(results, n=5)
        assert len(top5) <= 5

    def test_format_summary(self):
        from aegis.core.recon_ranker import ReconRanker
        ranker = ReconRanker()
        results = ranker.rank([
            {"url": "https://example.com/graphql"},
            {"url": "https://example.com/admin"},
        ])
        summary = ranker.format_summary(results)
        assert "P1" in summary
        assert "RANKED ATTACK SURFACE" in summary


# ============================================
# IntelEngine Tests
# ============================================


class TestIntelEngine:
    def test_intel_report_to_llm_context(self):
        from aegis.core.intel_engine import IntelEntry, IntelReport
        report = IntelReport(
            target="example.com",
            tech_stack=["Laravel 9", "PHP 8"],
        )
        report.critical_items.append(IntelEntry(
            category="critical",
            id="CVE-2023-1234",
            title="Laravel Mass Assignment",
            description="Unguarded model allows attacker to set privileged fields",
            tech_match=["Laravel 9"],
            cvss=9.8,
        ))
        ctx = report.to_llm_context()
        assert "CVE-2023-1234" in ctx
        assert "CRITICAL" in ctx
        assert "example.com" in ctx

    def test_cross_target_pattern_in_report(self):
        from aegis.core.intel_engine import IntelEntry, IntelReport
        report = IntelReport(target="target.com", tech_stack=["Rails"])
        report.cross_target_patterns.append(IntelEntry(
            category="cross_target",
            id="pattern-idor",
            title="IDOR on Rails pattern",
            description="Sequential ID enumeration paid $500",
            tech_match=["Rails"],
            payout=500.0,
            technique="GET /api/orders/{id} with incremented IDs",
        ))
        ctx = report.to_llm_context()
        assert "CROSS-TARGET" in ctx
        assert "$500" in ctx

    def test_already_tested_shown(self):
        from aegis.core.intel_engine import IntelReport
        report = IntelReport(target="t.com", tech_stack=["WordPress"])
        report.tested_cves = ["CVE-2022-0001", "CVE-2022-0002"]
        ctx = report.to_llm_context()
        assert "ALREADY TESTED" in ctx
        assert "CVE-2022-0001" in ctx

    def test_get_priority_attacks(self):
        from aegis.core.intel_engine import IntelEntry, IntelEngine, IntelReport

        class MockSploitus:
            async def search_for_tech_stack(self, *a, **kw): return []
        class MockFindingsDB:
            def get_findings(self, **kw): return []
        class MockPatternDB:
            def get_patterns(self): return []
        class MockJournal:
            def search(self, *a): return []

        engine = IntelEngine(MockSploitus(), MockFindingsDB(), MockPatternDB(), MockJournal())
        report = IntelReport(target="x.com", tech_stack=["PHP"])
        report.critical_items.append(IntelEntry(
            category="critical", id="CVE-2024-0001",
            title="PHP RCE", description="remote code execution via deserialization",
            tech_match=["PHP"], cvss=9.9,
        ))
        attacks = engine.get_priority_attacks(report)
        assert "rce" in attacks


# ============================================
# Packaging / Workflow / Agent Integration
# ============================================


class TestPackaging:
    def test_core_runtime_dependencies_declared(self):
        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
        with pyproject.open("rb") as f:
            data = tomllib.load(f)

        deps = data["project"]["dependencies"]
        assert any(dep.startswith("aiohttp") for dep in deps)
        assert any(dep.startswith("requests") for dep in deps)
        assert any(dep.startswith("playwright") for dep in deps)


class TestWorkflows:
    def test_full_scan_activity_disables_inline_notifications(self, monkeypatch):
        import aegis.agents.orchestrator as orchestrator_module
        import aegis.workflows as workflows

        captured = {}

        class DummyOrchestrator:
            def __init__(self, config, router, runner):
                pass

            async def run_full_scan(self, target, notify=True):
                captured["target"] = target
                captured["notify"] = notify
                return SimpleNamespace(
                    completed=True,
                    validated_findings=[{"vuln_type": "XSS"}],
                    phase_results={"scope": object()},
                    start_time=0.0,
                    error="",
                )

        monkeypatch.setattr(workflows, "_setup", lambda: (object(), object(), object()))
        monkeypatch.setattr(orchestrator_module, "Orchestrator", DummyOrchestrator)
        monkeypatch.setattr(workflows.time, "time", lambda: 10.0)

        result = asyncio.run(workflows.full_scan_activity("example.com"))

        assert captured == {"target": "example.com", "notify": False}
        assert result["findings"] == 1
        assert result["duration"] == 10.0

    def test_scan_workflow_notifies_with_scan_result(self, monkeypatch):
        import aegis.workflows as workflows

        calls = []
        scan_result = {
            "target": "example.com",
            "completed": True,
            "findings": 1,
            "duration": 12.5,
            "validated_findings": [{"vuln_type": "XSS"}],
        }

        async def fake_execute_activity(fn, *args, **kwargs):
            calls.append((fn.__name__, args, kwargs))
            if fn is workflows.full_scan_activity:
                return scan_result
            if fn is workflows.notify_activity:
                return {"notified": 1}
            raise AssertionError(f"Unexpected activity: {fn}")

        monkeypatch.setattr(workflows.workflow, "execute_activity", fake_execute_activity)

        result = asyncio.run(workflows.ScanWorkflow().run("example.com"))

        assert result == scan_result
        assert calls[0][0] == "full_scan_activity"
        assert calls[0][1] == ("example.com",)
        assert calls[1][0] == "notify_activity"
        assert calls[1][1] == (scan_result,)

    def test_hunt_workflow_passes_multiple_activity_args(self, monkeypatch):
        import aegis.workflows as workflows

        calls = []

        async def fake_execute_activity(fn, *args, **kwargs):
            calls.append((fn.__name__, args, kwargs))
            return {"completed": True}

        monkeypatch.setattr(workflows.workflow, "execute_activity", fake_execute_activity)

        result = asyncio.run(workflows.HuntWorkflow().run(["example.com"], max_cycles=3))

        assert result == {"completed": True}
        assert calls[0][0] == "hunt_cycle_activity"
        assert calls[0][1] == ()
        assert calls[0][2]["args"] == [["example.com"], 3]


class TestAgentContextCompression:
    def test_base_agent_uses_context_compressor(self):
        from aegis.agents import BaseAgent
        from aegis.core.providers import LLMResponse

        class DummyConfig:
            max_agent_iterations = 4
            targets = []

        class FakeRouter:
            def __init__(self):
                self.calls = 0
                self.message_counts = []

            async def complete(self, agent_name, messages, tools=None, temperature=0.7, max_tokens=4096):
                self.calls += 1
                self.message_counts.append(len(messages))
                if self.calls < 3:
                    return LLMResponse(
                        content="continue",
                        tool_calls=[{
                            "id": f"tc-{self.calls}",
                            "function": {"name": "echo", "arguments": "{}"},
                        }],
                    )
                return LLMResponse(content='{"findings": [{"name": "done"}]}')

        class DummyAgent(BaseAgent):
            @property
            def name(self) -> str:
                return "dummy"

            @property
            def system_prompt(self) -> str:
                return "You are a test agent."

            def get_tools(self) -> list[dict]:
                return [{
                    "type": "function",
                    "function": {
                        "name": "echo",
                        "parameters": {"type": "object", "properties": {}},
                    },
                }]

            async def execute_tool(self, tool_name: str, arguments: dict) -> str:
                return "x" * 400

        class SpyCompressor:
            def __init__(self):
                self.called = False
                self.hypotheses = None

            def needs_compression(self, messages: list[dict]) -> bool:
                return len(messages) >= 6

            def extract_hypotheses(self, messages: list[dict]) -> list[dict]:
                return [{"summary": "test hypothesis", "data": {"source": "unit-test"}}]

            async def compress(self, messages: list[dict], hypotheses=None) -> list[dict]:
                self.called = True
                self.hypotheses = hypotheses
                return messages[:2] + messages[-2:]

        router = FakeRouter()
        agent = DummyAgent(router, tool_runner=None, config=DummyConfig())
        compressor = SpyCompressor()
        agent.context_compressor = compressor

        result = asyncio.run(agent.run({"target": "example.com"}))

        assert result.success
        assert compressor.called
        assert compressor.hypotheses == [
            {"summary": "test hypothesis", "data": {"source": "unit-test"}}
        ]
        assert router.message_counts[-1] == 4


# ============================================
# Native Observer Tests
# ============================================


class TestNativeCrawler:
    """Test the crawler against mock HTTP responses — no real network."""

    def _make_deps(self):
        """Return (crawler, http_mock) with a mock HTTP engine."""
        from aegis.observe.native_crawler import NativeCrawler
        from dataclasses import dataclass

        @dataclass
        class MockResp:
            status_code: int
            body: str
            headers: dict
            error: str = ""

        class MockHTTPEngine:
            def __init__(self):
                self._responses = {}

            def set(self, url, status, body, headers=None):
                self._responses[url] = MockResp(status, body, headers or {})

            async def send(self, req):
                return self._responses.get(req.url, MockResp(404, "", {}))

        class MockScope:
            def is_url_allowed(self, url): return "example.com" in url
            def validate_command(self, _): return True

        class MockWorldModel:
            def observe_exchange(self, *a, **kw): pass
            def observe_access(self, *a, **kw): pass

        http = MockHTTPEngine()
        scope = MockScope()
        wm = MockWorldModel()
        return NativeCrawler(http, wm, scope), http

    def test_html_link_extraction(self):
        import asyncio
        crawler, http = self._make_deps()
        html = (
            "<html><body>"
            '<a href="/about">About</a>'
            '<a href="/api/users">API</a>'
            '<a href="https://other.com/x">External</a>'
            '<form action="/login" method="POST">'
            '<input name="username"><input name="password">'
            "</form></body></html>"
        )
        http.set("https://example.com/", 200, html, {"content-type": "text/html"})
        http.set("https://example.com/about", 200, "<html></html>", {"content-type": "text/html"})
        http.set("https://example.com/api/users", 200, '{"users":[]}', {"content-type": "application/json"})
        http.set("https://example.com/login", 200, "<html></html>", {"content-type": "text/html"})

        result = asyncio.run(crawler.crawl("https://example.com/", max_depth=1, max_urls=10))
        urls = [ep.url for ep in result.endpoints]
        assert "https://example.com/" in urls
        assert not any("other.com" in u for u in urls)
        assert any(f.method == "POST" for f in result.forms)
        assert any("username" in f.fields for f in result.forms)

    def test_api_detection(self):
        import asyncio
        crawler, http = self._make_deps()
        http.set("https://example.com/api/v1/users", 200, '{"users":[{"id":1}]}',
                 {"content-type": "application/json"})
        result = asyncio.run(crawler.crawl("https://example.com/api/v1/users", max_depth=0, max_urls=3))
        assert result.endpoints[0].is_api

    def test_id_pattern_detection(self):
        from aegis.observe.native_crawler import NativeCrawler
        crawler, _ = self._make_deps()
        assert crawler._ID_PATTERN_RE.search("/api/users/123")
        assert crawler._ID_PATTERN_RE.search("/api/orders/550e8400-e29b-41d4-a716-446655440000")
        assert not crawler._ID_PATTERN_RE.search("/api/users/")

    def test_tech_stack_detection(self):
        import asyncio
        crawler, http = self._make_deps()
        http.set("https://example.com/", 200, "{}", {
            "content-type": "application/json",
            "X-Powered-By": "Express",
        })
        result = asyncio.run(crawler.crawl("https://example.com/", max_depth=0, max_urls=3))
        assert "Express.js" in result.tech_stack

    def test_openapi_schema_parsing(self):
        import asyncio, json
        crawler, http = self._make_deps()
        schema = {
            "openapi": "3.0.0",
            "paths": {
                "/users": {"get": {"parameters": [{"name": "page"}]}},
                "/users/{id}": {"get": {}, "delete": {}},
                "/admin/config": {"post": {}},
            },
        }
        http.set("https://example.com/openapi.json", 200, json.dumps(schema),
                 {"content-type": "application/json"})
        http.set("https://example.com/", 404, "", {})
        result = asyncio.run(crawler.crawl("https://example.com/", max_depth=0, max_urls=5))
        api_paths = [ep.url for ep in result.endpoints]
        assert any("/users" in u for u in api_paths)
        assert any("/admin/config" in u for u in api_paths)

    def test_state_hints(self):
        import asyncio
        crawler, http = self._make_deps()
        http.set("https://example.com/checkout", 200, "<html><h1>Checkout</h1></html>",
                 {"content-type": "text/html"})
        result = asyncio.run(crawler.crawl("https://example.com/checkout", max_depth=0, max_urls=3))
        assert any("checkout" in h.lower() for h in result.state_hints)

    def test_to_recon_data(self):
        from aegis.observe.native_crawler import CrawlResult, DiscoveredEndpoint, DiscoveredForm
        result = CrawlResult(seed_url="https://example.com", base_host="example.com")
        result.endpoints.append(DiscoveredEndpoint(
            url="https://example.com/api/users", method="GET",
            parameters=["page"], is_api=True,
        ))
        result.forms.append(DiscoveredForm(
            action_url="https://example.com/login", method="POST",
            fields=["username", "password"], source_url="https://example.com/",
        ))
        data = result.to_recon_data()
        assert data["endpoints"][0]["is_api"] is True
        assert "username" in data["forms"][0]["fields"]


class TestAuthMatrix:
    def test_add_role(self):
        from aegis.observe.auth_matrix import AuthMatrixBuilder

        class MockScope:
            def is_url_allowed(self, url): return True
        class MockWorldModel:
            class auth_boundaries:
                @staticmethod
                def observe_access(*a, **kw): pass

        builder = AuthMatrixBuilder(None, MockWorldModel(), MockScope())
        builder.add_role("user:alice", token="tok_alice", token_type="bearer")
        assert "user:alice" in builder._roles
        assert builder._roles["user:alice"]["token"] == "tok_alice"

    def test_classify_verdict(self):
        from aegis.observe.auth_matrix import AuthMatrixBuilder, AccessVerdict
        assert AuthMatrixBuilder._classify_verdict(200) == AccessVerdict.ALLOWED
        assert AuthMatrixBuilder._classify_verdict(403) == AccessVerdict.DENIED
        assert AuthMatrixBuilder._classify_verdict(302) == AccessVerdict.REDIRECT
        assert AuthMatrixBuilder._classify_verdict(500) == AccessVerdict.ERROR
        assert AuthMatrixBuilder._classify_verdict(429) == AccessVerdict.RATE_LIMITED

    def test_pii_detection(self):
        from aegis.observe.auth_matrix import AuthMatrixBuilder
        assert AuthMatrixBuilder._looks_like_pii('{"email": "user@example.com"}')
        assert AuthMatrixBuilder._looks_like_pii('{"password": "secret"}')
        assert not AuthMatrixBuilder._looks_like_pii('{"name": "Widget", "price": 9.99}')

    def test_resource_id_extraction(self):
        from aegis.observe.auth_matrix import AuthMatrixBuilder
        assert AuthMatrixBuilder._extract_resource_id('{"id": 123}') == "123"
        assert AuthMatrixBuilder._extract_resource_id('{"user_id": "abc"}') == "abc"
        assert AuthMatrixBuilder._extract_resource_id('{"name": "no id"}') is None

    def test_json_fingerprint_same_structure(self):
        from aegis.observe.auth_matrix import AuthMatrixBuilder
        from dataclasses import dataclass

        @dataclass
        class R:
            status_code: int
            body: str
            headers: dict

        r1 = R(200, '{"id": 1, "name": "alice"}', {})
        r2 = R(200, '{"id": 2, "name": "bob"}', {})
        r3 = R(200, '{"id": 1, "role": "admin", "permissions": []}', {})
        assert AuthMatrixBuilder._fingerprint_response(r1) == AuthMatrixBuilder._fingerprint_response(r2)
        assert AuthMatrixBuilder._fingerprint_response(r1) != AuthMatrixBuilder._fingerprint_response(r3)

    def test_violation_to_hypothesis(self):
        from aegis.observe.auth_matrix import PermissionMatrix, BoundaryViolation
        matrix = PermissionMatrix(roles_tested=["anonymous", "user", "admin"])
        matrix.violations.append(BoundaryViolation(
            violation_type="horizontal_idor",
            role="user:alice",
            endpoint="/api/users/456",
            method="GET",
            description="alice reads bob's data",
            evidence='{"id":456}',
            severity="high",
            hypothesis_text="IDOR: alice can read /api/users/456",
        ))
        inputs = matrix.to_hypothesis_inputs()
        assert len(inputs) == 1
        assert inputs[0]["type"] == "idor"
        assert inputs[0]["confidence"] == 0.85


class TestStateExplorer:
    def _make_explorer(self):
        from aegis.observe.state_explorer import StateExplorer

        class MockScope:
            def is_url_allowed(self, url): return True
        class MockWorldModel:
            class app_state:
                @staticmethod
                def record_anomaly(*a, **kw): pass

        return StateExplorer(None, MockWorldModel(), MockScope())

    def test_checkout_workflow_match(self):
        from aegis.observe.state_explorer import KNOWN_WORKFLOW_PATTERNS
        explorer = self._make_explorer()
        endpoints = [
            "https://shop.example.com/cart",
            "https://shop.example.com/checkout",
            "https://shop.example.com/payment",
            "https://shop.example.com/confirm",
        ]
        name, pattern = next(p for p in KNOWN_WORKFLOW_PATTERNS if p[0] == "checkout")
        wf = explorer._match_workflow(name, pattern, endpoints)
        assert wf.workflow_name == "checkout"
        assert len(wf.states) >= 3
        assert len(wf.normal_transitions) == len(wf.states) - 1

    def test_no_match(self):
        from aegis.observe.state_explorer import KNOWN_WORKFLOW_PATTERNS
        explorer = self._make_explorer()
        endpoints = ["https://example.com/about", "https://example.com/faq"]
        name, pattern = next(p for p in KNOWN_WORKFLOW_PATTERNS if p[0] == "checkout")
        wf = explorer._match_workflow(name, pattern, endpoints)
        assert len(wf.states) == 0

    def test_transition_blocked_on_403(self):
        from aegis.observe.state_explorer import StateNode, TransitionResult
        from dataclasses import dataclass
        explorer = self._make_explorer()
        state = StateNode("checkout:confirm", "confirm", "/confirm", "GET", order=3)

        @dataclass
        class R:
            status_code: int
            body: str
            headers: dict

        assert explorer._classify_transition_result(R(403, "", {}), state) == TransitionResult.BLOCKED
        assert explorer._classify_transition_result(
            R(302, "", {"location": "/login"}), state
        ) == TransitionResult.BLOCKED

    def test_transition_success_on_200_with_confirm_body(self):
        from aegis.observe.state_explorer import StateNode, TransitionResult
        from dataclasses import dataclass
        explorer = self._make_explorer()
        state = StateNode("checkout:confirm", "confirm", "/confirm", "GET", order=3)

        @dataclass
        class R:
            status_code: int
            body: str
            headers: dict

        r = R(200, "Your order has been confirmed! Thank you.", {})
        assert explorer._classify_transition_result(r, state) == TransitionResult.SUCCESS

    def test_bypass_hypothesis_output(self):
        from aegis.observe.state_explorer import WorkflowMap, StateTransition, TransitionResult
        wf = WorkflowMap(workflow_name="checkout")
        wf.fuzzed_transitions.append(StateTransition(
            from_state="checkout:cart",
            to_state="checkout:confirm",
            is_normal=False,
            result=TransitionResult.SUCCESS,
            status_code=200,
            response_excerpt="order confirmed",
            anomaly="Reached confirm from cart — skipped payment",
        ))
        inputs = wf.to_hypothesis_inputs()
        assert len(inputs) == 1
        assert inputs[0]["type"] == "state_machine"
        assert inputs[0]["severity_estimate"] == "high"
