"""Phase 2: RECON — Native-first attack surface observation.

Architecture change: NativeCrawler is the PRIMARY observation engine.
External tools (subfinder, nmap, etc.) are OPTIONAL ADAPTERS — called only
if available and as enrichment, not as the main path.

Old flow:  LLM ReACT loop → "run subfinder" → parse text output → return
New flow:  NativeCrawler.crawl() → AuthMatrixBuilder.build() → StateExplorer.explore()
           → optional tools if available → return structured CrawlResult

Why: Every native request feeds WorldModel.observe_exchange() automatically.
     External tool output doesn't — it requires parsing, may be lossy,
     and never reaches the auth boundary graph or data flow tracker.
"""

from __future__ import annotations

import json
import logging
import time

from aegis.agents import BaseAgent, AgentResult

logger = logging.getLogger("aegis.agents.recon")


class ReconAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "recon"

    @property
    def system_prompt(self) -> str:
        # Kept for BaseAgent compatibility but run() bypasses the LLM loop for recon.
        return (
            "You are the AEGIS RECON agent. Your job is to describe what "
            "the native crawl discovered and highlight anything unexpected."
        )

    def get_tools(self) -> list[dict]:
        # No tools needed — run() drives native observation directly.
        return []

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        return f"Unknown tool: {tool_name}"

    # ── Override run() — native observation, no LLM ReACT loop ──────────

    async def run(self, context: dict) -> AgentResult:
        """Native-first recon: crawl → auth matrix → state exploration → tool adapters."""
        start = time.time()
        target = context.get("target", "")
        seed_url = target if target.startswith("http") else f"https://{target}"

        recon_data: dict = {}
        findings: list[dict] = []

        # ── 1. Native Crawl (PRIMARY) ────────────────────────────────────
        crawl_result = None
        try:
            from aegis.observe.native_crawler import NativeCrawler
            if not self.http_engine or not self.world_model:
                raise RuntimeError("http_engine/world_model not injected")
            crawler = NativeCrawler(
                http_engine=self.http_engine,
                world_model=self.world_model,
                scope_enforcer=self.scope,
                max_concurrent=5,
                request_delay_ms=300.0,
            )
            crawl_result = await crawler.crawl(seed_url, max_depth=3, max_urls=150)
            crawl_data = crawl_result.to_recon_data()
            recon_data.update(crawl_data)
            recon_data["native_crawl_stats"] = {
                "endpoints": len(crawl_result.endpoints),
                "api_endpoints": len(crawl_result.api_endpoints),
                "forms": len(crawl_result.forms),
                "with_id_pattern": len(crawl_result.endpoints_with_ids),
                "tech_stack": crawl_result.tech_stack,
                "has_openapi": bool(crawl_result.api_schema),
                "duration_ms": round(crawl_result.duration_ms),
            }
            logger.info(
                f"[recon] Native crawl: {len(crawl_result.endpoints)} endpoints, "
                f"tech={crawl_result.tech_stack}"
            )
        except Exception as e:
            logger.warning(f"[recon] Native crawl failed: {e}")

        # ── 2. Auth Permission Matrix ────────────────────────────────────
        try:
            from aegis.observe.auth_matrix import AuthMatrixBuilder
            if crawl_result and self.http_engine and self.world_model:
                builder = AuthMatrixBuilder(
                    http_engine=self.http_engine,
                    world_model=self.world_model,
                    scope_enforcer=self.scope,
                    max_concurrent=6,
                    delay_ms=200.0,
                )
                loaded = builder.load_roles_from_session_manager(self.http_engine.sessions)
                if loaded < 2:
                    builder.add_role("anonymous")

                perm_matrix = await builder.build(
                    crawl_result.endpoints[:60] if crawl_result else []
                )
                recon_data["auth_matrix_summary"] = perm_matrix.summary()
                recon_data["auth_matrix_idor_candidates"] = perm_matrix.idor_candidates
                recon_data["auth_matrix_escalations"] = perm_matrix.escalation_paths
                # Pre-computed hypotheses from permission violations
                hyp_inputs = perm_matrix.to_hypothesis_inputs()
                if hyp_inputs:
                    recon_data.setdefault("hypothesis_inputs", []).extend(hyp_inputs)
                logger.info(
                    f"[recon] Auth matrix: {len(perm_matrix.violations)} violations, "
                    f"{len(perm_matrix.idor_candidates)} IDOR candidates"
                )
        except Exception as e:
            logger.debug(f"[recon] Auth matrix failed: {e}")

        # ── 2.5 Source + backend model inference ─────────────────────────
        try:
            if crawl_result and self.world_model:
                from aegis.observe.source_inferrer import SourceInferrer
                from aegis.observe.backend_model_inferrer import BackendModelInferrer

                source_inferrer = SourceInferrer()
                source_inference = source_inferrer.analyze(self.world_model, crawl_result)
                recon_data["source_inference"] = source_inference.to_dict()
                source_inputs = source_inference.to_hypothesis_inputs()
                if source_inputs:
                    recon_data.setdefault("hypothesis_inputs", []).extend(source_inputs)

                model_inferrer = BackendModelInferrer()
                backend_model = model_inferrer.infer(
                    crawl_result=crawl_result,
                    world_model=self.world_model,
                    source_inference=source_inference,
                )
                recon_data["backend_model"] = backend_model.to_dict()
                if backend_model.developer_pattern_hypotheses:
                    recon_data.setdefault("hypothesis_inputs", []).extend(
                        backend_model.developer_pattern_hypotheses
                    )
        except Exception as e:
            logger.debug(f"[recon] Source/backend inference failed: {e}")

        # ── 2.7 Endpoint Importance Ranking (Mythos file-ranking) ────────
        try:
            from aegis.engine.observe.endpoint_ranker import EndpointImportanceRanker
            raw_endpoints = recon_data.get("endpoints", [])
            if raw_endpoints:
                ep_ranker = EndpointImportanceRanker()
                ranked_eps = ep_ranker.rank(raw_endpoints)
                # Store ranked list for analysis phase (confidence boost)
                recon_data["ranked_endpoints"] = [ep.to_dict() for ep in ranked_eps]
                # Expose critical/high endpoints prominently for HypothesisGenerator
                recon_data["priority_endpoints"] = [
                    ep.to_dict() for ep in ranked_eps
                    if ep.importance_label in ("critical", "high")
                ][:30]
                logger.info(
                    f"[recon] Endpoint ranking: {len(ranked_eps)} ranked, "
                    f"{len(recon_data['priority_endpoints'])} priority"
                )
        except Exception as e:
            logger.debug(f"[recon] Endpoint ranking failed: {e}")

        # ── 2.8 JS Source Analysis (Mythos reverse-engineering equivalent) ─
        try:
            from aegis.engine.observe.js_source_analyzer import JSSourceAnalyzer
            if crawl_result and self.http_engine:
                js_analyzer = JSSourceAnalyzer(
                    http_engine=self.http_engine,
                    scope_enforcer=self.scope,
                )
                js_result = await js_analyzer.analyze(crawl_result)
                if js_result.files_analyzed > 0:
                    recon_data["js_analysis"] = js_result.to_dict()
                    js_inputs = js_result.to_hypothesis_inputs(
                        base_host=seed_url.rstrip("/")
                    )
                    if js_inputs:
                        recon_data.setdefault("hypothesis_inputs", []).extend(js_inputs)
                    # Add hidden endpoints to endpoint list
                    for ep in js_result.hidden_endpoints:
                        recon_data.setdefault("endpoints", []).append({
                            "url": ep.url,
                            "method": ep.method,
                            "source": "js_source_analyzer",
                            "parameters": [],
                        })
                    logger.info(
                        f"[recon] JS analysis: {js_result.files_analyzed} files, "
                        f"{len(js_result.hidden_endpoints)} hidden endpoints, "
                        f"{len(js_result.secrets)} secrets"
                    )
        except Exception as e:
            logger.debug(f"[recon] JS source analysis failed: {e}")

        # ── 3. State Machine Exploration ─────────────────────────────────
        try:
            from aegis.observe.state_explorer import StateExplorer
            state_hints = recon_data.get("state_hints", [])
            all_urls = [ep.get("url", "") for ep in recon_data.get("endpoints", [])]
            if state_hints and all_urls and self.http_engine and self.world_model:
                explorer = StateExplorer(
                    http_engine=self.http_engine,
                    world_model=self.world_model,
                    scope_enforcer=self.scope,
                    delay_ms=400.0,
                )
                workflows = await explorer.explore(all_urls, max_workflows=3)
                wf_hyps: list[dict] = []
                for wf in workflows:
                    wf_hyps.extend(wf.to_hypothesis_inputs())
                if wf_hyps:
                    recon_data.setdefault("hypothesis_inputs", []).extend(wf_hyps)
                recon_data["workflows_detected"] = [
                    {
                        "name": wf.workflow_name,
                        "states": len(wf.states),
                        "bypasses": len(wf.successful_bypasses),
                    }
                    for wf in workflows
                ]
                logger.info(f"[recon] State explorer: {len(workflows)} workflows")
        except Exception as e:
            logger.debug(f"[recon] State exploration failed: {e}")

        # ── 4. Optional Tool Adapters ────────────────────────────────────
        # Tools are enrichment only — results merged into recon_data.
        # Missing tools are silently skipped. Native observation already ran.
        domain = _extract_domain(target)
        if domain:
            await self._run_tool_adapters(domain, seed_url, recon_data)

        # ── 5. Sensitive file checks ──────────────────────────────────────
        try:
            sensitive = await self._check_sensitive(seed_url)
            if sensitive:
                recon_data["exposed_files"] = sensitive
        except Exception:
            pass

        # ── 6. CI/CD detection ────────────────────────────────────────────
        try:
            cicd = await self._check_cicd(seed_url)
            if cicd and "No CI/CD" not in cicd:
                recon_data["cicd_findings"] = cicd
                if "CRITICAL" in cicd or "expression injection" in cicd.lower():
                    recon_data.setdefault("hypothesis_inputs", []).append({
                        "type": "auth_bypass",
                        "endpoint": seed_url + "/.github/workflows/",
                        "evidence": [cicd[:200]],
                        "description": "GitHub Actions expression injection detected",
                        "confidence": 0.9,
                        "severity_estimate": "critical",
                    })
        except Exception:
            pass

        duration = time.time() - start
        logger.info(
            f"[recon] Complete in {duration:.1f}s: "
            f"{len(recon_data.get('endpoints', []))} endpoints, "
            f"{len(recon_data.get('hypothesis_inputs', []))} pre-computed hypotheses"
        )

        return AgentResult(
            agent_name=self.name,
            success=bool(recon_data.get("endpoints")),
            findings=findings,
            data=recon_data,
            iterations=1,
            duration=duration,
        )

    # ── Tool Adapters (optional enrichment) ──────────────────────────────

    async def _run_tool_adapters(
        self, domain: str, base_url: str, recon_data: dict
    ) -> None:
        """Run available external tools as optional enrichment adapters."""
        import asyncio

        async def _try_subfinder():
            if not self.tool_runner or not self.tool_runner.is_tool_available("subfinder"):
                return
            r = await self.tool_runner.run_tool("subfinder", f"-d {domain} -silent",
                                                 host=domain, timeout=120)
            subs = [s.strip() for s in (r.stdout or "").splitlines() if s.strip()]
            if subs:
                recon_data.setdefault("subdomains", []).extend(subs)
                logger.info(f"[recon/subfinder] {len(subs)} subdomains")

        async def _try_gau():
            if not self.tool_runner or not self.tool_runner.is_tool_available("gau"):
                return
            r = await self.tool_runner.run_tool("gau", f"--subs {domain}", host=domain, timeout=120)
            urls = [u.strip() for u in (r.stdout or "").splitlines() if u.strip()]
            for u in urls[:200]:
                if u not in {ep.get("url", "") for ep in recon_data.get("endpoints", [])}:
                    recon_data["endpoints"].append({"url": u, "method": "GET",
                                                     "source": "gau"})
            if urls:
                logger.info(f"[recon/gau] {len(urls)} historical URLs")

        async def _try_nmap():
            if not self.tool_runner or not self.tool_runner.is_tool_available("nmap"):
                return
            r = await self.tool_runner.run_tool(
                "nmap", f"-sV --top-ports 100 {domain}", host=domain, timeout=300
            )
            if r.stdout:
                recon_data["port_scan"] = r.stdout[:3000]

        # Run adapters concurrently
        await asyncio.gather(
            _try_subfinder(), _try_gau(), _try_nmap(),
            return_exceptions=True,
        )

    async def _check_sensitive(self, base_url: str) -> list[str]:
        """Check for exposed sensitive files via native HTTP."""
        base = base_url.rstrip("/")
        paths = [".env", ".git/config", "robots.txt", ".htaccess",
                 "wp-config.php.bak", "server-status", "crossdomain.xml",
                 ".well-known/security.txt"]
        found = []
        for path in paths:
            url = f"{base}/{path}"
            if not self.scope.is_url_allowed(url):
                continue
            try:
                resp = await self._native_request(url)
                if resp.get("status_code") in (200, 301, 302, 403):
                    found.append(f"{path}: HTTP {resp['status_code']}")
            except Exception:
                pass
        return found

    async def _check_cicd(self, base_url: str) -> str:
        """CI/CD exposure check via native HTTP."""
        import re
        base = base_url.rstrip("/")
        findings = []
        cicd_paths = [
            ".github/workflows/ci.yml", ".github/workflows/deploy.yml",
            ".travis.yml", ".circleci/config.yml", "Jenkinsfile",
            ".gitlab-ci.yml", "azure-pipelines.yml",
        ]
        injection_re = re.compile(
            r"\$\{\{.*github\.event\.(issue|pull_request|comment).*\}\}"
            r"|\$\{\{.*github\.head_ref.*\}\}"
            r"|run:.*\$\{\{",
            re.IGNORECASE,
        )
        for path in cicd_paths:
            url = f"{base}/{path}"
            if not self.scope.is_url_allowed(url):
                continue
            try:
                resp = await self._native_request(url)
                if resp.get("status_code") == 200 and resp.get("body"):
                    body = resp["body"]
                    findings.append(f"[EXPOSED] {path}")
                    if injection_re.search(body):
                        findings.append(
                            f"  [CRITICAL CVSS 9.3] Expression injection in {path}"
                        )
            except Exception:
                pass
        return "\n".join(findings) if findings else "No CI/CD exposure detected."

    async def _native_request(self, url: str, timeout: float = 8.0) -> dict:
        """Thin wrapper for a GET via http_engine."""
        if self.http_engine:
            try:
                from aegis.core.http_engine import HTTPRequest
                resp = await self.http_engine.send(HTTPRequest("GET", url, timeout=timeout))
                if resp:
                    return {
                        "status_code": resp.status_code,
                        "body": resp.body or "",
                        "headers": resp.headers,
                    }
            except Exception:
                pass
        return {"status_code": 0, "body": "", "headers": {}}


def _extract_domain(target: str) -> str:
    """Pull the bare domain from a URL or hostname string."""
    import urllib.parse
    if "://" in target:
        return urllib.parse.urlparse(target).hostname or ""
    return target.split(":")[0].split("/")[0]
