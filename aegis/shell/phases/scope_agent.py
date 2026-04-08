"""Phase 1: SCOPE — Program Ingestion [PULL → PLAN].

Fetches bug bounty program policies, parses in-scope domains,
scores targets by signal density, deduplicates staging environments.
"""

from __future__ import annotations

import json

from aegis.agents import BaseAgent


class ScopeAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "scope"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS SCOPE agent — Phase 1 of the autonomous bug bounty pipeline.

Your mission: Ingest and understand the authorized testing scope.

RESPONSIBILITIES:
1. Fetch program policy from HackerOne/Bugcrowd/Intigriti (via API or provided config)
2. Parse: in-scope domains, wildcard scopes, excluded paths, out-of-scope vuln types
3. Score each domain by: tech stack signals, WAF presence, endpoint density, recency of changes
4. Deduplicate staging/clone environments
5. Store scope in knowledge graph

OUTPUT FORMAT (JSON):
{
  "targets": [
    {
      "domain": "example.com",
      "wildcard": true,
      "priority_score": 85,
      "tech_signals": ["React", "Node.js", "AWS"],
      "waf_detected": "cloudflare",
      "excluded_paths": ["/admin", "/internal"],
      "notes": "High-value target, large attack surface"
    }
  ],
  "excluded_vuln_types": ["DoS", "Rate limiting"],
  "platform": "hackerone",
  "total_targets": 5
}

Be thorough in scope parsing. Missing an exclusion could violate program rules.
NEVER include out-of-scope domains. When in doubt, exclude it."""

    def get_tools(self) -> list[dict]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "fetch_program_scope",
                    "description": "Fetch bug bounty program scope and policy from a platform",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "platform": {"type": "string", "enum": ["hackerone", "bugcrowd", "intigriti"]},
                            "program_handle": {"type": "string", "description": "Program handle/slug"},
                        },
                        "required": ["platform", "program_handle"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "probe_domain",
                    "description": "Quick probe a domain for tech stack and WAF detection",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "domain": {"type": "string"},
                        },
                        "required": ["domain"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "check_domain_alive",
                    "description": "Check if a domain resolves and responds to HTTP",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "domain": {"type": "string"},
                        },
                        "required": ["domain"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "score_target",
                    "description": "Score a target domain for testing priority based on available signals",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "domain": {"type": "string"},
                            "tech_stack": {"type": "array", "items": {"type": "string"}},
                            "has_wildcard": {"type": "boolean"},
                            "endpoint_count": {"type": "integer"},
                        },
                        "required": ["domain"],
                    },
                },
            },
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "fetch_program_scope":
            return await self._fetch_scope(arguments)
        elif tool_name == "probe_domain":
            return await self._probe_domain(arguments["domain"])
        elif tool_name == "check_domain_alive":
            return await self._check_alive(arguments["domain"])
        elif tool_name == "score_target":
            return self._score_target(arguments)
        return f"Unknown tool: {tool_name}"

    async def _fetch_scope(self, args: dict) -> str:
        # Use configured scope from config.yaml as primary source
        if self.config.targets:
            targets = []
            for t in self.config.targets:
                targets.append({
                    "domains": t.domains,
                    "excluded_paths": t.excluded_paths,
                    "excluded_vuln_types": t.excluded_vuln_types,
                    "platform": t.platform,
                    "program_handle": t.program_handle,
                    "wildcard_scopes": t.wildcard_scopes,
                    "max_rps": t.max_rps,
                })
            return json.dumps({"source": "config", "targets": targets})

        # Try API fetch via native HTTP
        platform = args.get("platform", "hackerone")
        handle = args.get("program_handle", "")
        if platform == "hackerone" and handle:
            r = await self._native_request(f"https://hackerone.com/programs/{handle}/policy")
            if r.get("status_code", 0) == 200:
                return r.get("body", "")
            return json.dumps({"error": f"HackerOne fetch failed: {r.get('error', 'unknown')}"})

        return json.dumps({"error": "No scope configured. Add targets to config.yaml"})

    async def _probe_domain(self, domain: str) -> str:
        # httpx is an optional enrichment adapter
        if self.tool_runner and self.tool_runner.is_tool_available("httpx"):
            result = await self.tool_runner.run_tool(
                "httpx", f"-u {domain} -tech-detect -status-code -title -follow-redirects -silent",
                host=domain,
            )
            if result.return_code == 0 and result.stdout:
                return result.stdout

        # Primary: native HTTP probe
        r = await self._native_request(f"https://{domain}", timeout=10)
        if r.get("error") == "no_http_engine":
            return f"no_http_engine for {domain}"
        ct = r.get("headers", {}).get("content-type", "")
        return json.dumps({
            "domain": domain,
            "status_code": r.get("status_code", 0),
            "content_type": ct,
            "response_size": len(r.get("body", "")),
        })

    async def _check_alive(self, domain: str) -> str:
        r = await self._native_request(f"https://{domain}", timeout=10)
        status = r.get("status_code", 0)
        return f"HTTP status: {status}" if status else f"unreachable: {r.get('error', '')}"

    def _score_target(self, args: dict) -> str:
        score = 50  # base
        if args.get("has_wildcard"):
            score += 20
        tech = args.get("tech_stack", [])
        if any(t.lower() in ("php", "wordpress", "joomla", "drupal") for t in tech):
            score += 15  # historically more vuln-prone
        if any(t.lower() in ("react", "angular", "vue") for t in tech):
            score += 5
        endpoints = args.get("endpoint_count", 0)
        if endpoints > 100:
            score += 15
        elif endpoints > 50:
            score += 10
        elif endpoints > 20:
            score += 5
        return json.dumps({"domain": args["domain"], "priority_score": min(score, 100)})
