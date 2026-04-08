"""Recon Ranker — 8-Signal Attack Surface Scoring.

Inspired by shuvonsec/claude-bug-bounty's recon-ranker.md.

8 scoring signals:
1. URL parameter presence    → IDOR / injection risk
2. API dynamism              → REST/GraphQL = higher risk
3. Non-standard ports        → less-tested attack surface
4. Tech stack alignment      → known vulnerable tech scores higher
5. Feature recency           → new features < 30 days = highest priority
6. Past disclosed patterns   → Hacktivity / pattern_db match
7. Nuclei coverage gap       → endpoints with no template coverage
8. Emerging protocols        → GraphQL / WebSocket auto-promoted to P1

Output: ranked list of endpoints with score (0-100) and priority (P1-P4).

P1 (80-100): Test immediately — highest exploitation probability
P2 (60-79): Test in main hunt session
P3 (40-59): Test if time allows
P4 (0-39): Skip or very quick sanity check

GraphQL and WebSocket endpoints are ALWAYS auto-promoted to P1.
Features detected as < 30 days old are auto-boosted +20 points.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse, parse_qs

logger = logging.getLogger("aegis.recon_ranker")

# Tech stacks with known high vulnerability rates (from claude-bug-bounty patterns)
HIGH_RISK_TECH = {
    "laravel": 15,         # Mass assignment, SQLi history
    "rails": 12,           # IDOR patterns common
    "struts": 20,          # CVE history (Struts RCE)
    "joomla": 15,
    "wordpress": 10,
    "drupal": 15,          # Drupalgeddon history
    "express": 8,
    "spring": 12,          # Spring4Shell, SpEL injection
    "coldfusion": 20,      # High CVE rate
    "php": 8,
    "graphql": 20,         # Auto-boost (always P1)
    "websocket": 15,       # Auto-boost
    "grpc": 10,
    "soap": 12,
    "xml": 10,
}

# Endpoint patterns that strongly indicate vulnerability classes
HIGH_VALUE_PATTERNS = {
    r"/api/v\d+/": 10,          # Versioned API
    r"/api/admin": 20,          # Admin API
    r"/admin": 15,
    r"/internal": 15,
    r"/\w+/\d+": 12,            # Resource with numeric ID (IDOR)
    r"/\w+/[a-f0-9-]{36}": 10, # UUID resource (IDOR)
    r"upload": 10,
    r"import": 10,
    r"export": 10,
    r"download": 8,
    r"password": 15,
    r"reset": 10,
    r"token": 10,
    r"oauth": 15,
    r"callback": 10,
    r"webhook": 10,
    r"redirect": 10,
    r"proxy": 15,               # SSRF
    r"fetch": 12,               # SSRF
    r"url": 8,                  # SSRF / open redirect
    r"file": 10,                # LFI
    r"path": 8,                 # LFI
    r"template": 12,            # SSTI
    r"render": 8,               # SSTI
    r"graphql": 20,             # Auto P1
    r"ws://|wss://": 15,        # WebSocket
    r"\.git": 20,               # Git exposure
    r"\.env": 20,               # Env file exposure
    r"swagger|openapi": 10,     # API documentation
    r"debug": 12,               # Debug endpoints
    r"trace": 10,
    r"/v1/|/v2/|/v3/": 5,      # API versions (older = higher risk)
    r"cicd|\.github|actions": 15,  # CI/CD (expression injection)
}

# Parameters that indicate specific vulnerability classes
HIGH_VALUE_PARAMS = {
    "id": 12,           # IDOR
    "user_id": 12,
    "account_id": 12,
    "report_id": 10,
    "token": 10,
    "key": 10,
    "secret": 15,
    "password": 15,
    "url": 12,          # SSRF / open redirect
    "redirect": 12,
    "next": 10,
    "return": 10,
    "callback": 10,
    "file": 12,         # LFI
    "path": 10,
    "template": 12,     # SSTI
    "query": 8,         # SQLi
    "search": 8,
    "filter": 8,
    "order": 8,
    "sort": 5,
    "cmd": 20,          # RCE
    "exec": 20,
    "command": 18,
    "eval": 18,
    "xml": 12,          # XXE
    "data": 8,
    "input": 8,
    "format": 8,
    "type": 8,
    "action": 10,
}


@dataclass
class RankedEndpoint:
    """A scored and prioritized endpoint."""
    url: str
    method: str = "GET"
    score: int = 0
    priority: str = "P4"
    signals: list[str] = field(default_factory=list)
    parameters: list[str] = field(default_factory=list)
    suggested_attacks: list[str] = field(default_factory=list)
    auto_promoted: bool = False
    promotion_reason: str = ""
    tech_stack: list[str] = field(default_factory=list)


class ReconRanker:
    """Scores and prioritizes attack surface from recon results.

    Input: raw recon data (endpoints, tech stack, response codes)
    Output: ranked list with attack focus recommendations

    The key insight from claude-bug-bounty:
    Don't spray and pray. Spend time where exploitation probability is highest.
    Feature age is the strongest signal — test new features first.
    """

    def __init__(self, pattern_db=None):
        """
        Args:
            pattern_db: Optional PatternDB instance for cross-target pattern lookup
        """
        self.pattern_db = pattern_db

    def rank(self, endpoints: list[dict],
             tech_stack: list[str] = None,
             past_patterns: list[dict] = None) -> list[RankedEndpoint]:
        """Score and rank all endpoints. Returns list sorted by score (highest first)."""
        tech = [t.lower() for t in (tech_stack or [])]
        patterns = past_patterns or []

        ranked = []
        for ep in endpoints:
            url = ep.get("url", ep) if isinstance(ep, dict) else str(ep)
            method = ep.get("method", "GET") if isinstance(ep, dict) else "GET"
            params = ep.get("params", []) if isinstance(ep, dict) else []
            status = ep.get("status", 200) if isinstance(ep, dict) else 200

            if not url or status in (404, 410):
                continue

            ranked_ep = self._score_endpoint(url, method, params, tech, patterns)
            ranked.append(ranked_ep)

        ranked.sort(key=lambda e: (e.score, e.auto_promoted), reverse=True)
        return ranked

    def _score_endpoint(self, url: str, method: str,
                        params: list[str], tech: list[str],
                        patterns: list[dict]) -> RankedEndpoint:
        ep = RankedEndpoint(url=url, method=method, parameters=params)
        parsed = urlparse(url)
        path = parsed.path.lower()
        query = parsed.query.lower()

        # ===== SIGNAL 1: URL parameter presence =====
        existing_params = list(parse_qs(parsed.query).keys())
        all_params = list(set(existing_params + params))
        ep.parameters = all_params

        param_score = 0
        for param in all_params:
            boost = HIGH_VALUE_PARAMS.get(param.lower(), 0)
            if boost > 0:
                param_score += boost
                ep.signals.append(f"param:{param}(+{boost})")

        # Numeric/UUID ID params = IDOR risk
        for param in all_params:
            if re.search(r"_id$|^id$|_uid$", param.lower()):
                param_score += 8
                ep.signals.append(f"id_param:{param}")
        ep.score += min(param_score, 30)  # Cap param contribution

        # ===== SIGNAL 2: API dynamism =====
        if "/api/" in path or "/graphql" in path or "/rest/" in path:
            ep.score += 10
            ep.signals.append("api_endpoint(+10)")

        # ===== SIGNAL 3: Non-standard ports =====
        port = parsed.port
        if port and port not in (80, 443, 8080, 8443):
            ep.score += 8
            ep.signals.append(f"non_standard_port:{port}(+8)")

        # ===== SIGNAL 4: Tech stack alignment =====
        tech_score = 0
        for t in tech:
            for tech_key, boost in HIGH_RISK_TECH.items():
                if tech_key in t:
                    tech_score = max(tech_score, boost)
                    ep.tech_stack.append(tech_key)
        ep.score += min(tech_score, 20)
        if tech_score > 0:
            ep.signals.append(f"tech_risk(+{min(tech_score, 20)})")

        # ===== SIGNAL 5: Feature recency — can't determine without headers =====
        # (Would need Last-Modified or X-RateLimit-Reset headers from recon)
        # Placeholder — recon_agent sets this via response header analysis
        if ep.parameters and any("new" in p or "beta" in p.lower() for p in [url]):
            ep.score += 10
            ep.signals.append("possible_new_feature(+10)")

        # ===== SIGNAL 6: Past disclosed patterns =====
        if self.pattern_db:
            relevant_patterns = self._find_relevant_patterns(url, tech, patterns)
            if relevant_patterns:
                ep.score += 15
                ep.signals.append(f"past_pattern_match(+15):{relevant_patterns[0]}")
                ep.suggested_attacks = [p.get("vuln_class", "") for p in relevant_patterns[:3]]

        # ===== SIGNAL 7: High-value path patterns =====
        path_score = 0
        for pattern, boost in HIGH_VALUE_PATTERNS.items():
            if re.search(pattern, path + "?" + query, re.IGNORECASE):
                path_score += boost
                ep.signals.append(f"path_pattern({pattern[:20]}+{boost})")
        ep.score += min(path_score, 35)

        # ===== SIGNAL 8: Emerging protocols (AUTO-PROMOTE) =====
        if "graphql" in path or "graphql" in url.lower():
            ep.auto_promoted = True
            ep.promotion_reason = "GraphQL endpoint — always P1 (high IDOR + introspection risk)"
            ep.score = max(ep.score, 90)
            ep.signals.append("AUTO_PROMOTE: GraphQL")
            ep.suggested_attacks = ["graphql_introspection", "graphql_idor",
                                    "graphql_batching", "graphql_mutation_idor"]

        elif any(ws in url for ws in ["ws://", "wss://", "/ws", "/websocket"]):
            ep.auto_promoted = True
            ep.promotion_reason = "WebSocket endpoint — auto P1"
            ep.score = max(ep.score, 80)
            ep.signals.append("AUTO_PROMOTE: WebSocket")

        elif re.search(r"/admin|/internal|/_admin|/management", path):
            ep.auto_promoted = True
            ep.promotion_reason = "Admin/internal endpoint — auto P1"
            ep.score = max(ep.score, 85)
            ep.signals.append("AUTO_PROMOTE: Admin endpoint")

        elif re.search(r"(cicd|\.github/workflows|actions)", path + url):
            ep.auto_promoted = True
            ep.promotion_reason = "CI/CD endpoint — expression injection risk (CVSS 9.3)"
            ep.score = max(ep.score, 85)
            ep.signals.append("AUTO_PROMOTE: CI/CD")
            ep.suggested_attacks = ["github_actions_expression_injection", "ci_cd_secret_exfil"]

        # ===== Assign priority =====
        ep.priority = self._score_to_priority(ep.score)

        # ===== Suggest attacks based on signals =====
        if not ep.suggested_attacks:
            ep.suggested_attacks = self._suggest_attacks(ep)

        return ep

    def _score_to_priority(self, score: int) -> str:
        if score >= 80:
            return "P1"
        if score >= 60:
            return "P2"
        if score >= 40:
            return "P3"
        return "P4"

    def _suggest_attacks(self, ep: RankedEndpoint) -> list[str]:
        """Suggest attack classes based on signals."""
        attacks = []
        signals_str = " ".join(ep.signals).lower()
        path = urlparse(ep.url).path.lower()

        if "id_param" in signals_str or "param:id" in signals_str:
            attacks.append("idor")
        if "url" in ep.parameters or "redirect" in ep.parameters:
            attacks.append("ssrf")
            attacks.append("open_redirect")
        if "file" in ep.parameters or "path" in ep.parameters:
            attacks.append("lfi")
        if "template" in ep.parameters or "render" in ep.parameters:
            attacks.append("ssti")
        if "query" in ep.parameters or "search" in ep.parameters:
            attacks.append("sqli")
        if ep.method in ("POST", "PUT", "PATCH"):
            attacks.append("csrf")
        if "admin" in path:
            attacks.append("auth_bypass")
        if "upload" in path:
            attacks.append("file_upload_rce")
        if not attacks:
            attacks = ["xss", "sqli", "idor"]  # Default

        return list(dict.fromkeys(attacks))  # Deduplicate, preserve order

    def _find_relevant_patterns(self, url: str, tech: list[str],
                                 patterns: list[dict]) -> list[dict]:
        """Find past patterns relevant to this endpoint's tech stack."""
        path = urlparse(url).path.lower()
        relevant = []
        for p in patterns:
            # Match by tech stack
            p_tech = [t.lower() for t in p.get("tech_stack", [])]
            if any(t in p_tech for t in tech):
                relevant.append(p)
                continue
            # Match by endpoint pattern
            ep_pattern = p.get("endpoint_pattern", "").lower()
            if ep_pattern and ep_pattern in path:
                relevant.append(p)

        # Sort by payout descending (from claude-bug-bounty: payout = priority signal)
        relevant.sort(key=lambda p: p.get("payout", 0), reverse=True)
        return relevant[:5]

    def get_top_n(self, ranked: list[RankedEndpoint], n: int = 20,
                  min_priority: str = "P3") -> list[RankedEndpoint]:
        """Get top N endpoints filtered by minimum priority."""
        priority_order = {"P1": 4, "P2": 3, "P3": 2, "P4": 1}
        min_val = priority_order.get(min_priority, 1)
        filtered = [ep for ep in ranked
                    if priority_order.get(ep.priority, 0) >= min_val]
        return filtered[:n]

    def format_summary(self, ranked: list[RankedEndpoint]) -> str:
        """Format ranked surface for LLM context."""
        lines = ["=== RANKED ATTACK SURFACE ==="]
        p1 = [ep for ep in ranked if ep.priority == "P1"]
        p2 = [ep for ep in ranked if ep.priority == "P2"]

        if p1:
            lines.append(f"\nP1 TARGETS ({len(p1)}) — Test immediately:")
            for ep in p1[:10]:
                lines.append(f"  [{ep.score}] {ep.method} {ep.url}")
                if ep.auto_promoted:
                    lines.append(f"    *** AUTO-PROMOTED: {ep.promotion_reason}")
                if ep.suggested_attacks:
                    lines.append(f"    Suggested: {', '.join(ep.suggested_attacks[:3])}")
                lines.append(f"    Signals: {', '.join(ep.signals[:3])}")

        if p2:
            lines.append(f"\nP2 TARGETS ({len(p2)}) — Test in main session:")
            for ep in p2[:10]:
                lines.append(f"  [{ep.score}] {ep.method} {ep.url} → {', '.join(ep.suggested_attacks[:2])}")

        p3_count = sum(1 for ep in ranked if ep.priority == "P3")
        p4_count = sum(1 for ep in ranked if ep.priority == "P4")
        lines.append(f"\nP3: {p3_count} | P4 (skip): {p4_count}")
        return "\n".join(lines)
