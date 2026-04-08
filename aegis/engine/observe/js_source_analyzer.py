"""JSSourceAnalyzer — Parse JS bundles for hidden attack surface.

Mythos architectural insight: Mythos can "tak[e] a closed-source, stripped binary
and reconstruct[ing] (plausible) source code for what it does." For web apps the
equivalent is JavaScript bundle analysis — production JS bundles often contain:

  - API routes not in HTML (webpack-bundled SPA routes, lazy-loaded endpoints)
  - Hardcoded secrets (API keys, dev tokens, internal service URLs)
  - Business logic (client-side validation that backend may not replicate)
  - Feature flags gating privileged features
  - GraphQL queries / mutations revealing full schema
  - Environment variables leaked via process.env replacement
  - Auth logic (JWT decode, role checks, permission gates)
  - Source maps pointing to original file structure

This module fetches JS files discovered during crawl, analyzes them, and
produces structured findings that feed HypothesisGenerator as new inputs.

No external tools required — pure regex + pattern matching on fetched JS.

Usage:
    analyzer = JSSourceAnalyzer(http_engine, scope_enforcer)
    result = await analyzer.analyze(crawl_result)
    # result.hidden_endpoints → new endpoints not in crawl
    # result.secrets → hardcoded tokens/keys
    # result.hypothesis_inputs → ready for HypothesisGenerator
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from aegis.engine.runtime.http_engine import HTTPEngine
    from aegis.engine.observe.native_crawler import CrawlResult

logger = logging.getLogger("aegis.observe.js_source_analyzer")

# ── Regex patterns ────────────────────────────────────────────────────────────

# API routes in JS code (fetch/axios/XHR calls + string literals)
_API_ROUTE_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|delete|patch|request)|"""
    r"""XMLHttpRequest|\.open\s*\()\s*[`'"]((?:/[\w/\-_.{}:?=&%]+)[`'"])""",
    re.IGNORECASE,
)
# String literals that look like API paths
_API_PATH_LITERAL = re.compile(
    r"""[`'"](/(?:api|v\d+|graphql|rest|rpc|admin|internal|_|auth)[^`'"#\s]{3,120})[`'"]""",
    re.IGNORECASE,
)
# process.env.* replacements (leaked env vars)
_ENV_VAR_RE = re.compile(
    r"""(?:process\.env\.|window\.__ENV__|globalThis\.__)\s*[\["']?([\w_]+)[\]"']?\s*[:=]\s*["'`]([^"'`\n]{4,200})["'`]""",
    re.IGNORECASE,
)
# Hardcoded secrets (common patterns)
_SECRET_RE = re.compile(
    r"""(?:apiKey|api_key|secret|token|password|passwd|auth|bearer|access_key|private_key)\s*[:=]\s*["'`]([A-Za-z0-9+/=\-_]{8,200})["'`]""",
    re.IGNORECASE,
)
# JWT-looking strings
_JWT_RE = re.compile(r"""["'`](ey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})["'`]""")
# GraphQL query/mutation definitions
_GRAPHQL_OP_RE = re.compile(
    r"""(query|mutation|subscription)\s+(\w+)\s*(?:\([^)]*\))?\s*\{([^{}]{10,500})\}""",
    re.DOTALL,
)
# Client-side role/permission checks
_ROLE_CHECK_RE = re.compile(
    r"""(?:isAdmin|is_admin|hasRole|hasPermission|role\s*===?\s*["'`])([^"'`;\n]{3,50})""",
    re.IGNORECASE,
)
# Feature flags
_FEATURE_FLAG_RE = re.compile(
    r"""(?:featureFlag|feature_flag|isEnabled|FEATURE_)\s*[\["']?([\w_]+)[\]"']?\s*[:=]\s*(true|false|1|0)""",
    re.IGNORECASE,
)
# Internal service URLs
_INTERNAL_URL_RE = re.compile(
    r"""["'`](https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)[^"'`\s]{0,120})["'`]""",
    re.IGNORECASE,
)

# Static resource extensions to skip
_SKIP_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                    ".woff", ".woff2", ".ttf", ".eot", ".css", ".map"}


# ── Data structures ───────────────────────────────────────────────────────────

@dataclass
class JSSecret:
    """A secret found in a JS file."""
    file_url: str
    secret_type: str      # "api_key", "jwt", "env_var", "hardcoded"
    key_name: str
    value_preview: str    # first 20 chars + "..."
    line_context: str     # surrounding code (truncated)


@dataclass
class HiddenEndpoint:
    """An API endpoint found in JS code but not in crawl results."""
    url: str
    method: str
    source_file: str
    context: str          # surrounding code snippet


@dataclass
class GraphQLOperation:
    """A GraphQL operation found in JS code."""
    operation_type: str   # "query" | "mutation" | "subscription"
    name: str
    fields: list[str]
    source_file: str


@dataclass
class JSAnalysisResult:
    """Aggregated output of JS bundle analysis."""
    hidden_endpoints: list[HiddenEndpoint] = field(default_factory=list)
    secrets: list[JSSecret] = field(default_factory=list)
    graphql_operations: list[GraphQLOperation] = field(default_factory=list)
    role_checks: list[str] = field(default_factory=list)     # client-side role names found
    feature_flags: list[dict] = field(default_factory=list)
    internal_urls: list[str] = field(default_factory=list)
    files_analyzed: int = 0
    total_bytes_analyzed: int = 0
    errors: list[str] = field(default_factory=list)

    def to_hypothesis_inputs(self, base_host: str = "") -> list[dict]:
        """Convert findings to HypothesisGenerator hypothesis_inputs format."""
        inputs: list[dict] = []

        # Hidden endpoints → injection sink hypotheses
        for ep in self.hidden_endpoints:
            inputs.append({
                "type": "js_hidden_endpoint",
                "source": "js_source_analyzer",
                "endpoint": ep.url,
                "method": ep.method,
                "vuln_classes": ["idor", "auth_bypass", "injection_sink"],
                "confidence": 0.55,
                "severity_estimate": "medium",
                "evidence": f"Found in JS bundle: {ep.source_file}",
                "test_instructions": (
                    f"Endpoint {ep.method} {ep.url} found in JS but not in crawl. "
                    f"Test: (1) auth required? (2) IDOR-testable? (3) injectable params?"
                ),
            })

        # Secrets → info disclosure + escalation hypotheses
        for secret in self.secrets:
            inputs.append({
                "type": "js_secret",
                "source": "js_source_analyzer",
                "endpoint": secret.file_url,
                "method": "GET",
                "vuln_classes": ["info_disclosure", "auth_bypass"],
                "confidence": 0.80,
                "severity_estimate": "high",
                "evidence": (
                    f"{secret.secret_type}: {secret.key_name}={secret.value_preview} "
                    f"in {secret.file_url}"
                ),
                "test_instructions": (
                    f"Hardcoded {secret.secret_type} found. "
                    f"Test: use value as auth credential or API key."
                ),
            })

        # GraphQL mutations → injection / auth bypass
        for op in self.graphql_operations:
            if op.operation_type == "mutation":
                inputs.append({
                    "type": "graphql_mutation",
                    "source": "js_source_analyzer",
                    "endpoint": "/graphql",
                    "method": "POST",
                    "vuln_classes": ["injection_sink", "idor", "auth_bypass"],
                    "confidence": 0.60,
                    "severity_estimate": "medium",
                    "evidence": f"GraphQL mutation '{op.name}' with fields: {op.fields[:5]}",
                    "test_instructions": (
                        f"Test mutation '{op.name}': "
                        f"(1) auth required? (2) IDOR via ID args? "
                        f"(3) mass assignment via input fields?"
                    ),
                })

        # Internal URLs → SSRF targets
        for url in self.internal_urls:
            inputs.append({
                "type": "internal_url",
                "source": "js_source_analyzer",
                "endpoint": url,
                "method": "GET",
                "vuln_classes": ["ssrf"],
                "confidence": 0.65,
                "severity_estimate": "high",
                "evidence": f"Internal service URL in JS bundle: {url}",
                "test_instructions": (
                    f"Internal URL {url} found in JS. "
                    f"Test SSRF: can user-controlled param be set to this URL?"
                ),
            })

        return inputs

    def to_dict(self) -> dict:
        return {
            "files_analyzed": self.files_analyzed,
            "hidden_endpoints": len(self.hidden_endpoints),
            "secrets_found": len(self.secrets),
            "graphql_ops": len(self.graphql_operations),
            "internal_urls": self.internal_urls[:5],
            "role_checks": self.role_checks[:10],
            "feature_flags": self.feature_flags[:10],
        }


# ── Main class ────────────────────────────────────────────────────────────────

class JSSourceAnalyzer:
    """Analyze JavaScript bundles for hidden attack surface.

    Fetches JS files discovered by NativeCrawler and extracts API routes,
    secrets, GraphQL schemas, and internal URLs — equivalent to Mythos
    reverse-engineering closed-source binaries to reconstruct code structure.
    """

    MAX_JS_SIZE_BYTES = 2_000_000    # 2 MB per file — skip huge bundles
    MAX_JS_FILES = 15                # cap to avoid excessive requests
    REQUEST_TIMEOUT = 10

    def __init__(
        self,
        http_engine: "HTTPEngine",
        scope_enforcer=None,
    ):
        self.http_engine = http_engine
        self.scope = scope_enforcer

    async def analyze(self, crawl_result: "CrawlResult") -> JSAnalysisResult:
        """Fetch and analyze all JS files from crawl result.

        Args:
            crawl_result: CrawlResult from NativeCrawler

        Returns:
            JSAnalysisResult with hidden endpoints, secrets, GraphQL ops
        """
        result = JSAnalysisResult()

        js_urls = self._collect_js_urls(crawl_result)
        if not js_urls:
            logger.debug("[js_analyzer] No JS files to analyze")
            return result

        logger.info(f"[js_analyzer] Analyzing {len(js_urls)} JS files")

        # Fetch all JS files concurrently
        fetch_tasks = [self._fetch_js(url) for url in js_urls]
        responses = await asyncio.gather(*fetch_tasks, return_exceptions=True)

        known_endpoints = {
            ep.url.split("?")[0].rstrip("/")
            for ep in (getattr(crawl_result, "endpoints", []) or [])
        }
        base_host = _extract_host(crawl_result.seed_url if hasattr(crawl_result, "seed_url") else "")

        for url, response in zip(js_urls, responses):
            if isinstance(response, Exception):
                result.errors.append(f"{url}: {response}")
                continue
            if not response:
                continue

            body = response.get("body", "") or ""
            if not body:
                continue

            result.files_analyzed += 1
            result.total_bytes_analyzed += len(body)

            self._extract_hidden_endpoints(body, url, known_endpoints, base_host, result)
            self._extract_secrets(body, url, result)
            self._extract_graphql(body, url, result)
            self._extract_role_checks(body, result)
            self._extract_feature_flags(body, result)
            self._extract_internal_urls(body, result)

        logger.info(
            f"[js_analyzer] Done: {result.files_analyzed} files, "
            f"{len(result.hidden_endpoints)} hidden endpoints, "
            f"{len(result.secrets)} secrets, "
            f"{len(result.graphql_operations)} GQL ops"
        )
        return result

    # ── Private: collection ───────────────────────────────────────────────────

    def _collect_js_urls(self, crawl_result: "CrawlResult") -> list[str]:
        """Gather all JS file URLs from crawl result."""
        js_urls: list[str] = []
        seen: set[str] = set()

        endpoints = getattr(crawl_result, "endpoints", []) or []
        for ep in endpoints:
            url = getattr(ep, "url", None) or (ep.get("url", "") if isinstance(ep, dict) else "")
            if not url:
                continue
            path = url.split("?")[0].lower()
            if path.endswith(".js") and url not in seen:
                # Skip node_modules, known analytics/vendor scripts
                if not any(skip in path for skip in
                           ("/node_modules/", "google-analytics", "gtag", "fbevents",
                            "hotjar", "intercom", "segment.io", "mixpanel")):
                    seen.add(url)
                    js_urls.append(url)

        # Also check `src` attributes collected as non-endpoint resources
        # (NativeCrawler collects all src= URLs as endpoints with method=GET)

        return js_urls[:self.MAX_JS_FILES]

    async def _fetch_js(self, url: str) -> Optional[dict]:
        """Fetch a single JS file."""
        try:
            from aegis.engine.runtime.http_engine import HTTPRequest
            req = HTTPRequest(
                method="GET",
                url=url,
                headers={"Accept": "application/javascript, */*"},
                timeout=float(self.REQUEST_TIMEOUT),
            )
            resp = await self.http_engine.send(req)
            body = getattr(resp, "body", "") or ""
            if len(body) > self.MAX_JS_SIZE_BYTES:
                logger.debug(f"[js_analyzer] Skip {url} — too large ({len(body)} bytes)")
                return None
            return {"url": url, "body": body}
        except Exception as e:
            logger.debug(f"[js_analyzer] Fetch error {url}: {e}")
            return None

    # ── Private: extraction ───────────────────────────────────────────────────

    def _extract_hidden_endpoints(
        self,
        body: str,
        file_url: str,
        known_endpoints: set[str],
        base_host: str,
        result: JSAnalysisResult,
    ) -> None:
        """Find API routes in JS code not present in crawl results."""
        found: set[str] = set()

        for pattern in (_API_ROUTE_RE, _API_PATH_LITERAL):
            for m in pattern.finditer(body):
                path = m.group(1).strip("`'\"")
                if not path or not path.startswith("/"):
                    continue
                path = path.split("?")[0].rstrip("/") or "/"
                full = base_host.rstrip("/") + path if base_host else path
                if full not in known_endpoints and path not in found:
                    found.add(path)
                    # Infer method from surrounding context (20 chars before match)
                    ctx_start = max(0, m.start() - 100)
                    ctx = body[ctx_start:m.end() + 30].lower()
                    method = "GET"
                    for verb in ("post", "put", "patch", "delete"):
                        if verb in ctx:
                            method = verb.upper()
                            break
                    result.hidden_endpoints.append(HiddenEndpoint(
                        url=full,
                        method=method,
                        source_file=file_url,
                        context=ctx[:120],
                    ))

    def _extract_secrets(self, body: str, file_url: str, result: JSAnalysisResult) -> None:
        """Find hardcoded secrets and env var leaks."""
        for m in _SECRET_RE.finditer(body):
            key_name = m.group(0).split("=")[0].split(":")[0].strip()[:40]
            value = m.group(1)[:60]
            if _is_placeholder(value):
                continue
            result.secrets.append(JSSecret(
                file_url=file_url,
                secret_type="hardcoded",
                key_name=key_name,
                value_preview=value[:20] + ("..." if len(value) > 20 else ""),
                line_context=body[max(0, m.start()-20):m.end()+20][:120],
            ))

        for m in _JWT_RE.finditer(body):
            jwt = m.group(1)
            result.secrets.append(JSSecret(
                file_url=file_url,
                secret_type="jwt",
                key_name="hardcoded_jwt",
                value_preview=jwt[:20] + "...",
                line_context=body[max(0, m.start()-10):m.end()+10][:120],
            ))

        for m in _ENV_VAR_RE.finditer(body):
            key = m.group(1)
            val = m.group(2)
            if not _is_placeholder(val):
                result.secrets.append(JSSecret(
                    file_url=file_url,
                    secret_type="env_var",
                    key_name=key,
                    value_preview=val[:20] + ("..." if len(val) > 20 else ""),
                    line_context=body[max(0, m.start()-10):m.end()+10][:120],
                ))

    def _extract_graphql(self, body: str, file_url: str, result: JSAnalysisResult) -> None:
        """Extract GraphQL operations from JS code."""
        for m in _GRAPHQL_OP_RE.finditer(body):
            op_type = m.group(1).lower()
            op_name = m.group(2)
            body_fragment = m.group(3)
            # Extract field names from the body
            fields = re.findall(r"\b(\w+)\s*(?:\([^)]*\))?\s*\{", body_fragment)
            fields = [f for f in fields if len(f) > 1 and f not in
                      ("on", "query", "mutation", "subscription", "fragment")][:10]
            result.graphql_operations.append(GraphQLOperation(
                operation_type=op_type,
                name=op_name,
                fields=fields,
                source_file=file_url,
            ))

    def _extract_role_checks(self, body: str, result: JSAnalysisResult) -> None:
        """Find client-side role/permission checks (may not be replicated server-side)."""
        for m in _ROLE_CHECK_RE.finditer(body):
            role = m.group(1).strip("\"'`").strip()
            if role and role not in result.role_checks and len(role) < 50:
                result.role_checks.append(role)

    def _extract_feature_flags(self, body: str, result: JSAnalysisResult) -> None:
        """Find feature flags that may gate privileged features."""
        for m in _FEATURE_FLAG_RE.finditer(body):
            name = m.group(1)
            enabled = m.group(2).lower() in ("true", "1")
            entry = {"flag": name, "enabled": enabled}
            if entry not in result.feature_flags:
                result.feature_flags.append(entry)

    def _extract_internal_urls(self, body: str, result: JSAnalysisResult) -> None:
        """Find hardcoded internal service URLs (SSRF targets)."""
        for m in _INTERNAL_URL_RE.finditer(body):
            url = m.group(1)
            if url not in result.internal_urls:
                result.internal_urls.append(url)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _is_placeholder(value: str) -> bool:
    """Detect fake/placeholder secrets."""
    low = value.lower()
    return any(p in low for p in (
        "placeholder", "your_", "xxx", "changeme", "example",
        "xxxxxxxx", "00000000", "test", "dummy", "fake",
    ))


def _extract_host(url: str) -> str:
    """Extract scheme+host from URL."""
    if not url:
        return ""
    m = re.match(r"(https?://[^/]+)", url)
    return m.group(1) if m else ""
