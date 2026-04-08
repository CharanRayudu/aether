"""Native Crawler — Active HTTP exploration that feeds the WorldModel directly.

This replaces the subprocess recon pipeline (subfinder+httpx+katana+gospider)
for the reasoning layer's own observation needs. External tools are still
valuable for discovery (finding subdomains, large-scale scanning), but
the reasoning system needs its OWN view of the target — structured, typed,
and directly wired to the WorldModel.

What this does that subprocess tools cannot:
    - Every request feeds WorldModel.observe_exchange() in real-time
    - Discovers STATE TRANSITIONS (login→session, cart→checkout→payment)
    - Detects AUTH BOUNDARIES (same URL, different roles → different responses)
    - Extracts DATA FLOWS (which parameters end up in which response fields)
    - Understands RESPONSE SEMANTICS (not just "200 OK", but "returned 3 users")
    - Detects API SCHEMA (infers field names, types, resource models from JSON)

Replaces subprocess discovery tools (subfinder, katana, gospider) as the primary
observation layer. External discovery tools are optional adapters run only when
available — recon_agent._run_tool_adapters() handles that path.
A replacement for: "parse katana output and hope LLM understands it."

Usage:
    crawler = NativeCrawler(http_engine, world_model, scope_enforcer)
    result = await crawler.crawl("https://api.example.com", max_depth=3)
    # world_model is now populated — ready for HypothesisGenerator
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from aegis.core.http_engine import HTTPEngine
    from aegis.core.world_model import WorldModel
    from aegis.core.scope import ScopeEnforcer

logger = logging.getLogger("aegis.observe.crawler")

# ── Regex patterns for endpoint discovery ───────────────────────────────
_HREF_RE = re.compile(r'href=["\']([^"\'>\s]+)["\']', re.IGNORECASE)
_SRC_RE  = re.compile(r'src=["\']([^"\'>\s]+)["\']', re.IGNORECASE)
_ACTION_RE = re.compile(r'action=["\']([^"\'>\s]+)["\']', re.IGNORECASE)
_INPUT_RE  = re.compile(
    r'<input[^>]+name=["\']([^"\']+)["\'][^>]*(?:type=["\']([^"\']+)["\'])?',
    re.IGNORECASE,
)
_JS_FETCH_RE  = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|delete|patch)|\.(?:get|post|put|delete|patch))\s*\(\s*['"` ]([^'"` ]+)['"` ]""",
    re.IGNORECASE,
)
_JS_URL_RE = re.compile(
    r"""['"`](/(?:api|v\d|graphql|rest|rpc|admin)[^'"` \s]{0,120})['"`]""",
    re.IGNORECASE,
)
_OPENAPI_PATHS = [
    "/openapi.json", "/swagger.json", "/api-docs", "/api/swagger.json",
    "/swagger/v1/swagger.json", "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/.well-known/openapi.json",
]


@dataclass
class DiscoveredEndpoint:
    """An endpoint discovered during crawling."""
    url: str
    method: str = "GET"
    parameters: list[str] = field(default_factory=list)     # Query/body param names
    source: str = ""                                          # Where we found it
    requires_auth: Optional[bool] = None                     # None = unknown
    status_code: int = 0
    content_type: str = ""
    response_length: int = 0
    is_api: bool = False
    resource_type: str = ""       # "user", "order", "product" etc. (inferred)
    has_id_pattern: bool = False  # /users/{id}, /orders/123


@dataclass
class DiscoveredForm:
    """A form discovered in an HTML page."""
    action_url: str
    method: str
    fields: list[str]
    source_url: str
    enctype: str = "application/x-www-form-urlencoded"


@dataclass
class CrawlResult:
    """Structured output of a native crawl session."""
    seed_url: str
    base_host: str
    endpoints: list[DiscoveredEndpoint] = field(default_factory=list)
    forms: list[DiscoveredForm] = field(default_factory=list)
    tech_stack: list[str] = field(default_factory=list)
    api_schema: dict = field(default_factory=dict)     # OpenAPI schema if found
    state_hints: list[str] = field(default_factory=list)  # Workflow patterns observed
    total_requests: int = 0
    duration_ms: float = 0.0
    errors: list[str] = field(default_factory=list)

    @property
    def api_endpoints(self) -> list[DiscoveredEndpoint]:
        return [e for e in self.endpoints if e.is_api]

    @property
    def endpoints_with_ids(self) -> list[DiscoveredEndpoint]:
        return [e for e in self.endpoints if e.has_id_pattern]

    def to_recon_data(self) -> dict:
        """Convert to the recon_data format the orchestrator expects."""
        return {
            "endpoints": [
                {
                    "url": e.url,
                    "method": e.method,
                    "parameters": e.parameters,
                    "status_code": e.status_code,
                    "content_type": e.content_type,
                    "is_api": e.is_api,
                    "requires_auth": e.requires_auth,
                    "has_id_pattern": e.has_id_pattern,
                    "resource_type": e.resource_type,
                }
                for e in self.endpoints
            ],
            "forms": [
                {
                    "action": f.action_url,
                    "method": f.method,
                    "fields": f.fields,
                    "source": f.source_url,
                }
                for f in self.forms
            ],
            "tech_stack": self.tech_stack,
            "api_schema": self.api_schema,
            "state_hints": self.state_hints,
        }


class NativeCrawler:
    """Active HTTP crawler that feeds the WorldModel in real-time.

    Observe first, model continuously, hypothesize from structure —
    not from tool output summaries.
    """

    # ID-like path patterns: /users/123, /orders/abc-123-xyz
    _ID_PATTERN_RE = re.compile(
        r"/(?:\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[a-zA-Z0-9_-]{8,36})(?:/|$)"
    )
    # Resource name heuristics
    _RESOURCE_RE = re.compile(
        r"/(?:api/(?:v\d+/)?)?([a-z_-]+)(?:/|\?|$)", re.IGNORECASE
    )
    # Tech stack detection patterns: (header/body pattern → tech label)
    _TECH_PATTERNS: list[tuple[str, str]] = [
        ("X-Powered-By: Express",         "Express.js"),
        ("X-Powered-By: PHP",             "PHP"),
        ("Server: nginx",                  "nginx"),
        ("Server: Apache",                 "Apache"),
        ("X-Generator: Django",            "Django"),
        ('"laravel_session"',              "Laravel"),
        ('"csrftoken"',                    "Django"),
        ("__Host-next-auth",               "Next.js"),
        ("x-rails-",                       "Ruby on Rails"),
        ("X-Powered-By: ASP.NET",         "ASP.NET"),
        ("wp-content",                     "WordPress"),
        ("Struts",                         "Apache Struts"),
        ('"graphql"',                      "GraphQL"),
        ('"__typename"',                   "GraphQL"),
        ("application/grpc",               "gRPC"),
    ]

    def __init__(
        self,
        http_engine: "HTTPEngine",
        world_model: "WorldModel",
        scope_enforcer: "ScopeEnforcer",
        max_concurrent: int = 5,
        request_delay_ms: float = 300.0,
    ):
        self.http = http_engine
        self.world_model = world_model
        self.scope = scope_enforcer
        self.max_concurrent = max_concurrent
        self.request_delay_ms = request_delay_ms
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._visited: set[str] = set()
        self._queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()  # (url, depth)

    async def crawl(
        self,
        seed_url: str,
        max_depth: int = 3,
        max_urls: int = 200,
        role: str = "anonymous",
    ) -> CrawlResult:
        """Crawl from seed_url, feeding the WorldModel with every exchange.

        Args:
            seed_url:   Starting URL
            max_depth:  How deep to follow links (3 is usually enough for APIs)
            max_urls:   Safety cap on total requests
            role:       Auth role to use for initial crawl (add more via
                        auth_matrix.py for cross-role comparison)
        """
        start = time.time()
        parsed = urllib.parse.urlparse(seed_url)
        base_host = parsed.netloc
        result = CrawlResult(seed_url=seed_url, base_host=base_host)

        self._visited.clear()
        await self._queue.put((seed_url, 0))

        # First: check for OpenAPI/Swagger schema
        schema = await self._probe_openapi(seed_url, base_host)
        if schema:
            result.api_schema = schema
            await self._endpoints_from_openapi(schema, seed_url, result)
            logger.info(f"[crawler] OpenAPI schema found: {len(result.endpoints)} endpoints")

        tasks: list[asyncio.Task] = []
        while (not self._queue.empty() or tasks) and result.total_requests < max_urls:
            # Launch up to max_concurrent tasks
            while not self._queue.empty() and len(tasks) < self.max_concurrent:
                url, depth = await self._queue.get()
                if url in self._visited or depth > max_depth:
                    continue
                if not self.scope.is_url_allowed(url):
                    continue
                self._visited.add(url)
                task = asyncio.create_task(
                    self._crawl_url(url, depth, role, result, base_host)
                )
                tasks.append(task)

            if not tasks:
                break

            # Wait for first batch to complete
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            tasks = list(pending)
            for t in done:
                if t.exception():
                    logger.debug(f"[crawler] task error: {t.exception()}")

            await asyncio.sleep(self.request_delay_ms / 1000.0)

        result.duration_ms = (time.time() - start) * 1000
        result.total_requests = len(self._visited)

        # Deduplicate endpoints by normalized URL
        seen_urls: set[str] = set()
        unique: list[DiscoveredEndpoint] = []
        for ep in result.endpoints:
            norm = self._normalize_url(ep.url)
            if norm not in seen_urls:
                seen_urls.add(norm)
                unique.append(ep)
        result.endpoints = unique

        logger.info(
            f"[crawler] Done: {result.total_requests} requests, "
            f"{len(result.endpoints)} endpoints, "
            f"{len(result.forms)} forms, "
            f"tech: {result.tech_stack}"
        )
        return result

    async def _crawl_url(
        self,
        url: str,
        depth: int,
        role: str,
        result: CrawlResult,
        base_host: str,
    ) -> None:
        """Fetch a single URL, parse it, feed WorldModel, queue discovered links."""
        try:
            async with self._semaphore:
                from aegis.core.http_engine import HTTPRequest
                req = HTTPRequest(
                    method="GET",
                    url=url,
                    headers={"Accept": "text/html,application/json,*/*"},
                    role=role,
                )
                resp = await self.http.send(req)
        except Exception as exc:
            result.errors.append(f"{url}: {exc}")
            return

        if not resp or resp.error:
            return

        # ── Tech stack detection ─────────────────────────────────────────
        resp_text = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        resp_text += "\n" + (resp.body[:2000] if resp.body else "")
        for pattern, tech in self._TECH_PATTERNS:
            if pattern.lower() in resp_text.lower() and tech not in result.tech_stack:
                result.tech_stack.append(tech)

        # ── Record endpoint ──────────────────────────────────────────────
        parsed_url = urllib.parse.urlparse(url)
        params = list(urllib.parse.parse_qs(parsed_url.query).keys())
        is_api = self._is_api_endpoint(url, resp)
        has_id = bool(self._ID_PATTERN_RE.search(parsed_url.path))
        resource = self._infer_resource_type(parsed_url.path)

        ep = DiscoveredEndpoint(
            url=url,
            method="GET",
            parameters=params,
            source="crawl",
            requires_auth=(resp.status_code in (401, 403)),
            status_code=resp.status_code,
            content_type=resp.headers.get("content-type", ""),
            response_length=len(resp.body or ""),
            is_api=is_api,
            resource_type=resource,
            has_id_pattern=has_id,
        )
        result.endpoints.append(ep)

        # ── Feed WorldModel ──────────────────────────────────────────────
        if self.world_model:
            try:
                from aegis.core.world_model.app_state_model import HTTPExchange
                self.world_model.observe_exchange(HTTPExchange(
                    url=url,
                    method="GET",
                    status_code=resp.status_code,
                    response_body=resp.body[:4000] if resp.body else "",
                    response_headers=resp.headers,
                    response_time_ms=getattr(resp, "elapsed_ms", 0.0),
                ))
            except Exception:
                pass

        # ── Detect state hints ───────────────────────────────────────────
        self._detect_state_hints(url, resp, result)

        # ── Parse for more URLs ──────────────────────────────────────────
        if depth < 10 and resp.body:
            ct = ep.content_type.lower()
            if "html" in ct:
                new_urls = self._extract_from_html(resp.body, url, base_host)
                new_forms = self._extract_forms(resp.body, url, base_host)
                result.forms.extend(new_forms)
                for u in new_urls:
                    if u not in self._visited:
                        await self._queue.put((u, depth + 1))
                        # Also add discovered form targets as endpoints
                for form in new_forms:
                    form_ep = DiscoveredEndpoint(
                        url=form.action_url,
                        method=form.method.upper(),
                        parameters=form.fields,
                        source="form",
                        is_api=False,
                    )
                    result.endpoints.append(form_ep)

            elif "javascript" in ct or url.endswith(".js"):
                new_urls = self._extract_from_js(resp.body, url, base_host)
                for u in new_urls:
                    if u not in self._visited:
                        await self._queue.put((u, depth + 1))

            elif "json" in ct and resp.status_code == 200:
                # JSON API response — infer resource schema for WorldModel
                self._extract_from_json(resp.body, url, result)

    # ── OpenAPI / Swagger ─────────────────────────────────────────────

    async def _probe_openapi(self, base_url: str, host: str) -> Optional[dict]:
        """Check well-known OpenAPI paths. Returns schema dict or None."""
        base = f"{urllib.parse.urlparse(base_url).scheme}://{host}"
        for path in _OPENAPI_PATHS:
            try:
                from aegis.core.http_engine import HTTPRequest
                req = HTTPRequest(method="GET", url=base + path, timeout=8.0)
                resp = await self.http.send(req)
                if resp and resp.status_code == 200 and resp.body:
                    data = json.loads(resp.body)
                    if "paths" in data or "swagger" in data or "openapi" in data:
                        logger.info(f"[crawler] OpenAPI schema at {path}")
                        return data
            except Exception:
                pass
        return None

    async def _endpoints_from_openapi(
        self, schema: dict, base_url: str, result: CrawlResult
    ) -> None:
        """Extract every endpoint from an OpenAPI schema."""
        base_parsed = urllib.parse.urlparse(base_url)
        base = f"{base_parsed.scheme}://{base_parsed.netloc}"
        paths = schema.get("paths", {})
        for path, methods in paths.items():
            for method, spec in methods.items():
                if method.upper() not in ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
                    continue
                params = []
                for param in spec.get("parameters", []):
                    if isinstance(param, dict):
                        params.append(param.get("name", ""))
                full_url = base + path
                ep = DiscoveredEndpoint(
                    url=full_url,
                    method=method.upper(),
                    parameters=params,
                    source="openapi",
                    is_api=True,
                    has_id_pattern=bool(self._ID_PATTERN_RE.search(path)),
                    resource_type=self._infer_resource_type(path),
                )
                result.endpoints.append(ep)

    # ── HTML Parsing ──────────────────────────────────────────────────

    def _extract_from_html(
        self, html: str, source_url: str, base_host: str
    ) -> list[str]:
        """Extract and normalize all URLs from HTML."""
        urls: list[str] = []
        for pattern in (_HREF_RE, _SRC_RE, _ACTION_RE):
            for match in pattern.finditer(html):
                raw = match.group(1)
                normalized = self._resolve_url(raw, source_url, base_host)
                if normalized:
                    urls.append(normalized)
        # Also check inline JS
        urls.extend(self._extract_from_js(html, source_url, base_host))
        return list(set(urls))

    def _extract_forms(
        self, html: str, source_url: str, base_host: str
    ) -> list[DiscoveredForm]:
        """Extract forms with their fields and action URLs."""
        forms: list[DiscoveredForm] = []
        # Match entire form blocks
        for form_match in re.finditer(
            r"<form([^>]*)>(.*?)</form>", html, re.IGNORECASE | re.DOTALL
        ):
            attrs = form_match.group(1)
            body = form_match.group(2)

            action_match = re.search(r'action=["\']([^"\']+)["\']', attrs, re.IGNORECASE)
            method_match = re.search(r'method=["\']([^"\']+)["\']', attrs, re.IGNORECASE)
            enctype_match = re.search(r'enctype=["\']([^"\']+)["\']', attrs, re.IGNORECASE)

            action = action_match.group(1) if action_match else source_url
            method = method_match.group(1).upper() if method_match else "GET"
            enctype = enctype_match.group(1) if enctype_match else "application/x-www-form-urlencoded"

            fields = [m.group(1) for m in _INPUT_RE.finditer(body)]
            # Also grab select, textarea names
            fields += re.findall(
                r'<(?:select|textarea)[^>]+name=["\']([^"\']+)["\']', body, re.IGNORECASE
            )

            action_url = self._resolve_url(action, source_url, base_host) or source_url
            if action_url and fields:
                forms.append(DiscoveredForm(
                    action_url=action_url,
                    method=method,
                    fields=fields,
                    source_url=source_url,
                    enctype=enctype,
                ))
        return forms

    # ── JS Parsing ────────────────────────────────────────────────────

    def _extract_from_js(
        self, js: str, source_url: str, base_host: str
    ) -> list[str]:
        """Extract API endpoint strings from JavaScript source."""
        urls: list[str] = []
        for pattern in (_JS_FETCH_RE, _JS_URL_RE):
            for match in pattern.finditer(js):
                raw = match.group(1)
                # Skip relative non-path strings
                if raw.startswith("//") or raw.startswith("http"):
                    normalized = self._resolve_url(raw, source_url, base_host)
                elif raw.startswith("/"):
                    normalized = self._resolve_url(raw, source_url, base_host)
                else:
                    continue
                if normalized:
                    urls.append(normalized)
        return list(set(urls))

    # ── JSON API Response Analysis ────────────────────────────────────

    def _extract_from_json(
        self, body: str, url: str, result: CrawlResult
    ) -> None:
        """Infer resource schema from a JSON API response."""
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            return
        # Detect resource IDs for IDOR candidate flagging
        self._find_ids_in_json(data, url, result)

    def _find_ids_in_json(self, obj, url: str, result: CrawlResult) -> None:
        """Recursively find ID fields in JSON — IDOR signal."""
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k.lower() in ("id", "user_id", "account_id", "order_id", "uid") and v:
                    # Mark the endpoint as having IDOR potential
                    for ep in result.endpoints:
                        if ep.url == url:
                            ep.has_id_pattern = True
                    break
            for v in obj.values():
                self._find_ids_in_json(v, url, result)
        elif isinstance(obj, list):
            for item in obj[:3]:  # Sample first 3
                self._find_ids_in_json(item, url, result)

    # ── State Hint Detection ──────────────────────────────────────────

    def _detect_state_hints(self, url: str, resp, result: CrawlResult) -> None:
        """Detect workflow/state clues in responses."""
        body_lower = (resp.body or "")[:3000].lower()
        path_lower = urllib.parse.urlparse(url).path.lower()

        state_keywords = {
            "checkout": "e-commerce checkout flow",
            "payment": "payment processing flow",
            "confirm": "confirmation step",
            "verify": "verification step",
            "token": "token-based flow",
            "step": "multi-step wizard",
            "wizard": "multi-step wizard",
            "signup": "registration flow",
            "onboard": "onboarding flow",
            "reset": "password reset flow",
            "invite": "invitation flow",
            "approval": "approval workflow",
        }
        for kw, desc in state_keywords.items():
            if kw in path_lower or kw in body_lower:
                if desc not in result.state_hints:
                    result.state_hints.append(desc)

    # ── Helpers ───────────────────────────────────────────────────────

    def _resolve_url(
        self, raw: str, source_url: str, base_host: str
    ) -> Optional[str]:
        """Resolve a raw URL string relative to source_url, enforce same-host."""
        if not raw or raw.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            return None
        try:
            full = urllib.parse.urljoin(source_url, raw)
            parsed = urllib.parse.urlparse(full)
            # Keep only same-host URLs
            if parsed.netloc and parsed.netloc != base_host:
                return None
            if not parsed.scheme.startswith("http"):
                return None
            # Strip fragment
            return urllib.parse.urlunparse(parsed._replace(fragment=""))
        except Exception:
            return None

    def _is_api_endpoint(self, url: str, resp) -> bool:
        ct = (resp.headers.get("content-type", "") if resp else "").lower()
        path = urllib.parse.urlparse(url).path.lower()
        return (
            "json" in ct or "graphql" in ct
            or "/api/" in path
            or "/graphql" in path
            or "/v1/" in path
            or "/v2/" in path
            or "/v3/" in path
            or "/rest/" in path
            or "/rpc/" in path
        )

    def _infer_resource_type(self, path: str) -> str:
        """Guess the resource type from the path (users, orders, products…)."""
        m = self._RESOURCE_RE.search(path)
        if m:
            noun = m.group(1).lower().rstrip("s")  # Simple singular
            if len(noun) > 2 and noun.isalpha():
                return noun
        return ""

    @staticmethod
    def _normalize_url(url: str) -> str:
        """Normalize URL for deduplication: strip trailing slash, sort params."""
        try:
            p = urllib.parse.urlparse(url)
            qs = urllib.parse.urlencode(
                sorted(urllib.parse.parse_qsl(p.query))
            )
            return urllib.parse.urlunparse(
                p._replace(query=qs, fragment="", path=p.path.rstrip("/") or "/")
            )
        except Exception:
            return url
