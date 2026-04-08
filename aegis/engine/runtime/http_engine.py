"""Native HTTP Engine - direct HTTP execution with world model integration.

Role: Primary Runtime.

Replaces curl subprocess shelling with native Python HTTP. Every request
automatically flows through World Model observation for continuous learning.

The key insight: if you shell out to curl, you lose:
    - Structured response objects (headers, timing, body parsed)
    - Automatic world model feeding
    - Session/cookie management per role
    - Semantic diff capability (need HTTPResponse objects)

This engine provides:
    - send() → HTTPExchange (world model native format)
    - send_as(role, ...) → also feeds auth boundary graph
    - Automatic rate limiting, circuit breaking, scope enforcement
    - Session management via SessionManager
    - Every exchange fed to WorldModel.observe_exchange() + observe_access()

External tools (sqlmap, nuclei) still go through ToolRunner. This is for
the *reasoning pipeline's own* HTTP requests.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import time
import json
import urllib.parse
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from typing import Callable, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from aegis.core.world_model import WorldModel
    from aegis.core.world_model.app_state_model import HTTPExchange

logger = logging.getLogger("aegis.http_engine")


@dataclass
class HTTPRequest:
    """A structured HTTP request."""
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    timeout: float = 15.0
    follow_redirects: bool = True
    role: str = ""  # Auth role context (for auth boundary graph)

    @property
    def host(self) -> str:
        parsed = urllib.parse.urlparse(self.url)
        return parsed.hostname or ""

    @property
    def path(self) -> str:
        parsed = urllib.parse.urlparse(self.url)
        return parsed.path or "/"


@dataclass
class HTTPResponse:
    """A structured HTTP response — richer than ToolResult."""
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    response_time_ms: float = 0.0
    content_type: str = ""
    content_length: int = 0
    url: str = ""  # Final URL (after redirects)
    error: str = ""

    def to_semantic_differ_response(self):
        """Convert to SemanticDiffer's HTTPResponse format."""
        from aegis.core.reasoning.semantic_differ import HTTPResponse as SDResponse
        return SDResponse(
            status_code=self.status_code,
            headers=self.headers,
            body=self.body,
            response_time_ms=self.response_time_ms,
            content_type=self.content_type,
        )


class HTTPEngine:
    """Native HTTP engine with world model integration.

    Usage:
        engine = HTTPEngine(scope_enforcer, world_model=wm)
        
        # Simple request
        resp = await engine.send(HTTPRequest("GET", "https://target.com/api/users"))
        # world_model.observe_exchange() called automatically
        
        # Role-aware request
        resp = await engine.send_as("admin", HTTPRequest("GET", "https://target.com/admin"))
        # world_model.observe_access("admin", ...) also called
        
        # Differential pair (benign + exploit)
        benign, exploit = await engine.send_differential(
            endpoint="https://target.com/search",
            parameter="q",
            benign_value="hello",
            exploit_value="' OR 1=1--",
        )
    """

    def __init__(self, scope_enforcer, world_model: WorldModel = None,
                 rate_limit: float = 1.0, max_rps: int = 1):
        self.scope = scope_enforcer
        self.world_model = world_model
        self._rate_limit = rate_limit
        self._max_rps = max_rps
        self._last_request: dict[str, float] = {}
        self._failure_count: dict[str, int] = {}
        self._exchange_count = 0

        # Session state per role
        from aegis.core.session_manager import SessionManager
        self.sessions = SessionManager()

        # SSL context (permissive for security testing)
        self._ssl_ctx = ssl.create_default_context()
        self._ssl_ctx.check_hostname = False
        self._ssl_ctx.verify_mode = ssl.CERT_NONE

        # Callbacks for observation
        self._on_exchange: list[Callable] = []
        if world_model:
            self._on_exchange.append(self._feed_world_model)

    def add_observer(self, callback: Callable) -> None:
        """Register a callback invoked on every HTTP exchange."""
        self._on_exchange.append(callback)

    # ── Primary send method ──────────────────────────────────────────────

    async def send(self, request: HTTPRequest) -> HTTPResponse:
        """Send an HTTP request and return a structured response.

        Every exchange is automatically fed to the world model.
        """
        # Scope check
        if not self.scope.is_url_allowed(request.url):
            return HTTPResponse(
                status_code=0,
                error=f"BLOCKED: URL {request.url} is out of scope",
            )

        # Rate limit
        await self._rate_limit_wait(request.host)

        # Circuit breaker
        if self._is_circuit_open(request.host):
            return HTTPResponse(
                status_code=0,
                error=f"CIRCUIT OPEN: Host {request.host} has too many failures",
            )

        # Execute request
        response = await self._execute(request)
        self._exchange_count += 1

        # Feed observers (world model, etc.)
        for callback in self._on_exchange:
            try:
                callback(request, response)
            except Exception as e:
                logger.debug(f"Observer callback failed: {e}")

        return response

    async def send_as(self, role: str, request: HTTPRequest) -> HTTPResponse:
        """Send request in the context of a specific auth role.

        Automatically applies role session (cookies, tokens, headers)
        and feeds world_model.observe_access() with role context.
        """
        request.role = role

        # Apply session state
        session = self.sessions.get_session(role)
        if session:
            for k, v in session.headers.items():
                if k not in request.headers:
                    request.headers[k] = v
            if session.cookies:
                existing = request.headers.get("Cookie", "")
                cookies = "; ".join(f"{k}={v}" for k, v in session.cookies.items())
                request.headers["Cookie"] = f"{existing}; {cookies}" if existing else cookies

        response = await self.send(request)

        # Feed auth boundary graph
        if self.world_model:
            try:
                self.world_model.observe_access(
                    role=role,
                    endpoint=request.path,
                    method=request.method,
                    status=response.status_code,
                    response_body=response.body[:500],
                )
            except Exception as e:
                logger.debug(f"Auth observation failed: {e}")

        # Update session from response (new cookies, tokens)
        if session and response.headers:
            set_cookie = response.headers.get("Set-Cookie", "")
            if set_cookie:
                self.sessions.update_cookies_from_header(role, set_cookie)

        return response

    # ── Differential testing ─────────────────────────────────────────────

    async def send_differential(self, endpoint: str, parameter: str,
                                  benign_value: str, exploit_value: str,
                                  method: str = "GET",
                                  headers: dict[str, str] = None,
                                  role: str = "") -> tuple[HTTPResponse, HTTPResponse]:
        """Send a benign + exploit request pair for differential analysis."""
        headers = headers or {}

        benign_req = self._build_param_request(
            endpoint, parameter, benign_value, method, headers
        )
        exploit_req = self._build_param_request(
            endpoint, parameter, exploit_value, method, headers
        )

        if role:
            benign_resp = await self.send_as(role, benign_req)
            await asyncio.sleep(1.0 / self._max_rps)
            exploit_resp = await self.send_as(role, exploit_req)
        else:
            benign_resp = await self.send(benign_req)
            await asyncio.sleep(1.0 / self._max_rps)
            exploit_resp = await self.send(exploit_req)

        return benign_resp, exploit_resp

    # ── Batch operations ─────────────────────────────────────────────────

    async def probe_endpoints(self, urls: list[str],
                                method: str = "GET",
                                role: str = "") -> list[HTTPResponse]:
        """Probe multiple endpoints — used for auth boundary mapping."""
        responses = []
        for url in urls:
            req = HTTPRequest(method=method, url=url)
            if role:
                resp = await self.send_as(role, req)
            else:
                resp = await self.send(req)
            responses.append(resp)
        return responses

    # ── Internal execution ───────────────────────────────────────────────

    async def _execute(self, request: HTTPRequest) -> HTTPResponse:
        """Execute HTTP request using urllib (stdlib, no deps)."""
        try:
            # Build request
            req = urllib.request.Request(
                request.url,
                method=request.method,
                headers=request.headers,
                data=request.body.encode("utf-8") if request.body else None,
            )

            # Default headers
            if "User-Agent" not in request.headers:
                req.add_header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
            if "Accept" not in request.headers:
                req.add_header("Accept", "*/*")

            start = time.time()

            # Run in thread pool to avoid blocking
            loop = asyncio.get_event_loop()
            resp = await asyncio.wait_for(
                loop.run_in_executor(
                    None,
                    lambda: urllib.request.urlopen(req, timeout=request.timeout, context=self._ssl_ctx)
                ),
                timeout=request.timeout + 2,
            )

            elapsed_ms = (time.time() - start) * 1000

            # Parse response
            resp_headers = dict(resp.headers)
            body_bytes = resp.read()
            body = body_bytes.decode("utf-8", errors="replace")

            # Cap body size
            if len(body) > 100_000:
                body = body[:100_000] + "\n...[TRUNCATED]"

            result = HTTPResponse(
                status_code=resp.status,
                headers=resp_headers,
                body=body,
                response_time_ms=elapsed_ms,
                content_type=resp_headers.get("Content-Type", ""),
                content_length=len(body_bytes),
                url=resp.url,
            )

            # Success → reset circuit breaker
            self._failure_count[request.host] = 0
            return result

        except urllib.error.HTTPError as e:
            elapsed_ms = (time.time() - start) * 1000
            # HTTP errors (4xx, 5xx) are still valid responses
            try:
                error_body = e.read().decode("utf-8", errors="replace")[:50_000]
            except Exception:
                error_body = ""

            result = HTTPResponse(
                status_code=e.code,
                headers=dict(e.headers) if e.headers else {},
                body=error_body,
                response_time_ms=elapsed_ms,
                content_type=e.headers.get("Content-Type", "") if e.headers else "",
                content_length=len(error_body),
                url=request.url,
            )
            return result

        except urllib.error.URLError as e:
            elapsed_ms = (time.time() - start) * 1000 if 'start' in dir() else 0
            self._record_failure(request.host)
            return HTTPResponse(
                status_code=0,
                response_time_ms=elapsed_ms,
                error=f"Connection error: {e.reason}",
                url=request.url,
            )

        except asyncio.TimeoutError:
            self._record_failure(request.host)
            return HTTPResponse(
                status_code=0,
                error=f"Timeout after {request.timeout}s",
                url=request.url,
            )

        except Exception as e:
            self._record_failure(request.host)
            return HTTPResponse(
                status_code=0,
                error=f"Request failed: {e}",
                url=request.url,
            )

    # ── World model observation ──────────────────────────────────────────

    def _feed_world_model(self, request: HTTPRequest, response: HTTPResponse) -> None:
        """Feed an HTTP exchange to the world model."""
        if not self.world_model or response.status_code == 0:
            return

        from aegis.core.world_model.app_state_model import HTTPExchange

        exchange = HTTPExchange(
            url=request.url,
            method=request.method,
            status_code=response.status_code,
            request_headers=request.headers,
            response_headers=response.headers,
            response_body=response.body[:2000],
            content_type=response.content_type,
            content_length=response.content_length,
        )

        self.world_model.observe_exchange(exchange)

    # ── Rate limiting + circuit breaker ──────────────────────────────────

    async def _rate_limit_wait(self, host: str) -> None:
        last = self._last_request.get(host, 0)
        wait = self._rate_limit - (time.time() - last)
        if wait > 0:
            await asyncio.sleep(wait)
        self._last_request[host] = time.time()

    def _record_failure(self, host: str) -> None:
        self._failure_count[host] = self._failure_count.get(host, 0) + 1

    def _is_circuit_open(self, host: str) -> bool:
        return self._failure_count.get(host, 0) >= 5

    # ── Helper ───────────────────────────────────────────────────────────

    def _build_param_request(self, endpoint: str, parameter: str,
                               value: str, method: str,
                               headers: dict[str, str]) -> HTTPRequest:
        """Build a request with a parameter value."""
        if method.upper() == "GET":
            sep = "&" if "?" in endpoint else "?"
            encoded = urllib.parse.quote(value, safe="")
            url = f"{endpoint}{sep}{parameter}={encoded}"
            return HTTPRequest(method="GET", url=url, headers=dict(headers))
        else:
            encoded = urllib.parse.quote(value, safe="")
            body = f"{parameter}={encoded}"
            h = dict(headers)
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
            return HTTPRequest(method=method, url=endpoint, headers=h, body=body)

    def get_stats(self) -> dict:
        return {
            "total_exchanges": self._exchange_count,
            "sessions": self.sessions.get_stats(),
            "circuit_breaker_open": [h for h, c in self._failure_count.items() if c >= 5],
        }
