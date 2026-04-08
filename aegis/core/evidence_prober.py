"""Evidence-First Prober — Pre-probe endpoints before LLM analysis.

Inspired by BugTraceAI's DASTySAST pattern:
- LLM analysis is NEVER based on speculation
- Every endpoint is probed with reflection-detection strings first
- The LLM only sees ACTUAL evidence: reflected values, error patterns, timing anomalies
- "Could be vulnerable" responses are structurally impossible when you start with evidence

Probing categories:
1. Reflection detection — does user input appear in response?
2. Error oracle — does the app produce different errors for different inputs?
3. Timing oracle — does response time vary with input complexity?
4. Header injection — do injected headers appear in the response?
5. Parameter pollution — does duplicate param handling reveal state?
6. Content-type confusion — does changing content-type change behavior?
7. Verb tampering — does the server accept unexpected HTTP methods?
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlencode, urlparse, parse_qs, urljoin

logger = logging.getLogger("aegis.evidence_prober")


REFLECTION_CANARY = "a8f3k2m9"   # Unique string unlikely in real responses

TIMING_PAYLOADS = {
    "sqli_time": [
        "' AND SLEEP(3)-- -",
        "' AND (SELECT 3220 FROM (SELECT SLEEP(3))A)-- -",
        "1' WAITFOR DELAY '0:0:3'-- -",
        "' AND pg_sleep(3)-- -",
    ],
    "ssti_time": [
        "{{7*7}}",          # Jinja/Twig — check for "49" in response
        "${7*7}",           # Freemarker
        "<%= 7*7 %>",       # ERB
        "#{7*7}",           # Ruby
    ],
    "xxe_local": [
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><foo>&x;</foo>',
    ],
}

ERROR_PAYLOADS = [
    "'",                    # SQL single quote
    '"',                    # SQL double quote
    "\\",                   # Path traversal seed
    "../",                  # Path traversal
    "<",                    # HTML injection
    "${",                   # Template expression
    "{{",                   # Jinja/Twig template
    "%00",                  # Null byte
    "a" * 8192,             # Buffer overflow attempt
]

HEADER_INJECTION_TESTS = {
    "X-Forwarded-For": "127.0.0.1",
    "X-Real-IP": "127.0.0.1",
    "X-Originating-IP": "127.0.0.1",
    "X-Remote-IP": "127.0.0.1",
    "X-Remote-Addr": "127.0.0.1",
    "X-Client-IP": "127.0.0.1",
    "X-Host": "evil.com",
    "X-Forwarded-Host": "evil.com",
    "X-Original-URL": "/admin",
    "X-Rewrite-URL": "/admin",
    "Referer": "https://evil.com",
    "Origin": "https://evil.com",
}

HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
                "HEAD", "TRACE", "CONNECT", "PROPFIND", "LOCK"]


@dataclass
class ProbeResult:
    """Evidence collected from a single probe."""
    url: str
    parameter: str
    probe_type: str
    payload: str
    reflected: bool = False
    reflection_context: str = ""    # Where the reflection appeared (body/header/attr)
    error_triggered: bool = False
    error_type: str = ""            # sql_error, stack_trace, etc.
    timing_anomaly: bool = False
    baseline_ms: float = 0.0
    probed_ms: float = 0.0
    status_code: int = 200
    content_length: int = 0
    response_preview: str = ""


@dataclass
class EndpointEvidence:
    """All evidence collected for a single endpoint."""
    url: str
    method: str
    parameters: list[str]
    baseline_response: str = ""
    baseline_status: int = 200
    baseline_ms: float = 0.0
    probes: list[ProbeResult] = field(default_factory=list)
    reflected_params: list[str] = field(default_factory=list)
    error_params: list[str] = field(default_factory=list)
    timing_params: list[str] = field(default_factory=list)
    accepts_methods: list[str] = field(default_factory=list)
    header_injections: list[str] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    security_headers: dict = field(default_factory=dict)

    def to_llm_context(self) -> str:
        """Render evidence as structured context for LLM analysis.

        This replaces speculation with facts:
        - "The parameter 'name' reflects input verbatim in HTML body context"
        - "The parameter 'id' triggers SQL errors: [error text]"
        - "Response time increases by 3.2s with SLEEP(3) payload in 'id'"
        """
        lines = [f"=== ACTIVE PROBE RESULTS: {self.method} {self.url} ==="]
        lines.append(f"Baseline: HTTP {self.baseline_status}, {self.baseline_ms:.0f}ms, {len(self.baseline_response)} bytes")
        lines.append(f"Parameters tested: {', '.join(self.parameters) or 'none'}")
        lines.append("")

        if self.reflected_params:
            lines.append(f"[REFLECTION] Input reflected in response for: {', '.join(self.reflected_params)}")
            for p in self.probes:
                if p.reflected and p.reflection_context:
                    lines.append(f"  - {p.parameter}: reflected in {p.reflection_context}")
        else:
            lines.append("[REFLECTION] No input reflection detected")

        if self.error_params:
            lines.append(f"[ERROR ORACLE] Error responses triggered by: {', '.join(self.error_params)}")
            for p in self.probes:
                if p.error_triggered:
                    lines.append(f"  - {p.parameter} with '{p.payload[:30]}': {p.error_type}")
                    if p.response_preview:
                        lines.append(f"    Evidence: {p.response_preview[:200]}")
        else:
            lines.append("[ERROR ORACLE] No error responses triggered")

        if self.timing_params:
            lines.append(f"[TIMING] Timing anomalies detected in: {', '.join(self.timing_params)}")
            for p in self.probes:
                if p.timing_anomaly:
                    diff = p.probed_ms - p.baseline_ms
                    lines.append(f"  - {p.parameter}: +{diff:.0f}ms with payload '{p.payload[:40]}'")
        else:
            lines.append("[TIMING] No timing anomalies detected")

        if self.header_injections:
            lines.append(f"[HEADERS] Server trusts injected headers: {', '.join(self.header_injections)}")

        if self.accepts_methods:
            lines.append(f"[METHODS] Endpoint accepts: {', '.join(self.accepts_methods)}")

        if self.technologies:
            lines.append(f"[TECH] Detected: {', '.join(self.technologies)}")

        missing_headers = [h for h in ["Content-Security-Policy", "X-Frame-Options",
                                        "X-Content-Type-Options", "Strict-Transport-Security"]
                           if h not in self.security_headers]
        if missing_headers:
            lines.append(f"[HEADERS] Missing security headers: {', '.join(missing_headers)}")

        lines.append("")
        lines.append("INSTRUCTION: Base your vulnerability assessment ONLY on the evidence above.")
        lines.append("Do NOT speculate. If evidence is absent, state 'insufficient evidence'.")

        return "\n".join(lines)


class EvidenceFirstProber:
    """Pre-probes endpoints and collects structured evidence before LLM analysis.

    The LLM never analyzes a URL cold. It always receives:
    - Actual reflection evidence (where user input appears)
    - Actual error oracle results (what error strings appear)
    - Actual timing measurements (whether injection payloads cause delays)
    - Actual header behavior (which injected headers take effect)

    This eliminates the #1 false positive source: LLM guessing based on
    parameter names and URL patterns rather than actual application behavior.
    """

    def __init__(self, tool_runner, scope_enforcer):
        self.tool_runner = tool_runner
        self.scope = scope_enforcer

    async def probe_endpoint(self, url: str, method: str = "GET",
                              params: Optional[dict] = None,
                              headers: Optional[dict] = None) -> EndpointEvidence:
        """Probe a single endpoint and return all collected evidence."""
        parsed = urlparse(url)
        existing_params = parse_qs(parsed.query)
        all_params = {k: v[0] for k, v in existing_params.items()}
        if params:
            all_params.update(params)

        evidence = EndpointEvidence(
            url=url,
            method=method,
            parameters=list(all_params.keys()),
        )

        # 1. Baseline request
        baseline = await self._send_request(url, method, all_params, headers or {})
        if baseline:
            evidence.baseline_response = baseline.get("body", "")
            evidence.baseline_status = baseline.get("status", 200)
            evidence.baseline_ms = baseline.get("elapsed_ms", 0)
            evidence.security_headers = self._extract_security_headers(
                baseline.get("headers", {})
            )
            evidence.technologies = self._detect_technologies(baseline)

        # Run probes concurrently across parameters
        tasks = []
        for param in list(all_params.keys())[:10]:  # Cap at 10 params
            tasks.append(self._probe_parameter(url, method, all_params, param, evidence))

        # Also check methods and header injection (always)
        tasks.append(self._probe_methods(url, evidence))
        tasks.append(self._probe_headers(url, method, all_params, evidence))

        await asyncio.gather(*tasks, return_exceptions=True)

        return evidence

    async def probe_batch(self, endpoints: list[dict]) -> list[EndpointEvidence]:
        """Probe multiple endpoints concurrently."""
        semaphore = asyncio.Semaphore(5)

        async def _probe_with_limit(ep: dict) -> EndpointEvidence:
            async with semaphore:
                return await self.probe_endpoint(
                    ep.get("url", ""),
                    ep.get("method", "GET"),
                    ep.get("params"),
                )

        results = await asyncio.gather(
            *[_probe_with_limit(ep) for ep in endpoints],
            return_exceptions=True
        )
        return [r for r in results if isinstance(r, EndpointEvidence)]

    async def _probe_parameter(self, url: str, method: str, params: dict,
                                param: str, evidence: EndpointEvidence) -> None:
        """Run all probe types on a single parameter."""
        # Reflection probe
        canary = f"{REFLECTION_CANARY}{param[:4]}"
        test_params = {**params, param: canary}
        resp = await self._send_request(url, method, test_params, {})
        if resp:
            body = resp.get("body", "")
            headers_str = str(resp.get("headers", {}))
            if canary in body:
                ctx = self._find_reflection_context(body, canary)
                evidence.reflected_params.append(param)
                evidence.probes.append(ProbeResult(
                    url=url, parameter=param, probe_type="reflection",
                    payload=canary, reflected=True, reflection_context=ctx,
                ))
            elif canary in headers_str:
                evidence.reflected_params.append(param)
                evidence.probes.append(ProbeResult(
                    url=url, parameter=param, probe_type="reflection",
                    payload=canary, reflected=True, reflection_context="response_header",
                ))

        # Error oracle probes
        for error_payload in ERROR_PAYLOADS[:5]:
            test_params = {**params, param: error_payload}
            resp = await self._send_request(url, method, test_params, {})
            if resp:
                body = resp.get("body", "")
                status = resp.get("status", 200)
                error_type, preview = self._detect_error(body, status,
                                                          evidence.baseline_status)
                if error_type:
                    if param not in evidence.error_params:
                        evidence.error_params.append(param)
                    evidence.probes.append(ProbeResult(
                        url=url, parameter=param, probe_type="error_oracle",
                        payload=error_payload, error_triggered=True,
                        error_type=error_type, response_preview=preview,
                        status_code=status,
                    ))
                    break  # One confirmed error is enough

        # Timing oracle (only for reflected/error params to save time)
        if param in evidence.reflected_params or param in evidence.error_params:
            await self._probe_timing(url, method, params, param, evidence)

    async def _probe_timing(self, url: str, method: str, params: dict,
                             param: str, evidence: EndpointEvidence) -> None:
        """Test for time-based injection via SLEEP payloads."""
        for category, payloads in TIMING_PAYLOADS.items():
            if category == "sqli_time":
                payload = payloads[0]  # SLEEP(3)
                test_params = {**params, param: payload}
                resp = await self._send_request(url, method, test_params, {},
                                                 timeout=10.0)
                if resp:
                    elapsed = resp.get("elapsed_ms", 0)
                    baseline = evidence.baseline_ms or 200
                    # Significant timing difference (2.5s threshold for SLEEP(3))
                    if elapsed > baseline + 2500:
                        evidence.timing_params.append(param)
                        evidence.probes.append(ProbeResult(
                            url=url, parameter=param, probe_type="timing",
                            payload=payload, timing_anomaly=True,
                            baseline_ms=baseline, probed_ms=elapsed,
                        ))
                        return

    async def _probe_methods(self, url: str, evidence: EndpointEvidence) -> None:
        """Test which HTTP methods the endpoint accepts."""
        accepted = []
        for method in ["OPTIONS", "PUT", "PATCH", "DELETE", "TRACE"]:
            resp = await self._send_request(url, method, {}, {})
            if resp and resp.get("status", 0) not in (405, 501, 404):
                accepted.append(method)
        evidence.accepts_methods = accepted

    async def _probe_headers(self, url: str, method: str, params: dict,
                              evidence: EndpointEvidence) -> None:
        """Test header injection trust."""
        trusted = []
        for header, value in HEADER_INJECTION_TESTS.items():
            resp = await self._send_request(url, method, params, {header: value})
            if resp:
                body = resp.get("body", "")
                hdrs = str(resp.get("headers", {}))
                if value in body or value in hdrs:
                    trusted.append(header)
        evidence.header_injections = trusted

    async def _send_request(self, url: str, method: str, params: dict,
                             extra_headers: dict,
                             timeout: float = 8.0) -> Optional[dict]:
        """Send HTTP request and return structured response dict."""
        if not self.scope.is_url_allowed(url):
            return None

        try:
            import aiohttp
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                **extra_headers,
            }

            start = time.monotonic()
            async with aiohttp.ClientSession() as session:
                if method in ("GET", "HEAD", "OPTIONS", "TRACE", "DELETE"):
                    req_url = url
                    if params:
                        req_url = url + ("&" if "?" in url else "?") + urlencode(params)
                    async with session.request(
                        method, req_url, headers=headers,
                        timeout=aiohttp.ClientTimeout(total=timeout),
                        allow_redirects=True, ssl=False,
                    ) as resp:
                        elapsed_ms = (time.monotonic() - start) * 1000
                        body = await resp.text(errors="replace")
                        return {
                            "status": resp.status,
                            "headers": dict(resp.headers),
                            "body": body[:8192],
                            "elapsed_ms": elapsed_ms,
                        }
                else:
                    async with session.request(
                        method, url, data=params, headers=headers,
                        timeout=aiohttp.ClientTimeout(total=timeout),
                        allow_redirects=True, ssl=False,
                    ) as resp:
                        elapsed_ms = (time.monotonic() - start) * 1000
                        body = await resp.text(errors="replace")
                        return {
                            "status": resp.status,
                            "headers": dict(resp.headers),
                            "body": body[:8192],
                            "elapsed_ms": elapsed_ms,
                        }
        except Exception as e:
            logger.debug(f"Probe error {method} {url}: {e}")
            return None

    def _find_reflection_context(self, body: str, canary: str) -> str:
        """Identify the HTML context where the canary was reflected."""
        idx = body.find(canary)
        if idx < 0:
            return "unknown"
        before = body[max(0, idx - 50):idx]
        if '="' in before or "='" in before:
            return "html_attribute"
        if "<script" in before.lower():
            return "javascript_context"
        if "<!--" in before:
            return "html_comment"
        if "<style" in before.lower():
            return "css_context"
        return "html_body"

    def _detect_error(self, body: str, status: int,
                       baseline_status: int) -> tuple[str, str]:
        """Detect error type from response body and status."""
        body_lower = body.lower()

        SQL_ERRORS = [
            ("mysql", "MySQL error"),
            ("syntax error", "SQL syntax error"),
            ("unclosed quotation", "SQL syntax error"),
            ("pg_query", "PostgreSQL error"),
            ("ora-", "Oracle error"),
            ("sqlite3", "SQLite error"),
            ("mssql", "MSSQL error"),
            ("odbc", "ODBC error"),
            ("jdbc", "JDBC error"),
        ]
        for pattern, label in SQL_ERRORS:
            if pattern in body_lower:
                preview = body[body_lower.find(pattern):body_lower.find(pattern) + 200]
                return label, preview

        STACK_PATTERNS = ["traceback", "exception", "stack trace",
                          "at java.", "at org.", "System.Exception",
                          "NullPointerException", "undefined method"]
        for pattern in STACK_PATTERNS:
            if pattern.lower() in body_lower:
                idx = body_lower.find(pattern.lower())
                return "stack_trace", body[idx:idx + 200]

        # Status code change is also evidence
        if status != baseline_status and status in (500, 502, 503):
            return "status_change_500", body[:200]

        return "", ""

    def _extract_security_headers(self, headers: dict) -> dict:
        """Extract relevant security headers from response."""
        relevant = [
            "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options",
            "Strict-Transport-Security", "X-XSS-Protection", "Referrer-Policy",
            "Permissions-Policy", "Cross-Origin-Opener-Policy",
        ]
        return {h: headers.get(h, headers.get(h.lower(), "")) for h in relevant}

    def _detect_technologies(self, resp: dict) -> list[str]:
        """Detect technology stack from response headers/body."""
        techs = []
        headers = {k.lower(): v for k, v in resp.get("headers", {}).items()}
        body = resp.get("body", "").lower()

        # Server header
        server = headers.get("server", "")
        if server:
            techs.append(f"Server:{server}")

        # X-Powered-By
        powered = headers.get("x-powered-by", "")
        if powered:
            techs.append(f"X-Powered-By:{powered}")

        # Framework fingerprints
        fingerprints = {
            "laravel": "Laravel", "rails": "Ruby on Rails",
            "django": "Django", "flask": "Flask",
            "express": "Express.js", "spring": "Spring",
            "wordpress": "WordPress", "drupal": "Drupal",
            "joomla": "Joomla", "struts": "Apache Struts",
        }
        for pattern, name in fingerprints.items():
            if pattern in body or pattern in server.lower():
                techs.append(name)

        # Cookie names
        cookies = headers.get("set-cookie", "")
        if "phpsessid" in cookies.lower():
            techs.append("PHP")
        if "jsessionid" in cookies.lower():
            techs.append("Java/Tomcat")
        if "asp.net_sessionid" in cookies.lower():
            techs.append("ASP.NET")

        return list(set(techs))
