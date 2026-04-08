"""Protocol Analyzer — Protocol-aware HTTP analysis beyond status codes.

Current AEGIS treats HTTP responses as (status_code, body_text, headers_dict).
This module adds semantic understanding of the HTTP protocol itself:

1. Cookie security analysis (flags, domains, SameSite)
2. CORS policy semantic analysis (not just "is evil.com reflected")
3. Content-type confusion detection (server says JSON, body is HTML)
4. Cache poisoning indicators
5. Security header completeness and policy strength
6. Request smuggling pre-conditions (CL/TE mismatch potential)
7. CSP policy parsing and bypass potential
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.world_model.protocol")


@dataclass
class CookieAnalysis:
    """Analysis of a Set-Cookie header."""
    name: str
    value_preview: str           # First 20 chars
    secure: bool = False
    httponly: bool = False
    samesite: str = ""           # "Strict", "Lax", "None", or ""
    domain: str = ""
    path: str = "/"
    expires: str = ""
    is_session: bool = False     # Looks like a session cookie
    issues: list[str] = field(default_factory=list)


@dataclass
class CORSPolicy:
    """Parsed CORS policy."""
    allow_origin: str = ""
    allow_credentials: bool = False
    allow_methods: list[str] = field(default_factory=list)
    allow_headers: list[str] = field(default_factory=list)
    expose_headers: list[str] = field(default_factory=list)
    max_age: int = 0
    is_wildcard: bool = False
    reflects_origin: bool = False     # Origin header is reflected back
    issues: list[str] = field(default_factory=list)


@dataclass
class CSPPolicy:
    """Parsed Content-Security-Policy."""
    raw: str = ""
    directives: dict[str, list[str]] = field(default_factory=dict)
    has_unsafe_inline: bool = False
    has_unsafe_eval: bool = False
    has_wildcard: bool = False
    missing_directives: list[str] = field(default_factory=list)
    bypass_potential: list[str] = field(default_factory=list)


@dataclass
class SecurityHeaderReport:
    """Complete security header analysis."""
    present: dict[str, str] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)
    csp: Optional[CSPPolicy] = None
    score: int = 0               # 0-100 header security score


@dataclass
class ContentTypeAnalysis:
    """Content-type vs actual content analysis."""
    declared_type: str = ""
    actual_type: str = ""
    charset: str = ""
    mismatch: bool = False
    sniffable: bool = False      # X-Content-Type-Options missing
    issues: list[str] = field(default_factory=list)


@dataclass
class CachePoisoningIndicator:
    """Indicators of cache poisoning potential."""
    cacheable: bool = False
    cache_headers: dict[str, str] = field(default_factory=dict)
    varies_on: list[str] = field(default_factory=list)
    unkeyed_inputs: list[str] = field(default_factory=list)  # Inputs reflected but not in cache key
    issues: list[str] = field(default_factory=list)


@dataclass
class SmugglingPreCondition:
    """Pre-conditions for HTTP request smuggling."""
    has_proxy: bool = False
    server_tech: str = ""
    proxy_tech: str = ""
    supports_chunked: bool = False
    cl_te_mismatch_possible: bool = False
    issues: list[str] = field(default_factory=list)


@dataclass
class ProtocolInsight:
    """A single protocol-level security insight."""
    category: str       # "cookie", "cors", "csp", "content_type", "cache", "smuggling", "header"
    severity: str       # "info", "low", "medium", "high", "critical"
    title: str
    description: str
    evidence: str
    hypothesis: str = ""

    def to_hypothesis_input(self) -> dict:
        return {
            "source": "protocol_analysis",
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "hypothesis": self.hypothesis,
        }


# ── Session cookie name patterns ─────────────────────────────────────────
SESSION_COOKIE_NAMES = {
    "phpsessid", "jsessionid", "asp.net_sessionid", "session", "sessionid",
    "sess_id", "connect.sid", "laravel_session", "_session", "sid",
    "auth_token", "access_token", "jwt", "token", "__session",
}

# ── Required security headers ────────────────────────────────────────────
EXPECTED_SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS prevents SSL stripping attacks",
    "Content-Security-Policy": "CSP prevents XSS and injection attacks",
    "X-Content-Type-Options": "Prevents MIME type sniffing",
    "X-Frame-Options": "Prevents clickjacking",
    "Referrer-Policy": "Controls referrer information leakage",
    "Permissions-Policy": "Controls browser feature access",
    "Cross-Origin-Opener-Policy": "Prevents Spectre-class cross-origin attacks",
    "Cross-Origin-Resource-Policy": "Controls cross-origin resource sharing",
}


class ProtocolAnalyzer:
    """Protocol-aware HTTP analysis engine.

    Usage:
        analyzer = ProtocolAnalyzer()
        insights = analyzer.analyze_exchange(
            status_code=200,
            response_headers={"Set-Cookie": "session=abc; HttpOnly", ...},
            response_body="<html>...</html>",
            request_headers={"Origin": "https://evil.com"},
        )
    """

    def __init__(self):
        self._insights: list[ProtocolInsight] = []

    def analyze_exchange(self, status_code: int,
                          response_headers: dict[str, str],
                          response_body: str = "",
                          request_headers: dict[str, str] | None = None) -> list[ProtocolInsight]:
        """Perform complete protocol-level analysis of an HTTP exchange."""
        self._insights = []
        headers_lower = {k.lower(): v for k, v in response_headers.items()}

        self._analyze_cookies(headers_lower)
        self._analyze_cors(headers_lower, request_headers or {})
        self._analyze_security_headers(headers_lower)
        self._analyze_content_type(headers_lower, response_body)
        self._analyze_cache_headers(headers_lower, request_headers or {})
        self._analyze_csp(headers_lower)
        self._analyze_smuggling_hints(headers_lower, response_body)

        return self._insights

    # ── Cookie analysis ──────────────────────────────────────────────────

    def _analyze_cookies(self, headers: dict[str, str]) -> None:
        """Analyze Set-Cookie headers for security issues."""
        raw_cookies = headers.get("set-cookie", "")
        if not raw_cookies:
            return

        # Handle multiple Set-Cookie headers (may be comma-separated or multi-value)
        cookie_strings = [raw_cookies] if "," not in raw_cookies or "expires=" in raw_cookies.lower() \
            else raw_cookies.split(",")

        for cookie_str in cookie_strings:
            cookie_str = cookie_str.strip()
            if not cookie_str or "=" not in cookie_str:
                continue

            parts = cookie_str.split(";")
            name_val = parts[0].strip()
            name = name_val.split("=")[0].strip()
            value = name_val.split("=", 1)[1].strip() if "=" in name_val else ""

            analysis = CookieAnalysis(
                name=name,
                value_preview=value[:20],
            )

            flags_str = cookie_str.lower()
            analysis.secure = "secure" in flags_str
            analysis.httponly = "httponly" in flags_str

            # SameSite
            ss_match = re.search(r'samesite\s*=\s*(\w+)', flags_str)
            analysis.samesite = ss_match.group(1).capitalize() if ss_match else ""

            # Is this a session cookie?
            analysis.is_session = name.lower() in SESSION_COOKIE_NAMES or \
                len(value) > 20  # Long random values are likely session tokens

            # Check for issues
            if analysis.is_session:
                if not analysis.secure:
                    analysis.issues.append("Session cookie missing Secure flag")
                    self._insights.append(ProtocolInsight(
                        category="cookie",
                        severity="medium",
                        title=f"Session cookie '{name}' missing Secure flag",
                        description="Cookie can be intercepted over unencrypted HTTP connections",
                        evidence=f"Set-Cookie: {cookie_str[:100]}",
                        hypothesis="Session hijacking via network interception (MITM)",
                    ))

                if not analysis.httponly:
                    analysis.issues.append("Session cookie missing HttpOnly flag")
                    self._insights.append(ProtocolInsight(
                        category="cookie",
                        severity="medium",
                        title=f"Session cookie '{name}' missing HttpOnly flag",
                        description="Cookie accessible via JavaScript (document.cookie)",
                        evidence=f"Set-Cookie: {cookie_str[:100]}",
                        hypothesis="XSS → session theft via document.cookie exfiltration",
                    ))

                if not analysis.samesite or analysis.samesite == "None":
                    analysis.issues.append("Session cookie SameSite not set or None")
                    self._insights.append(ProtocolInsight(
                        category="cookie",
                        severity="low",
                        title=f"Session cookie '{name}' SameSite not restrictive",
                        description=f"SameSite={analysis.samesite or 'not set'} — cross-site requests include cookie",
                        evidence=f"Set-Cookie: {cookie_str[:100]}",
                        hypothesis="CSRF attacks possible if no separate CSRF token exists",
                    ))

    # ── CORS analysis ────────────────────────────────────────────────────

    def _analyze_cors(self, headers: dict[str, str],
                       request_headers: dict[str, str]) -> None:
        """Analyze CORS policy for misconfigurations."""
        acao = headers.get("access-control-allow-origin", "")
        if not acao:
            return

        policy = CORSPolicy(allow_origin=acao)
        policy.allow_credentials = "true" in headers.get(
            "access-control-allow-credentials", "").lower()
        policy.is_wildcard = acao == "*"

        # Check if origin was reflected
        sent_origin = request_headers.get("Origin", request_headers.get("origin", ""))
        if sent_origin and acao == sent_origin:
            policy.reflects_origin = True

        # Issue: wildcard + credentials
        if policy.is_wildcard and policy.allow_credentials:
            policy.issues.append("Wildcard origin with credentials (browser-blocked but server misconfigured)")
            self._insights.append(ProtocolInsight(
                category="cors",
                severity="high",
                title="CORS wildcard with credentials",
                description="Access-Control-Allow-Origin: * with Allow-Credentials: true",
                evidence=f"ACAO: {acao}, ACAC: true",
                hypothesis="While browsers block this combo, the server's intent reveals weak CORS policy",
            ))

        # Issue: arbitrary origin reflection
        if policy.reflects_origin and "evil" in sent_origin.lower():
            severity = "critical" if policy.allow_credentials else "high"
            policy.issues.append("Arbitrary origin reflected in ACAO")
            self._insights.append(ProtocolInsight(
                category="cors",
                severity=severity,
                title="CORS reflects arbitrary origin",
                description=f"Origin '{sent_origin}' reflected in Access-Control-Allow-Origin",
                evidence=f"Sent Origin: {sent_origin}, Got ACAO: {acao}, Credentials: {policy.allow_credentials}",
                hypothesis="Cross-origin data theft — attacker's site can read authenticated responses",
            ))

        # Issue: null origin allowed
        if acao.lower() == "null":
            self._insights.append(ProtocolInsight(
                category="cors",
                severity="medium",
                title="CORS allows null origin",
                description="Access-Control-Allow-Origin: null (sandboxed iframes can exploit this)",
                evidence=f"ACAO: null",
                hypothesis="Data theft via sandboxed iframe serving malicious content",
            ))

    # ── Security header analysis ─────────────────────────────────────────

    def _analyze_security_headers(self, headers: dict[str, str]) -> None:
        """Check for missing or weak security headers."""
        for header, purpose in EXPECTED_SECURITY_HEADERS.items():
            if header.lower() not in headers:
                severity = "medium" if header in (
                    "Strict-Transport-Security", "Content-Security-Policy"
                ) else "low"
                self._insights.append(ProtocolInsight(
                    category="header",
                    severity=severity,
                    title=f"Missing {header}",
                    description=purpose,
                    evidence=f"Header '{header}' not present in response",
                ))

        # Server version disclosure
        server = headers.get("server", "")
        if server and re.search(r'[\d.]+', server):
            self._insights.append(ProtocolInsight(
                category="header",
                severity="info",
                title="Server version disclosed",
                description=f"Server header reveals version: {server}",
                evidence=f"Server: {server}",
                hypothesis="Version information aids targeted exploit selection",
            ))

        # X-Powered-By disclosure
        powered = headers.get("x-powered-by", "")
        if powered:
            self._insights.append(ProtocolInsight(
                category="header",
                severity="info",
                title="X-Powered-By technology disclosed",
                description=f"Technology stack revealed: {powered}",
                evidence=f"X-Powered-By: {powered}",
            ))

    # ── Content-Type analysis ────────────────────────────────────────────

    def _analyze_content_type(self, headers: dict[str, str],
                                body: str) -> None:
        """Check for content-type confusion."""
        ct = headers.get("content-type", "")
        if not ct:
            if body and body.strip():
                self._insights.append(ProtocolInsight(
                    category="content_type",
                    severity="low",
                    title="Missing Content-Type header",
                    description="Response has body but no Content-Type — browser will sniff",
                    evidence=f"Body length: {len(body)}, Content-Type: missing",
                    hypothesis="Content-type sniffing may allow XSS in responses without Content-Type",
                ))
            return

        declared = ct.split(";")[0].strip().lower()
        actual = self._detect_content_type(body) if body else ""

        if actual and declared and actual != declared:
            # Mismatch between what server says and what content actually is
            if declared == "application/json" and actual == "text/html":
                self._insights.append(ProtocolInsight(
                    category="content_type",
                    severity="medium",
                    title="Content-Type mismatch: declared JSON, actual HTML",
                    description="Server claims JSON but body contains HTML — potential XSS if sniffed",
                    evidence=f"Content-Type: {ct}, Detected: {actual}",
                    hypothesis="MIME sniffing could render HTML despite JSON Content-Type — XSS vector",
                ))

        # X-Content-Type-Options check
        if "x-content-type-options" not in headers:
            if declared in ("application/json", "text/plain"):
                self._insights.append(ProtocolInsight(
                    category="content_type",
                    severity="low",
                    title="X-Content-Type-Options missing — MIME sniffing possible",
                    description=f"Content-Type is {declared} but browser may sniff as HTML",
                    evidence=f"Content-Type: {ct}, X-Content-Type-Options: absent",
                ))

    def _detect_content_type(self, body: str) -> str:
        """Detect the actual content type from body content."""
        stripped = body.strip()
        if not stripped:
            return ""
        if stripped.startswith(("<html", "<!DOCTYPE", "<!doctype", "<HTML")):
            return "text/html"
        if stripped.startswith("<"):
            return "text/xml"
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                json.loads(stripped[:1000])
                return "application/json"
            except (json.JSONDecodeError, ValueError):
                pass
        return ""

    # ── Cache analysis ───────────────────────────────────────────────────

    def _analyze_cache_headers(self, headers: dict[str, str],
                                 request_headers: dict[str, str]) -> None:
        """Analyze cache headers for poisoning potential."""
        cache_control = headers.get("cache-control", "")
        vary = headers.get("vary", "")
        age = headers.get("age", "")

        if not cache_control and not age:
            return

        cacheable = "no-store" not in cache_control and "private" not in cache_control
        if cacheable and age:
            # Response is cached — check for poisoning vectors
            vary_headers = [v.strip().lower() for v in vary.split(",") if v.strip()] if vary else []

            # Check for unkeyed inputs that affect response
            unkeyed = []
            for header in ["X-Forwarded-Host", "X-Forwarded-For", "X-Original-URL"]:
                if header.lower() not in vary_headers:
                    unkeyed.append(header)

            if unkeyed:
                self._insights.append(ProtocolInsight(
                    category="cache",
                    severity="medium",
                    title="Potential cache poisoning via unkeyed headers",
                    description=f"Response is cached (Age: {age}) but Vary does not include: {', '.join(unkeyed)}",
                    evidence=f"Cache-Control: {cache_control}, Vary: {vary}, Age: {age}",
                    hypothesis=f"Cache poisoning via {unkeyed[0]} — inject malicious content into cached responses",
                ))

    # ── CSP analysis ─────────────────────────────────────────────────────

    def _analyze_csp(self, headers: dict[str, str]) -> None:
        """Parse and analyze Content-Security-Policy."""
        csp_raw = headers.get("content-security-policy", "")
        if not csp_raw:
            return

        policy = CSPPolicy(raw=csp_raw)

        # Parse directives
        for part in csp_raw.split(";"):
            part = part.strip()
            if not part:
                continue
            tokens = part.split()
            if tokens:
                directive = tokens[0].lower()
                values = tokens[1:]
                policy.directives[directive] = values

        # Check for weaknesses
        all_values = " ".join(csp_raw.lower().split())

        if "'unsafe-inline'" in all_values:
            policy.has_unsafe_inline = True
            policy.bypass_potential.append("unsafe-inline allows inline scripts — XSS still possible")
            self._insights.append(ProtocolInsight(
                category="csp",
                severity="medium",
                title="CSP allows unsafe-inline",
                description="Content-Security-Policy includes 'unsafe-inline' — inline scripts execute",
                evidence=f"CSP: {csp_raw[:200]}",
                hypothesis="XSS is still exploitable despite CSP due to unsafe-inline",
            ))

        if "'unsafe-eval'" in all_values:
            policy.has_unsafe_eval = True
            policy.bypass_potential.append("unsafe-eval allows eval() — DOM XSS via eval")

        if "* " in all_values or " *" in all_values or all_values.endswith("*"):
            policy.has_wildcard = True
            policy.bypass_potential.append("Wildcard source — load scripts from any domain")

        # Check for known bypasses
        known_bypass_domains = ["cdn.jsdelivr.net", "cdnjs.cloudflare.com",
                                  "ajax.googleapis.com", "unpkg.com"]
        for domain in known_bypass_domains:
            if domain in all_values:
                policy.bypass_potential.append(
                    f"CSP trusts {domain} — known CSP bypass via hosted JSONP/Angular")
                self._insights.append(ProtocolInsight(
                    category="csp",
                    severity="medium",
                    title=f"CSP trusts bypassable CDN: {domain}",
                    description=f"CSP allows loading from {domain} which hosts exploitable libraries",
                    evidence=f"CSP includes {domain}",
                    hypothesis=f"CSP bypass via JSONP callback or Angular template injection on {domain}",
                ))

    # ── Smuggling pre-condition analysis ─────────────────────────────────

    def _analyze_smuggling_hints(self, headers: dict[str, str],
                                   body: str) -> None:
        """Check for HTTP request smuggling pre-conditions."""
        server = headers.get("server", "").lower()
        transfer_encoding = headers.get("transfer-encoding", "")
        connection = headers.get("connection", "").lower()

        # Multiple transfer-encoding could indicate smuggling potential
        if transfer_encoding and "," in transfer_encoding:
            self._insights.append(ProtocolInsight(
                category="smuggling",
                severity="high",
                title="Multiple Transfer-Encoding values detected",
                description="Response has multiple TE values — front/backend may parse differently",
                evidence=f"Transfer-Encoding: {transfer_encoding}",
                hypothesis="HTTP request smuggling via CL.TE or TE.CL parsing disagreement",
            ))

        # Proxy + backend tech mismatch is smuggling pre-condition
        if connection == "keep-alive" and server:
            known_combos = [
                ("nginx", "gunicorn"),
                ("apache", "tomcat"),
                ("haproxy", "nodejs"),
                ("cloudflare", "apache"),
            ]
            for front, back in known_combos:
                if front in server or back in server:
                    self._insights.append(ProtocolInsight(
                        category="smuggling",
                        severity="info",
                        title=f"Proxy/backend combo detected: {server}",
                        description="Different HTTP parsers in proxy chain — smuggling pre-condition",
                        evidence=f"Server: {server}, Connection: {connection}",
                        hypothesis="Test for CL.TE and TE.CL request smuggling variants",
                    ))
                    break

    # ── Query API ────────────────────────────────────────────────────────

    def get_insights(self) -> list[ProtocolInsight]:
        return self._insights

    def to_llm_context(self) -> str:
        """Render protocol insights as structured LLM context."""
        if not self._insights:
            return "=== PROTOCOL ANALYSIS ===\nNo protocol-level issues detected."

        lines = [f"=== PROTOCOL ANALYSIS ({len(self._insights)} findings) ==="]

        by_category: dict[str, list[ProtocolInsight]] = {}
        for insight in self._insights:
            by_category.setdefault(insight.category, []).append(insight)

        for category, insights in by_category.items():
            lines.append(f"\n[{category.upper()}]")
            for i in insights:
                lines.append(f"  [{i.severity.upper()}] {i.title}")
                if i.hypothesis:
                    lines.append(f"    → {i.hypothesis}")

        return "\n".join(lines)

    def get_stats(self) -> dict:
        severity_counts: dict[str, int] = {}
        for i in self._insights:
            severity_counts[i.severity] = severity_counts.get(i.severity, 0) + 1
        return {
            "total_insights": len(self._insights),
            "by_severity": severity_counts,
        }
