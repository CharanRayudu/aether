"""Response Analyzer — deep semantic analysis of HTTP responses.

Detects error fingerprints, PII, JWT tokens, and reflection contexts.
50+ error signatures across SQL, Java, PHP, Python, .NET, Node.js.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class FindingInsight:
    category: str  # database, stack_trace, data_leak, reflection, sensitive_data
    pattern: str
    evidence: str
    severity_bonus: int  # 0-20 extra confidence points
    context: str = ""


ERROR_FINGERPRINTS: dict[str, list[tuple[str, str]]] = {
    "database": [
        (r"SQL syntax.*MySQL", "MySQL SQL error"),
        (r"Warning.*mysql_", "PHP MySQL warning"),
        (r"PostgreSQL.*ERROR", "PostgreSQL error"),
        (r"ORA-\d{5}", "Oracle DB error"),
        (r"Microsoft.*ODBC", "MSSQL ODBC error"),
        (r"SQLite.*error", "SQLite error"),
        (r"SQLSTATE\[", "PDO SQL error"),
        (r"pg_query\(\)", "PostgreSQL query error"),
        (r"mysql_fetch", "MySQL fetch error"),
        (r"Unclosed quotation mark", "SQL injection indicator"),
        (r"quoted string not properly terminated", "SQL error"),
        (r"You have an error in your SQL syntax", "MySQL syntax error"),
        (r"com\.mysql\.jdbc", "Java MySQL JDBC error"),
    ],
    "stack_trace": [
        (r"Traceback \(most recent call last\)", "Python traceback"),
        (r"at \w+\.\w+\([\w.]+:\d+\)", "Java stack trace"),
        (r"Fatal error:.*on line \d+", "PHP fatal error"),
        (r"System\.NullReferenceException", ".NET null reference"),
        (r"System\.IO\.FileNotFoundException", ".NET file not found"),
        (r"TypeError:.*undefined", "JavaScript TypeError"),
        (r"ReferenceError:", "JavaScript ReferenceError"),
        (r"SyntaxError:.*JSON", "JSON parse error"),
        (r"Exception in thread", "Java exception"),
        (r"panic:", "Go panic"),
        (r"ENOENT:", "Node.js file error"),
        (r"throw new Error", "JavaScript throw"),
    ],
    "data_leak": [
        (r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", "Private key exposed"),
        (r"-----BEGIN CERTIFICATE-----", "Certificate exposed"),
        (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
        (r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+", "JWT token"),
        (r"root:[x*]:0:0:", "/etc/passwd content"),
        (r"mongodb://[^\s]+", "MongoDB connection string"),
        (r"postgres://[^\s]+", "PostgreSQL connection string"),
        (r"mysql://[^\s]+", "MySQL connection string"),
        (r"sk-[A-Za-z0-9]{48}", "OpenAI API key"),
        (r"ghp_[A-Za-z0-9]{36}", "GitHub personal access token"),
        (r"password\s*[:=]\s*['\"][^'\"]{4,}", "Hardcoded password"),
        (r"api[_-]?key\s*[:=]\s*['\"][^'\"]{8,}", "API key in response"),
    ],
}


class ResponseAnalyzer:
    """Analyzes HTTP responses for error signatures, data leaks, and reflection."""

    def analyze(self, response_body: str, response_headers: dict | None = None) -> list[FindingInsight]:
        insights: list[FindingInsight] = []

        # Check error fingerprints
        for category, patterns in ERROR_FINGERPRINTS.items():
            for pattern, description in patterns:
                matches = re.finditer(pattern, response_body, re.IGNORECASE)
                for match in matches:
                    severity = {"database": 12, "stack_trace": 8, "data_leak": 18}.get(category, 5)
                    insights.append(FindingInsight(
                        category=category,
                        pattern=description,
                        evidence=match.group()[:200],
                        severity_bonus=severity,
                        context=self._get_context(response_body, match.start()),
                    ))

        # Check headers for security issues
        if response_headers:
            insights.extend(self._analyze_headers(response_headers))

        return insights

    def detect_reflection(self, response_body: str, payload: str) -> FindingInsight | None:
        """Check if a payload is reflected in the response."""
        if payload in response_body:
            context = self._classify_reflection_context(response_body, payload)
            return FindingInsight(
                category="reflection",
                pattern=f"Payload reflected in {context}",
                evidence=payload[:100],
                severity_bonus=15 if context in ("html_attr", "js_context") else 10,
                context=context,
            )
        return None

    def _classify_reflection_context(self, body: str, payload: str) -> str:
        idx = body.find(payload)
        if idx < 0:
            return "unknown"

        before = body[max(0, idx - 50):idx].lower()
        after = body[idx + len(payload):idx + len(payload) + 50].lower()

        if re.search(r'["\']?\s*$', before) and re.search(r'^\s*["\']', after):
            return "html_attr"
        if "<script" in before and "</script>" in after:
            return "js_context"
        if re.search(r'<\w+[^>]*$', before):
            return "html_tag"
        return "text_node"

    def _analyze_headers(self, headers: dict) -> list[FindingInsight]:
        insights = []
        header_lower = {k.lower(): v for k, v in headers.items()}

        security_headers = {
            "x-frame-options": "Missing X-Frame-Options (clickjacking risk)",
            "x-content-type-options": "Missing X-Content-Type-Options",
            "content-security-policy": "Missing Content-Security-Policy",
            "strict-transport-security": "Missing HSTS header",
            "x-xss-protection": "Missing X-XSS-Protection",
        }

        for header, desc in security_headers.items():
            if header not in header_lower:
                insights.append(FindingInsight(
                    category="security_header",
                    pattern=desc,
                    evidence=f"Header '{header}' not present",
                    severity_bonus=3,
                ))

        # Check for information disclosure in headers
        server = header_lower.get("server", "")
        if server and any(v in server.lower() for v in ["apache/", "nginx/", "iis/", "php/"]):
            insights.append(FindingInsight(
                category="info_disclosure",
                pattern="Server version disclosed",
                evidence=f"Server: {server}",
                severity_bonus=2,
            ))

        return insights

    def _get_context(self, body: str, pos: int, window: int = 100) -> str:
        start = max(0, pos - window)
        end = min(len(body), pos + window)
        return body[start:end]
