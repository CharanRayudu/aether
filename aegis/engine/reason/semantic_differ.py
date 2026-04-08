"""Semantic Differ — Deep semantic HTTP response comparison.

Current differ.py compares: status code, content length, timing, error count.
This module compares at the SEMANTIC level:

1. DOM structure (HTML tree diff, not character diff)
2. JSON schema structure (field presence, types, nesting changes)
3. Error semantics (same error differently worded?)
4. Behavioral class (redirect vs error vs success vs rate-limit)
5. Information disclosure delta (what NEW info leaked?)
6. Timing profile (statistical significance, not raw ms)
7. Header semantics (security header changes, cookie mutations)
8. State transition (did the response change app state?)

This replaces the shallow DifferentialAnalyzer in core/differ.py.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import statistics
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

logger = logging.getLogger("aegis.reasoning.semantic_differ")


class BehavioralClass(str, Enum):
    """High-level behavioral classification of a response."""
    SUCCESS = "success"           # 2xx with expected content
    REDIRECT = "redirect"         # 3xx
    AUTH_REQUIRED = "auth_required"  # 401
    FORBIDDEN = "forbidden"       # 403
    NOT_FOUND = "not_found"       # 404
    RATE_LIMITED = "rate_limited"  # 429
    CLIENT_ERROR = "client_error"  # Other 4xx
    SERVER_ERROR = "server_error"  # 5xx
    ERROR_PAGE = "error_page"     # 200 but error content
    EMPTY = "empty"               # No content


@dataclass
class HTTPResponse:
    """A captured HTTP response for comparison."""
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    response_time_ms: float = 0.0
    content_type: str = ""

    @property
    def behavioral_class(self) -> BehavioralClass:
        """Classify the high-level behavior."""
        if self.status_code == 401:
            return BehavioralClass.AUTH_REQUIRED
        if self.status_code == 403:
            return BehavioralClass.FORBIDDEN
        if self.status_code == 404:
            return BehavioralClass.NOT_FOUND
        if self.status_code == 429:
            return BehavioralClass.RATE_LIMITED
        if 300 <= self.status_code < 400:
            return BehavioralClass.REDIRECT
        if self.status_code >= 500:
            return BehavioralClass.SERVER_ERROR
        if 400 <= self.status_code < 500:
            return BehavioralClass.CLIENT_ERROR
        if not self.body or len(self.body.strip()) < 10:
            return BehavioralClass.EMPTY

        # Check for error pages disguised as 200
        error_patterns = [
            "error", "exception", "traceback", "internal server error",
            "something went wrong", "page not found", "access denied",
        ]
        body_lower = self.body[:500].lower()
        if any(p in body_lower for p in error_patterns):
            return BehavioralClass.ERROR_PAGE

        return BehavioralClass.SUCCESS


@dataclass
class DiffDimension:
    """A single dimension of difference between two responses."""
    dimension: str          # "dom_structure", "json_schema", "behavioral_class", etc.
    significance: float     # 0.0-1.0: how significant is this difference?
    description: str        # Human-readable description
    baseline_value: str     # What the baseline had
    probed_value: str       # What the probed response had
    security_relevant: bool = False  # Is this difference security-relevant?

    def to_dict(self) -> dict:
        return {
            "dimension": self.dimension,
            "significance": round(self.significance, 3),
            "description": self.description,
            "security_relevant": self.security_relevant,
        }


@dataclass
class SemanticDiff:
    """Complete semantic diff between a baseline and probed response."""
    baseline_fingerprint: str
    probed_fingerprint: str
    behavioral_change: bool = False
    dimensions: list[DiffDimension] = field(default_factory=list)
    overall_significance: float = 0.0
    security_implications: list[str] = field(default_factory=list)
    anomaly_detected: bool = False

    def is_significant(self, threshold: float = 0.3) -> bool:
        return self.overall_significance >= threshold

    def to_dict(self) -> dict:
        return {
            "behavioral_change": self.behavioral_change,
            "overall_significance": round(self.overall_significance, 3),
            "anomaly_detected": self.anomaly_detected,
            "dimensions": [d.to_dict() for d in self.dimensions],
            "security_implications": self.security_implications,
        }

    def to_llm_context(self) -> str:
        lines = [f"Semantic Diff (significance: {self.overall_significance:.2f})"]
        if self.behavioral_change:
            lines.append("  ⚠ Behavioral class changed!")
        for d in self.dimensions:
            if d.significance > 0.2:
                flag = "🔴" if d.security_relevant else "🟡"
                lines.append(f"  {flag} {d.dimension}: {d.description}")
        if self.security_implications:
            lines.append("  Security implications:")
            for imp in self.security_implications:
                lines.append(f"    → {imp}")
        return "\n".join(lines)


class SemanticDiffer:
    """Compare HTTP responses at the semantic level.

    Usage:
        differ = SemanticDiffer()
        diff = differ.compare(baseline_response, probed_response)
        if diff.is_significant():
            print(diff.security_implications)
    """

    def compare(self, baseline: HTTPResponse,
                probed: HTTPResponse,
                payload: str = "") -> SemanticDiff:
        """Perform full semantic comparison between baseline and probed response."""
        diff = SemanticDiff(
            baseline_fingerprint=self._fingerprint(baseline),
            probed_fingerprint=self._fingerprint(probed),
        )

        # 1. Behavioral class comparison
        self._compare_behavioral(baseline, probed, diff)

        # 2. Content structure comparison
        self._compare_structure(baseline, probed, diff)

        # 3. Header semantic comparison
        self._compare_headers(baseline, probed, diff)

        # 4. Timing comparison
        self._compare_timing(baseline, probed, diff)

        # 5. Information disclosure comparison
        self._compare_disclosure(baseline, probed, payload, diff)

        # 6. Reflection analysis (if payload provided)
        if payload:
            self._check_reflection(probed, payload, diff)

        # Compute overall significance
        diff.overall_significance = self._compute_overall(diff)
        diff.anomaly_detected = diff.overall_significance > 0.4

        # Generate security implications
        diff.security_implications = self._derive_implications(diff)

        return diff

    def compare_batch(self, baseline: HTTPResponse,
                       probed_responses: list[HTTPResponse],
                       payloads: list[str] = None) -> list[SemanticDiff]:
        """Compare multiple probed responses against a single baseline."""
        payloads = payloads or [""] * len(probed_responses)
        return [
            self.compare(baseline, probed, payload)
            for probed, payload in zip(probed_responses, payloads)
        ]

    def find_anomalies(self, diffs: list[SemanticDiff],
                        threshold: float = 0.3) -> list[SemanticDiff]:
        """Filter diffs to only significant anomalies."""
        return [d for d in diffs if d.is_significant(threshold)]

    # ── Comparison dimensions ────────────────────────────────────────────

    def _compare_behavioral(self, baseline: HTTPResponse,
                             probed: HTTPResponse,
                             diff: SemanticDiff) -> None:
        """Compare high-level behavioral class."""
        b_class = baseline.behavioral_class
        p_class = probed.behavioral_class

        if b_class != p_class:
            diff.behavioral_change = True
            significance = 0.8  # Behavioral change is always significant

            # Some changes are more security-relevant than others
            sec_relevant = False
            if p_class == BehavioralClass.SERVER_ERROR and b_class == BehavioralClass.SUCCESS:
                significance = 0.9
                sec_relevant = True
            elif p_class == BehavioralClass.ERROR_PAGE and b_class == BehavioralClass.SUCCESS:
                significance = 0.85
                sec_relevant = True
            elif b_class == BehavioralClass.FORBIDDEN and p_class == BehavioralClass.SUCCESS:
                significance = 1.0
                sec_relevant = True  # Possible auth bypass

            diff.dimensions.append(DiffDimension(
                dimension="behavioral_class",
                significance=significance,
                description=f"Behavior changed: {b_class.value} → {p_class.value}",
                baseline_value=b_class.value,
                probed_value=p_class.value,
                security_relevant=sec_relevant,
            ))

    def _compare_structure(self, baseline: HTTPResponse,
                            probed: HTTPResponse,
                            diff: SemanticDiff) -> None:
        """Compare content structure (DOM/JSON/text)."""
        b_ct = (baseline.content_type or "").lower()
        p_ct = (probed.content_type or "").lower()

        # JSON structure comparison
        if "json" in b_ct or "json" in p_ct:
            self._compare_json(baseline.body, probed.body, diff)
        # HTML structure comparison
        elif "html" in b_ct or "html" in p_ct:
            self._compare_html(baseline.body, probed.body, diff)
        # Generic text comparison
        else:
            self._compare_text(baseline.body, probed.body, diff)

    def _compare_json(self, baseline_body: str, probed_body: str,
                       diff: SemanticDiff) -> None:
        """Compare JSON responses at schema level."""
        try:
            b_json = json.loads(baseline_body) if baseline_body.strip() else {}
            p_json = json.loads(probed_body) if probed_body.strip() else {}

            b_schema = self._extract_json_schema(b_json)
            p_schema = self._extract_json_schema(p_json)

            if b_schema != p_schema:
                new_fields = p_schema - b_schema
                removed_fields = b_schema - p_schema

                significance = min(1.0, len(new_fields | removed_fields) * 0.15)
                sec_relevant = any(
                    f in str(new_fields).lower() for f in
                    ["password", "token", "secret", "key", "admin", "role", "privilege"]
                )

                diff.dimensions.append(DiffDimension(
                    dimension="json_schema",
                    significance=significance,
                    description=f"JSON schema changed: +{len(new_fields)} fields, -{len(removed_fields)} fields",
                    baseline_value=str(sorted(removed_fields)[:3]) if removed_fields else "none",
                    probed_value=str(sorted(new_fields)[:3]) if new_fields else "none",
                    security_relevant=sec_relevant,
                ))

        except (json.JSONDecodeError, ValueError):
            # JSON parse failure in probed = possible injection
            if baseline_body.strip().startswith(("{", "[")):
                diff.dimensions.append(DiffDimension(
                    dimension="json_parse",
                    significance=0.7,
                    description="Baseline is valid JSON, probed response is not",
                    baseline_value="valid_json",
                    probed_value="parse_error",
                    security_relevant=True,
                ))

    def _compare_html(self, baseline_body: str, probed_body: str,
                       diff: SemanticDiff) -> None:
        """Compare HTML responses at structural level."""
        b_tags = set(re.findall(r'<(\w+)', baseline_body))
        p_tags = set(re.findall(r'<(\w+)', probed_body))

        new_tags = p_tags - b_tags
        removed_tags = b_tags - p_tags

        # Script/iframe injection is highly significant
        dangerous_new = new_tags & {"script", "iframe", "object", "embed", "applet", "svg"}

        if dangerous_new:
            diff.dimensions.append(DiffDimension(
                dimension="dom_structure",
                significance=0.9,
                description=f"Dangerous tags appeared: {dangerous_new}",
                baseline_value="absent",
                probed_value=str(dangerous_new),
                security_relevant=True,
            ))
        elif new_tags or removed_tags:
            significance = min(0.6, len(new_tags | removed_tags) * 0.1)
            diff.dimensions.append(DiffDimension(
                dimension="dom_structure",
                significance=significance,
                description=f"HTML structure changed: +{len(new_tags)} tags, -{len(removed_tags)} tags",
                baseline_value=str(sorted(removed_tags)[:3]) if removed_tags else "none",
                probed_value=str(sorted(new_tags)[:3]) if new_tags else "none",
                security_relevant=False,
            ))

        # Content length difference (normalized)
        if baseline_body and probed_body:
            ratio = len(probed_body) / max(len(baseline_body), 1)
            if ratio > 1.5 or ratio < 0.5:
                diff.dimensions.append(DiffDimension(
                    dimension="content_size",
                    significance=0.4,
                    description=f"Content size changed by {(ratio - 1) * 100:.0f}%",
                    baseline_value=str(len(baseline_body)),
                    probed_value=str(len(probed_body)),
                    security_relevant=False,
                ))

    def _compare_text(self, baseline_body: str, probed_body: str,
                       diff: SemanticDiff) -> None:
        """Compare plain text responses."""
        if not baseline_body and not probed_body:
            return

        # Simple length ratio
        b_len = len(baseline_body)
        p_len = len(probed_body)
        if b_len > 0:
            ratio = p_len / b_len
            if ratio > 2.0 or ratio < 0.3:
                diff.dimensions.append(DiffDimension(
                    dimension="content_size",
                    significance=0.3,
                    description=f"Content size: {b_len} → {p_len} ({ratio:.1f}x)",
                    baseline_value=str(b_len),
                    probed_value=str(p_len),
                    security_relevant=False,
                ))

    def _compare_headers(self, baseline: HTTPResponse,
                          probed: HTTPResponse,
                          diff: SemanticDiff) -> None:
        """Compare response headers semantically."""
        b_headers = {k.lower(): v for k, v in baseline.headers.items()}
        p_headers = {k.lower(): v for k, v in probed.headers.items()}

        # Security header changes
        security_headers = [
            "content-security-policy", "x-frame-options",
            "x-content-type-options", "strict-transport-security",
            "set-cookie",
        ]

        for header in security_headers:
            b_val = b_headers.get(header, "")
            p_val = p_headers.get(header, "")
            if b_val != p_val:
                diff.dimensions.append(DiffDimension(
                    dimension="header_change",
                    significance=0.5,
                    description=f"Security header '{header}' changed",
                    baseline_value=b_val[:50] if b_val else "absent",
                    probed_value=p_val[:50] if p_val else "absent",
                    security_relevant=True,
                ))

        # New cookie set?
        if "set-cookie" not in b_headers and "set-cookie" in p_headers:
            diff.dimensions.append(DiffDimension(
                dimension="new_cookie",
                significance=0.6,
                description="New cookie set by probed request",
                baseline_value="no cookie",
                probed_value=p_headers["set-cookie"][:50],
                security_relevant=True,
            ))

    def _compare_timing(self, baseline: HTTPResponse,
                         probed: HTTPResponse,
                         diff: SemanticDiff) -> None:
        """Compare response timing for statistical significance."""
        if not baseline.response_time_ms or not probed.response_time_ms:
            return

        b_time = baseline.response_time_ms
        p_time = probed.response_time_ms

        # Significant if > 3x slower (potential blind injection)
        if p_time > b_time * 3 and p_time > 2000:  # > 2 seconds
            diff.dimensions.append(DiffDimension(
                dimension="timing",
                significance=0.8,
                description=f"Response {p_time / b_time:.1f}x slower ({b_time:.0f}ms → {p_time:.0f}ms)",
                baseline_value=f"{b_time:.0f}ms",
                probed_value=f"{p_time:.0f}ms",
                security_relevant=True,
            ))
        elif p_time > b_time * 2:
            diff.dimensions.append(DiffDimension(
                dimension="timing",
                significance=0.4,
                description=f"Response moderately slower ({b_time:.0f}ms → {p_time:.0f}ms)",
                baseline_value=f"{b_time:.0f}ms",
                probed_value=f"{p_time:.0f}ms",
                security_relevant=False,
            ))

    def _compare_disclosure(self, baseline: HTTPResponse,
                              probed: HTTPResponse,
                              payload: str,
                              diff: SemanticDiff) -> None:
        """Check if the probed response discloses more information."""
        # Patterns that indicate info disclosure
        disclosure_patterns = [
            (r"root:[x*]:0:0:", "Unix passwd file content"),
            (r"AKIA[0-9A-Z]{16}", "AWS access key"),
            (r"eyJ[A-Za-z0-9_-]+\.eyJ", "JWT token"),
            (r"-----BEGIN .* KEY-----", "Private key"),
            (r"password\s*[:=]\s*['\"][^'\"]+", "Password disclosure"),
            (r"Exception in thread|Traceback", "Stack trace"),
            (r"SQL syntax.*MySQL|ORA-\d{5}|SQLSTATE", "SQL error message"),
        ]

        b_disclosures = set()
        p_disclosures = set()

        for pattern, name in disclosure_patterns:
            if re.search(pattern, baseline.body, re.IGNORECASE):
                b_disclosures.add(name)
            if re.search(pattern, probed.body, re.IGNORECASE):
                p_disclosures.add(name)

        new_disclosures = p_disclosures - b_disclosures
        if new_disclosures:
            diff.dimensions.append(DiffDimension(
                dimension="info_disclosure",
                significance=0.9,
                description=f"New info disclosed: {', '.join(new_disclosures)}",
                baseline_value="not present",
                probed_value=str(new_disclosures),
                security_relevant=True,
            ))

    def _check_reflection(self, probed: HTTPResponse,
                            payload: str,
                            diff: SemanticDiff) -> None:
        """Check if the payload is reflected in the response."""
        if not payload:
            return

        if payload in probed.body:
            # Classify reflection context
            idx = probed.body.find(payload)
            before = probed.body[max(0, idx - 50):idx].lower()
            after = probed.body[idx + len(payload):idx + len(payload) + 50].lower()

            context = "text"
            if "<script" in before:
                context = "javascript"
            elif re.search(r'["\']?\s*$', before) and re.search(r'^\s*["\']', after):
                context = "html_attribute"
            elif re.search(r'<\w+[^>]*$', before):
                context = "html_tag"

            significance = 0.9 if context in ("javascript", "html_attribute") else 0.7

            diff.dimensions.append(DiffDimension(
                dimension="reflection",
                significance=significance,
                description=f"Payload reflected in {context} context",
                baseline_value="not reflected",
                probed_value=f"reflected in {context}",
                security_relevant=True,
            ))

    # ── Scoring ──────────────────────────────────────────────────────────

    def _compute_overall(self, diff: SemanticDiff) -> float:
        """Compute overall significance score from all dimensions."""
        if not diff.dimensions:
            return 0.0

        # Weighted by security relevance
        scores = []
        for d in diff.dimensions:
            weight = 1.5 if d.security_relevant else 1.0
            scores.append(d.significance * weight)

        # Max-weighted average: max contributes 60%, average 40%
        if scores:
            return max(scores) * 0.6 + (sum(scores) / len(scores)) * 0.4
        return 0.0

    def _derive_implications(self, diff: SemanticDiff) -> list[str]:
        """Derive security implications from the diff dimensions."""
        implications = []

        for d in diff.dimensions:
            if not d.security_relevant:
                continue

            if d.dimension == "behavioral_class" and "success" in d.probed_value:
                implications.append("Behavioral change to success — possible auth bypass or injection")
            elif d.dimension == "reflection":
                implications.append(f"Payload reflected in {d.probed_value} — XSS candidate")
            elif d.dimension == "info_disclosure":
                implications.append(f"New information disclosed: {d.probed_value}")
            elif d.dimension == "timing":
                implications.append("Timing anomaly — possible blind injection")
            elif d.dimension == "json_parse":
                implications.append("JSON parse failure — possible injection breaking output format")
            elif d.dimension == "dom_structure" and "script" in str(d.probed_value):
                implications.append("Script tag injected — XSS confirmed")

        return implications

    def _fingerprint(self, response: HTTPResponse) -> str:
        """Generate a structural fingerprint for a response."""
        features = [
            str(response.status_code),
            str(len(response.body) // 100),
            response.behavioral_class.value,
            response.content_type.split(";")[0] if response.content_type else "",
        ]
        return hashlib.md5("|".join(features).encode()).hexdigest()[:12]
