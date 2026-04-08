"""Variant Discovery Engine — Systematic vulnerability variant discovery.

When a vulnerability is confirmed, this module systematically discovers
VARIANTS — the same class of bug in adjacent locations:

    Confirmed: SQLi on GET /api/v1/users?id=1
    
    Strategy          Test
    ────────────────  ──────────────────────────────────────
    SIBLING           GET /api/v1/orders?id=1
    SIBLING           GET /api/v1/invoices?id=1
    PARAMETER         GET /api/v1/users?name=test
    PARAMETER         GET /api/v1/users?email=test
    METHOD            POST /api/v1/users (body: id=1)
    METHOD            PUT /api/v1/users?id=1
    VERSION           GET /api/v2/users?id=1
    VERSION           GET /api/v3/users?id=1
    ROLE              GET /api/v1/users?id=1 (as admin)
    ENCODING          GET /api/v1/users?id=1%27+OR+1%3D1
    CHAIN             SQLi → data dump → credential extraction

This is the closest thing to "0-day thinking" — confirmed vuln as seed,
systematic mutation to find family members.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Optional

from aegis.core.reasoning.hypothesis_generator import (
    Hypothesis, HypothesisType, HypothesisStatus
)

logger = logging.getLogger("aegis.reasoning.variants")


class VariantStrategy:
    """Strategy types for variant discovery."""
    SIBLING = "sibling"             # Same vuln type on adjacent endpoints
    PARAMETER = "parameter"         # Same endpoint, different parameter
    METHOD = "method"               # Same endpoint, different HTTP method
    VERSION = "version"             # Same endpoint, different API version
    ROLE = "role"                   # Same endpoint, different auth role
    ENCODING = "encoding"           # Same payload, different encoding
    CHAIN = "chain"                 # Use this vuln as input to another attack
    SEMANTIC = "semantic"           # Same vuln class, different implementation


# Common API endpoint patterns for sibling discovery
SIBLING_PATTERNS = {
    "users": ["accounts", "profiles", "members", "customers", "people"],
    "orders": ["invoices", "transactions", "payments", "purchases", "receipts"],
    "messages": ["notifications", "alerts", "emails", "inbox", "chat"],
    "files": ["documents", "attachments", "uploads", "media", "assets"],
    "products": ["items", "catalog", "inventory", "listings", "goods"],
    "settings": ["config", "preferences", "options", "configuration"],
    "admin": ["manage", "dashboard", "control", "panel"],
}

# API version patterns
VERSION_PATTERNS = [
    (r"/v(\d+)/", "/v{}/"),
    (r"/api/(\d+)/", "/api/{}/"),
    (r"/api/v(\d+)/", "/api/v{}/"),
]

# HTTP methods to try for method variants
METHOD_VARIANTS = {
    "GET": ["POST", "PUT", "PATCH", "DELETE"],
    "POST": ["GET", "PUT", "PATCH"],
    "PUT": ["POST", "PATCH", "GET"],
    "DELETE": ["GET", "POST"],
    "PATCH": ["PUT", "POST"],
}

# Chain maps: confirmed vuln → what to test next
CHAIN_MAPS = {
    "sqli": [
        {"chain": "data_exfiltration", "description": "Extract database contents via SQLi", "severity": "critical"},
        {"chain": "auth_bypass", "description": "Bypass authentication via SQLi", "severity": "critical"},
        {"chain": "rce", "description": "Escalate SQLi to RCE via INTO OUTFILE/xp_cmdshell", "severity": "critical"},
    ],
    "xss": [
        {"chain": "session_theft", "description": "Steal session cookies via XSS", "severity": "high"},
        {"chain": "account_takeover", "description": "XSS → session theft → ATO", "severity": "critical"},
        {"chain": "csrf_bypass", "description": "Extract CSRF tokens via XSS", "severity": "high"},
        {"chain": "keylogging", "description": "Install keylogger via stored XSS", "severity": "high"},
    ],
    "ssrf": [
        {"chain": "cloud_metadata", "description": "Access cloud metadata via SSRF", "severity": "critical"},
        {"chain": "internal_scan", "description": "Scan internal network via SSRF", "severity": "high"},
        {"chain": "rce", "description": "SSRF → internal Redis/Memcached → RCE", "severity": "critical"},
    ],
    "idor": [
        {"chain": "mass_data_theft", "description": "Enumerate all user records via IDOR", "severity": "high"},
        {"chain": "account_takeover", "description": "IDOR → email change → ATO", "severity": "critical"},
        {"chain": "privilege_escalation", "description": "IDOR → admin resource access", "severity": "critical"},
    ],
    "lfi": [
        {"chain": "credential_theft", "description": "Read .env/config files via LFI", "severity": "high"},
        {"chain": "rce", "description": "LFI → PHP session poisoning → RCE", "severity": "critical"},
        {"chain": "ssrf", "description": "LFI + PHP wrappers for internal URLs", "severity": "high"},
    ],
    "ssti": [
        {"chain": "rce", "description": "SSTI → template engine code execution", "severity": "critical"},
        {"chain": "data_exfiltration", "description": "SSTI → config/env access", "severity": "high"},
    ],
    "auth_bypass": [
        {"chain": "data_theft", "description": "Access all user data without auth", "severity": "critical"},
        {"chain": "privilege_escalation", "description": "Auth bypass → admin access", "severity": "critical"},
    ],
}


class VariantDiscoveryEngine:
    """Given a confirmed vulnerability, systematically discover variants.

    Usage:
        engine = VariantDiscoveryEngine()
        variants = engine.discover_all(confirmed_vuln, world_model_data)
    """

    def __init__(self):
        self._counter = 0
        self._seen: set[str] = set()

    def _next_id(self) -> str:
        self._counter += 1
        return f"variant-{self._counter:04d}"

    # ── Main entry point ─────────────────────────────────────────────────

    def discover_all(self, vuln: dict,
                      known_endpoints: list[str] = None,
                      known_params: list[str] = None,
                      roles: list[str] = None) -> list[Hypothesis]:
        """Discover all variants of a confirmed vulnerability.

        Args:
            vuln: confirmed vulnerability dict with keys:
                  vuln_type, endpoint, method, parameter, payload, severity
            known_endpoints: list of known endpoints from recon
            known_params: list of known parameters for this endpoint
            roles: list of available auth roles to test
        """
        variants: list[Hypothesis] = []

        variants.extend(self.discover_siblings(vuln, known_endpoints or []))
        variants.extend(self.discover_parameter_variants(vuln, known_params or []))
        variants.extend(self.discover_method_variants(vuln))
        variants.extend(self.discover_version_variants(vuln))
        variants.extend(self.discover_role_variants(vuln, roles or []))
        variants.extend(self.discover_chains(vuln))

        logger.info(f"Discovered {len(variants)} variants of {vuln.get('vuln_type')} on {vuln.get('endpoint')}")
        return variants

    # ── Sibling discovery ────────────────────────────────────────────────

    def discover_siblings(self, vuln: dict,
                           known_endpoints: list[str]) -> list[Hypothesis]:
        """Find the same vuln type on adjacent endpoints.

        If SQLi works on /api/users, try /api/orders, /api/invoices, etc.
        """
        variants = []
        endpoint = vuln.get("endpoint", "")
        vuln_type = vuln.get("vuln_type", "").lower()
        method = vuln.get("method", "GET")
        param = vuln.get("parameter", "")

        if not endpoint:
            return variants

        # Extract the resource name from the endpoint
        segments = [s for s in endpoint.split("/") if s and not s.startswith("{")]
        if not segments:
            return variants

        # Find the resource segment (usually last meaningful one)
        resource_segment = None
        for seg in reversed(segments):
            if not seg.isdigit() and len(seg) > 1:
                resource_segment = seg.lower().rstrip("s")  # Singularize
                break

        if not resource_segment:
            return variants

        # Generate sibling endpoints
        sibling_names = SIBLING_PATTERNS.get(resource_segment, [])
        # Also try known endpoints that share the same prefix
        prefix = endpoint.rsplit("/", 1)[0]

        for sibling in sibling_names:
            sibling_endpoint = endpoint.replace(segments[-1], sibling)
            # Also try plural form
            if not sibling.endswith("s"):
                sibling_endpoint_plural = endpoint.replace(segments[-1], sibling + "s")
            else:
                sibling_endpoint_plural = sibling_endpoint

            for ep in [sibling_endpoint, sibling_endpoint_plural]:
                fp = f"sibling:{ep}:{vuln_type}"
                if fp in self._seen:
                    continue
                self._seen.add(fp)

                variants.append(Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.SEMANTIC_VARIANT,
                    summary=f"Sibling {vuln_type}: {ep}",
                    description=f"Same vuln ({vuln_type}) on sibling endpoint {ep} "
                                f"(discovered from confirmed {endpoint})",
                    endpoint=ep,
                    method=method,
                    parameter=param,
                    vuln_classes=[vuln_type],
                    evidence=[
                        f"Confirmed {vuln_type} on {endpoint}",
                        f"Sibling endpoint discovered: {ep}",
                    ],
                    evidence_source="variant_discovery",
                    confidence=0.5,
                    severity_estimate=vuln.get("severity", "medium"),
                    parent_id=vuln.get("vuln_id", ""),
                    test_instructions=[
                        f"1. Apply same payload to {ep}",
                        f"2. Parameter: {param}" if param else "2. Test all parameters",
                        f"3. Compare response with confirmed vuln response",
                    ],
                    suggested_payloads=[vuln.get("payload", "")] if vuln.get("payload") else [],
                ))

        # Check known endpoints with same prefix
        for known_ep in known_endpoints:
            if known_ep.startswith(prefix) and known_ep != endpoint:
                fp = f"sibling:{known_ep}:{vuln_type}"
                if fp in self._seen:
                    continue
                self._seen.add(fp)

                variants.append(Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.SEMANTIC_VARIANT,
                    summary=f"Adjacent endpoint: {known_ep}",
                    description=f"Same prefix as confirmed vuln: {prefix}",
                    endpoint=known_ep,
                    method=method,
                    parameter=param,
                    vuln_classes=[vuln_type],
                    evidence=[f"Same API prefix as confirmed {vuln_type} on {endpoint}"],
                    evidence_source="variant_discovery",
                    confidence=0.4,
                    severity_estimate=vuln.get("severity", "medium"),
                    parent_id=vuln.get("vuln_id", ""),
                ))

        return variants[:10]  # Cap at 10 siblings

    # ── Parameter variants ───────────────────────────────────────────────

    def discover_parameter_variants(self, vuln: dict,
                                     known_params: list[str]) -> list[Hypothesis]:
        """Test the same attack on different parameters of the same endpoint."""
        variants = []
        endpoint = vuln.get("endpoint", "")
        vuln_type = vuln.get("vuln_type", "").lower()
        method = vuln.get("method", "GET")
        confirmed_param = vuln.get("parameter", "")

        for param in known_params:
            if param == confirmed_param:
                continue

            fp = f"param:{endpoint}:{param}:{vuln_type}"
            if fp in self._seen:
                continue
            self._seen.add(fp)

            variants.append(Hypothesis(
                hypothesis_id=self._next_id(),
                hypothesis_type=HypothesisType.SEMANTIC_VARIANT,
                summary=f"Parameter variant: {vuln_type} via '{param}' on {endpoint}",
                description=f"Confirmed {vuln_type} on '{confirmed_param}' — testing '{param}'",
                endpoint=endpoint,
                method=method,
                parameter=param,
                vuln_classes=[vuln_type],
                evidence=[f"Confirmed {vuln_type} on same endpoint via '{confirmed_param}'"],
                evidence_source="variant_discovery",
                confidence=0.55,
                severity_estimate=vuln.get("severity", "medium"),
                parent_id=vuln.get("vuln_id", ""),
                suggested_payloads=[vuln.get("payload", "")] if vuln.get("payload") else [],
            ))

        return variants[:8]

    # ── Method variants ──────────────────────────────────────────────────

    def discover_method_variants(self, vuln: dict) -> list[Hypothesis]:
        """Test the same attack using different HTTP methods."""
        variants = []
        endpoint = vuln.get("endpoint", "")
        vuln_type = vuln.get("vuln_type", "").lower()
        method = vuln.get("method", "GET")
        param = vuln.get("parameter", "")

        for alt_method in METHOD_VARIANTS.get(method, []):
            fp = f"method:{endpoint}:{alt_method}:{vuln_type}"
            if fp in self._seen:
                continue
            self._seen.add(fp)

            variants.append(Hypothesis(
                hypothesis_id=self._next_id(),
                hypothesis_type=HypothesisType.SEMANTIC_VARIANT,
                summary=f"Method variant: {alt_method} {endpoint}",
                description=f"Confirmed {vuln_type} with {method} — testing {alt_method}",
                endpoint=endpoint,
                method=alt_method,
                parameter=param,
                vuln_classes=[vuln_type],
                evidence=[f"Confirmed {vuln_type} via {method}"],
                evidence_source="variant_discovery",
                confidence=0.4,
                severity_estimate=vuln.get("severity", "medium"),
                parent_id=vuln.get("vuln_id", ""),
            ))

        return variants

    # ── Version variants ─────────────────────────────────────────────────

    def discover_version_variants(self, vuln: dict) -> list[Hypothesis]:
        """Test the same attack on different API versions."""
        variants = []
        endpoint = vuln.get("endpoint", "")
        vuln_type = vuln.get("vuln_type", "").lower()
        method = vuln.get("method", "GET")
        param = vuln.get("parameter", "")

        for pattern, template in VERSION_PATTERNS:
            match = re.search(pattern, endpoint)
            if match:
                current_version = int(match.group(1))
                for v in range(1, current_version + 3):
                    if v == current_version:
                        continue
                    new_endpoint = re.sub(pattern, template.format(v), endpoint)

                    fp = f"version:{new_endpoint}:{vuln_type}"
                    if fp in self._seen:
                        continue
                    self._seen.add(fp)

                    variants.append(Hypothesis(
                        hypothesis_id=self._next_id(),
                        hypothesis_type=HypothesisType.SEMANTIC_VARIANT,
                        summary=f"Version variant: v{v} {new_endpoint}",
                        description=f"Confirmed {vuln_type} on v{current_version} — testing v{v}",
                        endpoint=new_endpoint,
                        method=method,
                        parameter=param,
                        vuln_classes=[vuln_type],
                        evidence=[f"Confirmed {vuln_type} on API version {current_version}"],
                        evidence_source="variant_discovery",
                        confidence=0.5 if v < current_version else 0.3,
                        severity_estimate=vuln.get("severity", "medium"),
                        parent_id=vuln.get("vuln_id", ""),
                    ))

        return variants[:5]

    # ── Role variants ────────────────────────────────────────────────────

    def discover_role_variants(self, vuln: dict,
                                roles: list[str]) -> list[Hypothesis]:
        """Test the same attack from different authentication roles."""
        variants = []
        endpoint = vuln.get("endpoint", "")
        vuln_type = vuln.get("vuln_type", "").lower()
        method = vuln.get("method", "GET")

        for role in roles:
            fp = f"role:{endpoint}:{role}:{vuln_type}"
            if fp in self._seen:
                continue
            self._seen.add(fp)

            variants.append(Hypothesis(
                hypothesis_id=self._next_id(),
                hypothesis_type=HypothesisType.SEMANTIC_VARIANT,
                summary=f"Role variant: {vuln_type} as {role} on {endpoint}",
                description=f"Confirmed {vuln_type} — testing with {role} role",
                endpoint=endpoint,
                method=method,
                parameter=vuln.get("parameter", ""),
                vuln_classes=[vuln_type, "broken_access_control"],
                evidence=[f"Confirmed {vuln_type} on {endpoint}"],
                evidence_source="variant_discovery",
                confidence=0.45,
                severity_estimate=vuln.get("severity", "medium"),
                parent_id=vuln.get("vuln_id", ""),
                test_instructions=[
                    f"1. Authenticate as {role}",
                    f"2. Replay confirmed exploit on {endpoint}",
                    f"3. Compare response with original finding",
                ],
            ))

        return variants

    # ── Chain discovery ──────────────────────────────────────────────────

    def discover_chains(self, vuln: dict) -> list[Hypothesis]:
        """Discover attack chains enabled by the confirmed vulnerability."""
        variants = []
        vuln_type = vuln.get("vuln_type", "").lower()
        endpoint = vuln.get("endpoint", "")

        chains = CHAIN_MAPS.get(vuln_type, [])

        for chain_info in chains:
            variants.append(Hypothesis(
                hypothesis_id=self._next_id(),
                hypothesis_type=HypothesisType.CHAIN,
                summary=f"Chain: {vuln_type} → {chain_info['chain']}",
                description=chain_info["description"],
                endpoint=endpoint,
                method=vuln.get("method", "GET"),
                parameter=vuln.get("parameter", ""),
                vuln_classes=[vuln_type, chain_info["chain"]],
                evidence=[f"Confirmed {vuln_type} on {endpoint}"],
                evidence_source="variant_discovery",
                confidence=0.55,
                severity_estimate=chain_info["severity"],
                parent_id=vuln.get("vuln_id", ""),
                test_instructions=[
                    f"1. Use confirmed {vuln_type} on {endpoint} as base",
                    f"2. Attempt {chain_info['chain']}: {chain_info['description']}",
                ],
            ))

        return variants
