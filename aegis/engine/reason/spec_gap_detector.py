"""SpecGapDetector — Logic bug finder via spec-gap analysis.

Role: Primary Runtime.

Mythos finds logic bugs by understanding the gap between intended behavior
and actual behavior.  For black-box web testing this module implements:

    1. Inconsistency detection — same endpoint, different auth for different methods
    2. State machine violation — workflow steps that can be skipped
    3. Business rule inference — boundary-value / sign-flip / type confusion
    4. Role consistency checking — admin-only actions accessible to lower roles
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.reason.spec_gap_detector")


@dataclass
class SpecGap:
    """A detected specification gap that may be a logic vulnerability."""
    gap_id: str
    gap_type: str           # "auth_inconsistency", "state_skip", "business_rule", "role_consistency"
    endpoint: str
    method: str
    description: str
    evidence: list[str] = field(default_factory=list)
    confidence: float = 0.5
    severity_estimate: str = "medium"
    test_instructions: list[str] = field(default_factory=list)
    suggested_payloads: list[str] = field(default_factory=list)

    def to_hypothesis_dict(self) -> dict:
        return {
            "hypothesis_id": self.gap_id,
            "hypothesis_type": "state_machine",
            "summary": f"[spec_gap:{self.gap_type}] {self.description}",
            "description": self.description,
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": "",
            "vuln_classes": [self._vuln_class()],
            "evidence": self.evidence,
            "confidence": self.confidence,
            "severity_estimate": self.severity_estimate,
            "test_instructions": self.test_instructions,
            "suggested_payloads": self.suggested_payloads,
        }

    def _vuln_class(self) -> str:
        return {
            "auth_inconsistency": "auth_bypass",
            "state_skip": "business_logic",
            "business_rule": "business_logic",
            "role_consistency": "auth_bypass",
        }.get(self.gap_type, "business_logic")


class SpecGapDetector:
    """Detects specification gaps from the WorldModel."""

    def __init__(self, world_model, backend_model=None):
        self.world_model = world_model
        self.backend_model = backend_model or {}
        self._counter = 0

    def detect_all(self) -> list[SpecGap]:
        """Run all detection heuristics and return spec-gap hypotheses."""
        gaps: list[SpecGap] = []
        gaps.extend(self._detect_auth_inconsistencies())
        gaps.extend(self._detect_state_skips())
        gaps.extend(self._detect_business_rule_gaps())
        gaps.extend(self._detect_role_consistency_gaps())
        logger.info(f"[spec-gap] Detected {len(gaps)} specification gaps")
        return gaps

    # ── 1. Auth inconsistency detection ───────────────────────────────────

    def _detect_auth_inconsistencies(self) -> list[SpecGap]:
        """Same path, some methods require auth and others don't."""
        gaps: list[SpecGap] = []
        auth = getattr(self.world_model, "auth_boundaries", None)
        if not auth:
            return gaps

        matrix = auth.get_permission_matrix()
        endpoints_by_path: dict[str, dict[str, dict]] = {}

        for role_name, endpoints in matrix.items():
            for ep_key, access_result in endpoints.items():
                parts = ep_key.rsplit(":", 1) if ":" in ep_key else [ep_key, "GET"]
                path, method = parts[0], parts[-1]
                endpoints_by_path.setdefault(path, {}).setdefault(method, {})[role_name] = access_result

        for path, methods in endpoints_by_path.items():
            authed_methods = set()
            unauthed_methods = set()
            for method, role_results in methods.items():
                has_denied = any(
                    str(getattr(r, "value", r)) in ("denied", "forbidden", "401", "403")
                    for r in role_results.values()
                )
                has_allowed = any(
                    str(getattr(r, "value", r)) in ("allowed", "ok", "200")
                    for r in role_results.values()
                )
                if has_denied:
                    authed_methods.add(method)
                if has_allowed and not has_denied:
                    unauthed_methods.add(method)

            if authed_methods and unauthed_methods:
                gaps.append(self._make_gap(
                    "auth_inconsistency", path, list(unauthed_methods)[0],
                    f"Path {path} requires auth for {sorted(authed_methods)} "
                    f"but not for {sorted(unauthed_methods)}",
                    evidence=[f"Authed: {sorted(authed_methods)}", f"Open: {sorted(unauthed_methods)}"],
                    confidence=0.7,
                    severity="high",
                    instructions=[
                        f"Send {sorted(unauthed_methods)} requests without auth and verify access",
                        f"Compare responses to authed {sorted(authed_methods)} requests",
                    ],
                ))

        return gaps

    # ── 2. State machine violation detection ──────────────────────────────

    def _detect_state_skips(self) -> list[SpecGap]:
        """Workflow steps that can be skipped (checkout without cart, etc.)."""
        gaps: list[SpecGap] = []
        state_model = getattr(self.world_model, "app_state", None)
        if not state_model:
            return gaps

        anomalies = state_model.find_anomalies()
        for anomaly in anomalies:
            atype = getattr(anomaly, "anomaly_type", "")
            if atype in ("missing_transition", "bypass_opportunity", "state_confusion"):
                endpoint = getattr(anomaly, "endpoint", "") or getattr(anomaly, "from_state", "")
                desc = getattr(anomaly, "description", str(anomaly))
                evidence = getattr(anomaly, "evidence", [])
                if isinstance(evidence, str):
                    evidence = [evidence]

                instructions = []
                if atype == "missing_transition":
                    instructions.append("Skip the expected prerequisite step and go directly to this endpoint")
                elif atype == "bypass_opportunity":
                    instructions.append("Access the endpoint without completing the required workflow")
                elif atype == "state_confusion":
                    instructions.append("Send conflicting state tokens to trigger confused-deputy")

                gaps.append(self._make_gap(
                    "state_skip", endpoint, "POST",
                    desc,
                    evidence=evidence,
                    confidence=0.6,
                    severity="high",
                    instructions=instructions,
                ))

        return gaps

    # ── 3. Business rule inference ────────────────────────────────────────

    def _detect_business_rule_gaps(self) -> list[SpecGap]:
        """Boundary-value, sign-flip, and type-confusion hypotheses."""
        gaps: list[SpecGap] = []
        bm = self._normalize_backend_model()
        entities = bm.get("entities", {})

        numeric_fields = self._find_numeric_fields(entities)
        for endpoint, param in numeric_fields:
            for desc, payload, severity in self._BUSINESS_RULE_TESTS:
                gaps.append(self._make_gap(
                    "business_rule", endpoint, "POST",
                    f"Business rule test: {desc} on {endpoint}:{param}",
                    evidence=[f"Numeric parameter '{param}' accepts user input"],
                    confidence=0.45,
                    severity=severity,
                    instructions=[f"Send {param}={payload} and check if the server accepts it"],
                    payloads=[f"{param}={payload}"],
                ))

        return gaps

    _BUSINESS_RULE_TESTS: list[tuple[str, str, str]] = [
        ("negative value", "-1", "high"),
        ("zero value", "0", "medium"),
        ("extremely large value", "999999999", "medium"),
        ("float precision", "0.0000001", "low"),
        ("type confusion (string)", "abc", "medium"),
        ("type confusion (array)", "[]", "medium"),
        ("null value", "null", "medium"),
    ]

    # ── 4. Role consistency checking ──────────────────────────────────────

    def _detect_role_consistency_gaps(self) -> list[SpecGap]:
        """If admin can do X, test if regular user can too."""
        gaps: list[SpecGap] = []
        auth = getattr(self.world_model, "auth_boundaries", None)
        if not auth:
            return gaps

        roles = auth.get_roles()
        admin_roles = [r for r in roles if getattr(r, "role_type", "") == "admin"]
        user_roles = [r for r in roles if getattr(r, "role_type", "") in ("user", "regular")]

        if not admin_roles or not user_roles:
            return gaps

        matrix = auth.get_permission_matrix()
        admin_name = getattr(admin_roles[0], "name", "admin")
        user_name = getattr(user_roles[0], "name", "user")

        admin_access = matrix.get(admin_name, {})
        user_access = matrix.get(user_name, {})

        for ep_key, admin_result in admin_access.items():
            admin_ok = str(getattr(admin_result, "value", admin_result)) in ("allowed", "ok", "200")
            if not admin_ok:
                continue

            user_result = user_access.get(ep_key)
            if user_result is None:
                parts = ep_key.rsplit(":", 1) if ":" in ep_key else [ep_key, "GET"]
                path, method = parts[0], parts[-1]
                gaps.append(self._make_gap(
                    "role_consistency", path, method,
                    f"Admin-only endpoint {ep_key} not tested with {user_name} role",
                    evidence=[f"Admin can access {ep_key}", f"No data for {user_name}"],
                    confidence=0.55,
                    severity="high",
                    instructions=[
                        f"Replay admin-accessible {method} {path} with {user_name} credentials",
                        "Verify the server returns 403/401, not 200",
                    ],
                ))

        return gaps

    # ── Helpers ────────────────────────────────────────────────────────────

    def _find_numeric_fields(self, entities: dict) -> list[tuple[str, str]]:
        """Extract (endpoint, param) pairs where the param looks numeric."""
        results: list[tuple[str, str]] = []
        for name, info in entities.items():
            if not isinstance(info, dict):
                continue
            field_types = info.get("field_types", {})
            endpoints = info.get("endpoints", [])
            write_ep = next(
                (e for e in endpoints if any(kw in str(e).lower() for kw in ("post", "put", "create", "update"))),
                endpoints[0] if endpoints else "",
            )
            if not write_ep:
                continue
            for fname, ftype in field_types.items():
                if any(kw in str(ftype).lower() for kw in ("int", "float", "decimal", "number", "amount", "price", "quantity")):
                    results.append((write_ep, fname))
            for fname in info.get("fields", []):
                if any(kw in fname.lower() for kw in ("amount", "price", "quantity", "count", "total", "balance")):
                    if (write_ep, fname) not in results:
                        results.append((write_ep, fname))
        return results

    def _normalize_backend_model(self) -> dict:
        bm = self.backend_model
        if isinstance(bm, dict):
            return bm
        if hasattr(bm, "to_dict"):
            return bm.to_dict()
        return {}

    def _make_gap(
        self, gap_type: str, endpoint: str, method: str,
        description: str, evidence: list[str] | None = None,
        confidence: float = 0.5, severity: str = "medium",
        instructions: list[str] | None = None,
        payloads: list[str] | None = None,
    ) -> SpecGap:
        self._counter += 1
        return SpecGap(
            gap_id=f"specgap-{self._counter:04d}",
            gap_type=gap_type,
            endpoint=endpoint,
            method=method,
            description=description,
            evidence=evidence or [],
            confidence=confidence,
            severity_estimate=severity,
            test_instructions=instructions or [],
            suggested_payloads=payloads or [],
        )
