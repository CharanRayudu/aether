"""Authorization Boundary Graph — Models permission boundaries across roles.

A top-tier bug bounty finding (IDOR, auth bypass, privilege escalation) is
almost always about a BOUNDARY VIOLATION: role A accessing role B's resources.

This module builds the permission matrix:

    Endpoint            Anonymous   User    Admin
    ──────────────────  ─────────   ────    ─────
    GET /api/users/me   403         200     200
    GET /api/users/123  403         200*    200     ← IDOR: user can see other users?
    POST /admin/config  403         403     200
    POST /admin/config  403         200!    200     ← ESCALATION: user got admin!

Build from:  observed HTTP responses across different auth contexts
Output:      BoundaryViolation findings, IDOR candidates, escalation paths
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

logger = logging.getLogger("aegis.world_model.auth")


# ── Data types ──────────────────────────────────────────────────────────

class AccessResult(str, Enum):
    ALLOWED = "allowed"        # 2xx response
    DENIED = "denied"          # 401/403
    REDIRECT = "redirect"      # 3xx → login
    ERROR = "error"            # 5xx
    RATE_LIMITED = "rate_limited"  # 429
    UNKNOWN = "unknown"


@dataclass
class AuthRole:
    """A discovered or configured authentication role."""
    name: str                              # "anonymous", "user:alice", "admin"
    role_type: str                         # "anonymous", "user", "admin", "service"
    token: str = ""                        # Session cookie or Bearer token
    token_type: str = ""                   # "cookie", "bearer", "api_key", "basic"
    headers: dict[str, str] = field(default_factory=dict)  # Extra headers for this role
    accessible_endpoints: set[str] = field(default_factory=set)
    denied_endpoints: set[str] = field(default_factory=set)

    def get_auth_headers(self) -> dict[str, str]:
        """Get the HTTP headers needed to authenticate as this role."""
        headers = dict(self.headers)
        if self.token:
            if self.token_type == "bearer":
                headers["Authorization"] = f"Bearer {self.token}"
            elif self.token_type == "cookie":
                headers["Cookie"] = self.token
            elif self.token_type == "api_key":
                headers["X-API-Key"] = self.token
            elif self.token_type == "basic":
                headers["Authorization"] = f"Basic {self.token}"
        return headers


@dataclass
class AccessObservation:
    """A single observed access attempt: role × endpoint → result."""
    role: str
    endpoint: str
    method: str
    result: AccessResult
    status_code: int
    response_length: int = 0
    response_fingerprint: str = ""  # Hash of response structure
    has_data: bool = False          # Did the response contain meaningful data?
    resource_id: str = ""           # If endpoint contains an ID, what was it?
    timestamp: float = 0.0


@dataclass
class BoundaryViolation:
    """A detected authorization boundary violation."""
    violation_type: str     # "horizontal_idor", "vertical_escalation", "auth_bypass",
                            # "object_leak", "function_access"
    endpoint: str
    method: str
    low_role: str           # The role that shouldn't have access
    high_role: str          # The role that should exclusively have access
    evidence: list[str]
    severity: str
    hypothesis: str
    resource_ids: list[str] = field(default_factory=list)

    def to_hypothesis_input(self) -> dict:
        return {
            "source": "auth_boundary",
            "violation_type": self.violation_type,
            "endpoint": self.endpoint,
            "method": self.method,
            "low_role": self.low_role,
            "high_role": self.high_role,
            "evidence": self.evidence,
            "severity": self.severity,
            "hypothesis": self.hypothesis,
        }


@dataclass
class IDORCandidate:
    """A potential IDOR vulnerability to test."""
    endpoint: str
    method: str
    parameter: str          # "id", "user_id", "order_id", etc.
    observed_ids: list[str]
    id_type: str            # "sequential", "uuid", "email", "username"
    role: str
    evidence: str
    priority: str           # "high", "medium", "low"

    def to_hypothesis_input(self) -> dict:
        return {
            "source": "auth_boundary",
            "type": "idor",
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "id_type": self.id_type,
            "role": self.role,
            "evidence": self.evidence,
            "priority": self.priority,
        }


@dataclass
class EscalationPath:
    """A potential privilege escalation path."""
    from_role: str
    to_role: str
    steps: list[str]        # Ordered list of actions
    endpoint: str
    method: str
    evidence: str
    severity: str


# ── Patterns for IDOR detection ─────────────────────────────────────────

ID_PARAM_PATTERNS = {
    "sequential": [
        r"/(\d+)(?:/|$)",                    # /users/123
        r"[?&]id=(\d+)",                     # ?id=123
        r"[?&]user_id=(\d+)",               # ?user_id=123
        r"[?&]order_id=(\d+)",              # ?order_id=123
        r"[?&]account_id=(\d+)",            # ?account_id=123
    ],
    "uuid": [
        r"[?&](?:id|uuid)=([0-9a-f-]{36})",
        r"/([0-9a-f-]{36})(?:/|$)",
    ],
    "email": [
        r"[?&](?:email|user)=([^&@]+@[^&]+)",
    ],
}

SENSITIVE_ENDPOINT_PATTERNS = [
    r"/api/v?\d*/users?",
    r"/api/v?\d*/accounts?",
    r"/api/v?\d*/orders?",
    r"/api/v?\d*/invoices?",
    r"/api/v?\d*/profiles?",
    r"/api/v?\d*/messages?",
    r"/api/v?\d*/documents?",
    r"/api/v?\d*/files?",
    r"/api/v?\d*/settings",
    r"/admin",
    r"/manage",
    r"/internal",
    r"/debug",
]


# ── Core engine ─────────────────────────────────────────────────────────

class AuthBoundaryGraph:
    """Models permission boundaries and finds authorization drift.

    Usage:
        graph = AuthBoundaryGraph(data_dir)
        graph.add_role(AuthRole(name="anonymous", role_type="anonymous"))
        graph.add_role(AuthRole(name="user", role_type="user", token="sess=abc"))
        graph.observe_access(AccessObservation(role="anonymous", endpoint="/api/users", ...))
        graph.observe_access(AccessObservation(role="user", endpoint="/api/users", ...))
        violations = graph.find_boundary_violations()
    """

    def __init__(self, data_dir: str = ""):
        self._roles: dict[str, AuthRole] = {}
        self._observations: list[AccessObservation] = []
        # Permission matrix: (role, method, endpoint) → AccessResult
        self._matrix: dict[tuple[str, str, str], AccessObservation] = {}
        self._data_dir = data_dir
        self._path = Path(data_dir) / "auth_boundaries.json" if data_dir else None

        # Always have anonymous
        self._roles["anonymous"] = AuthRole(name="anonymous", role_type="anonymous")

        if self._path and self._path.exists():
            self._load()

    # ── Role management ──────────────────────────────────────────────────

    def add_role(self, role: AuthRole) -> None:
        """Register an authentication role."""
        self._roles[role.name] = role

    def add_role_from_config(self, name: str, role_type: str, token: str,
                              token_type: str = "cookie") -> None:
        """Convenience method to add a role from config values."""
        self.add_role(AuthRole(
            name=name, role_type=role_type,
            token=token, token_type=token_type,
        ))

    def get_roles(self) -> list[AuthRole]:
        return list(self._roles.values())

    # ── Observation ──────────────────────────────────────────────────────

    def observe_access(self, obs: AccessObservation) -> None:
        """Record an observed access attempt."""
        self._observations.append(obs)

        key = (obs.role, obs.method, obs.endpoint)
        self._matrix[key] = obs

        # Update role accessibility
        role = self._roles.get(obs.role)
        if role:
            if obs.result == AccessResult.ALLOWED:
                role.accessible_endpoints.add(f"{obs.method}:{obs.endpoint}")
            elif obs.result in (AccessResult.DENIED, AccessResult.REDIRECT):
                role.denied_endpoints.add(f"{obs.method}:{obs.endpoint}")

    def add_observed_access(self, role: str, endpoint: str, method: str,
                              status: int, response_length: int = 0,
                              response_body: str = "", resource_id: str = "") -> None:
        """Convenience wrapper to observe access from raw HTTP data."""
        result = self._classify_access(status)
        fp = hashlib.md5(response_body[:500].encode()).hexdigest()[:10] if response_body else ""
        has_data = len(response_body) > 100 and status < 400

        obs = AccessObservation(
            role=role,
            endpoint=endpoint,
            method=method,
            result=result,
            status_code=status,
            response_length=response_length,
            response_fingerprint=fp,
            has_data=has_data,
            resource_id=resource_id,
        )
        self.observe_access(obs)

    # ── Boundary violation detection ─────────────────────────────────────

    def find_boundary_violations(self) -> list[BoundaryViolation]:
        """Find all authorization boundary violations in the permission matrix."""
        violations: list[BoundaryViolation] = []
        violations.extend(self._find_vertical_escalation())
        violations.extend(self._find_horizontal_idor())
        violations.extend(self._find_auth_bypass())
        violations.extend(self._find_function_access())
        return violations

    def _find_vertical_escalation(self) -> list[BoundaryViolation]:
        """Find lower-privilege roles accessing higher-privilege endpoints."""
        violations = []
        role_hierarchy = {"anonymous": 0, "user": 1, "admin": 2, "service": 3}

        for (role, method, endpoint), obs in self._matrix.items():
            if obs.result != AccessResult.ALLOWED:
                continue

            role_obj = self._roles.get(role)
            if not role_obj:
                continue

            role_level = role_hierarchy.get(role_obj.role_type, 0)

            # Check if any higher-level role also has this as exclusive
            for higher_role_name, higher_role in self._roles.items():
                if higher_role_name == role:
                    continue
                higher_level = role_hierarchy.get(higher_role.role_type, 0)
                if higher_level <= role_level:
                    continue

                # Check if this endpoint looks like it belongs to the higher role
                higher_key = (higher_role_name, method, endpoint)
                higher_obs = self._matrix.get(higher_key)

                if higher_obs and higher_obs.result == AccessResult.ALLOWED:
                    # Both can access — is this a sensitive endpoint?
                    import re
                    if any(re.search(p, endpoint) for p in SENSITIVE_ENDPOINT_PATTERNS):
                        violations.append(BoundaryViolation(
                            violation_type="vertical_escalation",
                            endpoint=endpoint,
                            method=method,
                            low_role=role,
                            high_role=higher_role_name,
                            evidence=[
                                f"{role} ({role_obj.role_type}) got {obs.status_code} on {method} {endpoint}",
                                f"{higher_role_name} ({higher_role.role_type}) got {higher_obs.status_code}",
                                f"Response lengths: {role}={obs.response_length}, {higher_role_name}={higher_obs.response_length}",
                            ],
                            severity="high" if "admin" in endpoint.lower() else "medium",
                            hypothesis=f"Privilege escalation: {role_obj.role_type} can access {higher_role.role_type}-level endpoint {endpoint}",
                        ))

        return violations

    def _find_horizontal_idor(self) -> list[BoundaryViolation]:
        """Find cases where one user can access another user's resources."""
        violations = []

        # Group observations by endpoint pattern (strip IDs)
        import re
        endpoint_groups: dict[str, list[AccessObservation]] = defaultdict(list)

        for obs in self._observations:
            if obs.result != AccessResult.ALLOWED or not obs.resource_id:
                continue
            # Normalize endpoint by replacing ID with placeholder
            normalized = re.sub(r'/\d+', '/{id}', obs.endpoint)
            normalized = re.sub(r'/[0-9a-f-]{36}', '/{uuid}', normalized)
            endpoint_groups[normalized].append(obs)

        for pattern, obs_list in endpoint_groups.items():
            # Same role accessing different IDs → potential IDOR
            by_role: dict[str, list[AccessObservation]] = defaultdict(list)
            for obs in obs_list:
                by_role[obs.role].append(obs)

            for role, role_obs in by_role.items():
                unique_ids = {obs.resource_id for obs in role_obs}
                if len(unique_ids) > 1:
                    # Multiple different IDs accessed — possible IDOR
                    fps = {obs.response_fingerprint for obs in role_obs if obs.response_fingerprint}
                    if len(fps) > 1:
                        # Different responses for different IDs — real data, not error pages
                        violations.append(BoundaryViolation(
                            violation_type="horizontal_idor",
                            endpoint=pattern,
                            method=role_obs[0].method,
                            low_role=role,
                            high_role="other_user",
                            evidence=[
                                f"Role '{role}' accessed IDs: {list(unique_ids)[:5]}",
                                f"Different response fingerprints: {len(fps)}",
                                f"Total accesses: {len(role_obs)}",
                            ],
                            severity="high",
                            hypothesis=f"Horizontal IDOR: {role} can access resources belonging to other users via {pattern}",
                            resource_ids=list(unique_ids)[:10],
                        ))

        return violations

    def _find_auth_bypass(self) -> list[BoundaryViolation]:
        """Find endpoints where anonymous users get the same data as authenticated."""
        violations = []

        anon_role = self._roles.get("anonymous")
        if not anon_role:
            return violations

        for (role, method, endpoint), obs in self._matrix.items():
            if role != "anonymous" or obs.result != AccessResult.ALLOWED:
                continue

            # Check if an authenticated role also accesses this
            for auth_name, auth_role in self._roles.items():
                if auth_role.role_type == "anonymous":
                    continue
                auth_key = (auth_name, method, endpoint)
                auth_obs = self._matrix.get(auth_key)

                if auth_obs and auth_obs.result == AccessResult.ALLOWED:
                    # Both anonymous and authenticated get 200 — but is the data the same?
                    if (obs.response_fingerprint and auth_obs.response_fingerprint and
                            obs.response_fingerprint == auth_obs.response_fingerprint and
                            obs.has_data):
                        import re
                        if any(re.search(p, endpoint) for p in SENSITIVE_ENDPOINT_PATTERNS):
                            violations.append(BoundaryViolation(
                                violation_type="auth_bypass",
                                endpoint=endpoint,
                                method=method,
                                low_role="anonymous",
                                high_role=auth_name,
                                evidence=[
                                    f"Anonymous gets same response as {auth_name}",
                                    f"Response fingerprint match: {obs.response_fingerprint}",
                                    f"Response size: anonymous={obs.response_length}, {auth_name}={auth_obs.response_length}",
                                ],
                                severity="critical",
                                hypothesis=f"Authentication bypass: {endpoint} returns same data without authentication",
                            ))

        return violations

    def _find_function_access(self) -> list[BoundaryViolation]:
        """Find state-changing endpoints accessible to wrong roles."""
        violations = []

        dangerous_methods = {"POST", "PUT", "PATCH", "DELETE"}

        for (role, method, endpoint), obs in self._matrix.items():
            if method not in dangerous_methods or obs.result != AccessResult.ALLOWED:
                continue

            role_obj = self._roles.get(role)
            if not role_obj or role_obj.role_type != "anonymous":
                continue

            import re
            if any(re.search(p, endpoint) for p in SENSITIVE_ENDPOINT_PATTERNS):
                violations.append(BoundaryViolation(
                    violation_type="function_access",
                    endpoint=endpoint,
                    method=method,
                    low_role=role,
                    high_role="authenticated",
                    evidence=[
                        f"Anonymous can {method} {endpoint} (status {obs.status_code})",
                        f"Response length: {obs.response_length}",
                    ],
                    severity="critical",
                    hypothesis=f"Unauthenticated {method} access to sensitive endpoint {endpoint}",
                ))

        return violations

    # ── IDOR candidate generation ────────────────────────────────────────

    def suggest_idor_candidates(self) -> list[IDORCandidate]:
        """Generate IDOR testing candidates from observed endpoint patterns."""
        import re
        candidates = []

        for (role, method, endpoint), obs in self._matrix.items():
            if obs.result != AccessResult.ALLOWED:
                continue

            for id_type, patterns in ID_PARAM_PATTERNS.items():
                for pattern in patterns:
                    match = re.search(pattern, endpoint)
                    if match:
                        observed_id = match.group(1)
                        # Extract parameter name from pattern
                        param = "id"
                        if "user_id" in pattern:
                            param = "user_id"
                        elif "order_id" in pattern:
                            param = "order_id"
                        elif "account_id" in pattern:
                            param = "account_id"

                        candidates.append(IDORCandidate(
                            endpoint=endpoint,
                            method=method,
                            parameter=param,
                            observed_ids=[observed_id],
                            id_type=id_type,
                            role=role,
                            evidence=f"ID '{observed_id}' found in endpoint via '{pattern}'",
                            priority="high" if id_type == "sequential" else "medium",
                        ))

        # Deduplicate by normalized endpoint
        seen = set()
        unique = []
        for c in candidates:
            key = f"{c.method}:{re.sub(r'/\\d+', '/{id}', c.endpoint)}:{c.parameter}"
            if key not in seen:
                seen.add(key)
                unique.append(c)

        return unique

    # ── Privilege escalation path finding ────────────────────────────────

    def find_privilege_escalation_paths(self) -> list[EscalationPath]:
        """Find multi-step privilege escalation paths."""
        paths = []

        violations = self.find_boundary_violations()
        # Look for chains: auth_bypass → vertical_escalation
        bypass_endpoints = {v.endpoint for v in violations if v.violation_type == "auth_bypass"}
        escalation_endpoints = {v.endpoint for v in violations if v.violation_type == "vertical_escalation"}

        if bypass_endpoints and escalation_endpoints:
            paths.append(EscalationPath(
                from_role="anonymous",
                to_role="admin",
                steps=[
                    f"1. Bypass auth via {list(bypass_endpoints)[0]}",
                    f"2. Escalate to admin via {list(escalation_endpoints)[0]}",
                ],
                endpoint=list(bypass_endpoints)[0],
                method="GET",
                evidence=f"Auth bypass + vertical escalation chain",
                severity="critical",
            ))

        return paths

    # ── Helpers ──────────────────────────────────────────────────────────

    def _classify_access(self, status: int) -> AccessResult:
        if 200 <= status < 300:
            return AccessResult.ALLOWED
        if status in (301, 302, 303, 307, 308):
            return AccessResult.REDIRECT
        if status in (401, 403):
            return AccessResult.DENIED
        if status == 429:
            return AccessResult.RATE_LIMITED
        if status >= 500:
            return AccessResult.ERROR
        return AccessResult.UNKNOWN

    # ── Query API ────────────────────────────────────────────────────────

    def get_permission_matrix(self) -> dict[str, dict[str, AccessResult]]:
        """Get the full permission matrix as role → endpoint → result."""
        matrix: dict[str, dict[str, AccessResult]] = defaultdict(dict)
        for (role, method, endpoint), obs in self._matrix.items():
            matrix[role][f"{method}:{endpoint}"] = obs.result
        return dict(matrix)

    def to_llm_context(self) -> str:
        """Render auth boundaries as structured LLM context."""
        lines = ["=== AUTHORIZATION BOUNDARY MAP ==="]
        lines.append(f"Roles discovered: {len(self._roles)}")

        for role_name, role in self._roles.items():
            lines.append(f"\n[{role.role_type.upper()}] {role_name}")
            lines.append(f"  Accessible: {len(role.accessible_endpoints)} endpoints")
            lines.append(f"  Denied: {len(role.denied_endpoints)} endpoints")

        violations = self.find_boundary_violations()
        if violations:
            lines.append(f"\n⚠ BOUNDARY VIOLATIONS ({len(violations)}):")
            for v in violations:
                lines.append(f"  [{v.severity.upper()}] {v.violation_type}: {v.hypothesis}")
                for e in v.evidence[:2]:
                    lines.append(f"    → {e}")

        idor = self.suggest_idor_candidates()
        if idor:
            lines.append(f"\n🎯 IDOR CANDIDATES ({len(idor)}):")
            for c in idor[:5]:
                lines.append(f"  [{c.priority}] {c.method} {c.endpoint} param={c.parameter} ({c.id_type})")

        return "\n".join(lines)

    def get_stats(self) -> dict:
        return {
            "roles": len(self._roles),
            "observations": len(self._observations),
            "matrix_entries": len(self._matrix),
            "violations": len(self.find_boundary_violations()),
            "idor_candidates": len(self.suggest_idor_candidates()),
        }

    # ── Persistence ──────────────────────────────────────────────────────

    def save(self) -> None:
        if not self._path:
            return
        data = {
            "roles": {
                name: {
                    "name": r.name, "role_type": r.role_type,
                    "token_type": r.token_type,
                    "accessible_endpoints": list(r.accessible_endpoints),
                    "denied_endpoints": list(r.denied_endpoints),
                }
                for name, r in self._roles.items()
            },
            "matrix": {
                f"{k[0]}|{k[1]}|{k[2]}": {
                    "role": obs.role, "endpoint": obs.endpoint, "method": obs.method,
                    "result": obs.result.value, "status_code": obs.status_code,
                    "response_length": obs.response_length,
                    "response_fingerprint": obs.response_fingerprint,
                    "has_data": obs.has_data, "resource_id": obs.resource_id,
                }
                for k, obs in self._matrix.items()
            },
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(data, indent=2))

    def _load(self) -> None:
        try:
            data = json.loads(self._path.read_text())
            for name, rd in data.get("roles", {}).items():
                self._roles[name] = AuthRole(
                    name=rd["name"], role_type=rd["role_type"],
                    token_type=rd.get("token_type", ""),
                    accessible_endpoints=set(rd.get("accessible_endpoints", [])),
                    denied_endpoints=set(rd.get("denied_endpoints", [])),
                )
            for key_str, od in data.get("matrix", {}).items():
                parts = key_str.split("|")
                if len(parts) == 3:
                    obs = AccessObservation(
                        role=od["role"], endpoint=od["endpoint"], method=od["method"],
                        result=AccessResult(od["result"]), status_code=od["status_code"],
                        response_length=od.get("response_length", 0),
                        response_fingerprint=od.get("response_fingerprint", ""),
                        has_data=od.get("has_data", False),
                        resource_id=od.get("resource_id", ""),
                    )
                    self._matrix[tuple(parts)] = obs
        except Exception as e:
            logger.warning(f"AuthBoundaryGraph load failed: {e}")
