"""Auth Matrix Builder — Systematically maps permission boundaries.

A security researcher doesn't just crawl as "user" and call it done.
They ask: "What can I access that I shouldn't? What does admin see that user
doesn't? Can I access /api/users/456 as user:alice?"

This module builds a complete permission matrix:

    Endpoint                  anonymous   user:alice   user:bob   admin
    ───────────────────────   ─────────   ──────────   ────────   ─────
    GET /api/users/me           403→401     200          200       200
    GET /api/users/123          403         200*         403       200   ← IDOR
    GET /api/users/456          403         403          200*      200   ← horizontal
    POST /api/admin/config      403         403          403       200
    GET /api/invoices?user=123  403         200*         403       200   ← param IDOR
    DELETE /api/users/456       403         403          204!      200   ← priv esc

The matrix reveals:
    - IDOR:                 user:alice can GET /api/users/456 (another user's data)
    - Horizontal IDOR:      user:bob can GET /api/users/456 but NOT /api/users/123
    - Privilege escalation: user:bob can DELETE /api/users/456 (admin-only action)
    - Parameter-level IDOR: ?user=123 returns alice's data to any authenticated user

This is the most systematic way to find broken access control —
OWASP Top 10 A01 and the #1 bug class in bug bounty programs.

Usage:
    builder = AuthMatrixBuilder(http_engine, world_model, scope_enforcer)
    await builder.add_role("anonymous")
    await builder.add_role("user:alice", token="Bearer abc123")
    await builder.add_role("admin",      token="Bearer xyz789")

    matrix = await builder.build(endpoints)
    # matrix.idor_candidates, matrix.escalation_paths → direct WorldModel input
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from aegis.core.http_engine import HTTPEngine
    from aegis.core.world_model import WorldModel
    from aegis.core.scope import ScopeEnforcer
    from aegis.observe.native_crawler import DiscoveredEndpoint

logger = logging.getLogger("aegis.observe.auth_matrix")


class AccessVerdict(str, Enum):
    ALLOWED        = "allowed"         # 2xx — full access
    DENIED         = "denied"          # 401/403 — proper denial
    REDIRECT       = "redirect"        # 3xx to login
    ERROR          = "error"           # 5xx
    RATE_LIMITED   = "rate_limited"    # 429
    UNEXPECTED     = "unexpected"      # 200 where 403 expected → IDOR candidate


@dataclass
class AccessCell:
    """One cell in the permission matrix: role × endpoint → result."""
    role: str
    endpoint: str
    method: str
    verdict: AccessVerdict
    status_code: int
    response_fingerprint: str   # Structural hash of response (not content hash)
    response_length: int
    response_excerpt: str       # First 200 chars of body
    contains_pii: bool = False  # Does the response look like it has user data?
    resource_id_seen: Optional[str] = None  # ID value spotted in response
    duration_ms: float = 0.0


@dataclass
class BoundaryViolation:
    """A discovered permission boundary violation."""
    violation_type: str          # "idor", "horizontal_idor", "escalation", "param_idor"
    role: str                    # Who has inappropriate access
    endpoint: str
    method: str
    description: str
    evidence: str
    severity: str                # "critical", "high", "medium"
    hypothesis_type: str = "idor"  # "idor", "auth_bypass", etc.
    hypothesis_text: str = ""    # Ready-made hypothesis for HypothesisGenerator


@dataclass
class PermissionMatrix:
    """The complete permission matrix for a set of endpoints."""
    # matrix[endpoint][role] = AccessCell
    matrix: dict[str, dict[str, AccessCell]] = field(default_factory=dict)
    violations: list[BoundaryViolation] = field(default_factory=list)
    idor_candidates: list[str] = field(default_factory=list)   # endpoint URLs
    escalation_paths: list[str] = field(default_factory=list)  # endpoint URLs
    roles_tested: list[str] = field(default_factory=list)
    total_probes: int = 0
    duration_ms: float = 0.0

    def get_cell(self, endpoint: str, role: str) -> Optional[AccessCell]:
        return self.matrix.get(endpoint, {}).get(role)

    def to_hypothesis_inputs(self) -> list[dict]:
        """Convert violations to WorldModel hypothesis inputs."""
        inputs = []
        for v in self.violations:
            inputs.append({
                "type": v.hypothesis_type if v.hypothesis_type else (
                    "auth_bypass" if "escalation" in v.violation_type else "idor"
                ),
                "endpoint": v.endpoint,
                "method": v.method,
                "evidence": [v.evidence],
                "description": v.hypothesis_text,
                "confidence": 0.85,
                "severity_estimate": v.severity,
            })
        return inputs

    def summary(self) -> str:
        lines = [
            f"Permission Matrix: {len(self.matrix)} endpoints × {len(self.roles_tested)} roles",
            f"  Violations found: {len(self.violations)}",
            f"  IDOR candidates: {len(self.idor_candidates)}",
            f"  Privilege escalation paths: {len(self.escalation_paths)}",
        ]
        if self.violations:
            lines.append("\nKey violations:")
            for v in self.violations[:5]:
                lines.append(f"  [{v.severity.upper()}] {v.violation_type}: {v.endpoint} as {v.role}")
        return "\n".join(lines)


class AuthMatrixBuilder:
    """Systematically probes every endpoint × every auth role.

    Every observation feeds the WorldModel's AuthBoundaryGraph directly,
    so by the time build() returns, the WorldModel already contains a
    complete picture of the authorization boundaries.
    """

    # Methods worth testing for each endpoint
    _MUTATION_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH"]

    def __init__(
        self,
        http_engine: "HTTPEngine",
        world_model: "WorldModel",
        scope_enforcer: "ScopeEnforcer",
        max_concurrent: int = 8,
        delay_ms: float = 200.0,
    ):
        self.http = http_engine
        self.world_model = world_model
        self.scope = scope_enforcer
        self.max_concurrent = max_concurrent
        self.delay_ms = delay_ms
        self._semaphore = asyncio.Semaphore(max_concurrent)
        # role_name → {"token_type": ..., "token": ..., "headers": ...}
        self._roles: dict[str, dict] = {}

    def add_role(
        self,
        role_name: str,
        token: str = "",
        token_type: str = "bearer",
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
    ) -> None:
        """Register an auth role for matrix testing."""
        extra_headers = dict(headers or {})
        if cookies:
            extra_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        self._roles[role_name] = {
            "token": token,
            "token_type": token_type,
            "headers": extra_headers,
        }
        logger.info(f"[auth_matrix] Role registered: {role_name}")

    def load_roles_from_session_manager(self, session_manager) -> int:
        """Pull all configured roles from the SessionManager."""
        count = 0
        for role_name in session_manager.get_roles():
            session = session_manager.get_session(role_name)
            if session:
                self.add_role(
                    role_name,
                    token=session.token,
                    token_type=session.token_type if hasattr(session, "token_type") else "bearer",
                    headers=session.headers if hasattr(session, "headers") else {},
                )
                count += 1
        return count

    async def build(
        self,
        endpoints: list["DiscoveredEndpoint"],
        sample_ids: Optional[dict[str, list[str]]] = None,
    ) -> PermissionMatrix:
        """Build the permission matrix for the given endpoints.

        Args:
            endpoints:   List of discovered endpoints to probe
            sample_ids:  Optional {resource_type: [id1, id2]} for IDOR testing.
                         If not given, tries to extract IDs from crawl responses.
        """
        if not self._roles:
            self.add_role("anonymous")  # Always test anonymous access

        start = time.time()
        matrix = PermissionMatrix(roles_tested=list(self._roles.keys()))

        # Build probe list: (endpoint_url, method, role, auth_headers)
        probes: list[tuple[str, str, str, dict]] = []
        for ep in endpoints:
            for role, role_cfg in self._roles.items():
                # Only test mutation methods if they look supported
                methods_to_test = ["GET"]
                if ep.method != "GET":
                    methods_to_test.append(ep.method)
                for method in methods_to_test:
                    auth_headers = self._build_auth_headers(role_cfg)
                    probes.append((ep.url, method, role, auth_headers))

        # Also build IDOR-specific probes: substitute IDs
        idor_probes = self._build_idor_probes(endpoints, sample_ids or {})
        probes.extend(idor_probes)

        logger.info(
            f"[auth_matrix] {len(probes)} probes across "
            f"{len(endpoints)} endpoints × {len(self._roles)} roles"
        )

        # Execute probes concurrently
        tasks = [asyncio.create_task(self._probe(url, method, role, auth_headers))
                 for url, method, role, auth_headers in probes]

        cells: list[AccessCell] = []
        for batch in self._batched(tasks, self.max_concurrent):
            results = await asyncio.gather(*batch, return_exceptions=True)
            for r in results:
                if isinstance(r, AccessCell):
                    cells.append(r)
            await asyncio.sleep(self.delay_ms / 1000.0)

        # Populate matrix
        for cell in cells:
            if cell.endpoint not in matrix.matrix:
                matrix.matrix[cell.endpoint] = {}
            matrix.matrix[cell.endpoint][cell.role] = cell
            matrix.total_probes += 1

        # Analyze for violations
        self._analyze_violations(matrix)

        matrix.duration_ms = (time.time() - start) * 1000
        logger.info(f"[auth_matrix] Complete: {matrix.summary()}")

        # Feed violations into WorldModel
        for violation in matrix.violations:
            try:
                self.world_model.auth_boundaries.observe_access(
                    role=violation.role,
                    endpoint=violation.endpoint,
                    method=violation.method,
                    status_code=200,   # It WAS accessible
                    response_body=violation.evidence,
                )
            except Exception:
                pass

        return matrix

    async def _probe(
        self,
        url: str,
        method: str,
        role: str,
        auth_headers: dict,
    ) -> Optional[AccessCell]:
        """Send a single probe request."""
        if not self.scope.is_url_allowed(url):
            return None
        async with self._semaphore:
            try:
                from aegis.core.http_engine import HTTPRequest
                req = HTTPRequest(
                    method=method,
                    url=url,
                    headers={
                        "Accept": "application/json, text/html, */*",
                        **auth_headers,
                    },
                    timeout=10.0,
                    role=role,
                )
                t0 = time.time()
                resp = await self.http.send(req)
                duration = (time.time() - t0) * 1000
            except Exception as exc:
                logger.debug(f"[auth_matrix] probe error {url}: {exc}")
                return None

        if not resp:
            return None

        verdict = self._classify_verdict(resp.status_code)
        fingerprint = self._fingerprint_response(resp)
        excerpt = (resp.body or "")[:200]
        contains_pii = self._looks_like_pii(resp.body or "")
        resource_id = self._extract_resource_id(resp.body or "")

        return AccessCell(
            role=role,
            endpoint=url,
            method=method,
            verdict=verdict,
            status_code=resp.status_code,
            response_fingerprint=fingerprint,
            response_length=len(resp.body or ""),
            response_excerpt=excerpt,
            contains_pii=contains_pii,
            resource_id_seen=resource_id,
            duration_ms=duration,
        )

    def _analyze_violations(self, matrix: PermissionMatrix) -> None:
        """Compare access patterns across roles to find violations."""
        for endpoint, role_map in matrix.matrix.items():
            # Get the "baseline" access level — what anonymous + lowest-priv user can do
            anon_cell = role_map.get("anonymous")
            anon_verdict = anon_cell.verdict if anon_cell else AccessVerdict.DENIED

            user_cells = {
                r: c for r, c in role_map.items()
                if r.startswith("user") and c.verdict == AccessVerdict.ALLOWED
            }
            admin_cells = {
                r: c for r, c in role_map.items()
                if r.startswith("admin") and c.verdict == AccessVerdict.ALLOWED
            }

            # ── Anonymous access to authenticated endpoint ───────────────
            if (anon_verdict == AccessVerdict.ALLOWED
                    and any(c.contains_pii for c in role_map.values())):
                matrix.violations.append(BoundaryViolation(
                    violation_type="unauthenticated_access",
                    role="anonymous",
                    endpoint=endpoint,
                    method=anon_cell.method if anon_cell else "GET",
                    description=f"Unauthenticated access to {endpoint} returns PII",
                    evidence=anon_cell.response_excerpt if anon_cell else "",
                    severity="critical",
                    hypothesis_type="auth_bypass",
                    hypothesis_text=(
                        f"Unauthenticated request to {endpoint} returns sensitive data. "
                        f"Auth bypass or missing authentication check."
                    ),
                ))

            # ── User accessing admin endpoint ────────────────────────────
            if admin_cells and user_cells:
                for user_role, user_cell in user_cells.items():
                    # User got 200 on an endpoint where only admin should succeed
                    if user_cell.verdict == AccessVerdict.ALLOWED:
                        # Check if admin fingerprint ≠ user fingerprint (user has different, smaller view)
                        # This is harder to detect without knowing "should" status
                        # Heuristic: if user sees same fingerprint as admin AND it contains PII
                        admin_fp = next((c.response_fingerprint for c in admin_cells.values()), "")
                        if user_cell.response_fingerprint == admin_fp:
                            matrix.escalation_paths.append(endpoint)
                            matrix.violations.append(BoundaryViolation(
                                violation_type="escalation",
                                role=user_role,
                                endpoint=endpoint,
                                method=user_cell.method,
                                description=(
                                    f"{user_role} gets same response as admin on {endpoint}"
                                ),
                                evidence=f"User fingerprint={user_cell.response_fingerprint[:16]}"
                                         f" matches admin fingerprint",
                                severity="critical",
                                hypothesis_type="auth_bypass",
                                hypothesis_text=(
                                    f"{user_role} accessing {endpoint} gets identical response "
                                    f"to admin. Possible privilege escalation or missing authz check."
                                ),
                            ))

            # ── Horizontal IDOR: user:alice vs user:bob access ───────────
            user_role_names = sorted(user_cells.keys())
            if len(user_role_names) >= 2:
                for i, role_a in enumerate(user_role_names):
                    for role_b in user_role_names[i+1:]:
                        cell_a = role_map.get(role_a)
                        cell_b = role_map.get(role_b)
                        if (cell_a and cell_b
                                and cell_a.verdict == AccessVerdict.ALLOWED
                                and cell_b.verdict == AccessVerdict.ALLOWED
                                and cell_a.resource_id_seen
                                and cell_b.resource_id_seen
                                and cell_a.resource_id_seen != cell_b.resource_id_seen):
                            # Both users can access the endpoint but see different IDs
                            # Check if alice can see bob's ID
                            if cell_a.response_fingerprint != cell_b.response_fingerprint:
                                matrix.idor_candidates.append(endpoint)
                                matrix.violations.append(BoundaryViolation(
                                    violation_type="horizontal_idor",
                                    role=role_a,
                                    endpoint=endpoint,
                                    method=cell_a.method,
                                    description=(
                                        f"{role_a} and {role_b} see different IDs on {endpoint} "
                                        f"— need to test cross-access"
                                    ),
                                    evidence=(
                                        f"{role_a} saw id={cell_a.resource_id_seen}, "
                                        f"{role_b} saw id={cell_b.resource_id_seen}"
                                    ),
                                    severity="high",
                                    hypothesis_type="idor",
                                    hypothesis_text=(
                                        f"Horizontal IDOR candidate: {endpoint} returns different "
                                        f"resource IDs per user. Test: {role_a} requesting "
                                        f"ID={cell_b.resource_id_seen}."
                                    ),
                                ))

    def _build_idor_probes(
        self,
        endpoints: list["DiscoveredEndpoint"],
        sample_ids: dict[str, list[str]],
    ) -> list[tuple[str, str, str, dict]]:
        """Generate cross-role ID substitution probes."""
        probes = []
        id_pattern = __import__("re").compile(
            r"/([\d]{1,10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)"
        )
        for ep in endpoints:
            if not ep.has_id_pattern:
                continue
            m = id_pattern.search(ep.url)
            if not m:
                continue
            original_id = m.group(1)
            # Generate adjacent IDs
            adjacent_ids: list[str] = []
            try:
                base = int(original_id)
                adjacent_ids = [str(base + 1), str(base + 2), str(base - 1)]
            except ValueError:
                # UUID — use sample_ids if available
                rt = ep.resource_type
                adjacent_ids = sample_ids.get(rt, [])[:3]

            for test_id in adjacent_ids:
                test_url = ep.url[:m.start(1)] + test_id + ep.url[m.end(1):]
                for role, role_cfg in self._roles.items():
                    auth_headers = self._build_auth_headers(role_cfg)
                    probes.append((test_url, "GET", f"{role}[idor]", auth_headers))
        return probes

    # ── Helpers ───────────────────────────────────────────────────────

    def _build_auth_headers(self, role_cfg: dict) -> dict:
        headers = dict(role_cfg.get("headers", {}))
        token = role_cfg.get("token", "")
        token_type = role_cfg.get("token_type", "bearer")
        if token:
            if token_type == "bearer":
                headers["Authorization"] = f"Bearer {token}"
            elif token_type == "cookie":
                headers["Cookie"] = token
            elif token_type == "api_key":
                headers["X-API-Key"] = token
            elif token_type == "basic":
                headers["Authorization"] = f"Basic {token}"
        return headers

    @staticmethod
    def _classify_verdict(status: int) -> AccessVerdict:
        if 200 <= status < 300:
            return AccessVerdict.ALLOWED
        if status in (301, 302, 303, 307, 308):
            return AccessVerdict.REDIRECT
        if status in (401, 403):
            return AccessVerdict.DENIED
        if status == 429:
            return AccessVerdict.RATE_LIMITED
        if status >= 500:
            return AccessVerdict.ERROR
        return AccessVerdict.UNEXPECTED

    @staticmethod
    def _fingerprint_response(resp) -> str:
        """Structural fingerprint — same structure = same access level."""
        if not resp or not resp.body:
            return f"empty:{resp.status_code if resp else 0}"
        # Use keys of JSON response or length bucket of HTML
        try:
            data = json.loads(resp.body)
            if isinstance(data, dict):
                keys = ",".join(sorted(data.keys()))
                return hashlib.md5(keys.encode()).hexdigest()[:12]
            if isinstance(data, list) and data:
                if isinstance(data[0], dict):
                    keys = ",".join(sorted(data[0].keys()))
                    return f"list:{hashlib.md5(keys.encode()).hexdigest()[:10]}"
        except (json.JSONDecodeError, ValueError, AttributeError):
            pass
        # For HTML: bucket by response length
        length = len(resp.body)
        bucket = (length // 500) * 500
        return f"html:{bucket}"

    @staticmethod
    def _looks_like_pii(body: str) -> bool:
        if not body:
            return False
        pii_patterns = [
            r'"email"\s*:\s*"[^@"]+@[^@"]+\.[^@"]+"',
            r'"phone"\s*:\s*"[\d\-\+\(\)\s]+"',
            r'"ssn"\s*:',
            r'"credit_card"\s*:',
            r'"password"\s*:',
            r'"secret"\s*:',
            r'"private_key"\s*:',
            r'\b\d{3}-\d{2}-\d{4}\b',     # SSN format
        ]
        import re
        for pat in pii_patterns:
            if re.search(pat, body, re.IGNORECASE):
                return True
        return False

    @staticmethod
    def _extract_resource_id(body: str) -> Optional[str]:
        """Try to pull the first "id" value from a JSON response."""
        import re
        m = re.search(r'"(?:id|user_id|account_id|order_id)"\s*:\s*(\d+|"[^"]+")', body)
        if m:
            return m.group(1).strip('"')
        return None

    @staticmethod
    def _batched(lst: list, size: int):
        for i in range(0, len(lst), size):
            yield lst[i: i + size]
