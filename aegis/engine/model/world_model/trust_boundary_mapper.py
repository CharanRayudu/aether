"""Trust Boundary Mapper — Models trust transitions between system components.

Security vulnerabilities cluster at TRUST BOUNDARIES — the points where
data crosses from one trust domain into another:

    ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
    │ Browser  │───►│ Reverse  │───►│ App      │───►│ Database │
    │ (client) │    │ Proxy    │    │ Server   │    │          │
    │ UNTRUSTED│    │ TRUSTED  │    │ TRUSTED  │    │ TRUSTED  │
    └──────────┘    └──────────┘    └──────────┘    └──────────┘
           ▲               ▲               ▲               ▲
           │               │               │               │
        BOUNDARY 1      BOUNDARY 2      BOUNDARY 3      BOUNDARY 4
        (input val)     (header trust)   (query param)    (stored data)

Every boundary crossing without validation is a potential vulnerability.
"""

from __future__ import annotations

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

logger = logging.getLogger("aegis.world_model.trust")


class TrustLevel(str, Enum):
    UNTRUSTED = "untrusted"     # User/attacker controlled
    SEMI_TRUSTED = "semi_trusted"  # Validated but from external source
    TRUSTED = "trusted"         # Internal, server-controlled
    PRIVILEGED = "privileged"   # Admin/system level


class ComponentType(str, Enum):
    BROWSER = "browser"
    CDN = "cdn"
    LOAD_BALANCER = "load_balancer"
    REVERSE_PROXY = "reverse_proxy"
    WEB_SERVER = "web_server"
    APP_SERVER = "app_server"
    API_GATEWAY = "api_gateway"
    MICROSERVICE = "microservice"
    DATABASE = "database"
    CACHE = "cache"
    MESSAGE_QUEUE = "message_queue"
    EXTERNAL_API = "external_api"
    CLOUD_SERVICE = "cloud_service"
    FILE_SYSTEM = "file_system"


class CrossingType(str, Enum):
    PARSE = "parse"             # Data is parsed (JSON, XML, URL, multipart)
    EVALUATE = "evaluate"       # Data is evaluated/executed
    RENDER = "render"           # Data is rendered (HTML, template)
    QUERY = "query"             # Data is used in a query (SQL, LDAP, XPath)
    COMMAND = "command"         # Data is used in a command
    FILE_OP = "file_operation"  # Data is used in file operations
    NETWORK = "network"         # Data is sent over network
    SERIALIZE = "serialize"     # Data is serialized/deserialized
    AUTHENTICATE = "authenticate"   # Data is used for auth decision
    AUTHORIZE = "authorize"     # Data is used for authz decision


@dataclass
class SystemComponent:
    """A component in the application architecture."""
    name: str
    component_type: ComponentType
    trust_level: TrustLevel
    technologies: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)  # How we inferred this

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.component_type.value,
            "trust_level": self.trust_level.value,
            "technologies": self.technologies,
        }


@dataclass
class TrustBoundary:
    """A boundary between two components where trust level changes."""
    boundary_id: str
    from_component: str
    to_component: str
    from_trust: TrustLevel
    to_trust: TrustLevel
    crossing_types: list[CrossingType] = field(default_factory=list)
    validation_observed: list[str] = field(default_factory=list)
    validation_missing: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    @property
    def is_trust_elevation(self) -> bool:
        """Returns True if data crosses from lower to higher trust."""
        order = [TrustLevel.UNTRUSTED, TrustLevel.SEMI_TRUSTED,
                 TrustLevel.TRUSTED, TrustLevel.PRIVILEGED]
        return order.index(self.from_trust) < order.index(self.to_trust)


@dataclass
class TrustViolation:
    """A trust boundary crossing without proper validation."""
    violation_type: str     # "unvalidated_crossing", "parser_mismatch",
                            # "trust_confusion", "missing_auth_check"
    boundary_id: str
    from_component: str
    to_component: str
    crossing_type: str
    description: str
    evidence: list[str]
    severity: str
    hypothesis: str

    def to_hypothesis_input(self) -> dict:
        return {
            "source": "trust_boundary",
            "violation_type": self.violation_type,
            "boundary_id": self.boundary_id,
            "from_component": self.from_component,
            "to_component": self.to_component,
            "crossing_type": self.crossing_type,
            "description": self.description,
            "evidence": self.evidence,
            "severity": self.severity,
            "hypothesis": self.hypothesis,
        }


# ── Inference rules ──────────────────────────────────────────────────────

# Technology → component type inference
TECH_TO_COMPONENT: dict[str, ComponentType] = {
    "nginx": ComponentType.REVERSE_PROXY,
    "apache": ComponentType.WEB_SERVER,
    "iis": ComponentType.WEB_SERVER,
    "cloudflare": ComponentType.CDN,
    "akamai": ComponentType.CDN,
    "aws alb": ComponentType.LOAD_BALANCER,
    "envoy": ComponentType.API_GATEWAY,
    "kong": ComponentType.API_GATEWAY,
    "mysql": ComponentType.DATABASE,
    "postgresql": ComponentType.DATABASE,
    "mongodb": ComponentType.DATABASE,
    "redis": ComponentType.CACHE,
    "memcached": ComponentType.CACHE,
    "rabbitmq": ComponentType.MESSAGE_QUEUE,
    "kafka": ComponentType.MESSAGE_QUEUE,
    "s3": ComponentType.CLOUD_SERVICE,
    "lambda": ComponentType.CLOUD_SERVICE,
}


class TrustBoundaryMapper:
    """Maps trust boundaries and finds unvalidated trust transitions.

    Usage:
        mapper = TrustBoundaryMapper(data_dir)
        mapper.infer_from_tech_stack(["nginx", "Flask", "PostgreSQL", "Redis"])
        mapper.add_boundary_evidence("reverse_proxy→app_server", "parse", "URL rewriting observed")
        violations = mapper.find_trust_violations()
    """

    def __init__(self, data_dir: str = ""):
        self._components: dict[str, SystemComponent] = {}
        self._boundaries: dict[str, TrustBoundary] = {}
        self._violations: list[TrustViolation] = []
        self._data_dir = data_dir
        self._path = Path(data_dir) / "trust_boundaries.json" if data_dir else None

        # Always have browser as untrusted source
        self._components["browser"] = SystemComponent(
            name="browser",
            component_type=ComponentType.BROWSER,
            trust_level=TrustLevel.UNTRUSTED,
        )

        if self._path and self._path.exists():
            self._load()

    # ── Inference ────────────────────────────────────────────────────────

    def infer_from_tech_stack(self, technologies: list[str]) -> None:
        """Infer system architecture from detected technologies."""
        for tech in technologies:
            tech_lower = tech.lower()

            for pattern, comp_type in TECH_TO_COMPONENT.items():
                if pattern in tech_lower:
                    name = f"{comp_type.value}_{pattern}"
                    trust = TrustLevel.TRUSTED
                    if comp_type in (ComponentType.CDN, ComponentType.LOAD_BALANCER):
                        trust = TrustLevel.SEMI_TRUSTED

                    self._components[name] = SystemComponent(
                        name=name,
                        component_type=comp_type,
                        trust_level=trust,
                        technologies=[tech],
                        evidence=[f"Detected via tech fingerprint: {tech}"],
                    )

        # Ensure we have an app server
        if not any(c.component_type == ComponentType.APP_SERVER
                    for c in self._components.values()):
            app_techs = [t for t in technologies
                        if any(fw in t.lower() for fw in
                               ["flask", "django", "express", "spring", "laravel",
                                "rails", "asp.net", "fastapi", "next.js"])]
            self._components["app_server"] = SystemComponent(
                name="app_server",
                component_type=ComponentType.APP_SERVER,
                trust_level=TrustLevel.TRUSTED,
                technologies=app_techs,
                evidence=["Inferred from web application presence"],
            )

        # Infer boundaries between components
        self._infer_boundaries()

    def _infer_boundaries(self) -> None:
        """Infer trust boundaries from component topology."""
        comps = list(self._components.values())

        # Standard web app flow: browser → proxy/CDN → app → DB
        browser = self._components.get("browser")
        if not browser:
            return

        # Find the entry point (CDN, proxy, or app server)
        entry = None
        for c in comps:
            if c.component_type in (ComponentType.CDN, ComponentType.REVERSE_PROXY,
                                     ComponentType.LOAD_BALANCER):
                entry = c
                break
        if not entry:
            entry = next((c for c in comps
                          if c.component_type == ComponentType.APP_SERVER), None)

        if entry:
            b_id = f"browser→{entry.name}"
            self._boundaries[b_id] = TrustBoundary(
                boundary_id=b_id,
                from_component="browser",
                to_component=entry.name,
                from_trust=TrustLevel.UNTRUSTED,
                to_trust=entry.trust_level,
                crossing_types=[CrossingType.PARSE, CrossingType.NETWORK],
            )

        # Proxy → App Server
        proxies = [c for c in comps if c.component_type in
                   (ComponentType.REVERSE_PROXY, ComponentType.CDN,
                    ComponentType.LOAD_BALANCER, ComponentType.API_GATEWAY)]
        app_servers = [c for c in comps
                      if c.component_type == ComponentType.APP_SERVER]

        for proxy in proxies:
            for app in app_servers:
                b_id = f"{proxy.name}→{app.name}"
                self._boundaries[b_id] = TrustBoundary(
                    boundary_id=b_id,
                    from_component=proxy.name,
                    to_component=app.name,
                    from_trust=proxy.trust_level,
                    to_trust=app.trust_level,
                    crossing_types=[CrossingType.PARSE, CrossingType.AUTHENTICATE],
                )

        # App Server → Database/Cache
        backends = [c for c in comps if c.component_type in
                    (ComponentType.DATABASE, ComponentType.CACHE)]
        for app in app_servers:
            for backend in backends:
                b_id = f"{app.name}→{backend.name}"
                self._boundaries[b_id] = TrustBoundary(
                    boundary_id=b_id,
                    from_component=app.name,
                    to_component=backend.name,
                    from_trust=app.trust_level,
                    to_trust=TrustLevel.PRIVILEGED,
                    crossing_types=[CrossingType.QUERY, CrossingType.SERIALIZE],
                )

    def add_boundary_evidence(self, boundary_id: str, crossing_type: str,
                                evidence: str, validation: str = "") -> None:
        """Add evidence about what happens at a trust boundary."""
        boundary = self._boundaries.get(boundary_id)
        if not boundary:
            return

        ct = CrossingType(crossing_type) if crossing_type in CrossingType.__members__.values() else CrossingType.PARSE
        if ct not in boundary.crossing_types:
            boundary.crossing_types.append(ct)

        boundary.evidence.append(evidence)

        if validation:
            if "missing" in validation.lower() or "absent" in validation.lower():
                boundary.validation_missing.append(validation)
            else:
                boundary.validation_observed.append(validation)

    # ── Violation detection ──────────────────────────────────────────────

    def find_trust_violations(self) -> list[TrustViolation]:
        """Find trust boundary crossings that lack proper validation."""
        violations: list[TrustViolation] = []

        for b_id, boundary in self._boundaries.items():
            if not boundary.is_trust_elevation:
                continue

            # Check for unvalidated crossings
            if boundary.validation_missing:
                for missing in boundary.validation_missing:
                    violations.append(TrustViolation(
                        violation_type="unvalidated_crossing",
                        boundary_id=b_id,
                        from_component=boundary.from_component,
                        to_component=boundary.to_component,
                        crossing_type=", ".join(ct.value for ct in boundary.crossing_types),
                        description=f"Trust elevation from {boundary.from_trust.value} to {boundary.to_trust.value} without validation",
                        evidence=[missing] + boundary.evidence[:2],
                        severity="high" if boundary.to_trust == TrustLevel.PRIVILEGED else "medium",
                        hypothesis=f"Data from {boundary.from_component} reaches {boundary.to_component} without proper validation: {missing}",
                    ))

            # If boundary has parsing crossing, check for parser mismatch hints
            if CrossingType.PARSE in boundary.crossing_types:
                from_comp = self._components.get(boundary.from_component)
                to_comp = self._components.get(boundary.to_component)
                if from_comp and to_comp and from_comp.technologies and to_comp.technologies:
                    violations.append(TrustViolation(
                        violation_type="parser_mismatch",
                        boundary_id=b_id,
                        from_component=boundary.from_component,
                        to_component=boundary.to_component,
                        crossing_type="parse",
                        description=(
                            f"Different parsers at boundary: "
                            f"{from_comp.technologies[0]} → {to_comp.technologies[0]}"
                        ),
                        evidence=[
                            f"From tech: {from_comp.technologies}",
                            f"To tech: {to_comp.technologies}",
                            "Different parsers may handle edge cases differently (request smuggling, encoding)",
                        ],
                        severity="medium",
                        hypothesis=(
                            f"Parser mismatch between {from_comp.technologies[0]} and "
                            f"{to_comp.technologies[0]} could allow request smuggling or encoding bypass"
                        ),
                    ))

        self._violations = violations
        return violations

    # ── Query API ────────────────────────────────────────────────────────

    def get_components(self) -> list[SystemComponent]:
        return list(self._components.values())

    def get_boundaries(self) -> list[TrustBoundary]:
        return list(self._boundaries.values())

    def to_llm_context(self) -> str:
        """Render trust map as structured LLM context."""
        lines = ["=== TRUST BOUNDARY MAP ==="]
        lines.append(f"Components: {len(self._components)}")
        lines.append(f"Trust boundaries: {len(self._boundaries)}")

        for comp in self._components.values():
            lines.append(f"  [{comp.trust_level.value}] {comp.name} ({comp.component_type.value})")
            if comp.technologies:
                lines.append(f"    Tech: {', '.join(comp.technologies)}")

        if self._boundaries:
            lines.append("\nBoundaries:")
            for b in self._boundaries.values():
                arrow = "⚠" if b.is_trust_elevation else "→"
                lines.append(
                    f"  {b.from_component} {arrow} {b.to_component} "
                    f"[{b.from_trust.value} → {b.to_trust.value}]"
                )
                if b.crossing_types:
                    lines.append(f"    Crossings: {', '.join(ct.value for ct in b.crossing_types)}")
                if b.validation_missing:
                    lines.append(f"    ⚠ Missing: {', '.join(b.validation_missing[:2])}")

        violations = self.find_trust_violations()
        if violations:
            lines.append(f"\n⚠ TRUST VIOLATIONS ({len(violations)}):")
            for v in violations:
                lines.append(f"  [{v.severity.upper()}] {v.violation_type}: {v.description}")
                lines.append(f"    Hypothesis: {v.hypothesis}")

        return "\n".join(lines)

    def get_stats(self) -> dict:
        return {
            "components": len(self._components),
            "boundaries": len(self._boundaries),
            "trust_elevations": sum(1 for b in self._boundaries.values() if b.is_trust_elevation),
            "violations": len(self._violations),
        }

    # ── Persistence ──────────────────────────────────────────────────────

    def save(self) -> None:
        if not self._path:
            return
        data = {
            "components": {
                name: c.to_dict() for name, c in self._components.items()
            },
            "boundaries": {
                bid: {
                    "boundary_id": b.boundary_id,
                    "from_component": b.from_component,
                    "to_component": b.to_component,
                    "from_trust": b.from_trust.value,
                    "to_trust": b.to_trust.value,
                    "crossing_types": [ct.value for ct in b.crossing_types],
                    "validation_observed": b.validation_observed,
                    "validation_missing": b.validation_missing,
                    "evidence": b.evidence,
                }
                for bid, b in self._boundaries.items()
            },
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(data, indent=2))

    def _load(self) -> None:
        try:
            data = json.loads(self._path.read_text())
            for name, cd in data.get("components", {}).items():
                self._components[name] = SystemComponent(
                    name=cd["name"],
                    component_type=ComponentType(cd["type"]),
                    trust_level=TrustLevel(cd["trust_level"]),
                    technologies=cd.get("technologies", []),
                )
            for bid, bd in data.get("boundaries", {}).items():
                self._boundaries[bid] = TrustBoundary(
                    boundary_id=bd["boundary_id"],
                    from_component=bd["from_component"],
                    to_component=bd["to_component"],
                    from_trust=TrustLevel(bd["from_trust"]),
                    to_trust=TrustLevel(bd["to_trust"]),
                    crossing_types=[CrossingType(ct) for ct in bd.get("crossing_types", [])],
                    validation_observed=bd.get("validation_observed", []),
                    validation_missing=bd.get("validation_missing", []),
                    evidence=bd.get("evidence", []),
                )
        except Exception as e:
            logger.warning(f"TrustBoundaryMapper load failed: {e}")
