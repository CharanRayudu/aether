"""BackendModelInferrer — Build a semantic model of the backend from HTTP surface.

Role: Primary Runtime.

Mythos-level gap: AEGIS generates hypotheses from *observed* signals (endpoint
has ID → IDOR candidate). This module generates hypotheses from *implied* signals
— what the data model suggests must exist even if not directly observed.

Core insight: if /api/users/{id} exists and /api/orders?user_id=X exists, then:
  - "order" has a `user_id` FK pointing to "user"
  - If POST /api/orders accepts `user_id` in the body, can it be set to another
    user's ID? That's an IDOR on *creation*, not just read — a class fuzzers miss.
  - If DELETE /api/users/{id} doesn't appear in the crawl, it probably still exists
    (developers implement CRUD fully, just don't expose docs for delete).

What this produces:
  - Entity map (user, order, product, ...) with field lists inferred from JSON
  - Relationship map (order.user_id → user.id, FK likely unvalidated)
  - Missing operation list (user has GET, no DELETE discovered → probe it)
  - Developer pattern hypotheses (auth forgotten on write, mass assignment, etc.)

Usage:
    inferrer = BackendModelInferrer()
    model = inferrer.infer(crawl_result, world_model, source_inference)
    # model.developer_pattern_hypotheses → ready for HypothesisGenerator
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from aegis.core.world_model import WorldModel
    from aegis.observe.native_crawler import CrawlResult, DiscoveredEndpoint
    from aegis.observe.source_inferrer import SourceInference

logger = logging.getLogger("aegis.observe.backend_model_inferrer")


# ── Data structures ──────────────────────────────────────────────────────────

@dataclass
class Entity:
    """A backend resource type inferred from HTTP responses."""
    name: str                         # "user", "order", "product"
    fields: list[str] = field(default_factory=list)       # discovered field names
    field_types: dict = field(default_factory=dict)       # {"id": "int", "email": "str"}
    endpoints: list[str] = field(default_factory=list)    # URLs exposing this entity
    has_id_field: bool = False
    has_role_field: bool = False      # "role", "is_admin", "permissions" → privilege escalation
    has_user_ref: bool = False        # has user_id / owner_id FK field


@dataclass
class Relationship:
    """A foreign-key relationship between two entities."""
    from_entity: str                  # "order"
    to_entity: str                    # "user"
    field: str                        # "user_id"
    relationship_type: str            # "belongs_to", "has_many", "has_one"
    validated: bool = False           # False = IDOR candidate on write
    write_endpoints: list[str] = field(default_factory=list)  # endpoints that accept this field


@dataclass
class MissingOperation:
    """A CRUD operation that likely exists but wasn't discovered."""
    entity: str
    operation: str                    # "delete", "bulk_export", "admin_list", "update"
    candidate_url: str                # likely URL to probe
    method: str                       # HTTP method
    reason: str
    hypothesis_type: str              # "idor", "auth_bypass", "injection_sink"
    confidence: float = 0.5


@dataclass
class BackendModel:
    """Semantic model of the backend inferred from HTTP surface."""
    entities: dict[str, Entity] = field(default_factory=dict)
    relationships: list[Relationship] = field(default_factory=list)
    missing_operations: list[MissingOperation] = field(default_factory=list)
    developer_pattern_hypotheses: list[dict] = field(default_factory=list)
    crud_map: dict = field(default_factory=dict)   # entity → {read, write, delete, list}

    def to_dict(self) -> dict:
        return {
            "entities": {k: {
                "name": v.name,
                "fields": v.fields,
                "has_role_field": v.has_role_field,
                "has_user_ref": v.has_user_ref,
                "endpoints": v.endpoints,
            } for k, v in self.entities.items()},
            "relationships": [
                {
                    "from": r.from_entity,
                    "to": r.to_entity,
                    "field": r.field,
                    "validated": r.validated,
                    "write_endpoints": r.write_endpoints,
                }
                for r in self.relationships
            ],
            "missing_operations": [
                {
                    "entity": m.entity,
                    "operation": m.operation,
                    "candidate_url": m.candidate_url,
                    "method": m.method,
                    "hypothesis_type": m.hypothesis_type,
                    "confidence": m.confidence,
                }
                for m in self.missing_operations
            ],
            "developer_pattern_hypotheses_count": len(self.developer_pattern_hypotheses),
        }


# ── Resource name extraction ─────────────────────────────────────────────────

# Common resource name synonyms for relationship inference
_RESOURCE_SYNONYMS: dict[str, list[str]] = {
    "user":    ["member", "account", "customer", "person", "profile", "owner"],
    "order":   ["invoice", "purchase", "transaction", "booking", "reservation"],
    "product": ["item", "listing", "catalog", "inventory", "good"],
    "message": ["notification", "alert", "email", "inbox", "chat", "comment"],
    "file":    ["document", "attachment", "upload", "asset", "media"],
    "payment": ["charge", "billing", "subscription", "refund"],
    "post":    ["article", "blog", "entry", "content"],
    "team":    ["group", "organization", "workspace", "project"],
}

# FK field patterns → target entity
_FK_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"^user_id$|^owner_id$|^author_id$|^created_by$", re.I), "user"),
    (re.compile(r"^order_id$",   re.I), "order"),
    (re.compile(r"^product_id$", re.I), "product"),
    (re.compile(r"^team_id$|^org_id$|^workspace_id$", re.I), "team"),
    (re.compile(r"^post_id$|^article_id$", re.I), "post"),
    (re.compile(r"(\w+)_id$",   re.I), None),   # generic: extract entity from field name
]

# Privilege field names → mass assignment / role escalation candidates
_PRIVILEGE_FIELDS = {"role", "is_admin", "admin", "permissions", "scope",
                     "access_level", "privilege", "is_staff", "is_superuser"}

# CRUD operations inferred from HTTP method
_METHOD_TO_OP = {"GET": "read", "POST": "write", "PUT": "update",
                 "PATCH": "update", "DELETE": "delete"}


# ── Main class ───────────────────────────────────────────────────────────────

class BackendModelInferrer:
    """Infers the backend entity/relationship model from crawl results.

    No additional HTTP requests are made — this is purely analytical.
    """

    def infer(
        self,
        crawl_result: "CrawlResult",
        world_model: "WorldModel",
        source_inference: Optional["SourceInference"] = None,
    ) -> BackendModel:
        """Build BackendModel from crawl result and world model observations.

        Args:
            crawl_result: CrawlResult from NativeCrawler.crawl()
            world_model: WorldModel populated during recon
            source_inference: Optional SourceInference (enriches relationship inference)

        Returns:
            BackendModel with entities, relationships, missing ops, and hypotheses
        """
        model = BackendModel()

        endpoints = list(getattr(crawl_result, "endpoints", []) or [])
        if not endpoints:
            logger.debug("BackendModelInferrer: no endpoints to analyze")
            return model

        # 1. Extract entities from endpoint paths + response shapes
        model.entities = self._extract_entities(endpoints, world_model)

        # 2. Build CRUD map (entity → set of operations discovered)
        model.crud_map = self._build_crud_map(endpoints, model.entities)

        # 3. Infer relationships from FK field names
        model.relationships = self._infer_relationships(
            model.entities, endpoints, world_model
        )

        # 4. Find missing operations (CRUD gaps)
        model.missing_operations = self._find_missing_operations(
            model.entities, model.crud_map, endpoints
        )

        # 5. Generate developer-pattern hypotheses
        model.developer_pattern_hypotheses = self._generate_developer_pattern_hypotheses(
            model, source_inference
        )

        logger.info(
            f"BackendModelInferrer: entities={len(model.entities)} "
            f"relationships={len(model.relationships)} "
            f"missing_ops={len(model.missing_operations)} "
            f"hypotheses={len(model.developer_pattern_hypotheses)}"
        )
        return model

    # ── Private: entity extraction ───────────────────────────────────────────

    def _extract_entities(
        self,
        endpoints: list,
        world_model: "WorldModel",
    ) -> dict[str, Entity]:
        """Infer entity names and field lists from endpoint paths + JSON responses."""
        entities: dict[str, Entity] = {}

        for ep in endpoints:
            url = self._ep_attr(ep, "url", "")
            resource = self._ep_attr(ep, "resource_type", "")

            if not resource:
                resource = self._infer_resource_from_url(url)
            if not resource or resource == "unknown":
                continue

            if resource not in entities:
                entities[resource] = Entity(name=resource)

            entity = entities[resource]
            if url not in entity.endpoints:
                entity.endpoints.append(url)

            # Extract fields from parameters + response JSON (via world_model)
            params = self._ep_attr(ep, "parameters", []) or []
            for p in params:
                pname = p if isinstance(p, str) else p.get("name", "")
                if pname and pname not in entity.fields:
                    entity.fields.append(pname)
                    if pname == "id" or pname.endswith("_id"):
                        entity.has_id_field = True
                    if pname.lower() in _PRIVILEGE_FIELDS:
                        entity.has_role_field = True
                    if re.match(r"^user_id$|^owner_id$|^author_id$", pname, re.I):
                        entity.has_user_ref = True

            # Enrich from world_model data flows (fields seen in responses)
            self._enrich_from_world_model(entity, url, world_model)

        return entities

    def _enrich_from_world_model(
        self, entity: Entity, url: str, world_model: "WorldModel"
    ) -> None:
        """Add fields inferred from JSON response structure in WorldModel."""
        try:
            data_flows = world_model.data_flows
            if not hasattr(data_flows, "_flows"):
                return
            for flow in getattr(data_flows, "_flows", []):
                flow_url = getattr(flow, "endpoint", "") or ""
                if url not in flow_url:
                    continue
                field_name = getattr(flow, "parameter", "") or ""
                if field_name and field_name not in entity.fields:
                    entity.fields.append(field_name)
                    if field_name.lower() in _PRIVILEGE_FIELDS:
                        entity.has_role_field = True
        except Exception:
            pass

    # ── Private: CRUD map ────────────────────────────────────────────────────

    def _build_crud_map(
        self, endpoints: list, entities: dict[str, Entity]
    ) -> dict:
        """Map each entity to the set of CRUD operations discovered."""
        crud: dict[str, set] = {name: set() for name in entities}

        for ep in endpoints:
            url = self._ep_attr(ep, "url", "")
            method = (self._ep_attr(ep, "method", "GET") or "GET").upper()
            resource = self._infer_resource_from_url(url)
            if resource not in crud:
                continue

            op = _METHOD_TO_OP.get(method, "read")
            has_id = self._ep_attr(ep, "has_id_pattern", False)

            if method == "GET" and has_id:
                crud[resource].add("read")
            elif method == "GET" and not has_id:
                crud[resource].add("list")
            elif method in ("POST",):
                crud[resource].add("write")
            elif method in ("PUT", "PATCH"):
                crud[resource].add("update")
            elif method == "DELETE":
                crud[resource].add("delete")
            else:
                crud[resource].add(op)

        return {k: list(v) for k, v in crud.items()}

    # ── Private: relationships ───────────────────────────────────────────────

    def _infer_relationships(
        self,
        entities: dict[str, Entity],
        endpoints: list,
        world_model: "WorldModel",
    ) -> list[Relationship]:
        """Infer FK relationships from field names across entities."""
        relationships: list[Relationship] = []
        seen: set[tuple] = set()

        for entity in entities.values():
            for field_name in entity.fields:
                # Check for generic *_id FK pattern
                m = re.match(r"^(\w+)_id$", field_name, re.I)
                if not m:
                    continue
                target = m.group(1).lower()

                # Normalise target name via synonyms
                target = self._normalise_resource(target, entities)
                if target not in entities:
                    continue
                if target == entity.name:
                    continue

                key = (entity.name, target, field_name)
                if key in seen:
                    continue
                seen.add(key)

                # Find write endpoints for this entity (where FK could be injected)
                write_eps = [
                    self._ep_attr(ep, "url", "")
                    for ep in endpoints
                    if self._infer_resource_from_url(
                        self._ep_attr(ep, "url", "")
                    ) == entity.name
                    and (self._ep_attr(ep, "method", "GET") or "GET").upper()
                    in ("POST", "PUT", "PATCH")
                ]

                # Relationship is "unvalidated" if the FK appears in writable endpoints
                validated = len(write_eps) == 0

                relationships.append(Relationship(
                    from_entity=entity.name,
                    to_entity=target,
                    field=field_name,
                    relationship_type="belongs_to",
                    validated=validated,
                    write_endpoints=write_eps,
                ))

        return relationships

    # ── Private: missing operations ──────────────────────────────────────────

    def _find_missing_operations(
        self,
        entities: dict[str, Entity],
        crud_map: dict,
        endpoints: list,
    ) -> list[MissingOperation]:
        """Identify CRUD gaps that likely exist but weren't discovered."""
        missing: list[MissingOperation] = []

        for entity_name, ops in crud_map.items():
            # Find the base URL for this entity
            base_url = self._find_base_url(entity_name, endpoints)
            if not base_url:
                continue

            # If we found list but no delete → probe for delete
            if "list" in ops or "read" in ops:
                if "delete" not in ops:
                    candidate = self._make_resource_url(base_url, "{id}")
                    missing.append(MissingOperation(
                        entity=entity_name,
                        operation="delete",
                        candidate_url=candidate,
                        method="DELETE",
                        reason=f"Entity '{entity_name}' has read/list but no DELETE discovered",
                        hypothesis_type="auth_bypass",
                        confidence=0.6,
                    ))

            # If entity has ID endpoints but no bulk export → common oversight
            if "list" in ops and "bulk_export" not in ops:
                for suffix in ["/export", "/download", "/csv", "/bulk"]:
                    candidate = base_url.rstrip("/") + suffix
                    missing.append(MissingOperation(
                        entity=entity_name,
                        operation="bulk_export",
                        candidate_url=candidate,
                        method="GET",
                        reason=f"Entity '{entity_name}' list endpoint exists; bulk export often undocumented",
                        hypothesis_type="idor",
                        confidence=0.45,
                    ))
                    break  # only add once (first suffix)

            # If entity has write but no update (PUT/PATCH)
            if "write" in ops and "update" not in ops and "read" in ops:
                candidate = self._make_resource_url(base_url, "{id}")
                missing.append(MissingOperation(
                    entity=entity_name,
                    operation="update",
                    candidate_url=candidate,
                    method="PUT",
                    reason=f"Entity '{entity_name}' has POST and GET but no PUT/PATCH discovered",
                    hypothesis_type="auth_bypass",
                    confidence=0.5,
                ))

        return missing

    # ── Private: developer pattern hypotheses ────────────────────────────────

    def _generate_developer_pattern_hypotheses(
        self,
        model: BackendModel,
        source_inference: Optional["SourceInference"],
    ) -> list[dict]:
        """Generate hypotheses from common developer mistakes implied by the model."""
        hypotheses: list[dict] = []
        h_id = 0

        def _next_id() -> str:
            nonlocal h_id
            h_id += 1
            return f"bmi-{h_id:03d}"

        # Pattern 1: Unvalidated FK on creation endpoint (IDOR on write)
        for rel in model.relationships:
            if not rel.validated and rel.write_endpoints:
                for ep_url in rel.write_endpoints:
                    hypotheses.append({
                        "hypothesis_id": _next_id(),
                        "type": "backend_model",
                        "hypothesis_type": "IDOR",
                        "summary": (
                            f"IDOR on creation: POST {ep_url} accepts "
                            f"'{rel.field}' in body — can it reference another user's {rel.to_entity}?"
                        ),
                        "endpoint": ep_url,
                        "method": "POST",
                        "parameter": rel.field,
                        "vuln_classes": ["idor", "bola"],
                        "confidence": 0.70,
                        "severity_estimate": "high",
                        "evidence": f"Relationship {rel.from_entity}.{rel.field} → {rel.to_entity}; write endpoint exists",
                        "evidence_source": "backend_model_inferrer",
                        "test_instructions": (
                            f"1. Create a resource via POST {ep_url} with your own {rel.field}. "
                            f"2. Repeat with another user's {rel.to_entity} ID as '{rel.field}'. "
                            f"3. If server accepts it → IDOR on creation."
                        ),
                        "suggested_payloads": ["other_user_id", "admin_user_id", "1", "2", "3"],
                        "source": "backend_model_inferrer",
                    })

        # Pattern 2: Role/privilege field in write endpoint (mass assignment)
        for entity in model.entities.values():
            if entity.has_role_field:
                for ep_url in entity.endpoints:
                    method = "POST"  # assume write
                    hypotheses.append({
                        "hypothesis_id": _next_id(),
                        "type": "backend_model",
                        "hypothesis_type": "AUTH_BYPASS",
                        "summary": (
                            f"Mass assignment: {entity.name} has privilege field "
                            f"(role/is_admin) — can it be set via {method} {ep_url}?"
                        ),
                        "endpoint": ep_url,
                        "method": method,
                        "parameter": "role",
                        "vuln_classes": ["mass_assignment", "privilege_escalation"],
                        "confidence": 0.65,
                        "severity_estimate": "critical",
                        "evidence": f"Entity '{entity.name}' has privilege field in observed fields",
                        "evidence_source": "backend_model_inferrer",
                        "test_instructions": (
                            f"1. Send {method} {ep_url} with body including role=admin (or is_admin=true). "
                            f"2. Check if the server accepts and persists the elevated privilege. "
                            f"3. Verify by fetching the resource and checking the role field."
                        ),
                        "suggested_payloads": [
                            '{"role": "admin"}',
                            '{"is_admin": true}',
                            '{"permissions": ["admin"]}',
                            '{"access_level": "superuser"}',
                        ],
                        "source": "backend_model_inferrer",
                    })
                    break  # one hypothesis per entity

        # Pattern 3: Missing delete endpoint (auth-forgotten CRUD)
        for op in model.missing_operations:
            if op.operation == "delete" and op.confidence >= 0.5:
                hypotheses.append({
                    "hypothesis_id": _next_id(),
                    "type": "backend_model",
                    "hypothesis_type": "AUTH_BYPASS",
                    "summary": (
                        f"Undiscovered DELETE endpoint: {op.candidate_url} "
                        f"— developers often implement but don't document delete"
                    ),
                    "endpoint": op.candidate_url,
                    "method": "DELETE",
                    "parameter": "",
                    "vuln_classes": ["auth_bypass", "unauthorized_delete"],
                    "confidence": op.confidence,
                    "severity_estimate": "high",
                    "evidence": op.reason,
                    "evidence_source": "backend_model_inferrer",
                    "test_instructions": (
                        f"1. Send DELETE {op.candidate_url} as low-privilege user. "
                        f"2. Check if it returns 2xx (auth forgotten on delete). "
                        f"3. Also test with another user's resource ID → IDOR + delete."
                    ),
                    "suggested_payloads": [],
                    "source": "backend_model_inferrer",
                })

        # Pattern 4: Password reset / token exchange endpoint (if password reset found)
        for entity in model.entities.values():
            if entity.name in ("password_reset", "reset", "forgot"):
                for ep_url in entity.endpoints:
                    hypotheses.append({
                        "hypothesis_id": _next_id(),
                        "type": "backend_model",
                        "hypothesis_type": "AUTH_BYPASS",
                        "summary": (
                            f"Password reset token — is token validated server-side? "
                            f"Endpoint: {ep_url}"
                        ),
                        "endpoint": ep_url,
                        "method": "POST",
                        "parameter": "token",
                        "vuln_classes": ["auth_bypass", "account_takeover"],
                        "confidence": 0.60,
                        "severity_estimate": "critical",
                        "evidence": "Password reset endpoint discovered in entity model",
                        "evidence_source": "backend_model_inferrer",
                        "test_instructions": (
                            f"1. Trigger password reset for victim account. "
                            f"2. Attempt to reuse token for a different email/user. "
                            f"3. Test with expired/tampered token. "
                            f"4. Test with empty token or predictable token."
                        ),
                        "suggested_payloads": ["", "000000", "aaaaaa", "123456"],
                        "source": "backend_model_inferrer",
                    })

        # Pattern 5: Timing oracle IDOR (from SourceInference)
        if source_inference:
            for tp in source_inference.timing_patterns:
                if tp.existence_check_suspected:
                    hypotheses.append({
                        "hypothesis_id": _next_id(),
                        "type": "backend_model",
                        "hypothesis_type": "IDOR",
                        "summary": (
                            f"Timing oracle IDOR on {tp.endpoint_pattern}: "
                            f"{tp.bimodal_fast_ms:.0f}ms (miss) vs {tp.bimodal_slow_ms:.0f}ms (hit) "
                            f"— enumerate IDs by timing"
                        ),
                        "endpoint": tp.endpoint_pattern,
                        "method": "GET",
                        "parameter": "id",
                        "vuln_classes": ["idor", "timing_oracle", "user_enumeration"],
                        "confidence": 0.65,
                        "severity_estimate": "medium",
                        "evidence": (
                            f"Bimodal timing: {tp.bimodal_fast_ms:.0f}ms fast / "
                            f"{tp.bimodal_slow_ms:.0f}ms slow on {tp.endpoint_pattern}"
                        ),
                        "evidence_source": "source_inferrer",
                        "test_instructions": (
                            f"1. Send GET {tp.endpoint_pattern} for IDs 1-100. "
                            f"2. Record response times. "
                            f"3. IDs with >{tp.bimodal_slow_ms * 0.7:.0f}ms response exist in DB. "
                            f"4. Access the existing IDs directly → IDOR if data returned."
                        ),
                        "suggested_payloads": [str(i) for i in range(1, 21)],
                        "source": "backend_model_inferrer",
                    })

        return hypotheses

    # ── Helpers ──────────────────────────────────────────────────────────────

    def _infer_resource_from_url(self, url: str) -> str:
        """Extract resource name from URL path segment."""
        if not url:
            return ""
        path = url.split("?")[0].rstrip("/")
        # Remove ID segments
        path = re.sub(r"/\d{1,12}", "", path)
        path = re.sub(r"/[0-9a-f]{8}-[0-9a-f-]{27}", "", path, flags=re.I)
        # Take last meaningful path segment
        segments = [s for s in path.split("/") if s and not s.startswith("v") or not s[1:].isdigit()]
        segments = [s for s in segments if not re.match(r"^v\d+$", s)]
        if not segments:
            return ""
        resource = segments[-1].lower().rstrip("s")   # pluralise → singular
        # Common API prefixes to skip
        if resource in ("api", "rest", "graphql", "rpc", "admin"):
            return segments[-2].lower().rstrip("s") if len(segments) >= 2 else ""
        return resource

    def _normalise_resource(self, name: str, entities: dict) -> str:
        """Try to match a FK target name to a known entity via synonyms."""
        if name in entities:
            return name
        for canonical, synonyms in _RESOURCE_SYNONYMS.items():
            if name in synonyms and canonical in entities:
                return canonical
        return name

    def _find_base_url(self, entity_name: str, endpoints: list) -> str:
        """Find the list/collection URL for an entity."""
        for ep in endpoints:
            url = self._ep_attr(ep, "url", "")
            resource = self._infer_resource_from_url(url)
            has_id = self._ep_attr(ep, "has_id_pattern", False)
            if resource == entity_name and not has_id:
                return url.split("?")[0].rstrip("/")
        return ""

    def _make_resource_url(self, base_url: str, id_segment: str) -> str:
        """Append an ID segment to a base URL."""
        return base_url.rstrip("/") + "/" + id_segment

    def _ep_attr(self, ep, attr: str, default):
        """Safely get an attribute from either a dataclass or dict endpoint."""
        if isinstance(ep, dict):
            return ep.get(attr, default)
        return getattr(ep, attr, default)
