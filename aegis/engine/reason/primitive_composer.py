"""PrimitiveComposer — Exploit primitive algebra for chain composition.

Role: Primary Runtime.

Moves beyond template chains to primitive-based exploit composition:

    Primitives:
        read(target)                — read arbitrary data
        write(target, value)        — write/modify data
        execute(command)            — command execution
        leak(info_type)             — information disclosure
        escalate(from_role, to_role)— privilege escalation

    Each confirmed vuln produces one or more primitives.
    The composer finds *paths* from current primitives to objectives.
    Uses BackendModel relationships to identify which entity access
    enables which primitive.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from itertools import product as cartesian
from typing import Optional

logger = logging.getLogger("aegis.reason.primitive_composer")


@dataclass
class ExploitPrimitive:
    """A single exploit capability extracted from a confirmed vuln."""
    primitive_type: str       # "read", "write", "execute", "leak", "escalate"
    target: str               # what it operates on (e.g., "db", "file", "session")
    scope: str                # "local", "internal_network", "database", "os"
    source_vuln_id: str       # hypothesis_id of the confirmed vuln
    source_endpoint: str
    source_vuln_type: str
    constraints: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.primitive_type}({self.target})"


@dataclass
class CompositionPath:
    """A sequence of primitives that achieves an objective."""
    path_id: str
    objective: str            # "admin_access", "rce", "data_exfiltration"
    steps: list[ExploitPrimitive]
    confidence: float
    description: str

    def to_chain_hypothesis_dicts(self) -> list[dict]:
        results = []
        for i, prim in enumerate(self.steps, 1):
            results.append({
                "hypothesis_id": f"composed-{self.path_id}-s{i}",
                "hypothesis_type": "chain",
                "summary": f"Composition step {i}: {prim.label} via {prim.source_vuln_type}",
                "description": self.description,
                "endpoint": prim.source_endpoint,
                "method": "GET",
                "parameter": "",
                "vuln_classes": [prim.source_vuln_type],
                "evidence": [f"Primitive: {prim.label}", f"Source: {prim.source_vuln_id}"],
                "confidence": self.confidence,
                "severity_estimate": "critical" if prim.primitive_type in ("execute", "escalate") else "high",
                "test_instructions": [f"Execute {prim.label} using {prim.source_vuln_type} on {prim.source_endpoint}"],
                "suggested_payloads": [],
            })
        return results


_VULN_TO_PRIMITIVES: dict[str, list[tuple[str, str, str]]] = {
    "sqli":          [("read", "db", "database"), ("write", "db", "database"), ("leak", "schema", "database")],
    "xss":           [("leak", "session", "local"), ("write", "dom", "local")],
    "ssrf":          [("read", "internal_network", "internal_network"), ("leak", "metadata", "internal_network")],
    "idor":          [("read", "user_data", "database"), ("leak", "pii", "database")],
    "rce":           [("execute", "os_command", "os"), ("read", "file", "os"), ("write", "file", "os")],
    "lfi":           [("read", "file", "os"), ("leak", "source_code", "os")],
    "auth_bypass":   [("escalate", "role", "local")],
    "ssti":          [("execute", "template_engine", "os"), ("read", "file", "os")],
    "path_traversal":[("read", "file", "os")],
    "open_redirect": [("leak", "token", "local")],
    "csrf":          [("write", "user_action", "local")],
}

_OBJECTIVE_REQUIREMENTS: dict[str, list[list[str]]] = {
    "rce": [
        ["execute(os_command)"],
        ["execute(template_engine)"],
        ["write(file)", "execute(os_command)"],
        ["read(internal_network)", "leak(metadata)", "execute(os_command)"],
    ],
    "admin_access": [
        ["escalate(role)"],
        ["leak(session)", "escalate(role)"],
        ["read(user_data)", "leak(pii)", "escalate(role)"],
        ["read(db)", "leak(schema)", "escalate(role)"],
    ],
    "data_exfiltration": [
        ["read(db)"],
        ["read(user_data)"],
        ["read(file)"],
        ["read(internal_network)", "read(db)"],
        ["leak(session)", "read(user_data)"],
    ],
    "account_takeover": [
        ["leak(session)"],
        ["read(user_data)", "leak(pii)"],
        ["write(user_action)", "leak(session)"],
        ["read(db)", "leak(pii)"],
    ],
    "full_compromise": [
        ["read(db)", "execute(os_command)"],
        ["escalate(role)", "execute(os_command)"],
        ["read(internal_network)", "execute(os_command)"],
    ],
}


class PrimitiveComposer:
    """Composes exploit chains from confirmed vulnerability primitives."""

    def __init__(self, backend_model=None):
        self.backend_model = backend_model or {}
        self._counter = 0

    def extract_primitives(self, confirmed_vulns: list[dict]) -> list[ExploitPrimitive]:
        """Convert confirmed vulnerabilities into exploit primitives."""
        primitives: list[ExploitPrimitive] = []
        for vuln in confirmed_vulns:
            vtype = (vuln.get("vuln_type") or "").lower().replace("-", "_").replace(" ", "_")
            vid = vuln.get("hypothesis_id", "") or vuln.get("id", "")
            ep = vuln.get("endpoint", "")

            templates = _VULN_TO_PRIMITIVES.get(vtype, [])
            if not templates:
                for key, prim_list in _VULN_TO_PRIMITIVES.items():
                    if key in vtype:
                        templates = prim_list
                        break

            for ptype, target, scope in templates:
                primitives.append(ExploitPrimitive(
                    primitive_type=ptype,
                    target=target,
                    scope=scope,
                    source_vuln_id=vid,
                    source_endpoint=ep,
                    source_vuln_type=vtype,
                ))

            entity_prims = self._entity_based_primitives(vuln)
            primitives.extend(entity_prims)

        logger.info(f"[primitive-composer] Extracted {len(primitives)} primitives from {len(confirmed_vulns)} vulns")
        return primitives

    def compose(
        self,
        primitives: list[ExploitPrimitive],
        objectives: list[str] | None = None,
    ) -> list[CompositionPath]:
        """Find paths from available primitives to objectives."""
        if objectives is None:
            objectives = list(_OBJECTIVE_REQUIREMENTS.keys())

        available_labels = {p.label for p in primitives}
        prim_by_label: dict[str, list[ExploitPrimitive]] = {}
        for p in primitives:
            prim_by_label.setdefault(p.label, []).append(p)

        paths: list[CompositionPath] = []

        for objective in objectives:
            requirements = _OBJECTIVE_REQUIREMENTS.get(objective, [])
            for req_chain in requirements:
                if all(label in available_labels for label in req_chain):
                    steps = []
                    for label in req_chain:
                        candidates = prim_by_label[label]
                        steps.append(candidates[0])
                    self._counter += 1
                    confidence = min(0.85, 0.4 + len(steps) * 0.1)
                    paths.append(CompositionPath(
                        path_id=f"comp-{self._counter:04d}",
                        objective=objective,
                        steps=steps,
                        confidence=confidence,
                        description=self._describe_path(objective, steps),
                    ))
                    break

        logger.info(
            f"[primitive-composer] Composed {len(paths)} paths "
            f"from {len(primitives)} primitives toward {len(objectives)} objectives"
        )
        return paths

    def compose_hypothesis_inputs(
        self,
        confirmed_vulns: list[dict],
        objectives: list[str] | None = None,
    ) -> list[dict]:
        """End-to-end: extract primitives, compose paths, return hypothesis dicts."""
        primitives = self.extract_primitives(confirmed_vulns)
        if not primitives:
            return []
        paths = self.compose(primitives, objectives)
        inputs: list[dict] = []
        for path in paths:
            inputs.extend(path.to_chain_hypothesis_dicts())
        return inputs

    # ── BackendModel-aware primitive enrichment ───────────────────────────

    def _entity_based_primitives(self, vuln: dict) -> list[ExploitPrimitive]:
        """Use BackendModel to derive additional primitives based on entity access."""
        bm = self._normalize_bm()
        if not bm:
            return []

        ep = vuln.get("endpoint", "")
        vtype = (vuln.get("vuln_type") or "").lower()
        vid = vuln.get("hypothesis_id", "") or vuln.get("id", "")
        prims: list[ExploitPrimitive] = []

        entities = bm.get("entities", {})
        relationships = bm.get("relationships", [])

        accessed_entity = self._entity_for_endpoint(ep, entities)
        if not accessed_entity:
            return prims

        related = [
            r for r in relationships
            if r.get("from") == accessed_entity or r.get("to") == accessed_entity
        ]
        for rel in related:
            other = rel.get("to") if rel.get("from") == accessed_entity else rel.get("from")
            other_info = entities.get(other, {})
            if isinstance(other_info, dict) and other_info.get("has_role_field"):
                prims.append(ExploitPrimitive(
                    primitive_type="escalate",
                    target="role",
                    scope="database",
                    source_vuln_id=vid,
                    source_endpoint=ep,
                    source_vuln_type=vtype,
                    constraints=[f"via relationship {accessed_entity}->{other}"],
                ))
            if isinstance(other_info, dict) and other_info.get("has_user_ref"):
                prims.append(ExploitPrimitive(
                    primitive_type="read",
                    target="user_data",
                    scope="database",
                    source_vuln_id=vid,
                    source_endpoint=ep,
                    source_vuln_type=vtype,
                    constraints=[f"via FK {rel.get('field', '?')} to {other}"],
                ))

        return prims

    def _entity_for_endpoint(self, endpoint: str, entities: dict) -> str:
        for name, info in entities.items():
            if not isinstance(info, dict):
                continue
            eps = info.get("endpoints", [])
            if endpoint in eps:
                return name
        parts = [p for p in endpoint.rstrip("/").split("/") if p and not p.startswith("{") and not p.isdigit()]
        if parts:
            candidate = parts[-1].rstrip("s")
            if candidate in entities:
                return candidate
        return ""

    def _normalize_bm(self) -> dict:
        bm = self.backend_model
        if isinstance(bm, dict):
            return bm
        if hasattr(bm, "to_dict"):
            return bm.to_dict()
        return {}

    @staticmethod
    def _describe_path(objective: str, steps: list[ExploitPrimitive]) -> str:
        chain = " → ".join(s.label for s in steps)
        return f"Achieve {objective}: {chain}"
