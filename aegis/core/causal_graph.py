"""Causal Graph Reasoner — Structured Evidence → Hypothesis → Vulnerability chain.

Inspired by LuaN1aoAgent's P-E-R (Planner-Executor-Reflector) and causal graph:
- Every hypothesis must cite prior evidence nodes
- Every vulnerability must be supported by a validated hypothesis
- Exploit nodes can only exist after vulnerability confirmation
- The Reflector has veto power over unsupported nodes

This structurally prevents:
- Hallucinated vulnerabilities (no evidence → no hypothesis allowed)
- Speculative attack chains (no confirmed vuln → no exploit attempt)
- Duplicate findings (graph deduplication by type+endpoint fingerprint)
- Dead-end rabbit holes (deprecated nodes are pruned from planning)

Node chain:
  Evidence → Hypothesis → Vulnerability → Exploit → Impact
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

import networkx as nx

logger = logging.getLogger("aegis.causal_graph")


class NodeType(str, Enum):
    EVIDENCE = "evidence"
    HYPOTHESIS = "hypothesis"
    VULNERABILITY = "vulnerability"
    EXPLOIT = "exploit"
    IMPACT = "impact"


class NodeState(str, Enum):
    STAGED = "staged"        # Proposed by Executor, awaiting Reflector
    ACTIVE = "active"        # Approved by Reflector
    DEPRECATED = "deprecated"  # Rejected or superseded
    CONFIRMED = "confirmed"  # Exploit/PoC proven
    REPORTED = "reported"    # Included in final report


class EvidenceStrength(str, Enum):
    NECESSARY = "necessary"    # Required for hypothesis
    CONTINGENT = "contingent"  # Supportive but not required


@dataclass
class CausalNode:
    node_id: str
    node_type: NodeType
    state: NodeState
    summary: str
    data: dict
    created_at: float = field(default_factory=time.time)
    parent_ids: list[str] = field(default_factory=list)
    confidence: float = 0.0
    evidence_strength: EvidenceStrength = EvidenceStrength.CONTINGENT

    def fingerprint(self) -> str:
        """Unique hash for deduplication."""
        key = f"{self.node_type}:{self.data.get('endpoint', '')}:{self.data.get('vuln_type', '')}:{self.data.get('parameter', '')}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]


class CausalGraphReasoner:
    """Evidence-gated causal graph that enforces the evidence chain.

    The graph enforces:
    1. Evidence nodes only come from actual probes (no speculation)
    2. Hypothesis nodes require ≥1 parent evidence node
    3. Vulnerability nodes require ≥1 parent hypothesis node
    4. Exploit nodes require the parent vulnerability to be CONFIRMED
    5. The Reflector vetoes any staged node it deems unsupported

    Usage (Executor flow):
        # Stage based on evidence
        ev = cg.add_evidence("param 'id' reflects input in HTML body", probe_data)
        hyp = cg.stage_hypothesis("Potential XSS via 'id' parameter", parent_ids=[ev])
        # ... Reflector reviews ...
        cg.approve(hyp)

        # Upgrade to vulnerability after specialist confirms
        vuln = cg.add_vulnerability("XSS confirmed via DOM mutation", parent_ids=[hyp], confidence=92)
        exploit = cg.add_exploit("PoC: <script>...</script>", parent_ids=[vuln])

    Usage (Planner flow):
        # Get untested hypotheses for planning
        pending = cg.get_pending_hypotheses()
        # Get topological execution order
        plan = cg.get_execution_plan()
    """

    def __init__(self, data_dir: str = ""):
        self.graph = nx.DiGraph()
        self._nodes: dict[str, CausalNode] = {}
        self._fingerprints: set[str] = set()  # Deduplication
        self._data_dir = data_dir
        self._path = Path(data_dir) / "causal_graph.json" if data_dir else None

        if self._path and self._path.exists():
            self._load()

    # ===== ADD NODES =====

    def add_evidence(self, summary: str, data: dict,
                     strength: EvidenceStrength = EvidenceStrength.NECESSARY) -> str:
        """Add a verified evidence node (from actual probes, not speculation)."""
        node = CausalNode(
            node_id=self._new_id("ev"),
            node_type=NodeType.EVIDENCE,
            state=NodeState.ACTIVE,  # Evidence is always immediately active
            summary=summary,
            data=data,
            evidence_strength=strength,
            confidence=1.0,  # Evidence is factual
        )
        return self._add_node(node)

    def stage_hypothesis(self, summary: str, parent_ids: list[str],
                          data: Optional[dict] = None,
                          confidence: float = 0.5) -> Optional[str]:
        """Stage a hypothesis node. Requires ≥1 active evidence parent.

        Returns None if requirements not met (no evidence → no hypothesis).
        """
        # Validate: must have ≥1 active evidence parent
        valid_parents = [
            pid for pid in parent_ids
            if self._nodes.get(pid) and
            self._nodes[pid].node_type == NodeType.EVIDENCE and
            self._nodes[pid].state == NodeState.ACTIVE
        ]
        if not valid_parents:
            logger.warning(f"Hypothesis rejected: no active evidence parents. Summary: {summary[:60]}")
            return None

        node = CausalNode(
            node_id=self._new_id("hyp"),
            node_type=NodeType.HYPOTHESIS,
            state=NodeState.STAGED,
            summary=summary,
            data=data or {},
            parent_ids=valid_parents,
            confidence=confidence,
        )
        return self._add_node(node)

    def add_vulnerability(self, summary: str, parent_ids: list[str],
                           vuln_type: str, severity: str, endpoint: str,
                           parameter: str = "", confidence: float = 0.7) -> Optional[str]:
        """Add a vulnerability node. Requires ≥1 active/confirmed hypothesis parent."""
        valid_parents = [
            pid for pid in parent_ids
            if self._nodes.get(pid) and
            self._nodes[pid].node_type == NodeType.HYPOTHESIS and
            self._nodes[pid].state in (NodeState.ACTIVE, NodeState.CONFIRMED)
        ]
        if not valid_parents:
            logger.warning(f"Vulnerability rejected: no approved hypothesis parents. "
                           f"{vuln_type} on {endpoint}")
            return None

        data = {"vuln_type": vuln_type, "severity": severity,
                "endpoint": endpoint, "parameter": parameter}
        fp = hashlib.sha256(f"{vuln_type}:{endpoint}:{parameter}".encode()).hexdigest()[:16]
        if fp in self._fingerprints:
            logger.debug(f"Duplicate vulnerability skipped: {vuln_type} on {endpoint}")
            return None

        node = CausalNode(
            node_id=self._new_id("vuln"),
            node_type=NodeType.VULNERABILITY,
            state=NodeState.STAGED,
            summary=summary,
            data=data,
            parent_ids=valid_parents,
            confidence=confidence,
        )
        nid = self._add_node(node)
        self._fingerprints.add(fp)
        return nid

    def add_exploit(self, summary: str, parent_ids: list[str],
                    payload: str, poc_steps: list[str]) -> Optional[str]:
        """Add an exploit node. Requires parent vulnerability to be CONFIRMED."""
        valid_parents = [
            pid for pid in parent_ids
            if self._nodes.get(pid) and
            self._nodes[pid].node_type == NodeType.VULNERABILITY and
            self._nodes[pid].state == NodeState.CONFIRMED
        ]
        if not valid_parents:
            logger.warning(f"Exploit rejected: parent vulnerability not confirmed yet")
            return None

        node = CausalNode(
            node_id=self._new_id("exp"),
            node_type=NodeType.EXPLOIT,
            state=NodeState.STAGED,
            summary=summary,
            data={"payload": payload, "poc_steps": poc_steps},
            parent_ids=valid_parents,
            confidence=0.9,
        )
        return self._add_node(node)

    # ===== REFLECTOR OPERATIONS =====

    def approve(self, node_id: str) -> bool:
        """Reflector approves a staged node."""
        node = self._nodes.get(node_id)
        if node and node.state == NodeState.STAGED:
            node.state = NodeState.ACTIVE
            logger.debug(f"Approved {node.node_type} {node_id}: {node.summary[:60]}")
            return True
        return False

    def confirm(self, node_id: str, confidence: float = 1.0) -> bool:
        """Mark a node as confirmed (exploit proven / PoC validated)."""
        node = self._nodes.get(node_id)
        if node and node.state in (NodeState.ACTIVE, NodeState.STAGED):
            node.state = NodeState.CONFIRMED
            node.confidence = confidence
            # Propagate — also confirm parent hypotheses
            for pid in node.parent_ids:
                parent = self._nodes.get(pid)
                if parent and parent.node_type == NodeType.HYPOTHESIS:
                    parent.state = NodeState.CONFIRMED
            return True
        return False

    def reject(self, node_id: str, reason: str = "") -> bool:
        """Reflector vetoes a staged node and prunes its sub-graph."""
        node = self._nodes.get(node_id)
        if not node:
            return False
        node.state = NodeState.DEPRECATED
        if reason:
            node.data["rejection_reason"] = reason
        # Cascade deprecation to all descendants
        for desc_id in nx.descendants(self.graph, node_id):
            desc = self._nodes.get(desc_id)
            if desc and desc.state == NodeState.STAGED:
                desc.state = NodeState.DEPRECATED
        logger.debug(f"Rejected {node.node_type} {node_id}: {reason}")
        return True

    # ===== QUERY =====

    def get_active_hypotheses(self) -> list[CausalNode]:
        """Return all active (approved) hypotheses ready for exploitation."""
        return [n for n in self._nodes.values()
                if n.node_type == NodeType.HYPOTHESIS and n.state == NodeState.ACTIVE]

    def get_staged_nodes(self) -> list[CausalNode]:
        """Return nodes awaiting Reflector review."""
        return [n for n in self._nodes.values() if n.state == NodeState.STAGED]

    def get_confirmed_vulnerabilities(self) -> list[CausalNode]:
        """Return confirmed vulnerabilities ready for exploit generation."""
        return [n for n in self._nodes.values()
                if n.node_type == NodeType.VULNERABILITY and
                n.state in (NodeState.CONFIRMED, NodeState.ACTIVE)]

    def get_execution_plan(self) -> list[list[str]]:
        """Return topologically sorted layers for parallel execution.

        Each inner list is a set of node IDs that can run concurrently.
        """
        # Filter to only active hypothesis nodes (pending exploitation)
        active = {nid for nid, node in self._nodes.items()
                  if node.node_type == NodeType.HYPOTHESIS and
                  node.state == NodeState.ACTIVE}
        if not active:
            return []

        subgraph = self.graph.subgraph(active | {
            pid for nid in active
            for pid in list(nx.ancestors(self.graph, nid))
            if pid in self._nodes
        })
        try:
            layers = list(nx.topological_generations(subgraph))
            return [[n for n in layer if n in active] for layer in layers if any(n in active for n in layer)]
        except nx.NetworkXUnfeasible:
            return [list(active)]

    def get_attack_chain(self, vuln_node_id: str) -> list[CausalNode]:
        """Return the full evidence chain leading to a vulnerability."""
        if vuln_node_id not in self.graph:
            return []
        ancestors = nx.ancestors(self.graph, vuln_node_id)
        chain = [self._nodes[nid] for nid in
                 nx.topological_sort(self.graph.subgraph(ancestors | {vuln_node_id}))
                 if nid in self._nodes]
        return chain

    def get_stats(self) -> dict:
        return {
            "total_nodes": len(self._nodes),
            "evidence": sum(1 for n in self._nodes.values() if n.node_type == NodeType.EVIDENCE),
            "hypotheses": sum(1 for n in self._nodes.values() if n.node_type == NodeType.HYPOTHESIS),
            "vulnerabilities": sum(1 for n in self._nodes.values() if n.node_type == NodeType.VULNERABILITY),
            "exploits": sum(1 for n in self._nodes.values() if n.node_type == NodeType.EXPLOIT),
            "confirmed": sum(1 for n in self._nodes.values() if n.state == NodeState.CONFIRMED),
            "staged_pending_review": sum(1 for n in self._nodes.values() if n.state == NodeState.STAGED),
        }

    def to_findings(self) -> list[dict]:
        """Export confirmed vulnerabilities as finding dicts for the pipeline."""
        findings = []
        for node in self._nodes.values():
            if (node.node_type == NodeType.VULNERABILITY and
                    node.state in (NodeState.CONFIRMED, NodeState.ACTIVE)):
                chain = self.get_attack_chain(node.node_id)
                evidence_summary = " | ".join(
                    n.summary for n in chain if n.node_type == NodeType.EVIDENCE
                )
                exploit_nodes = [
                    n for n in self._nodes.values()
                    if n.node_type == NodeType.EXPLOIT and
                    node.node_id in n.parent_ids
                ]
                findings.append({
                    "vuln_type": node.data.get("vuln_type", "unknown"),
                    "severity": node.data.get("severity", "medium"),
                    "endpoint": node.data.get("endpoint", ""),
                    "parameter": node.data.get("parameter", ""),
                    "confidence": node.confidence,
                    "evidence_chain": evidence_summary,
                    "payload": exploit_nodes[0].data.get("payload", "") if exploit_nodes else "",
                    "poc_steps": exploit_nodes[0].data.get("poc_steps", []) if exploit_nodes else [],
                    "causal_node_id": node.node_id,
                    "gate": "promote" if node.confidence >= 0.8 else "review",
                })
        return findings

    # ===== PERSISTENCE =====

    def save(self) -> None:
        if not self._path:
            return
        data = {
            "nodes": {nid: {
                "node_id": n.node_id,
                "node_type": n.node_type,
                "state": n.state,
                "summary": n.summary,
                "data": n.data,
                "created_at": n.created_at,
                "parent_ids": n.parent_ids,
                "confidence": n.confidence,
                "evidence_strength": n.evidence_strength,
            } for nid, n in self._nodes.items()},
            "edges": list(self.graph.edges()),
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(data, indent=2))

    def _load(self) -> None:
        try:
            data = json.loads(self._path.read_text())
            for nid, nd in data.get("nodes", {}).items():
                node = CausalNode(
                    node_id=nd["node_id"],
                    node_type=NodeType(nd["node_type"]),
                    state=NodeState(nd["state"]),
                    summary=nd["summary"],
                    data=nd["data"],
                    created_at=nd.get("created_at", 0),
                    parent_ids=nd.get("parent_ids", []),
                    confidence=nd.get("confidence", 0),
                    evidence_strength=EvidenceStrength(
                        nd.get("evidence_strength", "contingent")
                    ),
                )
                self._nodes[nid] = node
                self.graph.add_node(nid)
            for src, dst in data.get("edges", []):
                if src in self.graph and dst in self.graph:
                    self.graph.add_edge(src, dst)
        except Exception as e:
            logger.warning(f"CausalGraph load failed: {e}")

    # ===== INTERNALS =====

    def _new_id(self, prefix: str) -> str:
        import uuid
        return f"{prefix}-{uuid.uuid4().hex[:8]}"

    def _add_node(self, node: CausalNode) -> str:
        self._nodes[node.node_id] = node
        self.graph.add_node(node.node_id, **{
            "type": node.node_type, "state": node.state,
            "summary": node.summary,
        })
        for pid in node.parent_ids:
            if pid in self.graph:
                self.graph.add_edge(pid, node.node_id)
        return node.node_id
