"""Knowledge Graph — target/vuln/technique relationship tracking.

NetworkX-based with JSON persistence. Can be upgraded to Neo4j via MCP.
Tracks: domains, hosts, endpoints, parameters, technologies, vulnerabilities.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

import networkx as nx


class NodeType(str, Enum):
    DOMAIN = "domain"
    HOST = "host"
    ENDPOINT = "endpoint"
    PARAMETER = "parameter"
    TECHNOLOGY = "technology"
    VULNERABILITY = "vulnerability"
    TECHNIQUE = "technique"


class VulnState(str, Enum):
    HYPOTHESIS = "hypothesis"
    TESTING = "testing"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    REPORTED = "reported"


class KnowledgeGraph:
    """Graph-based knowledge store for attack surface and findings."""

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.graph_path = os.path.join(data_dir, "knowledge_graph.json")
        self.graph = nx.DiGraph()
        self._load()

    def _load(self) -> None:
        if os.path.exists(self.graph_path):
            try:
                with open(self.graph_path) as f:
                    data = json.load(f)
                self.graph = nx.node_link_graph(data)
            except (json.JSONDecodeError, Exception):
                self.graph = nx.DiGraph()

    def save(self) -> None:
        os.makedirs(self.data_dir, exist_ok=True)
        data = nx.node_link_data(self.graph)
        with open(self.graph_path, "w") as f:
            json.dump(data, f, indent=2, default=str)

    def add_node(self, node_id: str, node_type: NodeType, **attrs) -> None:
        self.graph.add_node(node_id, type=node_type.value, **attrs)

    def add_edge(self, source: str, target: str, relationship: str, **attrs) -> None:
        self.graph.add_edge(source, target, relationship=relationship, **attrs)

    def add_relationship(self, subject: str, predicate: str, obj: str) -> None:
        """Add a triple to the knowledge graph."""
        if not self.graph.has_node(subject):
            self.graph.add_node(subject, type="entity")
        if not self.graph.has_node(obj):
            self.graph.add_node(obj, type="entity")
        self.graph.add_edge(subject, obj, relationship=predicate)

    # --- Domain-specific helpers ---

    def add_domain(self, domain: str, **attrs) -> None:
        self.add_node(domain, NodeType.DOMAIN, **attrs)

    def add_host(self, host: str, domain: str, **attrs) -> None:
        self.add_node(host, NodeType.HOST, **attrs)
        self.add_edge(domain, host, "has_host")

    def add_endpoint(self, endpoint: str, host: str, method: str = "GET", **attrs) -> None:
        node_id = f"{host}:{method}:{endpoint}"
        self.add_node(node_id, NodeType.ENDPOINT, url=endpoint, method=method, **attrs)
        self.add_edge(host, node_id, "serves")

    def add_parameter(self, param: str, endpoint_id: str, **attrs) -> None:
        node_id = f"{endpoint_id}:{param}"
        self.add_node(node_id, NodeType.PARAMETER, name=param, **attrs)
        self.add_edge(endpoint_id, node_id, "has_param")

    def add_technology(self, tech: str, host: str) -> None:
        self.add_node(tech, NodeType.TECHNOLOGY)
        self.add_edge(host, tech, "runs")

    def add_vulnerability(self, vuln_id: str, endpoint_id: str, vuln_type: str,
                          severity: str = "medium", state: VulnState = VulnState.HYPOTHESIS,
                          **attrs) -> None:
        self.add_node(vuln_id, NodeType.VULNERABILITY,
                      vuln_type=vuln_type, severity=severity, state=state.value, **attrs)
        self.add_edge(endpoint_id, vuln_id, "has_vuln")

    def update_vuln_state(self, vuln_id: str, state: VulnState) -> None:
        if self.graph.has_node(vuln_id):
            self.graph.nodes[vuln_id]["state"] = state.value

    # --- Query helpers ---

    def get_nodes_by_type(self, node_type: NodeType) -> list[str]:
        return [n for n, d in self.graph.nodes(data=True)
                if d.get("type") == node_type.value]

    def get_untested_endpoints(self) -> list[str]:
        endpoints = self.get_nodes_by_type(NodeType.ENDPOINT)
        tested = set()
        for ep in endpoints:
            vulns = [n for n in self.graph.successors(ep)
                     if self.graph.nodes[n].get("type") == NodeType.VULNERABILITY.value]
            if vulns:
                tested.add(ep)
        return [ep for ep in endpoints if ep not in tested]

    def get_confirmed_vulns(self) -> list[dict]:
        vulns = self.get_nodes_by_type(NodeType.VULNERABILITY)
        confirmed = []
        for v in vulns:
            data = self.graph.nodes[v]
            if data.get("state") == VulnState.CONFIRMED.value:
                confirmed.append({"id": v, **data})
        return confirmed

    def get_stats(self) -> dict:
        return {
            "total_nodes": self.graph.number_of_nodes(),
            "total_edges": self.graph.number_of_edges(),
            "domains": len(self.get_nodes_by_type(NodeType.DOMAIN)),
            "hosts": len(self.get_nodes_by_type(NodeType.HOST)),
            "endpoints": len(self.get_nodes_by_type(NodeType.ENDPOINT)),
            "parameters": len(self.get_nodes_by_type(NodeType.PARAMETER)),
            "technologies": len(self.get_nodes_by_type(NodeType.TECHNOLOGY)),
            "vulnerabilities": len(self.get_nodes_by_type(NodeType.VULNERABILITY)),
            "confirmed_vulns": len(self.get_confirmed_vulns()),
        }
