"""World Model — Unified understanding of the target application.

This is the BRAIN of the reasoning engine. Instead of treating a web application
as a flat list of URLs with parameters, the World Model understands:

    1. Application State Machine  — what states exist and how they transition
    2. Authorization Boundaries   — who can access what, and where boundaries leak
    3. Data Flows                 — how user input flows to dangerous sinks
    4. Trust Boundaries           — where trust transitions happen without validation
    5. Protocol Semantics         — HTTP-level security properties

The World Model is built incrementally from observations (HTTP exchanges) and
provides structured inputs to the Hypothesis Engine for security reasoning.

Usage:
    world_model = WorldModel(data_dir)
    world_model.build_from_recon(recon_data, tech_stack)
    world_model.observe_exchange(exchange)   # Feed HTTP pairs as they happen
    
    # Get structured output for reasoning
    summary = world_model.get_attack_surface_summary()
    hypothesis_inputs = world_model.get_hypothesis_inputs()
    context = world_model.to_llm_context()
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Optional

from aegis.core.world_model.app_state_model import AppStateModel, HTTPExchange
from aegis.core.world_model.auth_boundary_graph import AuthBoundaryGraph, AuthRole
from aegis.core.world_model.data_flow_tracker import DataFlowTracker
from aegis.core.world_model.trust_boundary_mapper import TrustBoundaryMapper
from aegis.core.world_model.protocol_analyzer import ProtocolAnalyzer

logger = logging.getLogger("aegis.world_model")


class WorldModel:
    """Unified world model that provides structured understanding of the target.

    Aggregates all sub-models into a single facade for the orchestrator,
    hypothesis engine, and phase agents to query.
    """

    def __init__(self, data_dir: str = ""):
        self.data_dir = data_dir
        self.app_state = AppStateModel(data_dir)
        self.auth_boundaries = AuthBoundaryGraph(data_dir)
        self.data_flows = DataFlowTracker(data_dir)
        self.trust_boundaries = TrustBoundaryMapper(data_dir)
        self.protocol = ProtocolAnalyzer()

        self._target: str = ""
        self._tech_stack: list[str] = []
        self._exchange_count: int = 0

    # ── Building from recon data ─────────────────────────────────────────

    def build_from_recon(self, recon_data: dict, tech_stack: list[str] = None) -> None:
        """Build the world model from recon phase output.

        This is called after Phase 2 (RECON) to initialize the model with
        all discovered endpoints, technologies, and initial observations.
        """
        self._tech_stack = tech_stack or []

        # 1. Build trust boundaries from tech stack
        if self._tech_stack:
            self.trust_boundaries.infer_from_tech_stack(self._tech_stack)
            logger.info(f"Trust boundaries: {self.trust_boundaries.get_stats()}")

        # 2. Process endpoint data for data flow tracking
        endpoints = recon_data.get("endpoints", [])
        for ep in endpoints:
            if isinstance(ep, dict):
                url = ep.get("url", "")
                method = ep.get("method", "GET")
                params = ep.get("params", [])
                status = ep.get("status", 200)

                # Create an implicit exchange observation
                if url:
                    exchange = HTTPExchange(
                        url=url,
                        method=method,
                        status_code=status,
                    )
                    self.observe_exchange(exchange)

                    # Register params as potential data sources
                    for param in params:
                        if isinstance(param, str):
                            self.data_flows.add_source(
                                __import__("aegis.core.world_model.data_flow_tracker",
                                           fromlist=["DataSource"]).DataSource(
                                    name=param,
                                    location=__import__("aegis.core.world_model.data_flow_tracker",
                                                       fromlist=["SourceLocation"]).SourceLocation.QUERY,
                                    endpoint=url,
                                    method=method,
                                )
                            )

        # 3. Process live hosts for auth boundary seeding
        live_hosts = recon_data.get("live_hosts", [])
        for host_info in live_hosts:
            if isinstance(host_info, dict):
                status = host_info.get("status", 200)
                host = host_info.get("host", "")
                if host:
                    self.auth_boundaries.add_observed_access(
                        role="anonymous",
                        endpoint=f"/{host}",
                        method="GET",
                        status=status if isinstance(status, int) else 200,
                    )

        logger.info(f"World model built from recon: {self.get_stats()}")

    def build_from_evidence(self, evidence_results: list[dict]) -> None:
        """Build data flows from evidence prober results.

        This is called after the EvidenceFirstProber runs to populate
        the data flow tracker with confirmed source→sink flows.
        """
        for evidence in evidence_results:
            url = evidence.get("url", "")
            method = evidence.get("method", "GET")

            # Process reflection evidence
            for reflected_param in evidence.get("reflected_params", []):
                context = "html_body"  # Default
                for probe in evidence.get("probes", []):
                    if probe.get("parameter") == reflected_param and probe.get("reflected"):
                        context = probe.get("reflection_context", "html_body")
                        break

                self.data_flows.add_flow_from_reflection(
                    endpoint=url,
                    method=method,
                    param_name=reflected_param,
                    param_location="query",
                    reflection_context=context,
                    evidence=f"Canary reflected in {context}",
                )

            # Process error evidence
            for error_param in evidence.get("error_params", []):
                error_type = "sql_error"  # Default
                error_evidence = ""
                for probe in evidence.get("probes", []):
                    if probe.get("parameter") == error_param and probe.get("error_triggered"):
                        error_type = probe.get("error_type", "sql_error")
                        error_evidence = probe.get("response_preview", "")[:200]
                        break

                self.data_flows.add_flow_from_error(
                    endpoint=url,
                    method=method,
                    param_name=error_param,
                    error_type=error_type,
                    evidence=error_evidence,
                )

            # Process timing evidence
            for timing_param in evidence.get("timing_params", []):
                for probe in evidence.get("probes", []):
                    if probe.get("parameter") == timing_param and probe.get("timing_anomaly"):
                        self.data_flows.add_flow_from_timing(
                            endpoint=url,
                            method=method,
                            param_name=timing_param,
                            baseline_ms=probe.get("baseline_ms", 0),
                            probed_ms=probe.get("probed_ms", 0),
                            payload=probe.get("payload", ""),
                        )
                        break

    # ── Observation ──────────────────────────────────────────────────────

    def observe_exchange(self, exchange: HTTPExchange) -> None:
        """Feed an HTTP exchange to all sub-models."""
        self._exchange_count += 1

        # State model: classify the exchange
        self.app_state.observe(exchange)

        # Protocol analysis: analyze the exchange
        insights = self.protocol.analyze_exchange(
            status_code=exchange.status_code,
            response_headers=exchange.response_headers,
            response_body=exchange.response_body[:2000],
            request_headers=exchange.request_headers,
        )

    def observe_access(self, role: str, endpoint: str, method: str,
                        status: int, response_body: str = "",
                        resource_id: str = "") -> None:
        """Observe an access attempt for auth boundary tracking."""
        self.auth_boundaries.add_observed_access(
            role=role,
            endpoint=endpoint,
            method=method,
            status=status,
            response_length=len(response_body),
            response_body=response_body,
            resource_id=resource_id,
        )

    # ── Outputs for reasoning ────────────────────────────────────────────

    def get_attack_surface_summary(self) -> dict:
        """Get structured attack surface summary for the analysis phase.

        This replaces the raw recon_data dump in the orchestrator context.
        """
        # Build state model if not done
        self.app_state.build()

        return {
            "state_model": self.app_state.get_stats(),
            "state_anomalies": [
                a.to_hypothesis_input() for a in self.app_state.get_anomalies()
            ],
            "auth_boundaries": self.auth_boundaries.get_stats(),
            "auth_violations": [
                v.to_hypothesis_input() for v in self.auth_boundaries.find_boundary_violations()
            ],
            "idor_candidates": [
                c.to_hypothesis_input() for c in self.auth_boundaries.suggest_idor_candidates()
            ],
            "data_flows": self.data_flows.get_stats(),
            "injection_candidates": [
                c.to_hypothesis_input() for c in self.data_flows.get_injection_candidates()[:20]
            ],
            "trust_boundaries": self.trust_boundaries.get_stats(),
            "trust_violations": [
                v.to_hypothesis_input() for v in self.trust_boundaries.find_trust_violations()
            ],
            "protocol_insights": [
                i.to_hypothesis_input() for i in self.protocol.get_insights()
                if i.severity in ("medium", "high", "critical")
            ],
        }

    def get_hypothesis_inputs(self) -> list[dict]:
        """Get all hypothesis inputs from all sub-models.

        Returns a flat list of anomalies, violations, candidates, and insights
        that the hypothesis engine can process into security hypotheses.
        """
        inputs: list[dict] = []

        # State machine anomalies
        inputs.extend(a.to_hypothesis_input() for a in self.app_state.get_anomalies())

        # Auth boundary violations
        inputs.extend(v.to_hypothesis_input() for v in self.auth_boundaries.find_boundary_violations())

        # IDOR candidates
        inputs.extend(c.to_hypothesis_input() for c in self.auth_boundaries.suggest_idor_candidates())

        # Injection candidates (from data flows)
        inputs.extend(c.to_hypothesis_input() for c in self.data_flows.get_injection_candidates())

        # Trust boundary violations
        inputs.extend(v.to_hypothesis_input() for v in self.trust_boundaries.find_trust_violations())

        # Protocol insights
        inputs.extend(i.to_hypothesis_input() for i in self.protocol.get_insights()
                      if i.severity in ("medium", "high", "critical"))

        return inputs

    # ── LLM context ──────────────────────────────────────────────────────

    def to_llm_context(self) -> str:
        """Render the complete world model as structured LLM context.

        This is what replaces raw recon dump in the analysis agent's context.
        """
        sections = [
            "╔══════════════════════════════════════╗",
            "║     WORLD MODEL — TARGET ANALYSIS     ║",
            "╚══════════════════════════════════════╝",
            "",
            self.app_state.to_llm_context(),
            "",
            self.auth_boundaries.to_llm_context(),
            "",
            self.data_flows.to_llm_context(),
            "",
            self.trust_boundaries.to_llm_context(),
            "",
            self.protocol.to_llm_context(),
            "",
            "─" * 50,
            "INSTRUCTION: Use the world model above as the basis for ALL hypotheses.",
            "Each hypothesis MUST cite specific evidence from this model.",
            "Do NOT speculate beyond what the model provides.",
        ]
        return "\n".join(sections)

    # ── Stats and persistence ────────────────────────────────────────────

    def get_stats(self) -> dict:
        return {
            "exchanges_observed": self._exchange_count,
            "state_model": self.app_state.get_stats(),
            "auth_boundaries": self.auth_boundaries.get_stats(),
            "data_flows": self.data_flows.get_stats(),
            "trust_boundaries": self.trust_boundaries.get_stats(),
            "protocol_insights": self.protocol.get_stats(),
        }

    def save(self) -> None:
        """Persist all sub-models to disk."""
        self.app_state.save()
        self.auth_boundaries.save()
        self.data_flows.save()
        self.trust_boundaries.save()
        logger.info(f"World model saved: {self.get_stats()}")
