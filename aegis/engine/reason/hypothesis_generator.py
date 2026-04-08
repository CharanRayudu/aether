"""Hypothesis Generator — Algorithmic security hypothesis generation.

Role: Primary Runtime.

This is NOT "ask LLM what to test." This module uses structured RULES to
generate hypotheses from world model observations:

    World Model Observation          →  Security Hypothesis
    ─────────────────────────────────   ─────────────────────────────────────
    Data flows from param to SQL sink → "SQLi via parameter injection"
    Admin endpoints accessible anon   → "Authentication bypass on admin"
    State skips payment step          → "Business logic: payment bypass"
    Nginx+Gunicorn proxy chain        → "Request smuggling CL.TE"
    /api/v1/users/{id} sequential     → "IDOR via sequential enumeration"
    Set-Cookie missing HttpOnly       → "XSS → session theft chain"
    Same response for diff auth roles → "Horizontal IDOR / auth bypass"

Each hypothesis has:
    - type: which generator rule created it
    - evidence: the world model observation that triggered it
    - testable: specific test instructions for the exploit phase
    - confidence: how confident we are before testing
    - vuln_classes: which vulnerability classes to test
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

logger = logging.getLogger("aegis.reasoning.hypothesis")


class HypothesisType(str, Enum):
    """How the hypothesis was generated — determines test strategy."""
    INJECTION_SINK = "injection_sink"        # Data flow → dangerous sink
    AUTH_BYPASS = "auth_bypass"              # Boundary violation observed
    IDOR = "idor"                           # Sequential/enumerable IDs
    STATE_MACHINE = "state_machine"         # Missing/broken state transition
    PARSER_MISMATCH = "parser_mismatch"     # Different parsers at boundary
    PROTOCOL_ISSUE = "protocol_issue"       # Cookie/CORS/CSP/cache issue
    FRAMEWORK_VULN = "framework_vuln"       # Known CVE for tech stack
    SEMANTIC_VARIANT = "semantic_variant"    # Variant of confirmed vuln
    CHAIN = "chain"                         # Attack chain from confirmed vuln
    TRUST_VIOLATION = "trust_violation"     # Trust boundary without validation
    BEHAVIORAL_ANOMALY = "behavioral_anomaly"  # Response diff anomaly
    CROSS_TARGET = "cross_target"           # Pattern from past targets


class HypothesisStatus(str, Enum):
    GENERATED = "generated"   # Just created
    QUEUED = "queued"         # Ranked and ready to test
    TESTING = "testing"       # Currently being tested
    CONFIRMED = "confirmed"   # Vulnerability confirmed
    REFUTED = "refuted"       # Tested and disproven
    DEFERRED = "deferred"     # Deprioritized for later


@dataclass
class Hypothesis:
    """A testable security hypothesis with evidence trail."""
    hypothesis_id: str
    hypothesis_type: HypothesisType
    summary: str                              # Human-readable summary
    description: str                          # Detailed description
    endpoint: str                             # Target endpoint
    method: str = "GET"
    parameter: str = ""                       # Target parameter
    vuln_classes: list[str] = field(default_factory=list)  # SQLi, XSS, etc.
    evidence: list[str] = field(default_factory=list)  # What triggered this
    evidence_source: str = ""                 # Which world model component
    confidence: float = 0.5                   # Pre-test confidence (0-1)
    severity_estimate: str = "medium"         # Expected severity if confirmed
    test_instructions: list[str] = field(default_factory=list)  # How to test
    suggested_payloads: list[str] = field(default_factory=list)
    status: HypothesisStatus = HypothesisStatus.GENERATED
    parent_id: str = ""                       # For variants/chains
    created_at: float = field(default_factory=time.time)
    tested_at: float = 0.0
    test_result: str = ""

    def fingerprint(self) -> str:
        """Unique hash for dedup."""
        key = f"{self.hypothesis_type}:{self.endpoint}:{self.parameter}:{self.vuln_classes}"
        return hashlib.sha256(key.encode()).hexdigest()[:12]

    def to_causal_node(self) -> dict:
        """Convert to causal graph node format."""
        return {
            "type": "hypothesis",
            "hypothesis_id": self.hypothesis_id,
            "summary": self.summary,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "vuln_classes": self.vuln_classes,
            "evidence": self.evidence,
            "confidence": self.confidence,
        }

    def to_dict(self) -> dict:
        return {
            "hypothesis_id": self.hypothesis_id,
            "type": self.hypothesis_type.value,
            "summary": self.summary,
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "vuln_classes": self.vuln_classes,
            "evidence": self.evidence,
            "confidence": self.confidence,
            "severity_estimate": self.severity_estimate,
            "status": self.status.value,
            "test_instructions": self.test_instructions,
            "suggested_payloads": self.suggested_payloads,
        }


# ── Core engine ─────────────────────────────────────────────────────────

class HypothesisGenerator:
    """Generates security hypotheses from world model observations.

    This is purely algorithmic — no LLM calls. Each method takes structured
    observations from a world model component and produces hypotheses.
    """

    def __init__(self):
        self._counter = 0
        self._seen: set[str] = set()  # Fingerprint dedup

    def _next_id(self) -> str:
        self._counter += 1
        return f"hyp-{self._counter:04d}"

    def _dedup(self, h: Hypothesis) -> Optional[Hypothesis]:
        """Return hypothesis if not a duplicate, else None."""
        fp = h.fingerprint()
        if fp in self._seen:
            return None
        self._seen.add(fp)
        return h

    # ── From data flow observations ──────────────────────────────────────

    def generate_from_data_flows(self, flows: list[dict]) -> list[Hypothesis]:
        """Generate injection hypotheses from confirmed data flows.

        Input: list of InjectionCandidate.to_hypothesis_input() dicts
        """
        hypotheses = []

        for flow in flows:
            if flow.get("source") != "data_flow":
                continue

            vuln_classes = flow.get("vuln_classes", [])
            sink_ctx = flow.get("sink_context", "")
            param = flow.get("parameter", "")
            endpoint = flow.get("endpoint", "")
            danger = flow.get("danger_score", 0)
            sanitization = flow.get("sanitization", "unknown")

            if danger < 20:
                continue

            # Generate test instructions based on sink context
            instructions = self._injection_test_plan(sink_ctx, sanitization)

            severity = "critical" if danger >= 80 else "high" if danger >= 60 else "medium"

            h = Hypothesis(
                hypothesis_id=self._next_id(),
                hypothesis_type=HypothesisType.INJECTION_SINK,
                summary=f"{'/'.join(vuln_classes[:2])} via '{param}' → {sink_ctx}",
                description=(
                    f"Parameter '{param}' on {endpoint} flows to {sink_ctx} sink "
                    f"with sanitization={sanitization}. Danger score: {danger}."
                ),
                endpoint=endpoint,
                method=flow.get("method", "GET"),
                parameter=param,
                vuln_classes=vuln_classes,
                evidence=[flow.get("evidence", "Data flow confirmed")],
                evidence_source="data_flow",
                confidence=min(0.9, danger / 100.0),
                severity_estimate=severity,
                test_instructions=instructions,
                suggested_payloads=flow.get("suggested_payloads", []),
            )
            result = self._dedup(h)
            if result:
                hypotheses.append(result)

        return hypotheses

    # ── From auth boundary violations ────────────────────────────────────

    def generate_from_auth_boundaries(self, violations: list[dict]) -> list[Hypothesis]:
        """Generate auth bypass and IDOR hypotheses from boundary violations.

        Input: list of BoundaryViolation.to_hypothesis_input() or IDORCandidate dicts
        """
        hypotheses = []

        for v in violations:
            if v.get("source") != "auth_boundary":
                continue

            v_type = v.get("violation_type", v.get("type", ""))
            endpoint = v.get("endpoint", "")

            if v_type == "horizontal_idor" or v_type == "idor":
                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.IDOR,
                    summary=f"IDOR on {endpoint} via {v.get('parameter', 'id')!r}",
                    description=v.get("hypothesis", v.get("evidence", "")),
                    endpoint=endpoint,
                    method=v.get("method", "GET"),
                    parameter=v.get("parameter", "id"),
                    vuln_classes=["idor", "broken_access_control"],
                    evidence=v.get("evidence", []) if isinstance(v.get("evidence"), list) else [v.get("evidence", "")],
                    evidence_source="auth_boundary",
                    confidence=0.7 if v.get("id_type") == "sequential" else 0.5,
                    severity_estimate="high",
                    test_instructions=[
                        f"1. Authenticate as user A, note own resource ID",
                        f"2. Request {endpoint} with user B's resource ID",
                        f"3. Compare responses — if data differs, IDOR confirmed",
                        f"4. Test DELETE/PUT/PATCH methods for write IDOR",
                    ],
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

            elif v_type in ("vertical_escalation", "auth_bypass", "function_access"):
                hyp_type = HypothesisType.AUTH_BYPASS
                severity = "critical" if v_type == "function_access" else "high"

                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=hyp_type,
                    summary=f"Auth bypass: {v.get('low_role', 'anon')} → {endpoint}",
                    description=v.get("hypothesis", ""),
                    endpoint=endpoint,
                    method=v.get("method", "GET"),
                    vuln_classes=["auth_bypass", "broken_access_control"],
                    evidence=v.get("evidence", []) if isinstance(v.get("evidence"), list) else [v.get("evidence", "")],
                    evidence_source="auth_boundary",
                    confidence=0.75,
                    severity_estimate=severity,
                    test_instructions=[
                        f"1. Access {endpoint} without authentication",
                        f"2. If 200, compare response with authenticated response",
                        f"3. Test with expired/invalid token",
                        f"4. Test method override (X-HTTP-Method-Override)",
                    ],
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

        return hypotheses

    # ── From state machine anomalies ─────────────────────────────────────

    def generate_from_state_model(self, anomalies: list[dict]) -> list[Hypothesis]:
        """Generate hypotheses from state machine anomalies.

        Input: list of StateAnomaly.to_hypothesis_input() dicts
        """
        hypotheses = []

        for a in anomalies:
            if a.get("source") != "state_model":
                continue

            anomaly_type = a.get("anomaly_type", "")
            severity = a.get("severity", "medium")

            if anomaly_type == "bypass":
                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.STATE_MACHINE,
                    summary=f"State machine bypass: {a.get('description', '')[:60]}",
                    description=a.get("hypothesis", ""),
                    endpoint="",  # State-level, not endpoint-specific
                    vuln_classes=["broken_access_control", "business_logic"],
                    evidence=a.get("evidence", []),
                    evidence_source="state_model",
                    confidence=0.6,
                    severity_estimate=severity,
                    test_instructions=[
                        "1. Map the expected workflow sequence",
                        "2. Skip intermediate steps by directly requesting later-stage endpoints",
                        "3. Test concurrent requests to trigger race conditions",
                    ],
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

            elif anomaly_type == "state_confusion":
                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.STATE_MACHINE,
                    summary=f"State confusion: {a.get('description', '')[:60]}",
                    description=a.get("hypothesis", ""),
                    endpoint="",
                    vuln_classes=["business_logic", "auth_bypass"],
                    evidence=a.get("evidence", []),
                    evidence_source="state_model",
                    confidence=0.5,
                    severity_estimate="medium",
                    test_instructions=[
                        "1. Identify endpoints accessible from both confused states",
                        "2. Check if resources from one state leak to the other",
                        "3. Test state transition manipulation",
                    ],
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

            elif anomaly_type == "missing_transition":
                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.STATE_MACHINE,
                    summary=f"Missing transition: {a.get('description', '')[:60]}",
                    description=a.get("hypothesis", ""),
                    endpoint="",
                    vuln_classes=["business_logic"],
                    evidence=a.get("evidence", []),
                    evidence_source="state_model",
                    confidence=0.4,
                    severity_estimate="low",
                    test_instructions=[
                        "1. Attempt to trigger the missing transition directly",
                        "2. If successful, evaluate security impact",
                    ],
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

        return hypotheses

    # ── From trust boundary violations ───────────────────────────────────

    def generate_from_trust_boundaries(self, violations: list[dict]) -> list[Hypothesis]:
        """Generate hypotheses from trust boundary violations."""
        hypotheses = []

        for v in violations:
            if v.get("source") != "trust_boundary":
                continue

            v_type = v.get("violation_type", "")

            if v_type == "parser_mismatch":
                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.PARSER_MISMATCH,
                    summary=f"Parser mismatch: {v.get('from_component')} → {v.get('to_component')}",
                    description=v.get("hypothesis", ""),
                    endpoint="",
                    vuln_classes=["request_smuggling", "encoding_bypass", "waf_bypass"],
                    evidence=v.get("evidence", []),
                    evidence_source="trust_boundary",
                    confidence=0.4,
                    severity_estimate="high",
                    test_instructions=[
                        "1. Test CL.TE and TE.CL request smuggling",
                        "2. Test encoding discrepancies (double-URL, unicode)",
                        "3. Test path normalization differences",
                        "4. Test header parsing differences",
                    ],
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

            elif v_type == "unvalidated_crossing":
                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.TRUST_VIOLATION,
                    summary=f"Unvalidated trust crossing: {v.get('description', '')[:60]}",
                    description=v.get("hypothesis", ""),
                    endpoint="",
                    vuln_classes=["injection", "broken_access_control"],
                    evidence=v.get("evidence", []),
                    evidence_source="trust_boundary",
                    confidence=0.5,
                    severity_estimate=v.get("severity", "medium"),
                    test_instructions=[
                        "1. Identify input points at this boundary",
                        "2. Test injection payloads appropriate for the sink",
                        "3. Check for encoding/validation bypass",
                    ],
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

        return hypotheses

    # ── From protocol insights ───────────────────────────────────────────

    def generate_from_protocol(self, insights: list[dict]) -> list[Hypothesis]:
        """Generate hypotheses from protocol-level security insights."""
        hypotheses = []

        for i in insights:
            if i.get("source") != "protocol_analysis":
                continue

            category = i.get("category", "")
            severity = i.get("severity", "info")

            if severity in ("info", "low"):
                continue  # Skip low-signal protocol issues

            vuln_map = {
                "cors": ["cors_misconfiguration", "data_theft"],
                "cookie": ["session_hijacking", "csrf"],
                "csp": ["xss", "csp_bypass"],
                "cache": ["cache_poisoning", "web_cache_deception"],
                "smuggling": ["request_smuggling"],
                "content_type": ["mime_sniffing", "xss"],
            }

            h = Hypothesis(
                hypothesis_id=self._next_id(),
                hypothesis_type=HypothesisType.PROTOCOL_ISSUE,
                summary=i.get("title", "Protocol issue"),
                description=i.get("description", ""),
                endpoint="",
                vuln_classes=vuln_map.get(category, ["misconfiguration"]),
                evidence=[i.get("evidence", "")],
                evidence_source="protocol_analysis",
                confidence=0.6 if severity in ("high", "critical") else 0.4,
                severity_estimate=severity,
                test_instructions=[f"Verify: {i.get('hypothesis', i.get('description', ''))}"],
            )
            result = self._dedup(h)
            if result:
                hypotheses.append(result)

        return hypotheses

    def generate_from_backend_model(self, entries: list[dict]) -> list[Hypothesis]:
        hypotheses = []
        for entry in entries:
            if entry.get("type") != "backend_model":
                continue
            h = Hypothesis(
                hypothesis_id=entry.get("hypothesis_id", self._next_id()),
                hypothesis_type=HypothesisType.IDOR if (entry.get("hypothesis_type", "").lower() == "idor")
                else HypothesisType.AUTH_BYPASS,
                summary=entry.get("summary", "Backend model hypothesis"),
                description=entry.get("test_instructions", ""),
                endpoint=entry.get("endpoint", ""),
                method=entry.get("method", "GET"),
                parameter=entry.get("parameter", ""),
                vuln_classes=entry.get("vuln_classes", []),
                evidence=[entry.get("evidence", "")],
                evidence_source=entry.get("evidence_source", "backend_model_inferrer"),
                confidence=float(entry.get("confidence", 0.55)),
                severity_estimate=entry.get("severity_estimate", "medium"),
                test_instructions=entry.get("test_instructions", []),
                suggested_payloads=entry.get("suggested_payloads", []),
            )
            result = self._dedup(h)
            if result:
                hypotheses.append(result)
        return hypotheses

    def generate_from_source_inference(self, entries: list[dict]) -> list[Hypothesis]:
        hypotheses = []
        for entry in entries:
            et = entry.get("type")
            if et == "timing_oracle_idor":
                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.IDOR,
                    summary=f"Timing oracle IDOR on {entry.get('endpoint_pattern','')}",
                    description=entry.get("evidence", ""),
                    endpoint=entry.get("endpoint_pattern", ""),
                    method="GET",
                    parameter="id",
                    vuln_classes=["idor", "timing_oracle"],
                    evidence=[entry.get("evidence", "")],
                    evidence_source="source_inferrer",
                    confidence=float(entry.get("confidence", 0.6)),
                    severity_estimate="medium",
                    test_instructions=["Probe adjacent IDs and compare timing distribution."],
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

            elif et == "framework_inference":
                fw = (entry.get("framework") or "").lower()
                orm = (entry.get("orm") or "").lower()
                db = (entry.get("database") or "").lower()
                auth = (entry.get("auth_pattern") or "").lower()

                hypotheses.extend(self._orm_sqli_hypotheses(orm, db, entry))
                hypotheses.extend(self._framework_specific_hypotheses(fw, orm, auth, entry))

        return hypotheses

    # ── ORM-specific SQLi payloads ───────────────────────────────────────

    _ORM_SQLI_PAYLOADS: dict[str, list[str]] = {
        "django orm": [
            "' OR 1=1--",
            "') OR ('1'='1",
            "%s",
            "%(name)s",
            "1; SELECT pg_sleep(5)--",
        ],
        "activerecord": [
            "' OR '1'='1",
            "') OR 1=1--",
            "1) OR 1=1--",
            "#{`sleep 5`}",
        ],
        "sequelize": [
            "' OR 1=1--",
            "1; SELECT SLEEP(5)--",
            "\\'; DROP TABLE users;--",
        ],
        "eloquent": [
            "' OR 1=1--",
            "1; SELECT SLEEP(5)--",
            "' UNION SELECT NULL,NULL,NULL--",
        ],
        "hibernate": [
            "' OR 1=1--",
            "1; SELECT pg_sleep(5)--",
            "' AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))--",
        ],
        "sqlalchemy": [
            "' OR 1=1--",
            "%(name)s",
            "1; SELECT pg_sleep(5)--",
        ],
    }

    _FRAMEWORK_PATHS: dict[str, list[tuple[str, str, str]]] = {
        "django": [
            ("/admin/", "Django admin panel access", "auth_bypass"),
            ("/__debug__/", "Django Debug Toolbar exposure", "info_disclosure"),
            ("/api/schema/", "DRF schema auto-discovery", "info_disclosure"),
        ],
        "rails": [
            ("/rails/info/routes", "Rails route enumeration", "info_disclosure"),
            ("/rails/mailers", "Rails mailer preview", "info_disclosure"),
        ],
        "laravel": [
            ("/_ignition/execute-solution", "Ignition RCE (CVE-2021-3129)", "rce"),
            ("/telescope", "Laravel Telescope debug panel", "info_disclosure"),
            ("/.env", "Laravel .env exposure", "info_disclosure"),
        ],
        "express": [
            ("/graphql", "GraphQL introspection", "info_disclosure"),
            ("/__coverage__", "Istanbul coverage data", "info_disclosure"),
        ],
        "spring": [
            ("/actuator", "Spring Actuator exposure", "info_disclosure"),
            ("/actuator/env", "Spring Actuator env dump", "info_disclosure"),
            ("/actuator/heapdump", "Spring Actuator heap dump", "info_disclosure"),
        ],
    }

    def _orm_sqli_hypotheses(self, orm: str, db: str, entry: dict) -> list[Hypothesis]:
        results = []
        payloads = self._ORM_SQLI_PAYLOADS.get(orm, [])
        if not payloads:
            return results

        db_label = db or "unknown DB"
        h = Hypothesis(
            hypothesis_id=self._next_id(),
            hypothesis_type=HypothesisType.INJECTION_SINK,
            summary=f"ORM-specific SQLi ({orm}/{db_label}) — {len(payloads)} payloads",
            description=(
                f"Source inference detected {orm} ORM backed by {db_label}. "
                f"Using ORM-specific placeholder and escape patterns."
            ),
            endpoint="",
            method="GET",
            parameter="",
            vuln_classes=["sqli"],
            evidence=[entry.get("evidence", f"Inferred ORM: {orm}, DB: {db_label}")],
            evidence_source="source_inferrer",
            confidence=float(entry.get("confidence", 0.55)),
            severity_estimate="critical",
            test_instructions=[
                f"1. Identify injection points on all endpoints",
                f"2. Use {orm}-specific payloads: {', '.join(payloads[:3])}",
                f"3. For {db_label}: prefer time-based blind if error-based fails",
            ],
            suggested_payloads=payloads,
        )
        result = self._dedup(h)
        if result:
            results.append(result)
        return results

    def _framework_specific_hypotheses(
        self, fw: str, orm: str, auth: str, entry: dict
    ) -> list[Hypothesis]:
        results = []
        paths = self._FRAMEWORK_PATHS.get(fw, [])
        for path, desc, vuln_class in paths:
            h = Hypothesis(
                hypothesis_id=self._next_id(),
                hypothesis_type=HypothesisType.FRAMEWORK_VULN,
                summary=f"{fw.title()} path probe: {path} — {desc}",
                description=f"Framework {fw} commonly exposes {path}. {desc}.",
                endpoint=path,
                method="GET",
                parameter="",
                vuln_classes=[vuln_class, "framework_specific"],
                evidence=[entry.get("evidence", f"Inferred framework: {fw}")],
                evidence_source="source_inferrer",
                confidence=0.5,
                severity_estimate="critical" if vuln_class == "rce" else "high" if vuln_class == "auth_bypass" else "medium",
                test_instructions=[f"1. Send GET {path}", f"2. Check for {desc}"],
            )
            result = self._dedup(h)
            if result:
                results.append(result)

        if auth and "jwt" in auth:
            h = Hypothesis(
                hypothesis_id=self._next_id(),
                hypothesis_type=HypothesisType.AUTH_BYPASS,
                summary=f"JWT auth detected on {fw or 'target'} — test alg:none and key confusion",
                description=(
                    f"Auth pattern '{auth}' uses JWT. Test algorithm confusion "
                    f"(alg:none, RS256→HS256) and weak signing keys."
                ),
                endpoint="",
                method="GET",
                parameter="Authorization",
                vuln_classes=["auth_bypass", "jwt_attack"],
                evidence=[f"Auth pattern: {auth}"],
                evidence_source="source_inferrer",
                confidence=0.55,
                severity_estimate="critical",
                test_instructions=[
                    "1. Decode JWT, change alg to 'none', remove signature",
                    "2. Try RS256→HS256 key confusion with public key",
                    "3. Brute-force weak HMAC keys (jwt_tool)",
                    "4. Test expired token acceptance",
                ],
                suggested_payloads=["alg:none", "RS256→HS256"],
            )
            result = self._dedup(h)
            if result:
                results.append(result)

        return results

    def generate_from_learned_rules(self, entries: list[dict]) -> list[Hypothesis]:
        hypotheses = []
        for rule in entries:
            if rule.get("type") != "learned_rule":
                continue
            action = rule.get("action", {})
            condition = rule.get("condition", {})
            endpoint = condition.get("endpoint_pattern", "")
            vuln_type = action.get("vuln_type", "behavioral_anomaly")
            h = Hypothesis(
                hypothesis_id=self._next_id(),
                hypothesis_type=HypothesisType.CROSS_TARGET,
                summary=f"Learned rule: {rule.get('name', vuln_type)}",
                description=f"Rule-derived hypothesis from semantic learner ({rule.get('rule_id','')})",
                endpoint=endpoint,
                method="GET",
                parameter="id" if "{id}" in endpoint else "",
                vuln_classes=[vuln_type],
                evidence=[f"learned rule confidence={rule.get('confidence', 0.5)}"],
                evidence_source="semantic_learner",
                confidence=float(rule.get("confidence", 0.5)),
                severity_estimate="high" if vuln_type in ("sqli", "auth_bypass", "idor") else "medium",
                test_instructions=[action.get("test", "Replay learned attack pattern")],
                suggested_payloads=[action.get("payload_template", "")] if action.get("payload_template") else [],
            )
            result = self._dedup(h)
            if result:
                hypotheses.append(result)
        return hypotheses

    # ── WAF bypass → payload-enriched hypotheses ────────────────────────

    def generate_from_waf_bypass(self, entries: list[dict]) -> list[Hypothesis]:
        """Generate hypotheses with WAF-bypass-informed payloads.

        Input types:
          - waf_bypass: general bypass insights from episodic memory
          - waf_bypass_strategy: a specific winning strategy (vuln_type + payloads)
          - waf_bypass_pattern: a PatternDB entry with a known bypass technique
        """
        hypotheses = []
        for entry in entries:
            et = entry.get("type", "")
            waf = entry.get("waf", "unknown WAF")

            if et == "waf_bypass":
                insights = entry.get("bypass_insights", [])
                if not insights:
                    continue
                payloads = [i for i in insights if len(i) < 200][:10]
                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.FRAMEWORK_VULN,
                    summary=f"WAF bypass ({waf}) — {len(payloads)} episodic insights",
                    description=(
                        f"Episodic memory contains {len(insights)} successful bypass "
                        f"insights against {waf}. Applying as payload mutations."
                    ),
                    endpoint="",
                    method="GET",
                    parameter="",
                    vuln_classes=["waf_bypass"],
                    evidence=[f"WAF: {waf}", f"{len(insights)} bypass insights from memory"],
                    evidence_source="waf_bypass",
                    confidence=float(entry.get("confidence", 0.5)),
                    severity_estimate="high",
                    test_instructions=[
                        f"1. Apply these bypass mutations against {waf}",
                        "2. Test on all injection-candidate parameters",
                        "3. Combine with encoding variations (double-URL, unicode)",
                    ],
                    suggested_payloads=payloads,
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

            elif et == "waf_bypass_strategy":
                vuln_type = entry.get("vuln_type", "behavioral_anomaly")
                endpoint = entry.get("endpoint", "")
                payloads = entry.get("successful_payloads", [])
                insights = entry.get("bypass_insights", [])

                htype = HypothesisType.INJECTION_SINK
                if "idor" in vuln_type:
                    htype = HypothesisType.IDOR
                elif "auth" in vuln_type:
                    htype = HypothesisType.AUTH_BYPASS
                elif "xss" in vuln_type:
                    htype = HypothesisType.INJECTION_SINK

                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=htype,
                    summary=f"Replay winning {vuln_type} strategy against {waf}",
                    description=(
                        f"Past episode confirmed {vuln_type} on similar target "
                        f"with {waf} present. Replaying successful payload sequence."
                    ),
                    endpoint=endpoint,
                    method="GET",
                    parameter="",
                    vuln_classes=[vuln_type, "waf_bypass"],
                    evidence=[f"WAF: {waf}"] + insights[:5],
                    evidence_source="waf_bypass",
                    confidence=float(entry.get("confidence", 0.55)),
                    severity_estimate="high",
                    test_instructions=[
                        f"1. Replay winning strategy from episodic memory",
                        f"2. Target endpoint: {endpoint or 'all injection candidates'}",
                        f"3. Use payloads that previously bypassed {waf}",
                    ],
                    suggested_payloads=payloads[:10],
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

            elif et == "waf_bypass_pattern":
                technique = entry.get("waf_bypass_technique", "")
                vuln_type = entry.get("vuln_type", "injection_sink")
                ep_pattern = entry.get("endpoint_pattern", "")
                if not technique:
                    continue

                h = Hypothesis(
                    hypothesis_id=self._next_id(),
                    hypothesis_type=HypothesisType.INJECTION_SINK,
                    summary=f"PatternDB bypass: {technique[:60]} on {ep_pattern or 'target'}",
                    description=(
                        f"PatternDB records successful bypass technique '{technique}' "
                        f"for {vuln_type}. Applying to current target."
                    ),
                    endpoint=ep_pattern,
                    method="GET",
                    parameter="",
                    vuln_classes=[vuln_type, "waf_bypass"],
                    evidence=[f"PatternDB bypass: {technique}"],
                    evidence_source="waf_bypass",
                    confidence=float(entry.get("confidence", 0.5)),
                    severity_estimate="high",
                    test_instructions=[
                        f"1. Apply bypass technique: {technique}",
                        f"2. Test on {ep_pattern or 'all endpoints'} for {vuln_type}",
                    ],
                    suggested_payloads=[technique] if len(technique) < 200 else [],
                )
                result = self._dedup(h)
                if result:
                    hypotheses.append(result)

        return hypotheses

    # ── Unified generation from all world model inputs ───────────────────

    def generate_all(self, hypothesis_inputs: list[dict]) -> list[Hypothesis]:
        """Generate all hypotheses from world model hypothesis inputs.

        This is the main entry point. Takes the flat list from
        WorldModel.get_hypothesis_inputs() and routes to appropriate generators.
        """
        all_hypotheses: list[Hypothesis] = []

        # Route inputs by source
        by_source: dict[str, list[dict]] = {}
        for inp in hypothesis_inputs:
            source = inp.get("source", "unknown")
            by_source.setdefault(source, []).append(inp)

        if "data_flow" in by_source:
            all_hypotheses.extend(self.generate_from_data_flows(by_source["data_flow"]))

        if "auth_boundary" in by_source:
            all_hypotheses.extend(self.generate_from_auth_boundaries(by_source["auth_boundary"]))

        if "state_model" in by_source:
            all_hypotheses.extend(self.generate_from_state_model(by_source["state_model"]))

        if "trust_boundary" in by_source:
            all_hypotheses.extend(self.generate_from_trust_boundaries(by_source["trust_boundary"]))

        if "protocol_analysis" in by_source:
            all_hypotheses.extend(self.generate_from_protocol(by_source["protocol_analysis"]))

        if "backend_model_inferrer" in by_source:
            all_hypotheses.extend(self.generate_from_backend_model(by_source["backend_model_inferrer"]))

        if "source_inferrer" in by_source:
            all_hypotheses.extend(self.generate_from_source_inference(by_source["source_inferrer"]))

        if "semantic_learner" in by_source:
            all_hypotheses.extend(self.generate_from_learned_rules(by_source["semantic_learner"]))

        if "waf_bypass" in by_source:
            all_hypotheses.extend(self.generate_from_waf_bypass(by_source["waf_bypass"]))

        # Backward-compatible routing when source key is absent.
        waf_like = [i for i in hypothesis_inputs if i.get("type", "").startswith("waf_bypass") and i.get("source") != "waf_bypass"]
        if waf_like:
            all_hypotheses.extend(self.generate_from_waf_bypass(waf_like))

        model_like = [i for i in hypothesis_inputs if i.get("type") == "backend_model"]
        if model_like:
            all_hypotheses.extend(self.generate_from_backend_model(model_like))
        source_like = [i for i in hypothesis_inputs if i.get("type") in ("timing_oracle_idor", "framework_inference")]
        if source_like:
            all_hypotheses.extend(self.generate_from_source_inference(source_like))
        learned_like = [i for i in hypothesis_inputs if i.get("type") == "learned_rule"]
        if learned_like:
            all_hypotheses.extend(self.generate_from_learned_rules(learned_like))

        logger.info(f"Generated {len(all_hypotheses)} hypotheses from {len(hypothesis_inputs)} inputs")
        return all_hypotheses

    # ── Helpers ──────────────────────────────────────────────────────────

    def _injection_test_plan(self, sink_context: str, sanitization: str) -> list[str]:
        """Generate specific test instructions based on sink context."""
        plans = {
            "sql_query": [
                "1. Send single quote (') — check for SQL error",
                "2. Send boolean payloads (' OR 1=1, ' OR 1=2) — compare responses",
                "3. Send time-based payload (SLEEP(5)) — measure response time",
                "4. If WAF detected, use comment injection (/**/), encoding, or case variations",
            ],
            "sql_error": [
                "1. SQL error already triggered — escalate to UNION-based extraction",
                "2. Enumerate columns: ORDER BY incrementing N",
                "3. Attempt data extraction via UNION SELECT",
            ],
            "html_body": [
                "1. Send <script>alert(1)</script> — check if it executes",
                "2. If filtered, try event handlers: <img src=x onerror=alert(1)>",
                "3. If encoded, try encoding bypass: svg/onload, template literals",
            ],
            "html_attribute": [
                "1. Close the attribute: \"><script>alert(1)</script>",
                "2. Use event handler in attribute context: \" onmouseover=alert(1)",
                "3. Break out of tag: '><svg onload=alert(1)>",
            ],
            "js_context": [
                "1. Close the JS context: ';alert(1)//",
                "2. Use template literals: ${alert(1)}",
                "3. Break the string: \\';alert(1)//",
            ],
            "command_exec": [
                "1. Send command separator: ; id | id $(id) `id`",
                "2. Use out-of-band: curl to OAST domain",
                "3. Time-based: ; sleep 5 — measure delay",
            ],
            "redirect_url": [
                "1. Send external URL: //evil.com",
                "2. Try protocol-relative: /\\evil.com",
                "3. Test with URL encoding: %2F%2Fevil.com",
            ],
            "template_engine": [
                "1. Send SSTI probes: {{7*7}}, ${7*7}, <%= 7*7 %>",
                "2. If 49 appears, identify template engine",
                "3. Escalate to RCE via engine-specific gadgets",
            ],
            "file_path": [
                "1. Send path traversal: ../../../etc/passwd",
                "2. Try encoding bypass: ....//....//etc/passwd",
                "3. Try null byte: ../../../etc/passwd%00",
                "4. Try PHP wrappers: php://filter/convert.base64-encode/resource=/etc/passwd",
            ],
        }

        base = plans.get(sink_context, ["1. Send appropriate payloads for this sink context"])

        if sanitization == "partial":
            base.append("Note: Partial sanitization detected — try encoding bypass")
        elif sanitization in ("html_encoded", "url_encoded"):
            base.append(f"Note: {sanitization} detected — try double-encoding or context escape")

        return base
