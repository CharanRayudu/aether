"""Data Flow Tracker — Maps how user data flows through the application.

The fundamental question for injection vulnerabilities:
    "Does user input reach a dangerous sink WITHOUT sanitization?"

This module tracks:
    Source (user input) ──────────► Sink (dangerous context)
    ┌──────────────┐               ┌─────────────────────┐
    │ query param   │──reflected──►│ HTML body            │ → XSS
    │ POST body     │──reflected──►│ HTML attribute       │ → XSS
    │ cookie        │──reflected──►│ JavaScript context   │ → XSS
    │ header        │──reflected──►│ SQL query (error)    │ → SQLi
    │ path segment  │──reflected──►│ HTTP header          │ → Header injection
    │ file upload   │──reflected──►│ File system path     │ → LFI/RCE
    │ JSON field    │──reflected──►│ Redirect Location    │ → Open redirect
    └──────────────┘               └─────────────────────┘

Build from:  evidence prober results + observed reflections
Output:      InjectionCandidate findings sorted by danger
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

logger = logging.getLogger("aegis.world_model.dataflow")


# ── Data types ──────────────────────────────────────────────────────────

class SourceLocation(str, Enum):
    QUERY = "query"
    BODY = "body"
    HEADER = "header"
    COOKIE = "cookie"
    PATH = "path"
    JSON = "json"
    FILE = "file"
    MULTIPART = "multipart"


class SinkContext(str, Enum):
    # HTML contexts
    HTML_BODY = "html_body"
    HTML_ATTR = "html_attribute"
    HTML_ATTR_UNQUOTED = "html_attribute_unquoted"
    HTML_COMMENT = "html_comment"
    # Script contexts
    JS_STRING = "js_string"
    JS_CONTEXT = "js_context"
    CSS_CONTEXT = "css_context"
    # Backend contexts
    SQL_QUERY = "sql_query"
    SQL_ERROR = "sql_error"
    COMMAND_EXEC = "command_exec"
    FILE_PATH = "file_path"
    FILE_CONTENT = "file_content"
    TEMPLATE = "template_engine"
    EVAL = "eval_context"
    DESERIALIZE = "deserialization"
    # Protocol contexts
    HTTP_HEADER = "http_header"
    REDIRECT = "redirect_url"
    SET_COOKIE = "set_cookie"
    # Data contexts
    JSON_RESPONSE = "json_response"
    XML_RESPONSE = "xml_response"
    ERROR_MESSAGE = "error_message"
    LOG_OUTPUT = "log_output"


# Maps each sink to the vulnerability class(es) it enables
SINK_TO_VULN_MAP: dict[SinkContext, list[str]] = {
    SinkContext.HTML_BODY: ["xss_reflected"],
    SinkContext.HTML_ATTR: ["xss_reflected", "xss_attribute"],
    SinkContext.HTML_ATTR_UNQUOTED: ["xss_reflected"],
    SinkContext.HTML_COMMENT: ["xss_comment_breakout"],
    SinkContext.JS_STRING: ["xss_js"],
    SinkContext.JS_CONTEXT: ["xss_dom"],
    SinkContext.CSS_CONTEXT: ["css_injection"],
    SinkContext.SQL_QUERY: ["sqli"],
    SinkContext.SQL_ERROR: ["sqli_error_based"],
    SinkContext.COMMAND_EXEC: ["rce", "command_injection"],
    SinkContext.FILE_PATH: ["lfi", "path_traversal"],
    SinkContext.FILE_CONTENT: ["rce", "file_write"],
    SinkContext.TEMPLATE: ["ssti"],
    SinkContext.EVAL: ["rce"],
    SinkContext.DESERIALIZE: ["rce", "deserialization"],
    SinkContext.HTTP_HEADER: ["header_injection", "crlf_injection"],
    SinkContext.REDIRECT: ["open_redirect", "ssrf"],
    SinkContext.SET_COOKIE: ["session_fixation"],
    SinkContext.JSON_RESPONSE: ["json_injection"],
    SinkContext.XML_RESPONSE: ["xxe", "xml_injection"],
    SinkContext.ERROR_MESSAGE: ["info_disclosure"],
    SinkContext.LOG_OUTPUT: ["log_injection"],
}

# Danger rating per sink context
SINK_DANGER: dict[SinkContext, int] = {
    SinkContext.COMMAND_EXEC: 100,
    SinkContext.EVAL: 100,
    SinkContext.DESERIALIZE: 95,
    SinkContext.SQL_QUERY: 90,
    SinkContext.SQL_ERROR: 85,
    SinkContext.FILE_CONTENT: 85,
    SinkContext.TEMPLATE: 85,
    SinkContext.FILE_PATH: 80,
    SinkContext.REDIRECT: 70,
    SinkContext.JS_CONTEXT: 70,
    SinkContext.JS_STRING: 65,
    SinkContext.HTTP_HEADER: 60,
    SinkContext.HTML_ATTR: 55,
    SinkContext.HTML_ATTR_UNQUOTED: 60,
    SinkContext.HTML_BODY: 50,
    SinkContext.SET_COOKIE: 50,
    SinkContext.XML_RESPONSE: 45,
    SinkContext.CSS_CONTEXT: 40,
    SinkContext.HTML_COMMENT: 35,
    SinkContext.JSON_RESPONSE: 30,
    SinkContext.ERROR_MESSAGE: 20,
    SinkContext.LOG_OUTPUT: 15,
}


@dataclass
class DataSource:
    """A point where user data enters the application."""
    name: str                   # parameter name
    location: SourceLocation    # where in the request
    endpoint: str               # which endpoint
    method: str = "GET"
    example_value: str = ""     # observed value

    def fingerprint(self) -> str:
        return hashlib.sha256(
            f"{self.location}:{self.name}:{self.endpoint}".encode()
        ).hexdigest()[:12]


@dataclass
class DataSink:
    """A point where data is rendered or processed."""
    context: SinkContext        # the rendering/processing context
    endpoint: str
    evidence: str               # how we know data reaches this sink
    evidence_type: str = ""     # "reflection", "error_oracle", "timing", "inference"
    encoding_applied: str = ""  # any transformations observed ("html_encoded", "url_encoded", "none")

    @property
    def danger_score(self) -> int:
        return SINK_DANGER.get(self.context, 25)

    @property
    def vuln_classes(self) -> list[str]:
        return SINK_TO_VULN_MAP.get(self.context, [])


@dataclass
class DataFlow:
    """A tracked flow from source to sink."""
    flow_id: str
    source: DataSource
    sink: DataSink
    sanitization: str = "unknown"  # "none", "partial", "html_encoded", "url_encoded", "unknown"
    confirmed: bool = False        # Has this flow been confirmed by active probing?
    danger_score: int = 0          # Combined danger rating

    def compute_danger(self) -> int:
        """Compute how dangerous this data flow is."""
        base = self.sink.danger_score

        # Adjust by sanitization
        if self.sanitization == "none":
            score = base
        elif self.sanitization == "partial":
            score = int(base * 0.7)
        elif self.sanitization in ("html_encoded", "url_encoded"):
            score = int(base * 0.4)
        else:
            score = int(base * 0.6)  # unknown = moderate concern

        # Boost if confirmed
        if self.confirmed:
            score = min(100, int(score * 1.3))

        self.danger_score = score
        return score


@dataclass
class InjectionCandidate:
    """A hypothesis that a specific source→sink flow is exploitable."""
    endpoint: str
    method: str
    parameter: str
    source_location: str
    sink_context: str
    vuln_classes: list[str]
    danger_score: int
    evidence: str
    sanitization: str
    suggested_payloads: list[str]
    priority: str               # "critical", "high", "medium", "low"

    def to_hypothesis_input(self) -> dict:
        return {
            "source": "data_flow",
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "source_location": self.source_location,
            "sink_context": self.sink_context,
            "vuln_classes": self.vuln_classes,
            "danger_score": self.danger_score,
            "evidence": self.evidence,
            "sanitization": self.sanitization,
            "suggested_payloads": self.suggested_payloads,
            "priority": self.priority,
        }


# ── Sink detection patterns ─────────────────────────────────────────────

# Patterns that indicate which sink context a reflection lands in
SINK_DETECTION_PATTERNS = {
    SinkContext.HTML_ATTR: [
        r'["\']?\s*$',           # Before: ends with quote
        r'^\s*["\']',            # After: starts with quote
        r'value\s*=\s*["\']?$',  # Explicit value attribute
    ],
    SinkContext.JS_STRING: [
        r'["\'];\s*$',           # JS string terminator before
        r"var\s+\w+\s*=\s*['\"]$",  # Variable assignment
    ],
    SinkContext.JS_CONTEXT: [
        r'<script[^>]*>',        # Inside script tag
    ],
    SinkContext.SQL_ERROR: [
        r'SQL syntax',
        r'mysql',
        r'ORA-\d+',
        r'SQLSTATE',
        r'pg_query',
    ],
    SinkContext.REDIRECT: [
        r'^Location:\s*',
        r'window\.location\s*=',
        r'redirect\s*=',
    ],
    SinkContext.TEMPLATE: [
        r'49',  # 7*7 result for SSTI test
        r'Jinja2',
        r'Twig',
    ],
}


# ── Core engine ─────────────────────────────────────────────────────────

class DataFlowTracker:
    """Tracks data flows from user-controlled sources to application sinks.

    Usage:
        tracker = DataFlowTracker(data_dir)
        # From evidence prober results:
        tracker.add_flow_from_reflection(source, sink_context, evidence)
        # From error oracle results:
        tracker.add_flow_from_error(source, error_type, evidence)
        # Get exploitable flows:
        candidates = tracker.get_injection_candidates()
    """

    def __init__(self, data_dir: str = ""):
        self._flows: dict[str, DataFlow] = {}
        self._sources: dict[str, DataSource] = {}
        self._sinks: dict[str, DataSink] = {}
        self._data_dir = data_dir
        self._path = Path(data_dir) / "data_flows.json" if data_dir else None

        if self._path and self._path.exists():
            self._load()

    # ── Adding flows ─────────────────────────────────────────────────────

    def add_source(self, source: DataSource) -> str:
        """Register a data source (user input point)."""
        fp = source.fingerprint()
        self._sources[fp] = source
        return fp

    def add_flow(self, source: DataSource, sink: DataSink,
                 sanitization: str = "unknown", confirmed: bool = False) -> str:
        """Record a confirmed data flow from source to sink."""
        src_id = self.add_source(source)
        flow_id = f"flow-{src_id}-{sink.context.value}"

        flow = DataFlow(
            flow_id=flow_id,
            source=source,
            sink=sink,
            sanitization=sanitization,
            confirmed=confirmed,
        )
        flow.compute_danger()

        # Update if exists and new observation is stronger
        existing = self._flows.get(flow_id)
        if existing:
            if confirmed and not existing.confirmed:
                existing.confirmed = True
                existing.compute_danger()
            if sanitization != "unknown" and existing.sanitization == "unknown":
                existing.sanitization = sanitization
                existing.compute_danger()
        else:
            self._flows[flow_id] = flow

        return flow_id

    def add_flow_from_reflection(self, endpoint: str, method: str,
                                   param_name: str, param_location: str,
                                   reflection_context: str, evidence: str,
                                   encoding: str = "none") -> str:
        """Convenience: add a flow from evidence prober reflection detection."""
        source = DataSource(
            name=param_name,
            location=SourceLocation(param_location) if param_location in SourceLocation.__members__.values() else SourceLocation.QUERY,
            endpoint=endpoint,
            method=method,
        )

        # Map reflection context to sink context
        context_map = {
            "html_body": SinkContext.HTML_BODY,
            "html_attribute": SinkContext.HTML_ATTR,
            "html_attr": SinkContext.HTML_ATTR,
            "javascript_context": SinkContext.JS_CONTEXT,
            "js_context": SinkContext.JS_CONTEXT,
            "html_comment": SinkContext.HTML_COMMENT,
            "css_context": SinkContext.CSS_CONTEXT,
            "response_header": SinkContext.HTTP_HEADER,
            "text_node": SinkContext.HTML_BODY,
        }
        sink_ctx = context_map.get(reflection_context, SinkContext.HTML_BODY)

        sink = DataSink(
            context=sink_ctx,
            endpoint=endpoint,
            evidence=evidence,
            evidence_type="reflection",
            encoding_applied=encoding,
        )

        sanitization = "none" if encoding == "none" else encoding
        return self.add_flow(source, sink, sanitization=sanitization, confirmed=True)

    def add_flow_from_error(self, endpoint: str, method: str,
                              param_name: str, error_type: str,
                              evidence: str) -> str:
        """Convenience: add a flow from error oracle detection."""
        source = DataSource(
            name=param_name,
            location=SourceLocation.QUERY,
            endpoint=endpoint,
            method=method,
        )

        # Map error type to sink context
        error_map = {
            "sql_error": SinkContext.SQL_ERROR,
            "MySQL error": SinkContext.SQL_ERROR,
            "PostgreSQL error": SinkContext.SQL_ERROR,
            "SQL syntax error": SinkContext.SQL_ERROR,
            "SQLite error": SinkContext.SQL_ERROR,
            "stack_trace": SinkContext.ERROR_MESSAGE,
            "status_change_500": SinkContext.ERROR_MESSAGE,
        }
        sink_ctx = error_map.get(error_type, SinkContext.ERROR_MESSAGE)

        sink = DataSink(
            context=sink_ctx,
            endpoint=endpoint,
            evidence=evidence,
            evidence_type="error_oracle",
        )

        return self.add_flow(source, sink, sanitization="none", confirmed=True)

    def add_flow_from_timing(self, endpoint: str, method: str,
                               param_name: str, baseline_ms: float,
                               probed_ms: float, payload: str) -> str:
        """Convenience: add a flow from timing oracle detection."""
        source = DataSource(
            name=param_name,
            location=SourceLocation.QUERY,
            endpoint=endpoint,
            method=method,
        )

        # Timing anomaly in SQL context
        sink_ctx = SinkContext.SQL_QUERY if "SLEEP" in payload.upper() or "WAITFOR" in payload.upper() \
            else SinkContext.COMMAND_EXEC if "sleep" in payload.lower() \
            else SinkContext.SQL_QUERY

        sink = DataSink(
            context=sink_ctx,
            endpoint=endpoint,
            evidence=f"Timing anomaly: baseline={baseline_ms:.0f}ms, probed={probed_ms:.0f}ms with payload '{payload[:40]}'",
            evidence_type="timing",
        )

        return self.add_flow(source, sink, sanitization="none", confirmed=True)

    # ── Query: injection candidates ──────────────────────────────────────

    def get_injection_candidates(self) -> list[InjectionCandidate]:
        """Get all confirmed data flows ranked by danger as injection candidates."""
        candidates = []

        for flow in self._flows.values():
            if flow.danger_score < 10:
                continue

            vuln_classes = flow.sink.vuln_classes
            if not vuln_classes:
                continue

            payloads = self._suggest_payloads(flow)
            priority = self._score_to_priority(flow.danger_score)

            candidates.append(InjectionCandidate(
                endpoint=flow.source.endpoint,
                method=flow.source.method,
                parameter=flow.source.name,
                source_location=flow.source.location.value,
                sink_context=flow.sink.context.value,
                vuln_classes=vuln_classes,
                danger_score=flow.danger_score,
                evidence=flow.sink.evidence,
                sanitization=flow.sanitization,
                suggested_payloads=payloads,
                priority=priority,
            ))

        candidates.sort(key=lambda c: c.danger_score, reverse=True)
        return candidates

    def get_flows_for_endpoint(self, endpoint: str) -> list[DataFlow]:
        """Get all known data flows for a specific endpoint."""
        return [f for f in self._flows.values() if f.source.endpoint == endpoint]

    def get_flows_by_sink(self, sink_context: SinkContext) -> list[DataFlow]:
        """Get all flows landing in a specific sink context."""
        return [f for f in self._flows.values() if f.sink.context == sink_context]

    def get_unsanitized_flows(self) -> list[DataFlow]:
        """Get all flows with no observed sanitization."""
        return [f for f in self._flows.values()
                if f.sanitization == "none" and f.confirmed]

    # ── Payload suggestion ───────────────────────────────────────────────

    def _suggest_payloads(self, flow: DataFlow) -> list[str]:
        """Suggest appropriate test payloads based on the sink context."""
        sink = flow.sink.context
        payloads = []

        if sink in (SinkContext.HTML_BODY, SinkContext.HTML_ATTR,
                    SinkContext.HTML_ATTR_UNQUOTED, SinkContext.HTML_COMMENT):
            payloads = [
                "<script>alert(1)</script>",
                '"><img src=x onerror=alert(1)>',
                "<svg onload=alert(1)>",
                "'-alert(1)-'",
            ]
        elif sink in (SinkContext.JS_STRING, SinkContext.JS_CONTEXT):
            payloads = [
                "'-alert(1)-'",
                "\\';alert(1)//",
                "javascript:alert(1)",
            ]
        elif sink in (SinkContext.SQL_QUERY, SinkContext.SQL_ERROR):
            payloads = [
                "' OR 1=1-- -",
                "' UNION SELECT NULL-- -",
                "' AND SLEEP(5)-- -",
                "1; WAITFOR DELAY '0:0:5'-- -",
            ]
        elif sink == SinkContext.COMMAND_EXEC:
            payloads = ["; id", "| id", "$(id)", "`id`"]
        elif sink == SinkContext.FILE_PATH:
            payloads = [
                "../../../etc/passwd",
                "....//....//....//etc/passwd",
                "php://filter/convert.base64-encode/resource=/etc/passwd",
            ]
        elif sink == SinkContext.TEMPLATE:
            payloads = ["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}"]
        elif sink == SinkContext.REDIRECT:
            payloads = [
                "//evil.com",
                "https://evil.com",
                "/\\evil.com",
                "javascript:alert(1)",
            ]
        elif sink == SinkContext.HTTP_HEADER:
            payloads = [
                "value\r\nX-Injected: true",
                "value%0d%0aX-Injected:%20true",
            ]
        elif sink == SinkContext.XML_RESPONSE:
            payloads = [
                '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
            ]

        return payloads[:4]

    def _score_to_priority(self, score: int) -> str:
        if score >= 80:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 35:
            return "medium"
        return "low"

    # ── LLM context ──────────────────────────────────────────────────────

    def to_llm_context(self) -> str:
        """Render data flows as structured LLM context."""
        lines = ["=== DATA FLOW MAP ==="]
        lines.append(f"Total sources: {len(self._sources)}")
        lines.append(f"Total confirmed flows: {sum(1 for f in self._flows.values() if f.confirmed)}")

        candidates = self.get_injection_candidates()
        if candidates:
            lines.append(f"\n🎯 INJECTION CANDIDATES ({len(candidates)}) — ranked by danger:")
            for c in candidates[:15]:
                lines.append(
                    f"  [{c.priority.upper()}] {c.method} {c.endpoint} "
                    f"param='{c.parameter}' → {c.sink_context} "
                    f"(danger={c.danger_score}, sanitization={c.sanitization})"
                )
                lines.append(f"    Vuln classes: {', '.join(c.vuln_classes)}")
                lines.append(f"    Evidence: {c.evidence[:100]}")

        unsanitized = self.get_unsanitized_flows()
        if unsanitized:
            lines.append(f"\n⚠ UNSANITIZED FLOWS ({len(unsanitized)}):")
            for f in unsanitized[:10]:
                lines.append(
                    f"  {f.source.name} ({f.source.location.value}) → "
                    f"{f.sink.context.value} on {f.source.endpoint}"
                )

        return "\n".join(lines)

    def get_stats(self) -> dict:
        return {
            "sources": len(self._sources),
            "flows": len(self._flows),
            "confirmed": sum(1 for f in self._flows.values() if f.confirmed),
            "unsanitized": len(self.get_unsanitized_flows()),
            "injection_candidates": len(self.get_injection_candidates()),
        }

    # ── Persistence ──────────────────────────────────────────────────────

    def save(self) -> None:
        if not self._path:
            return
        data = {
            "flows": {
                fid: {
                    "flow_id": f.flow_id,
                    "source": {
                        "name": f.source.name,
                        "location": f.source.location.value,
                        "endpoint": f.source.endpoint,
                        "method": f.source.method,
                    },
                    "sink": {
                        "context": f.sink.context.value,
                        "endpoint": f.sink.endpoint,
                        "evidence": f.sink.evidence,
                        "evidence_type": f.sink.evidence_type,
                        "encoding_applied": f.sink.encoding_applied,
                    },
                    "sanitization": f.sanitization,
                    "confirmed": f.confirmed,
                    "danger_score": f.danger_score,
                }
                for fid, f in self._flows.items()
            },
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(data, indent=2))

    def _load(self) -> None:
        try:
            data = json.loads(self._path.read_text())
            for fid, fd in data.get("flows", {}).items():
                src = fd["source"]
                snk = fd["sink"]
                source = DataSource(
                    name=src["name"],
                    location=SourceLocation(src["location"]),
                    endpoint=src["endpoint"],
                    method=src.get("method", "GET"),
                )
                sink = DataSink(
                    context=SinkContext(snk["context"]),
                    endpoint=snk["endpoint"],
                    evidence=snk.get("evidence", ""),
                    evidence_type=snk.get("evidence_type", ""),
                    encoding_applied=snk.get("encoding_applied", ""),
                )
                flow = DataFlow(
                    flow_id=fd["flow_id"],
                    source=source,
                    sink=sink,
                    sanitization=fd.get("sanitization", "unknown"),
                    confirmed=fd.get("confirmed", False),
                    danger_score=fd.get("danger_score", 0),
                )
                self._flows[fid] = flow
                self._sources[source.fingerprint()] = source
        except Exception as e:
            logger.warning(f"DataFlowTracker load failed: {e}")
