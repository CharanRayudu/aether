"""Failure Taxonomy — Structured learning from every failed hypothesis.

Instead of "hypothesis failed, move on," this module records:
    - WHY it failed (root cause analysis)
    - WHAT pre-conditions would have caught this earlier
    - HOW to avoid this class of failure in the future
    - WHEN this failure pattern DOES indicate a real vuln (edge cases)

Failure Levels (from Reflector's L0-L5):
    L0: Tool failure        — subprocess error, timeout, network issue
    L1: Access issue        — 403, rate limit, WAF block
    L2: Endpoint behavior   — parameter sanitized, CSP blocking, validation
    L3: Hypothesis wrong    — evidence existed but was misinterpreted
    L4: Approach wrong      — right endpoint, wrong attack class
    L5: Complete miss       — false positive, noise misread as signal

Uses this to:
    - Prune hypothesis generation (stop generating known dead-end patterns)
    - Improve ranking (downweight hypothesis classes with high L3-L5 rates)
    - Detect false negatives ("L1 failure" ≠ "not vulnerable")
"""

from __future__ import annotations

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

logger = logging.getLogger("aegis.memory.failure")


class FailureLevel(str, Enum):
    L0_TOOL = "L0_tool_failure"
    L1_ACCESS = "L1_access_issue"
    L2_DEFENSE = "L2_endpoint_defense"
    L3_WRONG_HYPOTHESIS = "L3_wrong_hypothesis"
    L4_WRONG_APPROACH = "L4_wrong_approach"
    L5_COMPLETE_MISS = "L5_complete_miss"


@dataclass
class FailureRecord:
    """A single recorded failure with root cause analysis."""
    failure_id: str
    hypothesis_id: str
    hypothesis_type: str
    vuln_type: str
    endpoint: str
    parameter: str
    level: FailureLevel
    description: str                    # What happened
    root_cause: str                     # Why it failed
    preconditions_missed: list[str]     # What should have been checked first
    prevention_rule: str                # How to avoid this in the future
    is_false_negative: bool = False     # Was the endpoint actually vulnerable?
    tech_stack: list[str] = field(default_factory=list)
    waf: str = ""
    payload_used: str = ""
    target: str = ""
    timestamp: float = 0.0

    def to_dict(self) -> dict:
        return {
            "failure_id": self.failure_id,
            "hypothesis_id": self.hypothesis_id,
            "hypothesis_type": self.hypothesis_type,
            "vuln_type": self.vuln_type,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "level": self.level.value,
            "description": self.description,
            "root_cause": self.root_cause,
            "preconditions_missed": self.preconditions_missed,
            "prevention_rule": self.prevention_rule,
            "is_false_negative": self.is_false_negative,
            "tech_stack": self.tech_stack,
            "waf": self.waf,
            "target": self.target,
        }


@dataclass
class FailurePattern:
    """An aggregated failure pattern across multiple records."""
    pattern_key: str                    # e.g., "L2:xss:cloudflare"
    level: FailureLevel
    vuln_type: str
    count: int = 0
    example_endpoints: list[str] = field(default_factory=list)
    common_root_cause: str = ""
    prevention_rules: list[str] = field(default_factory=list)
    false_negative_rate: float = 0.0    # How often L1/L2 was actually a false negative
    tech_stacks: list[str] = field(default_factory=list)
    waf_involved: str = ""


class FailureTaxonomy:
    """Categorizes and learns from every failed hypothesis.

    Usage:
        taxonomy = FailureTaxonomy(data_dir)
        
        # Record a failure
        taxonomy.record_failure(
            hypothesis_id="hyp-001",
            hypothesis_type="injection_sink",
            vuln_type="sqli",
            endpoint="/api/search",
            parameter="q",
            level=FailureLevel.L2_DEFENSE,
            description="SQL injection payload was sanitized",
            root_cause="Server uses parameterized queries",
            preconditions_missed=["Check for ORM usage in tech stack"],
            prevention_rule="Skip SQLi on endpoints known to use ORMs",
        )
        
        # Query failure patterns
        should_skip = taxonomy.should_skip_hypothesis("sqli", "/api/search", "express")
        success_rate = taxonomy.get_success_rate("xss", tech="express")
    """

    def __init__(self, data_dir: str = ""):
        self._records: list[FailureRecord] = []
        self._patterns: dict[str, FailurePattern] = {}
        self._data_dir = data_dir
        self._path = Path(data_dir) / "failure_taxonomy.jsonl" if data_dir else None
        self._counter = 0

        if self._path and self._path.exists():
            self._load()

    def _next_id(self) -> str:
        self._counter += 1
        return f"fail-{self._counter:04d}"

    # ── Recording ────────────────────────────────────────────────────────

    def record_failure(self, hypothesis_id: str, hypothesis_type: str,
                        vuln_type: str, endpoint: str, parameter: str,
                        level: FailureLevel, description: str,
                        root_cause: str = "",
                        preconditions_missed: list[str] = None,
                        prevention_rule: str = "",
                        tech_stack: list[str] = None,
                        waf: str = "",
                        payload: str = "",
                        target: str = "") -> str:
        """Record a hypothesis failure with root cause analysis."""
        import time

        record = FailureRecord(
            failure_id=self._next_id(),
            hypothesis_id=hypothesis_id,
            hypothesis_type=hypothesis_type,
            vuln_type=vuln_type,
            endpoint=endpoint,
            parameter=parameter,
            level=level,
            description=description,
            root_cause=root_cause,
            preconditions_missed=preconditions_missed or [],
            prevention_rule=prevention_rule,
            tech_stack=tech_stack or [],
            waf=waf,
            payload_used=payload,
            target=target,
            timestamp=time.time(),
        )

        self._records.append(record)
        self._update_patterns(record)
        self._persist_record(record)

        return record.failure_id

    def record_false_negative(self, failure_id: str) -> None:
        """Mark a previous failure as actually being a false negative.

        Call this when: something was marked as "failed" but the endpoint
        was ACTUALLY vulnerable (e.g., WAF blocked but vuln exists behind it).
        """
        for record in self._records:
            if record.failure_id == failure_id:
                record.is_false_negative = True
                break

        # Recompute patterns
        self._recompute_patterns()

    # ── Querying ─────────────────────────────────────────────────────────

    def should_skip_hypothesis(self, vuln_type: str, endpoint: str = "",
                                 tech: str = "") -> tuple[bool, str]:
        """Check if a hypothesis should be skipped based on failure history.

        Returns (should_skip, reason).
        """
        # Check for high failure rate on this vuln_type + tech combo
        pattern_key = f"L3:{vuln_type}:{tech}" if tech else f"L3:{vuln_type}"
        for key, pattern in self._patterns.items():
            if vuln_type.lower() in key.lower():
                if pattern.level in (FailureLevel.L3_WRONG_HYPOTHESIS,
                                     FailureLevel.L5_COMPLETE_MISS):
                    if pattern.count >= 5 and pattern.false_negative_rate < 0.1:
                        return True, f"Pattern {key}: {pattern.count} failures, {pattern.common_root_cause}"

        # Check for endpoint-specific repeated failures
        endpoint_failures = [r for r in self._records
                              if r.endpoint == endpoint and r.vuln_type == vuln_type]
        if len(endpoint_failures) >= 3:
            return True, f"Already failed {len(endpoint_failures)} times on {endpoint} for {vuln_type}"

        return False, ""

    def get_success_rate(self, vuln_type: str, tech: str = "",
                           waf: str = "") -> float:
        """Get the historical success rate for a vuln_type.

        Success rate = 1 - (L3+L4+L5 failures / total hypotheses).
        L0/L1/L2 failures are excluded since they don't indicate wrong hypothesis.
        """
        relevant = [r for r in self._records if vuln_type.lower() in r.vuln_type.lower()]

        if tech:
            relevant = [r for r in relevant
                        if any(tech.lower() in t.lower() for t in r.tech_stack)]
        if waf:
            relevant = [r for r in relevant if waf.lower() in r.waf.lower()]

        if not relevant:
            return 0.5  # No data → neutral

        real_failures = [r for r in relevant
                         if r.level in (FailureLevel.L3_WRONG_HYPOTHESIS,
                                        FailureLevel.L4_WRONG_APPROACH,
                                        FailureLevel.L5_COMPLETE_MISS)]

        return 1.0 - (len(real_failures) / len(relevant))

    def get_failure_patterns(self, vuln_type: str = "",
                               level: FailureLevel = None) -> list[FailurePattern]:
        """Get aggregated failure patterns."""
        results = list(self._patterns.values())

        if vuln_type:
            results = [p for p in results if vuln_type.lower() in p.vuln_type.lower()]
        if level:
            results = [p for p in results if p.level == level]

        return sorted(results, key=lambda p: p.count, reverse=True)

    def get_prevention_rules(self, vuln_type: str = "") -> list[str]:
        """Get all prevention rules for a vuln type."""
        rules = []
        for pattern in self.get_failure_patterns(vuln_type):
            rules.extend(pattern.prevention_rules)
        return list(set(rules))

    def get_false_negative_indicators(self) -> list[FailureRecord]:
        """Get failures that turned out to be false negatives.

        These are critical for improving detection — the system declared
        "not vulnerable" but the endpoint was actually exploitable.
        """
        return [r for r in self._records if r.is_false_negative]

    # ── Pattern analysis ─────────────────────────────────────────────────

    def _update_patterns(self, record: FailureRecord) -> None:
        """Update aggregated patterns with a new record."""
        # Create pattern key: level:vuln_type:waf (if applicable)
        waf_part = f":{record.waf}" if record.waf else ""
        key = f"{record.level.value}:{record.vuln_type}{waf_part}"

        if key not in self._patterns:
            self._patterns[key] = FailurePattern(
                pattern_key=key,
                level=record.level,
                vuln_type=record.vuln_type,
                waf_involved=record.waf,
            )

        pattern = self._patterns[key]
        pattern.count += 1
        if record.endpoint and record.endpoint not in pattern.example_endpoints:
            pattern.example_endpoints.append(record.endpoint)
            if len(pattern.example_endpoints) > 5:
                pattern.example_endpoints = pattern.example_endpoints[-5:]

        if record.root_cause:
            pattern.common_root_cause = record.root_cause
        if record.prevention_rule and record.prevention_rule not in pattern.prevention_rules:
            pattern.prevention_rules.append(record.prevention_rule)
        if record.tech_stack:
            for t in record.tech_stack:
                if t not in pattern.tech_stacks:
                    pattern.tech_stacks.append(t)

    def _recompute_patterns(self) -> None:
        """Recompute all patterns from records (after a false negative update)."""
        self._patterns.clear()
        for record in self._records:
            self._update_patterns(record)

        # Compute false negative rates
        for key, pattern in self._patterns.items():
            relevant = [r for r in self._records if
                        r.level == pattern.level and
                        r.vuln_type == pattern.vuln_type]
            fn_count = sum(1 for r in relevant if r.is_false_negative)
            pattern.false_negative_rate = fn_count / len(relevant) if relevant else 0.0

    # ── Stats ────────────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        by_level: dict[str, int] = defaultdict(int)
        by_vuln: dict[str, int] = defaultdict(int)
        for r in self._records:
            by_level[r.level.value] += 1
            by_vuln[r.vuln_type] += 1

        return {
            "total_failures": len(self._records),
            "patterns": len(self._patterns),
            "by_level": dict(by_level),
            "by_vuln_type": dict(sorted(by_vuln.items(), key=lambda x: x[1], reverse=True)[:5]),
            "false_negatives": sum(1 for r in self._records if r.is_false_negative),
        }

    def to_llm_context(self) -> str:
        """Render failure taxonomy as LLM context."""
        lines = [f"=== FAILURE TAXONOMY ({len(self._records)} records) ==="]

        patterns = self.get_failure_patterns()
        if patterns:
            lines.append(f"\nTop failure patterns ({len(patterns)}):")
            for p in patterns[:10]:
                lines.append(
                    f"  [{p.level.value}] {p.vuln_type} × {p.count} "
                    f"(FN rate: {p.false_negative_rate:.0%})"
                )
                if p.common_root_cause:
                    lines.append(f"    Root cause: {p.common_root_cause}")
                if p.prevention_rules:
                    lines.append(f"    Prevention: {p.prevention_rules[0]}")

        return "\n".join(lines)

    # ── Persistence ──────────────────────────────────────────────────────

    def _persist_record(self, record: FailureRecord) -> None:
        if not self._path:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._path, "a") as f:
            f.write(json.dumps(record.to_dict(), default=str) + "\n")

    def _load(self) -> None:
        try:
            with open(self._path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    data = json.loads(line)
                    record = FailureRecord(
                        failure_id=data.get("failure_id", self._next_id()),
                        hypothesis_id=data.get("hypothesis_id", ""),
                        hypothesis_type=data.get("hypothesis_type", ""),
                        vuln_type=data.get("vuln_type", ""),
                        endpoint=data.get("endpoint", ""),
                        parameter=data.get("parameter", ""),
                        level=FailureLevel(data.get("level", "L5_complete_miss")),
                        description=data.get("description", ""),
                        root_cause=data.get("root_cause", ""),
                        preconditions_missed=data.get("preconditions_missed", []),
                        prevention_rule=data.get("prevention_rule", ""),
                        is_false_negative=data.get("is_false_negative", False),
                        tech_stack=data.get("tech_stack", []),
                        waf=data.get("waf", ""),
                        target=data.get("target", ""),
                    )
                    self._records.append(record)
                    self._update_patterns(record)
        except Exception as e:
            logger.warning(f"FailureTaxonomy load failed: {e}")
