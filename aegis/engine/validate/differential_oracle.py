"""Differential Oracle — Eliminates false positives through controlled comparison.

The #1 source of false positives:
    "The response was different!" → but it's different for EVERY request (CSRF tokens, timestamps, ads).

The Differential Oracle solves this:

    ┌──────────────┐    ┌──────────────┐
    │ BENIGN       │    │ EXPLOIT      │
    │ Request      │    │ Request      │
    │ (no payload) │    │ (with payload)│
    └──────┬───────┘    └──────┬───────┘
           │                    │
           ▼                    ▼
    ┌──────────────┐    ┌──────────────┐
    │ Response A   │    │ Response B   │
    │ (baseline)   │    │ (probed)     │
    └──────┬───────┘    └──────┬───────┘
           │                    │
           └────────┬───────────┘
                    │
              SemanticDiffer
                    │
        ┌───────────▼───────────┐
        │ Is the DIFF caused    │
        │ by the PAYLOAD?       │
        │ Or just normal        │
        │ response variation?   │
        └───────────┬───────────┘
                    │
          ┌─────────┴─────────┐
          ▼                   ▼
     CONFIRMED            FALSE POSITIVE
     (diff is the          (diff exists in
      vulnerability)        benign too)
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from aegis.core.reasoning.semantic_differ import SemanticDiffer, HTTPResponse, SemanticDiff

logger = logging.getLogger("aegis.validation.oracle")


class OracleVerdict(str, Enum):
    CONFIRMED = "confirmed"             # The payload causes a unique diff
    FALSE_POSITIVE = "false_positive"   # The diff exists in benign too
    INCONCLUSIVE = "inconclusive"       # Can't determine
    BENIGN_ANOMALY = "benign_anomaly"   # Both have anomalies (server instability)


@dataclass
class OracleResult:
    """Result of differential oracle analysis."""
    verdict: OracleVerdict
    confidence: float               # 0.0-1.0
    benign_diff: Optional[SemanticDiff] = None   # Baseline vs benign
    exploit_diff: Optional[SemanticDiff] = None  # Baseline vs exploit
    unique_exploit_signals: list[str] = field(default_factory=list)
    false_positive_signals: list[str] = field(default_factory=list)
    explanation: str = ""

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value,
            "confidence": round(self.confidence, 3),
            "unique_exploit_signals": self.unique_exploit_signals,
            "false_positive_signals": self.false_positive_signals,
            "explanation": self.explanation,
        }


class DifferentialOracle:
    """Establishes ground truth through controlled comparison.

    For each hypothesis to validate:
    1. Send BENIGN request (same endpoint, harmless value)
    2. Send EXPLOIT request (with payload)
    3. Compare both against the baseline using SemanticDiffer
    4. Only confirm if the exploit diff contains signals ABSENT from benign diff

    Usage:
        oracle = DifferentialOracle(tool_runner, http_engine=engine)
        result = await oracle.test(
            endpoint="https://target.com/search",
            parameter="q",
            benign_value="hello",
            exploit_value="' OR 1=1--",
            method="GET",
        )
        if result.verdict == OracleVerdict.CONFIRMED:
            print("Vulnerability confirmed!")
    """

    def __init__(self, tool_runner, config=None, http_engine=None):
        self.tool_runner = tool_runner
        self.config = config
        self.http_engine = http_engine  # Primary path — auto-feeds world model
        self.differ = SemanticDiffer()
        self._max_rps = getattr(config, "max_rps", 1) if config else 1

    async def test(self, endpoint: str, parameter: str,
                    benign_value: str, exploit_value: str,
                    method: str = "GET",
                    headers: dict[str, str] = None,
                    n_baseline: int = 2,
                    role: str = "") -> OracleResult:
        """Run differential oracle test.

        Args:
            endpoint: target URL
            parameter: parameter to test
            benign_value: harmless parameter value
            exploit_value: exploit payload
            method: HTTP method
            headers: additional headers
            n_baseline: number of baseline requests for variance estimation
            role: auth role to use via SessionManager (empty = anonymous)
        """
        headers = headers or {}

        # Step 1: Establish baseline(s) with benign value
        baselines = []
        for _ in range(n_baseline):
            resp = await self._send_request(endpoint, parameter, benign_value, method, headers, role)
            baselines.append(resp)
            await asyncio.sleep(1.0 / self._max_rps)

        if not baselines or not any(b.status_code > 0 for b in baselines):
            return OracleResult(
                verdict=OracleVerdict.INCONCLUSIVE,
                confidence=0.0,
                explanation="Could not establish baseline — target unreachable",
            )

        # Use the first successful baseline as reference
        baseline = next((b for b in baselines if b.status_code > 0), baselines[0])

        # Step 2: Compare baselines against each other (natural variance)
        benign_diffs = []
        for other in baselines[1:]:
            if other.status_code > 0:
                benign_diffs.append(self.differ.compare(baseline, other))

        # Step 3: Send exploit request
        await asyncio.sleep(1.0 / self._max_rps)
        exploit_resp = await self._send_request(
            endpoint, parameter, exploit_value, method, headers, role
        )

        if exploit_resp.status_code == 0:
            return OracleResult(
                verdict=OracleVerdict.INCONCLUSIVE,
                confidence=0.0,
                explanation="Exploit request failed — target unreachable",
            )

        # Step 4: Compare exploit response against baseline
        exploit_diff = self.differ.compare(baseline, exploit_resp, payload=exploit_value)

        # Step 5: Determine if exploit diff is unique (not present in benign)
        return self._analyze(benign_diffs, exploit_diff)

    async def test_batch(self, endpoint: str, parameter: str,
                           benign_value: str,
                           exploit_values: list[str],
                           method: str = "GET",
                           headers: dict[str, str] = None,
                           role: str = "") -> list[OracleResult]:
        """Test multiple exploit values against the same baseline."""
        results = []

        # Establish baseline once
        headers = headers or {}
        baselines = []
        for _ in range(2):
            resp = await self._send_request(endpoint, parameter, benign_value, method, headers, role)
            baselines.append(resp)
            await asyncio.sleep(1.0 / self._max_rps)

        baseline = next((b for b in baselines if b.status_code > 0), baselines[0])
        benign_diffs = []
        for other in baselines[1:]:
            if other.status_code > 0:
                benign_diffs.append(self.differ.compare(baseline, other))

        # Test each exploit value
        for exploit_value in exploit_values:
            await asyncio.sleep(1.0 / self._max_rps)
            exploit_resp = await self._send_request(
                endpoint, parameter, exploit_value, method, headers, role
            )
            if exploit_resp.status_code == 0:
                results.append(OracleResult(
                    verdict=OracleVerdict.INCONCLUSIVE,
                    confidence=0.0,
                ))
                continue

            exploit_diff = self.differ.compare(baseline, exploit_resp, payload=exploit_value)
            results.append(self._analyze(benign_diffs, exploit_diff))

        return results

    def _analyze(self, benign_diffs: list[SemanticDiff],
                  exploit_diff: SemanticDiff) -> OracleResult:
        """Determine if the exploit diff is unique (not random noise)."""
        result = OracleResult(
            benign_diff=benign_diffs[0] if benign_diffs else None,
            exploit_diff=exploit_diff,
        )

        # If exploit diff isn't significant at all
        if not exploit_diff.is_significant(0.2):
            result.verdict = OracleVerdict.FALSE_POSITIVE
            result.confidence = 0.8
            result.explanation = "Exploit response is not significantly different from baseline"
            return result

        # Get unique exploit signals (present in exploit diff but not in benign)
        benign_dimensions = set()
        for bd in benign_diffs:
            for d in bd.dimensions:
                if d.significance > 0.15:
                    benign_dimensions.add(d.dimension)

        unique_signals = []
        shared_signals = []

        for d in exploit_diff.dimensions:
            if d.significance > 0.15:
                if d.dimension not in benign_dimensions:
                    unique_signals.append(f"{d.dimension}: {d.description}")
                    if d.security_relevant:
                        unique_signals[-1] += " [SECURITY]"
                else:
                    shared_signals.append(f"{d.dimension}: {d.description}")

        result.unique_exploit_signals = unique_signals
        result.false_positive_signals = shared_signals

        # Decision logic
        has_security_unique = any("[SECURITY]" in s for s in unique_signals)
        has_reflection = any("reflection" in s.lower() for s in unique_signals)
        has_info_disclosure = any("disclosure" in s.lower() for s in unique_signals)

        if has_reflection or has_info_disclosure:
            result.verdict = OracleVerdict.CONFIRMED
            result.confidence = 0.9
            result.explanation = f"Exploit causes unique security signals: {unique_signals[:2]}"

        elif has_security_unique and len(unique_signals) >= 2:
            result.verdict = OracleVerdict.CONFIRMED
            result.confidence = 0.8
            result.explanation = f"Multiple unique exploit-only signals detected"

        elif unique_signals and not shared_signals:
            result.verdict = OracleVerdict.CONFIRMED
            result.confidence = 0.7
            result.explanation = f"Exploit diff is entirely absent from benign requests"

        elif unique_signals:
            # Some unique, some shared — partial confidence
            ratio = len(unique_signals) / (len(unique_signals) + len(shared_signals))
            if ratio > 0.5:
                result.verdict = OracleVerdict.CONFIRMED
                result.confidence = 0.5 + ratio * 0.3
                result.explanation = f"{len(unique_signals)} unique vs {len(shared_signals)} shared signals"
            else:
                result.verdict = OracleVerdict.INCONCLUSIVE
                result.confidence = 0.3
                result.explanation = "Most diff signals also appear in benign requests"

        elif shared_signals and not unique_signals:
            result.verdict = OracleVerdict.FALSE_POSITIVE
            result.confidence = 0.8
            result.explanation = "All diff signals also appear in benign requests (natural variance)"

        else:
            result.verdict = OracleVerdict.INCONCLUSIVE
            result.confidence = 0.2
            result.explanation = "Insufficient data to determine"

        # Check for high benign variance (server instability)
        if benign_diffs and all(bd.overall_significance > 0.5 for bd in benign_diffs):
            if result.verdict == OracleVerdict.CONFIRMED:
                result.verdict = OracleVerdict.BENIGN_ANOMALY
                result.confidence *= 0.5
                result.explanation += " (WARNING: high benign variance — server may be unstable)"

        return result

    # ── Request dispatch ─────────────────────────────────────────────────

    async def _send_request(self, endpoint: str, parameter: str,
                              value: str, method: str,
                              headers: dict[str, str],
                              role: str = "") -> HTTPResponse:
        """Send request via HTTPEngine (required — no subprocess fallback)."""
        if self.http_engine:
            return await self._send_native(endpoint, parameter, value, method, headers, role)
        return HTTPResponse(status_code=0, body="", headers={}, error="no_http_engine")

    async def _send_native(self, endpoint: str, parameter: str,
                             value: str, method: str,
                             headers: dict[str, str],
                             role: str = "") -> HTTPResponse:
        """Native HTTP via HTTPEngine — auto-feeds world model."""
        try:
            import urllib.parse
            from aegis.core.http_engine import HTTPRequest

            if method.upper() == "GET":
                sep = "&" if "?" in endpoint else "?"
                encoded_value = urllib.parse.quote(value, safe="")
                url = f"{endpoint}{sep}{parameter}={encoded_value}"
                body = ""
            else:
                url = endpoint
                encoded_value = urllib.parse.quote(value, safe="")
                body = f"{parameter}={encoded_value}"

            request = HTTPRequest(
                method=method.upper(),
                url=url,
                headers=headers,
                body=body,
                timeout=15,
            )

            if role:
                resp = await self.http_engine.send_as(role, request)
            else:
                resp = await self.http_engine.send(request)

            # Convert to SemanticDiffer's HTTPResponse format
            return HTTPResponse(
                status_code=resp.status_code,
                headers=resp.headers,
                body=resp.body[:5000],
                response_time_ms=resp.response_time_ms,
            )

        except Exception as e:
            logger.debug(f"Oracle native request failed: {e}")
            return HTTPResponse(status_code=0, body="")

