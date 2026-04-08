"""Differential Analyzer — behavioral anomaly detection.

Compares mutated responses vs baseline to detect vulnerabilities
through behavioral differences rather than signature matching.
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Optional

import httpx


@dataclass
class BaselineResponse:
    status_code: int
    content_length: int
    response_time: float
    content_hash: str
    headers: dict[str, str]
    error_count: int


@dataclass
class FuzzResult:
    payload: str
    status_code: int
    content_length: int
    response_time: float
    anomaly_score: float  # 0.0 - 1.0
    anomaly_reasons: list[str]
    reflection_detected: bool = False
    error_triggered: bool = False
    sensitive_data: list[str] = field(default_factory=list)
    response_body: str = ""


class DifferentialAnalyzer:
    """Detects vulnerabilities through behavioral anomaly detection."""

    def __init__(self, response_analyzer=None):
        self.response_analyzer = response_analyzer
        self._baselines: dict[str, BaselineResponse] = {}

    async def establish_baseline(self, url: str, method: str = "GET",
                                  headers: dict | None = None,
                                  samples: int = 3) -> BaselineResponse:
        """Send clean requests to establish normal behavior."""
        status_codes = []
        lengths = []
        times = []
        hashes = []
        error_counts = []
        resp_headers: dict[str, str] = {}

        async with httpx.AsyncClient(verify=False, follow_redirects=True) as client:
            for _ in range(samples):
                start = time.time()
                try:
                    resp = await client.request(method, url, headers=headers, timeout=30)
                    elapsed = time.time() - start

                    body = resp.text
                    status_codes.append(resp.status_code)
                    lengths.append(len(body))
                    times.append(elapsed)
                    hashes.append(hashlib.md5(body.encode()).hexdigest())
                    error_counts.append(len(re.findall(r'error|exception|warning', body, re.I)))
                    resp_headers = dict(resp.headers)
                except Exception:
                    status_codes.append(0)
                    lengths.append(0)
                    times.append(30.0)
                    hashes.append("")
                    error_counts.append(0)

        baseline = BaselineResponse(
            status_code=max(set(status_codes), key=status_codes.count) if status_codes else 200,
            content_length=int(sum(lengths) / len(lengths)) if lengths else 0,
            response_time=sum(times) / len(times) if times else 0,
            content_hash=max(set(hashes), key=hashes.count) if hashes else "",
            headers=resp_headers,
            error_count=int(sum(error_counts) / len(error_counts)) if error_counts else 0,
        )

        self._baselines[f"{method}:{url}"] = baseline
        return baseline

    async def fuzz_and_compare(self, url: str, param: str, payload: str,
                                method: str = "GET",
                                headers: dict | None = None) -> FuzzResult:
        """Send a payload and compare response to baseline."""
        key = f"{method}:{url}"
        baseline = self._baselines.get(key)
        if not baseline:
            baseline = await self.establish_baseline(url, method, headers)

        # Inject payload
        if method.upper() == "GET":
            sep = "&" if "?" in url else "?"
            fuzz_url = f"{url}{sep}{param}={payload}"
            data = None
        else:
            fuzz_url = url
            data = {param: payload}

        start = time.time()
        try:
            async with httpx.AsyncClient(verify=False, follow_redirects=True) as client:
                if method.upper() == "GET":
                    resp = await client.get(fuzz_url, headers=headers, timeout=30)
                else:
                    resp = await client.post(fuzz_url, data=data, headers=headers, timeout=30)

            elapsed = time.time() - start
            body = resp.text

        except Exception as e:
            return FuzzResult(
                payload=payload,
                status_code=0,
                content_length=0,
                response_time=time.time() - start,
                anomaly_score=0.3,
                anomaly_reasons=[f"Request failed: {e}"],
            )

        # Calculate anomaly score
        anomaly_reasons = []
        anomaly_score = 0.0

        # Status code drift
        if resp.status_code != baseline.status_code:
            if resp.status_code == 500:
                anomaly_score += 0.3
                anomaly_reasons.append(f"Status 500 (baseline: {baseline.status_code})")
            elif resp.status_code in (301, 302, 303, 307, 308):
                anomaly_score += 0.15
                anomaly_reasons.append(f"Redirect {resp.status_code}")
            else:
                anomaly_score += 0.1
                anomaly_reasons.append(f"Status {resp.status_code} (baseline: {baseline.status_code})")

        # Content length deviation
        if baseline.content_length > 0:
            length_ratio = abs(len(body) - baseline.content_length) / baseline.content_length
            if length_ratio > 0.5:
                anomaly_score += 0.2
                anomaly_reasons.append(f"Content length deviation: {length_ratio:.0%}")

        # Response time deviation (possible time-based injection)
        if baseline.response_time > 0:
            time_ratio = elapsed / baseline.response_time
            if time_ratio > 3.0:
                anomaly_score += 0.35
                anomaly_reasons.append(f"Response time {elapsed:.1f}s (baseline: {baseline.response_time:.1f}s)")

        # Error signature increase
        error_count = len(re.findall(r'error|exception|warning', body, re.I))
        if error_count > baseline.error_count + 2:
            anomaly_score += 0.2
            anomaly_reasons.append(f"Error count increase: {error_count} (baseline: {baseline.error_count})")

        # Payload reflection
        reflection = payload in body
        if reflection:
            anomaly_score += 0.15
            anomaly_reasons.append("Payload reflected in response")

        # Check for sensitive data via response analyzer
        sensitive: list[str] = []
        if self.response_analyzer:
            insights = self.response_analyzer.analyze(body, dict(resp.headers))
            for insight in insights:
                if insight.category == "data_leak":
                    sensitive.append(insight.evidence)
                    anomaly_score += 0.2
                    anomaly_reasons.append(f"Sensitive data: {insight.pattern}")
                elif insight.category == "database":
                    anomaly_score += 0.25
                    anomaly_reasons.append(f"DB error: {insight.pattern}")

        anomaly_score = min(anomaly_score, 1.0)

        return FuzzResult(
            payload=payload,
            status_code=resp.status_code,
            content_length=len(body),
            response_time=elapsed,
            anomaly_score=anomaly_score,
            anomaly_reasons=anomaly_reasons,
            reflection_detected=reflection,
            error_triggered=error_count > baseline.error_count,
            sensitive_data=sensitive,
            response_body=body[:5000],
        )
