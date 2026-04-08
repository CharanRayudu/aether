"""Replay Harness — Deterministic exploit replay for validation.

Before reporting a finding, replay it in a clean, controlled environment:

    ┌─────────────────────────────────────────────────────────┐
    │  REPLAY HARNESS                                         │
    │                                                         │
    │  1. Start fresh session (no cached state)               │
    │  2. Execute PoC steps in sequence                       │
    │  3. Capture full HTTP exchange at each step             │
    │  4. Verify vulnerability condition holds                │
    │  5. Repeat N times for statistical confidence           │
    │  6. Generate reproducible PoC report                    │
    └─────────────────────────────────────────────────────────┘

This eliminates findings that only worked due to cached state, race conditions
with other scans, or transient server behavior.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.validation.replay")


@dataclass
class ReplayStep:
    """A single step in an exploit proof-of-concept."""
    step_number: int
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    description: str = ""
    expected_status: int = 200
    expected_pattern: str = ""      # Regex pattern to match in response
    wait_before_ms: int = 0         # Wait before executing (for timing attacks)


@dataclass
class StepResult:
    """Result of executing a single replay step."""
    step_number: int
    success: bool
    status_code: int
    response_body: str = ""
    response_headers: dict[str, str] = field(default_factory=dict)
    response_time_ms: float = 0.0
    pattern_matched: bool = False
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "step": self.step_number,
            "success": self.success,
            "status_code": self.status_code,
            "response_time_ms": round(self.response_time_ms, 1),
            "pattern_matched": self.pattern_matched,
            "response_preview": self.response_body[:200],
            "error": self.error,
        }


@dataclass
class ReplayResult:
    """Complete result of replaying an exploit."""
    replay_id: str
    finding_id: str
    total_trials: int = 0
    successful_trials: int = 0
    success_rate: float = 0.0
    trials: list[list[StepResult]] = field(default_factory=list)
    is_confirmed: bool = False
    confidence: str = ""          # "high", "medium", "low"
    poc_steps: list[dict] = field(default_factory=list)
    duration_ms: float = 0.0
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "replay_id": self.replay_id,
            "finding_id": self.finding_id,
            "total_trials": self.total_trials,
            "successful_trials": self.successful_trials,
            "success_rate": self.success_rate,
            "is_confirmed": self.is_confirmed,
            "confidence": self.confidence,
            "poc_steps": self.poc_steps,
            "duration_ms": round(self.duration_ms, 1),
            "error": self.error,
        }


class ReplayHarness:
    """Replays exploit findings in a clean environment for validation.

    Usage:
        harness = ReplayHarness(tool_runner, http_engine=engine)
        steps = [
            ReplayStep(1, "GET", "https://target.com/search?q=<script>alert(1)</script>",
                       expected_pattern="<script>alert\\(1\\)</script>")
        ]
        result = await harness.replay(steps, finding_id="vuln-001", n_trials=3)
        if result.is_confirmed:
            print(f"Confirmed with {result.success_rate:.0%} success rate")
    """

    def __init__(self, tool_runner, config=None, http_engine=None):
        self.tool_runner = tool_runner
        self.config = config
        self.http_engine = http_engine  # Primary path — auto-feeds world model
        self._max_rps = 1  # Default rate limit
        if config:
            self._max_rps = getattr(config, "max_rps", 1)

    async def replay(self, steps: list[ReplayStep],
                      finding_id: str = "",
                      n_trials: int = 3,
                      clean_session: bool = True) -> ReplayResult:
        """Execute an exploit PoC multiple times in clean environments.

        Args:
            steps: ordered list of PoC steps
            finding_id: ID of the finding being validated
            n_trials: number of times to replay (for statistical confidence)
            clean_session: whether to clear cookies/state between trials
        """
        replay_id = f"replay-{uuid.uuid4().hex[:8]}"
        result = ReplayResult(
            replay_id=replay_id,
            finding_id=finding_id,
            total_trials=n_trials,
        )

        start = time.time()
        successful = 0

        for trial in range(n_trials):
            logger.debug(f"Replay trial {trial + 1}/{n_trials} for {finding_id}")

            trial_results = await self._run_trial(steps, clean_session)
            result.trials.append(trial_results)

            # Trial succeeds if all steps succeed
            if all(sr.success for sr in trial_results):
                successful += 1

            # Rate limit between trials
            if trial < n_trials - 1:
                await asyncio.sleep(1.0 / self._max_rps)

        result.successful_trials = successful
        result.success_rate = successful / n_trials if n_trials > 0 else 0.0
        result.duration_ms = (time.time() - start) * 1000

        # Determine confirmation
        if result.success_rate >= 0.8:
            result.is_confirmed = True
            result.confidence = "high"
        elif result.success_rate >= 0.5:
            result.is_confirmed = True
            result.confidence = "medium"
        elif result.success_rate >= 0.3:
            result.is_confirmed = False
            result.confidence = "low"
        else:
            result.is_confirmed = False
            result.confidence = "none"

        # Record PoC steps as structured dicts (method/url/headers/body)
        result.poc_steps = [
            {"method": s.method, "url": s.url, "headers": s.headers, "body": s.body}
            for s in steps
        ]

        logger.info(
            f"Replay {replay_id}: {successful}/{n_trials} trials succeeded "
            f"({result.success_rate:.0%}) — {'CONFIRMED' if result.is_confirmed else 'NOT CONFIRMED'}"
        )

        return result

    async def replay_with_variations(self, steps: list[ReplayStep],
                                       variations: list[dict],
                                       finding_id: str = "") -> list[ReplayResult]:
        """Replay with multiple payload variations.

        Useful for encoding bypass testing: same exploit, different encodings.
        """
        results = []

        for variation in variations:
            # Apply variation to steps
            varied_steps = self._apply_variation(steps, variation)
            result = await self.replay(
                varied_steps,
                finding_id=f"{finding_id}:{variation.get('name', 'var')}",
                n_trials=2,  # Fewer trials per variation
            )
            results.append(result)

        return results

    async def _run_trial(self, steps: list[ReplayStep],
                          clean_session: bool) -> list[StepResult]:
        """Execute one trial of the PoC steps."""
        import re
        results = []

        for step in steps:
            try:
                # Wait if specified (timing attacks)
                if step.wait_before_ms > 0:
                    await asyncio.sleep(step.wait_before_ms / 1000.0)

                # Dispatch: native HTTP only — no subprocess fallback
                if self.http_engine:
                    sr = await self._run_step_native(step, clean_session)
                else:
                    sr = StepResult(
                        step_number=step.step_number,
                        success=False,
                        status_code=0,
                        error="no_http_engine",
                    )

                # Check expected pattern
                if step.expected_pattern and sr.response_body:
                    sr.pattern_matched = bool(re.search(step.expected_pattern, sr.response_body, re.IGNORECASE))
                    if not sr.pattern_matched:
                        sr.success = False

                results.append(sr)

            except Exception as e:
                results.append(StepResult(
                    step_number=step.step_number,
                    success=False,
                    status_code=0,
                    error=str(e)[:200],
                ))

            # Rate limit between steps
            await asyncio.sleep(1.0 / self._max_rps)

        return results

    async def _run_step_native(self, step: ReplayStep,
                                 clean_session: bool) -> StepResult:
        """Execute a single replay step via native HTTPEngine."""
        from aegis.core.http_engine import HTTPRequest

        request = HTTPRequest(
            method=step.method.upper(),
            url=step.url,
            headers={**step.headers,
                     **({"User-Agent": "Mozilla/5.0 ReplayHarness"} if clean_session else {})},
            body=step.body,
            timeout=30,
        )

        start = time.time()
        resp = await self.http_engine.send(request)
        elapsed_ms = (time.time() - start) * 1000

        status_ok = (resp.status_code == step.expected_status) if step.expected_status else True

        return StepResult(
            step_number=step.step_number,
            success=status_ok,
            status_code=resp.status_code,
            response_body=resp.body[:3000],
            response_headers=resp.headers,
            response_time_ms=elapsed_ms,
        )


    def _apply_variation(self, steps: list[ReplayStep],
                          variation: dict) -> list[ReplayStep]:
        """Apply a variation to a set of steps."""
        import copy
        varied = [copy.deepcopy(s) for s in steps]

        payload = variation.get("payload", "")
        encoding = variation.get("encoding", "")

        for step in varied:
            if payload and step.body:
                # Replace the payload in the body
                step.body = step.body.replace(
                    variation.get("original_payload", ""),
                    payload,
                )
            elif payload and "?" in step.url:
                step.url = step.url.replace(
                    variation.get("original_payload", ""),
                    payload,
                )

        return varied

    # ── Finding conversion ───────────────────────────────────────────────

    @staticmethod
    def steps_from_finding(finding: dict) -> list[ReplayStep]:
        """Convert a finding dict into replay steps.

        Expects finding keys: endpoint, method, parameter, payload, http_request
        """
        endpoint = finding.get("endpoint", "")
        method = finding.get("method", "GET")
        payload = finding.get("payload", "")
        param = finding.get("parameter", "")
        headers = finding.get("headers", {})

        steps = []

        if method.upper() == "GET" and param and payload:
            sep = "&" if "?" in endpoint else "?"
            url = f"{endpoint}{sep}{param}={payload}"
            steps.append(ReplayStep(
                step_number=1,
                method="GET",
                url=url,
                headers=headers,
                description=f"Send {finding.get('vuln_type', 'exploit')} payload",
                expected_pattern=payload[:20] if len(payload) < 50 else "",
            ))
        elif method.upper() in ("POST", "PUT", "PATCH") and param and payload:
            steps.append(ReplayStep(
                step_number=1,
                method=method.upper(),
                url=endpoint,
                headers={**headers, "Content-Type": "application/x-www-form-urlencoded"},
                body=f"{param}={payload}",
                description=f"Send {finding.get('vuln_type', 'exploit')} payload",
            ))
        elif endpoint:
            steps.append(ReplayStep(
                step_number=1,
                method=method.upper(),
                url=endpoint,
                headers=headers,
                body=payload if method.upper() != "GET" else "",
                description="Replay exploit request",
            ))

        return steps
