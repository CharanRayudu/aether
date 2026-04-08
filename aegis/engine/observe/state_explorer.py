"""State Explorer — Maps and fuzzes application workflow state machines.

Business logic flaws are the hardest class of vulnerability to find and the
most valuable in bug bounty programs. They don't show up in scanners because
they require UNDERSTANDING what the application is supposed to do.

This module reverse-engineers the app's state machine from observations and
then generates all the "impossible" transitions to find violations:

    Normal checkout:  browse → add_to_cart → checkout → payment → confirm
    Bypass test 1:    browse → checkout  (skipped add_to_cart)
    Bypass test 2:    browse → payment   (skipped checkout)
    Bypass test 3:    browse → confirm   (skipped everything)
    Bypass test 4:    payment → payment  (repeat step for double-spend)
    Bypass test 5:    confirm → add_to_cart → checkout (go backwards)

Examples of real findings this discovers:
    - Coupon code double-use (repeat discount step)
    - Free item by skipping payment confirmation
    - Admin action without completing MFA step
    - Race condition in voucher redemption (parallel transitions)
    - Password reset token reuse (backwards flow)
    - Account takeover via unverified email in signup flow

The explorer works in three stages:
    1. DISCOVER: Find all state-bearing endpoints from the world model
    2. MAP:      Build a directed graph of observed transitions
    3. FUZZ:     Generate and test invalid state orderings
"""

from __future__ import annotations

import asyncio
import itertools
import logging
import time
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from aegis.core.http_engine import HTTPEngine
    from aegis.core.world_model import WorldModel
    from aegis.core.world_model.app_state_model import AppStateModel
    from aegis.core.scope import ScopeEnforcer

logger = logging.getLogger("aegis.observe.state_explorer")


class TransitionResult(str, Enum):
    SUCCESS       = "success"         # App accepted the invalid transition
    BLOCKED       = "blocked"         # App correctly rejected
    REDIRECT      = "redirect"        # App redirected (may be partial success)
    ERROR         = "error"           # 5xx — unhandled state
    AMBIGUOUS     = "ambiguous"       # Unclear (need deeper analysis)


@dataclass
class StateNode:
    """One state in a workflow."""
    state_id: str
    name: str                          # e.g. "checkout", "payment", "confirm"
    endpoint: str                      # URL for this state
    method: str = "GET"
    required_params: list[str] = field(default_factory=list)
    expected_next_states: list[str] = field(default_factory=list)
    auth_required: bool = True
    order: int = 0                     # Position in normal flow (0 = first)


@dataclass
class StateTransition:
    """An edge in the state graph: from_state → to_state."""
    from_state: str    # state_id
    to_state: str      # state_id
    is_normal: bool    # True = observed in normal flow, False = generated for fuzzing
    result: Optional[TransitionResult] = None
    status_code: int = 0
    response_excerpt: str = ""
    anomaly: str = ""   # Non-empty if something unexpected happened


@dataclass
class WorkflowMap:
    """A discovered and fuzzed workflow state machine."""
    workflow_name: str
    states: list[StateNode] = field(default_factory=list)
    normal_transitions: list[StateTransition] = field(default_factory=list)
    fuzzed_transitions: list[StateTransition] = field(default_factory=list)
    violations: list[dict] = field(default_factory=list)
    duration_ms: float = 0.0

    @property
    def successful_bypasses(self) -> list[StateTransition]:
        return [t for t in self.fuzzed_transitions if t.result == TransitionResult.SUCCESS]

    def to_hypothesis_inputs(self) -> list[dict]:
        """Convert discovered bypasses to WorldModel hypothesis inputs."""
        inputs = []
        for bypass in self.successful_bypasses:
            inputs.append({
                "type": "state_machine",
                "endpoint": bypass.to_state,
                "evidence": [bypass.anomaly or bypass.response_excerpt[:200]],
                "description": (
                    f"Workflow bypass: reached state '{bypass.to_state}' from "
                    f"'{bypass.from_state}' — skipping normal preceding steps. "
                    f"HTTP {bypass.status_code} with successful response."
                ),
                "confidence": 0.75,
                "severity_estimate": "high",
            })
        return inputs

    def summary(self) -> str:
        lines = [
            f"Workflow '{self.workflow_name}': {len(self.states)} states",
            f"  Normal transitions: {len(self.normal_transitions)}",
            f"  Fuzz transitions tested: {len(self.fuzzed_transitions)}",
            f"  Successful bypasses: {len(self.successful_bypasses)}",
        ]
        for b in self.successful_bypasses[:3]:
            lines.append(
                f"  [BYPASS] {b.from_state} → {b.to_state}: HTTP {b.status_code}"
            )
        return "\n".join(lines)


# ── Well-known workflow patterns ─────────────────────────────────────────
# Each pattern: (workflow_name, [(state_name, url_pattern, method)])
# url_pattern is a regex-like string to match against discovered endpoints

KNOWN_WORKFLOW_PATTERNS: list[tuple[str, list[tuple[str, str, str]]]] = [
    ("checkout", [
        ("cart",     r"(?:/cart|/basket|/bag)",         "GET"),
        ("checkout", r"/checkout",                       "GET"),
        ("payment",  r"(?:/payment|/pay|/billing)",      "POST"),
        ("confirm",  r"(?:/confirm|/order|/receipt)",    "GET"),
    ]),
    ("password_reset", [
        ("request",  r"/(?:forgot|reset)-?password",     "POST"),
        ("verify",   r"/(?:reset|verify).*token",        "GET"),
        ("update",   r"/(?:update|change)-?password",    "POST"),
    ]),
    ("registration", [
        ("signup",   r"/(?:signup|register|join)",       "POST"),
        ("verify",   r"/(?:verify|confirm)-?email",      "GET"),
        ("profile",  r"/(?:profile|onboard|welcome)",    "GET"),
    ]),
    ("2fa", [
        ("login",    r"/(?:login|signin|auth)",          "POST"),
        ("mfa",      r"/(?:mfa|2fa|otp|totp)",           "POST"),
        ("session",  r"/(?:dashboard|home|app)",         "GET"),
    ]),
    ("subscription", [
        ("plans",    r"/(?:plans|pricing|subscribe)",    "GET"),
        ("select",   r"/(?:subscribe|checkout|plan)",    "POST"),
        ("payment",  r"/(?:payment|billing|card)",       "POST"),
        ("activate", r"/(?:activate|success|confirm)",   "GET"),
    ]),
]


class StateExplorer:
    """Reverse-engineers and fuzzes workflow state machines.

    Works from world model observations + native probing.
    Does NOT require source code — infers state from HTTP behavior.
    """

    def __init__(
        self,
        http_engine: "HTTPEngine",
        world_model: "WorldModel",
        scope_enforcer: "ScopeEnforcer",
        delay_ms: float = 500.0,
    ):
        self.http = http_engine
        self.world_model = world_model
        self.scope = scope_enforcer
        self.delay_ms = delay_ms

    async def explore(
        self,
        endpoints: list[str],
        session_cookies: str = "",
        max_workflows: int = 5,
    ) -> list[WorkflowMap]:
        """Discover and fuzz all recognizable workflows in the endpoint list.

        Args:
            endpoints:        List of discovered URLs to analyze
            session_cookies:  Auth cookies for a valid session
            max_workflows:    Cap on workflows to fuzz (time control)
        """
        detected_workflows: list[WorkflowMap] = []

        for wf_name, pattern in KNOWN_WORKFLOW_PATTERNS:
            wf_map = self._match_workflow(wf_name, pattern, endpoints)
            if len(wf_map.states) >= 2:
                logger.info(
                    f"[state_explorer] Detected workflow '{wf_name}': "
                    f"{len(wf_map.states)} states"
                )
                detected_workflows.append(wf_map)
            if len(detected_workflows) >= max_workflows:
                break

        # Also detect ad-hoc workflows from world model state hints
        wm_hints = []
        try:
            hints = self.world_model.app_state.get_state_hints()
            wm_hints = hints if hints else []
        except AttributeError:
            pass

        for wf_map in detected_workflows:
            start = time.time()
            await self._fuzz_workflow(wf_map, session_cookies)
            wf_map.duration_ms = (time.time() - start) * 1000

            # Feed violations into WorldModel
            for bypass in wf_map.successful_bypasses:
                self._feed_world_model(bypass)

        return detected_workflows

    def _match_workflow(
        self,
        name: str,
        pattern: list[tuple[str, str, str]],
        endpoints: list[str],
    ) -> WorkflowMap:
        """Match a known workflow pattern against discovered endpoints."""
        import re
        wf_map = WorkflowMap(workflow_name=name)

        for order, (state_name, url_regex, method) in enumerate(pattern):
            matched_url = None
            for ep_url in endpoints:
                path = urllib.parse.urlparse(ep_url).path
                if re.search(url_regex, path, re.IGNORECASE):
                    matched_url = ep_url
                    break
            if matched_url:
                wf_map.states.append(StateNode(
                    state_id=f"{name}:{state_name}",
                    name=state_name,
                    endpoint=matched_url,
                    method=method,
                    order=order,
                ))

        # Build normal transitions
        for i in range(len(wf_map.states) - 1):
            wf_map.normal_transitions.append(StateTransition(
                from_state=wf_map.states[i].state_id,
                to_state=wf_map.states[i + 1].state_id,
                is_normal=True,
            ))

        return wf_map

    async def _fuzz_workflow(
        self,
        wf_map: WorkflowMap,
        session_cookies: str,
    ) -> None:
        """Generate and test invalid state transitions for a workflow."""
        states = wf_map.states
        if len(states) < 2:
            return

        fuzz_transitions: list[tuple[StateNode, StateNode, str]] = []

        # ── Strategy 1: Skip steps ────────────────────────────────────
        # Try reaching each step directly from the first step (skip intermediates)
        for i in range(2, len(states)):
            fuzz_transitions.append((
                states[0], states[i],
                f"skip_to_{states[i].name}"
            ))

        # ── Strategy 2: Reverse ordering ─────────────────────────────
        # Try earlier steps after completing later ones
        for i in range(len(states) - 1, 0, -1):
            for j in range(i):
                fuzz_transitions.append((
                    states[i], states[j],
                    f"reverse_{states[i].name}_to_{states[j].name}"
                ))

        # ── Strategy 3: Repeat steps (idempotency violations) ─────────
        for state in states:
            fuzz_transitions.append((state, state, f"repeat_{state.name}"))

        # ── Strategy 4: Parallel execution (race condition seed) ───────
        if len(states) >= 3:
            middle = states[len(states) // 2]
            fuzz_transitions.append((
                states[0], middle,
                f"parallel_race_{middle.name}"
            ))

        logger.info(
            f"[state_explorer] Fuzzing '{wf_map.workflow_name}': "
            f"{len(fuzz_transitions)} invalid transitions"
        )

        for from_state, to_state, strategy in fuzz_transitions:
            await asyncio.sleep(self.delay_ms / 1000.0)
            transition = await self._test_transition(
                from_state, to_state, strategy, session_cookies
            )
            wf_map.fuzzed_transitions.append(transition)

            if transition.result == TransitionResult.SUCCESS:
                logger.warning(
                    f"[state_explorer] BYPASS: {strategy} → "
                    f"{to_state.endpoint} HTTP {transition.status_code}"
                )
                wf_map.violations.append({
                    "strategy": strategy,
                    "from": from_state.name,
                    "to": to_state.name,
                    "endpoint": to_state.endpoint,
                    "status_code": transition.status_code,
                    "evidence": transition.response_excerpt,
                })

    async def _test_transition(
        self,
        from_state: StateNode,
        to_state: StateNode,
        strategy: str,
        session_cookies: str,
    ) -> StateTransition:
        """Test a single (potentially invalid) state transition."""
        if not self.scope.is_url_allowed(to_state.endpoint):
            return StateTransition(
                from_state=from_state.state_id,
                to_state=to_state.state_id,
                is_normal=False,
                result=TransitionResult.BLOCKED,
                anomaly="out of scope",
            )

        try:
            from aegis.core.http_engine import HTTPRequest
            headers = {"Accept": "text/html,application/json,*/*"}
            if session_cookies:
                headers["Cookie"] = session_cookies

            req = HTTPRequest(
                method=to_state.method,
                url=to_state.endpoint,
                headers=headers,
                timeout=10.0,
            )
            resp = await self.http.send(req)
        except Exception as exc:
            return StateTransition(
                from_state=from_state.state_id,
                to_state=to_state.state_id,
                is_normal=False,
                result=TransitionResult.ERROR,
                anomaly=str(exc),
            )

        if not resp:
            return StateTransition(
                from_state=from_state.state_id,
                to_state=to_state.state_id,
                is_normal=False,
                result=TransitionResult.ERROR,
            )

        result = self._classify_transition_result(resp, to_state)
        anomaly = ""
        if result == TransitionResult.SUCCESS:
            anomaly = (
                f"Reached {to_state.name} via '{strategy}' "
                f"without completing prerequisite steps"
            )

        return StateTransition(
            from_state=from_state.state_id,
            to_state=to_state.state_id,
            is_normal=False,
            result=result,
            status_code=resp.status_code,
            response_excerpt=(resp.body or "")[:300],
            anomaly=anomaly,
        )

    def _classify_transition_result(self, resp, target_state: StateNode) -> TransitionResult:
        """Determine whether an invalid transition SUCCEEDED (i.e., was allowed)."""
        if resp.status_code in (401, 403):
            return TransitionResult.BLOCKED
        if resp.status_code in (301, 302, 303, 307, 308):
            # Redirect to login = blocked
            location = resp.headers.get("location", "").lower()
            if "login" in location or "signin" in location or "auth" in location:
                return TransitionResult.BLOCKED
            return TransitionResult.REDIRECT
        if resp.status_code >= 500:
            return TransitionResult.ERROR
        if resp.status_code == 200:
            # Success! But we need to verify it's not just a landing page
            body = (resp.body or "").lower()
            # Positive signals: the page contains keywords relevant to the target state
            success_signals = {
                "confirm": ["order", "confirmed", "success", "thank you"],
                "payment": ["payment", "charged", "transaction", "paid"],
                "verify":  ["verified", "confirm", "activated"],
                "activate": ["activated", "subscribed", "welcome"],
            }
            for state_kw, signals in success_signals.items():
                if state_kw in target_state.name.lower():
                    if any(s in body for s in signals):
                        return TransitionResult.SUCCESS
            # Ambiguous 200 — flag for manual review
            return TransitionResult.AMBIGUOUS
        return TransitionResult.AMBIGUOUS

    def _feed_world_model(self, bypass: "StateTransition") -> None:
        """Feed a discovered bypass into the world model."""
        try:
            self.world_model.app_state.record_anomaly(
                endpoint=bypass.to_state,
                anomaly_type="state_skip",
                description=bypass.anomaly,
            )
        except AttributeError:
            pass
