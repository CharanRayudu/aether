"""Application State Model — Discovers and models the target's state machine.

Instead of treating a web application as a flat collection of URLs, this
module models it as a STATE MACHINE:

    Anonymous ──login──► Authenticated ──promote──► Admin
         ▲                     │                      │
         └────logout───────────┘                      │
         └────timeout──────────────────────────────────┘

Security implications of state modeling:
 - Missing transitions:  Can you reach "checkout_complete" without "payment"?
 - Parallel states:      Can two concurrent requests both claim a coupon?
 - Unreachable states:   Is "/admin/debug" reachable without admin login?
 - State confusion:      Does the app confuse "logged-out" with "rate-limited"?

Build from:  observed HTTP exchanges (request → response pairs)
Output:      AppStateModel with states, transitions, and anomaly reports
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger("aegis.world_model.state")


# ── Data types ──────────────────────────────────────────────────────────

class StateType(str, Enum):
    ANONYMOUS = "anonymous"
    AUTHENTICATED = "authenticated"
    PRIVILEGED = "privileged"
    ERROR = "error"
    RATE_LIMITED = "rate_limited"
    BLOCKED = "blocked"
    CUSTOM = "custom"


@dataclass
class HTTPExchange:
    """A single observed HTTP request→response pair."""
    url: str
    method: str
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    status_code: int = 200
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    response_time_ms: float = 0.0
    cookies_sent: dict[str, str] = field(default_factory=dict)
    cookies_received: dict[str, str] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    @property
    def endpoint(self) -> str:
        parsed = urlparse(self.url)
        return parsed.path


@dataclass
class AppState:
    """A discovered application state."""
    name: str
    state_type: StateType
    indicators: list[StateIndicator] = field(default_factory=list)
    entry_transitions: list[str] = field(default_factory=list)     # transition IDs
    exit_transitions: list[str] = field(default_factory=list)      # transition IDs
    accessible_endpoints: set[str] = field(default_factory=set)
    denied_endpoints: set[str] = field(default_factory=set)
    observed_count: int = 0

    def fingerprint(self) -> str:
        """Unique hash for dedup."""
        key = f"{self.state_type}:{sorted(self.accessible_endpoints)}"
        return hashlib.sha256(key.encode()).hexdigest()[:12]


@dataclass
class StateIndicator:
    """A signal that identifies which state the application is in."""
    indicator_type: str   # "status_code", "body_pattern", "header", "cookie", "redirect"
    pattern: str          # The actual pattern or value
    confidence: float     # 0.0–1.0: how reliably this identifies the state

    def matches(self, exchange: HTTPExchange) -> bool:
        """Check if this indicator matches a given exchange."""
        if self.indicator_type == "status_code":
            return str(exchange.status_code) == self.pattern

        if self.indicator_type == "body_pattern":
            return self.pattern.lower() in exchange.response_body.lower()

        if self.indicator_type == "header":
            key, _, val = self.pattern.partition(":")
            return val.strip().lower() in exchange.response_headers.get(key.strip(), "").lower()

        if self.indicator_type == "cookie":
            return self.pattern in exchange.cookies_received or self.pattern in exchange.cookies_sent

        if self.indicator_type == "redirect":
            location = exchange.response_headers.get("Location", exchange.response_headers.get("location", ""))
            return self.pattern.lower() in location.lower()

        return False


@dataclass
class Transition:
    """A state transition triggered by an HTTP request."""
    transition_id: str
    from_state: str
    to_state: str
    trigger_method: str
    trigger_endpoint: str
    trigger_body_pattern: str = ""       # e.g., "username=*&password=*" for login
    conditions: list[str] = field(default_factory=list)
    observed_count: int = 0
    avg_response_time_ms: float = 0.0


@dataclass
class StateAnomaly:
    """A detected state machine anomaly — potential security finding."""
    anomaly_type: str   # "missing_transition", "parallel_state", "unreachable",
                        # "state_confusion", "bypass", "unexpected_access"
    description: str
    evidence: list[str]
    severity: str       # "info", "low", "medium", "high", "critical"
    hypothesis: str     # What vulnerability this could indicate

    def to_hypothesis_input(self) -> dict:
        return {
            "source": "state_model",
            "anomaly_type": self.anomaly_type,
            "description": self.description,
            "evidence": self.evidence,
            "severity": self.severity,
            "hypothesis": self.hypothesis,
        }


# ── State indicators for common web patterns ────────────────────────────

LOGIN_INDICATORS = [
    StateIndicator("body_pattern", "login", 0.6),
    StateIndicator("body_pattern", "sign in", 0.6),
    StateIndicator("body_pattern", "log in", 0.6),
    StateIndicator("redirect", "/login", 0.8),
    StateIndicator("redirect", "/signin", 0.8),
    StateIndicator("status_code", "401", 0.9),
    StateIndicator("status_code", "403", 0.7),
]

AUTH_INDICATORS = [
    StateIndicator("cookie", "session", 0.7),
    StateIndicator("cookie", "token", 0.7),
    StateIndicator("cookie", "auth", 0.8),
    StateIndicator("header", "Authorization:Bearer", 0.9),
    StateIndicator("body_pattern", "logout", 0.6),
    StateIndicator("body_pattern", "my account", 0.5),
    StateIndicator("body_pattern", "dashboard", 0.5),
]

ADMIN_INDICATORS = [
    StateIndicator("body_pattern", "admin panel", 0.8),
    StateIndicator("body_pattern", "administration", 0.7),
    StateIndicator("body_pattern", "manage users", 0.9),
    StateIndicator("body_pattern", "system settings", 0.8),
]

ERROR_INDICATORS = [
    StateIndicator("status_code", "500", 0.9),
    StateIndicator("status_code", "502", 0.9),
    StateIndicator("status_code", "503", 0.8),
    StateIndicator("body_pattern", "internal server error", 0.9),
    StateIndicator("body_pattern", "traceback", 0.9),
]

RATE_LIMIT_INDICATORS = [
    StateIndicator("status_code", "429", 0.95),
    StateIndicator("body_pattern", "rate limit", 0.9),
    StateIndicator("body_pattern", "too many requests", 0.9),
    StateIndicator("header", "Retry-After:", 0.8),
]


# ── Core engine ─────────────────────────────────────────────────────────

class AppStateModel:
    """Tracks and models application state machine from observed behavior.

    Usage:
        model = AppStateModel(data_dir)
        model.observe(exchange)       # Feed HTTP exchanges as they happen
        model.build()                 # Compute states, transitions, anomalies
        anomalies = model.find_anomalies()  # Get security-relevant findings
    """

    def __init__(self, data_dir: str = ""):
        self._exchanges: list[HTTPExchange] = []
        self._states: dict[str, AppState] = {}
        self._transitions: dict[str, Transition] = {}
        self._anomalies: list[StateAnomaly] = []
        self._data_dir = data_dir
        self._path = Path(data_dir) / "app_state_model.json" if data_dir else None

        # Known state seeds (bootstrap from common patterns)
        self._init_seed_states()

        if self._path and self._path.exists():
            self._load()

    def _init_seed_states(self) -> None:
        """Seed with well-known web application states."""
        self._states["anonymous"] = AppState(
            name="anonymous",
            state_type=StateType.ANONYMOUS,
            indicators=LOGIN_INDICATORS,
        )
        self._states["authenticated"] = AppState(
            name="authenticated",
            state_type=StateType.AUTHENTICATED,
            indicators=AUTH_INDICATORS,
        )
        self._states["privileged"] = AppState(
            name="privileged",
            state_type=StateType.PRIVILEGED,
            indicators=ADMIN_INDICATORS,
        )
        self._states["error"] = AppState(
            name="error",
            state_type=StateType.ERROR,
            indicators=ERROR_INDICATORS,
        )
        self._states["rate_limited"] = AppState(
            name="rate_limited",
            state_type=StateType.RATE_LIMITED,
            indicators=RATE_LIMIT_INDICATORS,
        )

    # ── Observation ──────────────────────────────────────────────────────

    def observe(self, exchange: HTTPExchange) -> Optional[str]:
        """Observe an HTTP exchange and classify which state it indicates.

        Returns the matched state name, or None if no match.
        """
        self._exchanges.append(exchange)

        best_state = None
        best_score = 0.0

        for state_name, state in self._states.items():
            score = self._score_exchange(exchange, state)
            if score > best_score and score > 0.3:
                best_score = score
                best_state = state_name

        if best_state:
            self._states[best_state].observed_count += 1
            self._states[best_state].accessible_endpoints.add(exchange.endpoint)
            return best_state

        return None

    def _score_exchange(self, exchange: HTTPExchange, state: AppState) -> float:
        """Score how well an exchange matches a state's indicators."""
        if not state.indicators:
            return 0.0

        scores = []
        for indicator in state.indicators:
            if indicator.matches(exchange):
                scores.append(indicator.confidence)

        if not scores:
            return 0.0

        # Weighted: best match carries 60%, average carries 40%
        return max(scores) * 0.6 + (sum(scores) / len(scores)) * 0.4

    # ── Building ─────────────────────────────────────────────────────────

    def build(self) -> None:
        """Build the full state model from accumulated observations."""
        self._discover_custom_states()
        self._discover_transitions()
        self._detect_endpoint_state_mapping()
        self._anomalies = self.find_anomalies()

    def _discover_custom_states(self) -> None:
        """Discover states beyond the seed set from response patterns."""
        # Group exchanges by response fingerprint
        fingerprints: dict[str, list[HTTPExchange]] = defaultdict(list)

        for ex in self._exchanges:
            fp = self._response_fingerprint(ex)
            fingerprints[fp].append(ex)

        # Large clusters with distinct fingerprints may be custom states
        for fp, exchanges in fingerprints.items():
            if len(exchanges) < 3:
                continue

            # Check if this cluster is already captured by a seed state
            matched_seed = False
            for state in self._states.values():
                scores = [self._score_exchange(ex, state) for ex in exchanges[:5]]
                if any(s > 0.5 for s in scores):
                    matched_seed = True
                    break

            if not matched_seed:
                # This is potentially a new state
                status = exchanges[0].status_code
                common_body = self._find_common_body_pattern(exchanges)

                state_name = f"custom_{status}_{fp[:8]}"
                indicators = []
                if common_body:
                    indicators.append(StateIndicator("body_pattern", common_body, 0.7))
                indicators.append(StateIndicator("status_code", str(status), 0.5))

                self._states[state_name] = AppState(
                    name=state_name,
                    state_type=StateType.CUSTOM,
                    indicators=indicators,
                    observed_count=len(exchanges),
                    accessible_endpoints={ex.endpoint for ex in exchanges},
                )

    def _discover_transitions(self) -> None:
        """Discover state transitions from sequential exchanges."""
        if len(self._exchanges) < 2:
            return

        prev_state = None
        for exchange in self._exchanges:
            current_state = None
            best_score = 0.0
            for state_name, state in self._states.items():
                score = self._score_exchange(exchange, state)
                if score > best_score and score > 0.3:
                    best_score = score
                    current_state = state_name

            if prev_state and current_state and prev_state != current_state:
                t_id = f"{prev_state}→{current_state}"
                if t_id not in self._transitions:
                    self._transitions[t_id] = Transition(
                        transition_id=t_id,
                        from_state=prev_state,
                        to_state=current_state,
                        trigger_method=exchange.method,
                        trigger_endpoint=exchange.endpoint,
                        trigger_body_pattern=self._extract_body_pattern(exchange),
                        observed_count=1,
                        avg_response_time_ms=exchange.response_time_ms,
                    )
                    self._states[prev_state].exit_transitions.append(t_id)
                    self._states[current_state].entry_transitions.append(t_id)
                else:
                    self._transitions[t_id].observed_count += 1

            prev_state = current_state

    def _detect_endpoint_state_mapping(self) -> None:
        """Map which endpoints are accessible from which states."""
        for exchange in self._exchanges:
            for state_name, state in self._states.items():
                score = self._score_exchange(exchange, state)
                if score > 0.5:
                    if exchange.status_code < 400:
                        state.accessible_endpoints.add(exchange.endpoint)
                    else:
                        state.denied_endpoints.add(exchange.endpoint)

    # ── Anomaly detection ────────────────────────────────────────────────

    def find_anomalies(self) -> list[StateAnomaly]:
        """Detect security-relevant state machine anomalies."""
        anomalies: list[StateAnomaly] = []
        anomalies.extend(self._find_missing_transitions())
        anomalies.extend(self._find_state_confusion())
        anomalies.extend(self._find_unreachable_states())
        anomalies.extend(self._find_bypass_opportunities())
        return anomalies

    def _find_missing_transitions(self) -> list[StateAnomaly]:
        """Find expected transitions that are missing — e.g., 'can skip payment'."""
        anomalies = []

        # Critical workflow transitions that should exist
        expected_flows = [
            ("anonymous", "authenticated", "Login flow should exist"),
            ("authenticated", "anonymous", "Logout flow should exist"),
        ]

        for from_s, to_s, desc in expected_flows:
            if from_s in self._states and to_s in self._states:
                t_id = f"{from_s}→{to_s}"
                if t_id not in self._transitions:
                    anomalies.append(StateAnomaly(
                        anomaly_type="missing_transition",
                        description=f"Missing transition {from_s} → {to_s}: {desc}",
                        evidence=[f"States '{from_s}' and '{to_s}' observed but no transition between them"],
                        severity="medium",
                        hypothesis=f"The transition from '{from_s}' to '{to_s}' may be bypassable or missing",
                    ))

        # Check for one-way states (can enter but never leave)
        for state_name, state in self._states.items():
            if state.observed_count > 0 and state.entry_transitions and not state.exit_transitions:
                if state.state_type not in (StateType.ERROR, StateType.BLOCKED):
                    anomalies.append(StateAnomaly(
                        anomaly_type="missing_transition",
                        description=f"State '{state_name}' has no exit transitions (one-way state)",
                        evidence=[
                            f"Entries: {state.entry_transitions[:3]}",
                            f"Observed {state.observed_count} times",
                        ],
                        severity="low",
                        hypothesis=f"State '{state_name}' might trap users or indicate incomplete logout",
                    ))

        return anomalies

    def _find_state_confusion(self) -> list[StateAnomaly]:
        """Find cases where different states produce similar responses."""
        anomalies = []

        state_list = [s for s in self._states.values() if s.observed_count > 0]
        for i, state_a in enumerate(state_list):
            for state_b in state_list[i + 1:]:
                # Check for endpoint overlap
                shared = state_a.accessible_endpoints & state_b.accessible_endpoints
                unique_a = state_a.accessible_endpoints - state_b.accessible_endpoints
                unique_b = state_b.accessible_endpoints - state_a.accessible_endpoints

                if shared and not unique_a and not unique_b:
                    # Both states access the same endpoints — possible confusion
                    if state_a.state_type != state_b.state_type:
                        anomalies.append(StateAnomaly(
                            anomaly_type="state_confusion",
                            description=(
                                f"States '{state_a.name}' ({state_a.state_type}) and "
                                f"'{state_b.name}' ({state_b.state_type}) access identical endpoints"
                            ),
                            evidence=[
                                f"Shared endpoints: {list(shared)[:5]}",
                                f"State A indicators: {[i.pattern for i in state_a.indicators[:3]]}",
                                f"State B indicators: {[i.pattern for i in state_b.indicators[:3]]}",
                            ],
                            severity="medium",
                            hypothesis=(
                                f"The application may not properly distinguish between "
                                f"'{state_a.name}' and '{state_b.name}' — potential auth bypass"
                            ),
                        ))

        return anomalies

    def _find_unreachable_states(self) -> list[StateAnomaly]:
        """Find states that exist but have no observed path to them."""
        anomalies = []
        for state_name, state in self._states.items():
            if state.observed_count == 0 and state.state_type in (
                StateType.PRIVILEGED, StateType.CUSTOM
            ):
                continue  # Expected: admin states often not observed in anonymous scans

            if state.observed_count > 0 and not state.entry_transitions:
                if state_name != "anonymous":  # Anonymous is the start state
                    anomalies.append(StateAnomaly(
                        anomaly_type="unreachable",
                        description=f"State '{state_name}' observed but no entry transition found",
                        evidence=[
                            f"Observed {state.observed_count} times",
                            f"Accessible endpoints: {list(state.accessible_endpoints)[:5]}",
                        ],
                        severity="info",
                        hypothesis=f"State '{state_name}' may be directly accessible without proper flow",
                    ))

        return anomalies

    def _find_bypass_opportunities(self) -> list[StateAnomaly]:
        """Find endpoints accessible from lower-privilege states that shouldn't be."""
        anomalies = []

        # If authenticated endpoints are also accessible from anonymous
        anon = self._states.get("anonymous")
        auth = self._states.get("authenticated")
        priv = self._states.get("privileged")

        if anon and auth:
            leaks = auth.accessible_endpoints & anon.accessible_endpoints
            # Filter out public endpoints
            sensitive = {ep for ep in leaks
                         if any(k in ep.lower() for k in
                                ["/api/", "/user", "/account", "/profile",
                                 "/admin", "/settings", "/dashboard"])}
            if sensitive:
                anomalies.append(StateAnomaly(
                    anomaly_type="bypass",
                    description="Potentially sensitive endpoints accessible without authentication",
                    evidence=[f"Endpoint: {ep}" for ep in list(sensitive)[:5]],
                    severity="high",
                    hypothesis="Authentication bypass — sensitive endpoints accessible without login",
                ))

        if auth and priv:
            leaks = priv.accessible_endpoints & auth.accessible_endpoints
            admin_leaks = {ep for ep in leaks
                          if any(k in ep.lower() for k in
                                 ["/admin", "/manage", "/config", "/system",
                                  "/debug", "/internal"])}
            if admin_leaks:
                anomalies.append(StateAnomaly(
                    anomaly_type="bypass",
                    description="Admin endpoints accessible from regular user context",
                    evidence=[f"Endpoint: {ep}" for ep in list(admin_leaks)[:5]],
                    severity="critical",
                    hypothesis="Privilege escalation — admin functions accessible to regular users",
                ))

        return anomalies

    # ── Helpers ──────────────────────────────────────────────────────────

    def _response_fingerprint(self, exchange: HTTPExchange) -> str:
        """Fingerprint a response by its structural features (not content)."""
        features = [
            str(exchange.status_code),
            str(len(exchange.response_body) // 100),  # length bucket
            "1" if "set-cookie" in {k.lower() for k in exchange.response_headers} else "0",
            "1" if exchange.response_headers.get("Location",
                    exchange.response_headers.get("location", "")) else "0",
        ]
        return hashlib.md5("|".join(features).encode()).hexdigest()[:12]

    def _find_common_body_pattern(self, exchanges: list[HTTPExchange]) -> str:
        """Find a common body pattern across multiple exchanges."""
        if not exchanges:
            return ""
        # Simple: find the longest common substring in first 500 chars
        bodies = [ex.response_body[:500].lower() for ex in exchanges[:5] if ex.response_body]
        if len(bodies) < 2:
            return ""

        # Extract common words (5+ chars) that appear in all bodies
        words = set(re.findall(r'\b\w{5,}\b', bodies[0]))
        for body in bodies[1:]:
            body_words = set(re.findall(r'\b\w{5,}\b', body))
            words &= body_words

        # Return the most distinctive common word
        common = [w for w in words if w not in {"https", "class", "style", "width",
                                                  "height", "script", "function"}]
        return max(common, key=len) if common else ""

    def _extract_body_pattern(self, exchange: HTTPExchange) -> str:
        """Extract parameter pattern from request body."""
        if not exchange.request_body:
            return ""
        # Mask values, keep param names: "user=test&pass=123" → "user=*&pass=*"
        parts = exchange.request_body.split("&")
        return "&".join(p.split("=")[0] + "=*" for p in parts if "=" in p)

    # ── Query API ────────────────────────────────────────────────────────

    def get_states(self) -> dict[str, AppState]:
        return {k: v for k, v in self._states.items() if v.observed_count > 0}

    def get_transitions(self) -> list[Transition]:
        return list(self._transitions.values())

    def get_anomalies(self) -> list[StateAnomaly]:
        return self._anomalies

    def get_state_for_exchange(self, exchange: HTTPExchange) -> Optional[str]:
        """Classify which state an exchange corresponds to."""
        best = None
        best_score = 0.0
        for name, state in self._states.items():
            score = self._score_exchange(exchange, state)
            if score > best_score and score > 0.3:
                best_score = score
                best = name
        return best

    def to_llm_context(self) -> str:
        """Render the state model as structured context for LLM analysis."""
        lines = ["=== APPLICATION STATE MODEL ==="]

        active_states = self.get_states()
        lines.append(f"Discovered {len(active_states)} active states:")
        for name, state in active_states.items():
            lines.append(f"  [{state.state_type.value}] {name}")
            lines.append(f"    Observed: {state.observed_count} times")
            lines.append(f"    Accessible endpoints: {len(state.accessible_endpoints)}")
            lines.append(f"    Denied endpoints: {len(state.denied_endpoints)}")

        transitions = self.get_transitions()
        if transitions:
            lines.append(f"\nState transitions ({len(transitions)}):")
            for t in transitions:
                lines.append(f"  {t.from_state} ──[{t.trigger_method} {t.trigger_endpoint}]──► {t.to_state}")
                lines.append(f"    Observed: {t.observed_count} times")

        if self._anomalies:
            lines.append(f"\n⚠ STATE MACHINE ANOMALIES ({len(self._anomalies)}):")
            for a in self._anomalies:
                lines.append(f"  [{a.severity.upper()}] {a.anomaly_type}: {a.description}")
                lines.append(f"    Hypothesis: {a.hypothesis}")

        return "\n".join(lines)

    def get_stats(self) -> dict:
        active = self.get_states()
        return {
            "total_states": len(active),
            "total_transitions": len(self._transitions),
            "total_exchanges": len(self._exchanges),
            "anomalies": len(self._anomalies),
            "state_types": [s.state_type.value for s in active.values()],
        }

    # ── Persistence ──────────────────────────────────────────────────────

    def save(self) -> None:
        if not self._path:
            return
        data = {
            "states": {
                name: {
                    "name": s.name,
                    "state_type": s.state_type.value,
                    "indicators": [
                        {"type": i.indicator_type, "pattern": i.pattern, "confidence": i.confidence}
                        for i in s.indicators
                    ],
                    "entry_transitions": s.entry_transitions,
                    "exit_transitions": s.exit_transitions,
                    "accessible_endpoints": list(s.accessible_endpoints),
                    "denied_endpoints": list(s.denied_endpoints),
                    "observed_count": s.observed_count,
                }
                for name, s in self._states.items() if s.observed_count > 0
            },
            "transitions": {
                t_id: {
                    "transition_id": t.transition_id,
                    "from_state": t.from_state,
                    "to_state": t.to_state,
                    "trigger_method": t.trigger_method,
                    "trigger_endpoint": t.trigger_endpoint,
                    "observed_count": t.observed_count,
                }
                for t_id, t in self._transitions.items()
            },
            "anomalies": [
                {
                    "anomaly_type": a.anomaly_type,
                    "description": a.description,
                    "evidence": a.evidence,
                    "severity": a.severity,
                    "hypothesis": a.hypothesis,
                }
                for a in self._anomalies
            ],
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(data, indent=2))

    def _load(self) -> None:
        try:
            data = json.loads(self._path.read_text())
            for name, sd in data.get("states", {}).items():
                state = AppState(
                    name=sd["name"],
                    state_type=StateType(sd["state_type"]),
                    indicators=[
                        StateIndicator(i["type"], i["pattern"], i["confidence"])
                        for i in sd.get("indicators", [])
                    ],
                    entry_transitions=sd.get("entry_transitions", []),
                    exit_transitions=sd.get("exit_transitions", []),
                    accessible_endpoints=set(sd.get("accessible_endpoints", [])),
                    denied_endpoints=set(sd.get("denied_endpoints", [])),
                    observed_count=sd.get("observed_count", 0),
                )
                self._states[name] = state

            for t_id, td in data.get("transitions", {}).items():
                self._transitions[t_id] = Transition(
                    transition_id=td["transition_id"],
                    from_state=td["from_state"],
                    to_state=td["to_state"],
                    trigger_method=td["trigger_method"],
                    trigger_endpoint=td["trigger_endpoint"],
                    observed_count=td.get("observed_count", 0),
                )

            self._anomalies = [
                StateAnomaly(**a) for a in data.get("anomalies", [])
            ]
        except Exception as e:
            logger.warning(f"AppStateModel load failed: {e}")
