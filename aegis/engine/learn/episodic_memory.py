"""Episodic Memory — Stores full causal episode traces.

Unlike HuntJournal (flat JSONL of actions), this stores CAUSAL EPISODES:

    Episode: "XSS Discovery on target.com/search"
    ┌──────────────────────────────────────────────────────────┐
    │ 1. [OBSERVE] Recon found /search?q= with reflection      │
    │ 2. [HYPOTHESIZE] XSS via 'q' param in html_body context  │
    │ 3. [TEST] Sent <script>alert(1)</script> → WAF blocked   │
    │ 4. [ADAPT] Mutated to <svg onload=alert(1)>              │
    │ 5. [TEST] Sent SVG payload → reflected in response       │
    │ 6. [VALIDATE] Replay harness: 3/3 trials confirmed       │
    │ 7. [OUTCOME] Confirmed reflected XSS, severity: HIGH     │
    │                                                          │
    │ Context:  WAF=Cloudflare, tech=Express, encoding=none    │
    │ Duration: 45s                                            │
    │ Key insight: SVG bypassed Cloudflare WAF                 │
    └──────────────────────────────────────────────────────────┘

This enables:
- Replaying successful attack strategies on new targets
- Understanding WHY something worked (the full reasoning chain)
- Learning which mutations succeed against which WAFs
- Training the hypothesis ranker with real outcomes
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

logger = logging.getLogger("aegis.memory.episodic")


class ActionType(str, Enum):
    OBSERVE = "observe"           # Passive observation
    HYPOTHESIZE = "hypothesize"   # Formed a hypothesis
    TEST = "test"                 # Active testing
    ADAPT = "adapt"               # Changed approach after failure
    VALIDATE = "validate"         # Validation step
    OUTCOME = "outcome"           # Final outcome


class OutcomeType(str, Enum):
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    BLOCKED = "blocked"           # WAF/rate-limit blocked
    TIMEOUT = "timeout"
    ERROR = "error"
    PARTIAL = "partial"           # Partially confirmed


@dataclass
class EpisodeStep:
    """A single step in an episode."""
    step_number: int
    action_type: ActionType
    description: str
    data: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    duration_ms: float = 0.0

    def to_dict(self) -> dict:
        return {
            "step": self.step_number,
            "action": self.action_type.value,
            "description": self.description,
            "data": self.data,
            "ts": self.timestamp,
            "duration_ms": round(self.duration_ms, 1),
        }


@dataclass
class Episode:
    """A complete episode — the full story of one hypothesis from start to finish."""
    episode_id: str
    title: str
    target: str
    vuln_type: str = ""
    endpoint: str = ""
    parameter: str = ""
    hypothesis_id: str = ""
    steps: list[EpisodeStep] = field(default_factory=list)
    outcome: OutcomeType = OutcomeType.REFUTED
    severity: str = ""
    context: dict = field(default_factory=dict)  # WAF, tech stack, encoding, etc.
    key_insights: list[str] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    total_duration_s: float = 0.0

    @property
    def step_count(self) -> int:
        return len(self.steps)

    @property
    def was_successful(self) -> bool:
        return self.outcome in (OutcomeType.CONFIRMED, OutcomeType.PARTIAL)

    @property
    def was_blocked(self) -> bool:
        return self.outcome == OutcomeType.BLOCKED

    def add_step(self, action: ActionType, description: str, **data) -> None:
        """Add a step to this episode."""
        self.steps.append(EpisodeStep(
            step_number=len(self.steps) + 1,
            action_type=action,
            description=description,
            data=data,
        ))

    def close(self, outcome: OutcomeType, severity: str = "",
              insights: list[str] = None) -> None:
        """Close the episode with a final outcome."""
        self.outcome = outcome
        self.severity = severity
        self.finished_at = time.time()
        self.total_duration_s = self.finished_at - self.started_at
        if insights:
            self.key_insights.extend(insights)

    def to_dict(self) -> dict:
        return {
            "episode_id": self.episode_id,
            "title": self.title,
            "target": self.target,
            "vuln_type": self.vuln_type,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "hypothesis_id": self.hypothesis_id,
            "steps": [s.to_dict() for s in self.steps],
            "outcome": self.outcome.value,
            "severity": self.severity,
            "context": self.context,
            "key_insights": self.key_insights,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "total_duration_s": round(self.total_duration_s, 1),
        }

    def to_summary(self) -> str:
        """One-line summary for quick reference."""
        icon = "✅" if self.was_successful else "❌" if self.outcome == OutcomeType.REFUTED else "🚫"
        return (
            f"{icon} {self.title} ({self.vuln_type}) — "
            f"{self.step_count} steps, {self.total_duration_s:.0f}s"
        )


class EpisodicMemory:
    """Stores and retrieves full episode traces for learning.

    Usage:
        memory = EpisodicMemory(data_dir)
        
        # Start a new episode
        ep = memory.start_episode("XSS hunt on /search", "target.com",
                                   vuln_type="xss", endpoint="/search")
        ep.add_step(ActionType.OBSERVE, "Found reflection in q param")
        ep.add_step(ActionType.TEST, "Sent alert payload", payload="<script>...")
        ep.close(OutcomeType.CONFIRMED, severity="high",
                 insights=["SVG onload bypasses Cloudflare"])
        memory.save_episode(ep)
        
        # Query past episodes
        successful = memory.get_successful_episodes(vuln_type="xss")
        blocked = memory.get_blocked_episodes(waf="cloudflare")
        strategies = memory.get_winning_strategies(vuln_type="xss", tech="express")
    """

    def __init__(self, data_dir: str = ""):
        self._episodes: dict[str, Episode] = {}
        self._active: dict[str, Episode] = {}  # Currently in-progress episodes
        self._data_dir = data_dir
        self._path = Path(data_dir) / "episodic_memory.jsonl" if data_dir else None

        if self._path and self._path.exists():
            self._load()

    # ── Episode management ───────────────────────────────────────────────

    def start_episode(self, title: str, target: str,
                       vuln_type: str = "", endpoint: str = "",
                       parameter: str = "", hypothesis_id: str = "",
                       context: dict = None) -> Episode:
        """Start a new episode and return it for step tracking."""
        ep = Episode(
            episode_id=f"ep-{uuid.uuid4().hex[:8]}",
            title=title,
            target=target,
            vuln_type=vuln_type,
            endpoint=endpoint,
            parameter=parameter,
            hypothesis_id=hypothesis_id,
            context=context or {},
        )
        self._active[ep.episode_id] = ep
        return ep

    def save_episode(self, episode: Episode) -> None:
        """Save a completed episode to persistent storage."""
        self._episodes[episode.episode_id] = episode
        self._active.pop(episode.episode_id, None)

        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with open(self._path, "a") as f:
                f.write(json.dumps(episode.to_dict(), default=str) + "\n")

    def get_episode(self, episode_id: str) -> Optional[Episode]:
        return self._episodes.get(episode_id) or self._active.get(episode_id)

    # ── Query ────────────────────────────────────────────────────────────

    def get_all_episodes(self) -> list[Episode]:
        return list(self._episodes.values())

    def get_successful_episodes(self, vuln_type: str = "",
                                  target: str = "",
                                  tech: str = "") -> list[Episode]:
        """Get episodes that resulted in confirmed findings."""
        results = []
        for ep in self._episodes.values():
            if not ep.was_successful:
                continue
            if vuln_type and vuln_type.lower() not in ep.vuln_type.lower():
                continue
            if target and target.lower() not in ep.target.lower():
                continue
            if tech and tech.lower() not in str(ep.context.get("tech_stack", [])).lower():
                continue
            results.append(ep)
        return results

    def get_blocked_episodes(self, waf: str = "") -> list[Episode]:
        """Get episodes blocked by WAF or security controls."""
        results = []
        for ep in self._episodes.values():
            if not ep.was_blocked:
                continue
            if waf and waf.lower() not in str(ep.context.get("waf", "")).lower():
                continue
            results.append(ep)
        return results

    def get_failed_episodes(self, vuln_type: str = "") -> list[Episode]:
        """Get episodes that were refuted."""
        results = []
        for ep in self._episodes.values():
            if ep.outcome != OutcomeType.REFUTED:
                continue
            if vuln_type and vuln_type.lower() not in ep.vuln_type.lower():
                continue
            results.append(ep)
        return results

    # ── Strategy extraction ──────────────────────────────────────────────

    def get_winning_strategies(self, vuln_type: str = "",
                                 tech: str = "",
                                 waf: str = "") -> list[dict]:
        """Extract successful attack strategies for reuse.

        Returns the step sequences from successful episodes matching the filter.
        """
        strategies = []
        successful = self.get_successful_episodes(vuln_type=vuln_type, tech=tech)

        for ep in successful:
            if waf and waf.lower() not in str(ep.context.get("waf", "")).lower():
                continue

            # Extract the action sequence
            steps_summary = []
            for step in ep.steps:
                steps_summary.append({
                    "action": step.action_type.value,
                    "description": step.description,
                })

            strategies.append({
                "episode_id": ep.episode_id,
                "vuln_type": ep.vuln_type,
                "target": ep.target,
                "endpoint": ep.endpoint,
                "context": ep.context,
                "steps": steps_summary,
                "key_insights": ep.key_insights,
                "severity": ep.severity,
                "duration_s": ep.total_duration_s,
            })

        # Sort by recency
        strategies.sort(key=lambda s: self._episodes.get(
            s["episode_id"], Episode(episode_id="", title="", target="")
        ).finished_at, reverse=True)

        return strategies

    def get_successful_patterns(self, limit: int = 20) -> list[dict]:
        """Return patterns from successful episodes for steering recon ranking.

        Each pattern is a dict with 'vuln_type', 'endpoint_pattern', 'tech',
        and 'key_insights' — compatible with PatternDB entries used by ReconRanker.
        """
        import re as _re
        patterns = []
        for ep in sorted(
            self._episodes.values(),
            key=lambda e: e.finished_at,
            reverse=True,
        ):
            if not ep.was_successful:
                continue
            # Generalise endpoint to a pattern by replacing numeric IDs
            ep_pattern = _re.sub(r"/\d+", "/{id}", ep.endpoint)
            patterns.append({
                "vuln_type": ep.vuln_type,
                "endpoint_pattern": ep_pattern,
                "tech": ep.context.get("tech", ""),
                "key_insights": ep.key_insights,
                "source": "episodic_memory",
            })
            if len(patterns) >= limit:
                break
        return patterns

    def get_waf_bypass_insights(self, waf: str) -> list[str]:
        """Get all insights about bypassing a specific WAF."""
        insights = []
        for ep in self._episodes.values():
            if not ep.was_successful:
                continue
            ep_waf = str(ep.context.get("waf", "")).lower()
            if waf.lower() in ep_waf:
                insights.extend(ep.key_insights)
                # Also look for ADAPT steps (mutations that worked)
                for step in ep.steps:
                    if step.action_type == ActionType.ADAPT:
                        insights.append(f"Mutation that worked: {step.description}")
        return list(set(insights))

    # ── Statistics ───────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        total = len(self._episodes)
        successful = sum(1 for ep in self._episodes.values() if ep.was_successful)
        blocked = sum(1 for ep in self._episodes.values() if ep.was_blocked)
        refuted = sum(1 for ep in self._episodes.values() if ep.outcome == OutcomeType.REFUTED)

        vuln_types: dict[str, int] = defaultdict(int)
        for ep in self._episodes.values():
            if ep.was_successful and ep.vuln_type:
                vuln_types[ep.vuln_type] += 1

        return {
            "total_episodes": total,
            "active_episodes": len(self._active),
            "successful": successful,
            "refuted": refuted,
            "blocked": blocked,
            "success_rate": successful / total if total else 0.0,
            "top_vuln_types": dict(sorted(vuln_types.items(), key=lambda x: x[1], reverse=True)[:5]),
        }

    def to_llm_context(self, limit: int = 10) -> str:
        """Render recent episodes as LLM context."""
        lines = [f"=== EPISODIC MEMORY ({len(self._episodes)} episodes) ==="]

        # Recent successful
        recent = sorted(self._episodes.values(),
                        key=lambda e: e.finished_at, reverse=True)[:limit]

        for ep in recent:
            lines.append(f"\n{ep.to_summary()}")
            if ep.key_insights:
                for insight in ep.key_insights[:2]:
                    lines.append(f"  💡 {insight}")

        stats = self.get_stats()
        lines.append(f"\nSuccess rate: {stats['success_rate']:.0%}")
        if stats["top_vuln_types"]:
            top = ", ".join(f"{k}({v})" for k, v in stats["top_vuln_types"].items())
            lines.append(f"Confirmed vuln types: {top}")

        return "\n".join(lines)

    # ── Persistence ──────────────────────────────────────────────────────

    def _load(self) -> None:
        try:
            with open(self._path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    data = json.loads(line)
                    ep = Episode(
                        episode_id=data["episode_id"],
                        title=data["title"],
                        target=data["target"],
                        vuln_type=data.get("vuln_type", ""),
                        endpoint=data.get("endpoint", ""),
                        parameter=data.get("parameter", ""),
                        hypothesis_id=data.get("hypothesis_id", ""),
                        outcome=OutcomeType(data.get("outcome", "refuted")),
                        severity=data.get("severity", ""),
                        context=data.get("context", {}),
                        key_insights=data.get("key_insights", []),
                        started_at=data.get("started_at", 0),
                        finished_at=data.get("finished_at", 0),
                        total_duration_s=data.get("total_duration_s", 0),
                    )
                    for sd in data.get("steps", []):
                        ep.steps.append(EpisodeStep(
                            step_number=sd["step"],
                            action_type=ActionType(sd["action"]),
                            description=sd["description"],
                            data=sd.get("data", {}),
                            timestamp=sd.get("ts", 0),
                        ))
                    self._episodes[ep.episode_id] = ep
        except Exception as e:
            logger.warning(f"EpisodicMemory load failed: {e}")
