"""SemanticLearner - synthesizes reusable attack rules from successful episodes.

Role: Primary Runtime.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class AttackRule:
    rule_id: str
    name: str
    condition: dict
    action: dict
    expected_outcome: str
    confidence: float
    source_episodes: list[str] = field(default_factory=list)
    times_applied: int = 0
    times_confirmed: int = 0


class SemanticLearner:
    def __init__(self, episodic_memory, failure_taxonomy, technique_genealogy, data_dir: str):
        self.episodic_memory = episodic_memory
        self.failure_taxonomy = failure_taxonomy
        self.technique_genealogy = technique_genealogy
        self._path = Path(data_dir) / "attack_rules.jsonl" if data_dir else None
        self._rules: dict[str, AttackRule] = {}
        self._fingerprint_index: dict[str, str] = {}
        if self._path and self._path.exists():
            self._load()

    def synthesize(self, min_episodes: int = 3) -> list[AttackRule]:
        episodes = self.episodic_memory.get_successful_episodes()
        clusters = self._cluster_episodes(episodes)
        new_rules: list[AttackRule] = []
        for cluster in clusters:
            if len(cluster) < min_episodes:
                continue
            rule = self._extract_pattern(cluster)
            if not rule:
                continue
            fp = self._rule_fingerprint(rule)
            existing = self._fingerprint_index.get(fp)
            if existing and existing in self._rules:
                old = self._rules[existing]
                old.source_episodes = list(set(old.source_episodes + rule.source_episodes))
                old.confidence = min(0.95, 0.5 + (len(old.source_episodes) * 0.1))
                self._rewrite_rules()
                new_rules.append(old)
            else:
                self._rules[rule.rule_id] = rule
                self._fingerprint_index[fp] = rule.rule_id
                self._persist(rule)
                new_rules.append(rule)

        self._apply_confidence_decay()
        return new_rules

    @staticmethod
    def _rule_fingerprint(rule: AttackRule) -> str:
        cond = rule.condition or {}
        act = rule.action or {}
        return f"{act.get('vuln_type','')}-{cond.get('endpoint_pattern','')}-{'-'.join(sorted(cond.get('tech_stack', [])))}"

    def _apply_confidence_decay(self, decay_factor: float = 0.95, min_confidence: float = 0.1) -> None:
        """Rules not confirmed recently lose confidence each synthesis cycle."""
        changed = False
        for rule in self._rules.values():
            if rule.times_applied > 0 and rule.times_confirmed == 0:
                rule.confidence = max(min_confidence, rule.confidence * decay_factor)
                changed = True
            elif rule.times_applied > rule.times_confirmed * 3:
                rule.confidence = max(min_confidence, rule.confidence * decay_factor)
                changed = True
        if changed:
            self._rewrite_rules()

    def _rewrite_rules(self) -> None:
        """Rewrite the full rules file (for dedup/update operations)."""
        if not self._path:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._path, "w", encoding="utf-8") as f:
            for rule in self._rules.values():
                f.write(json.dumps(asdict(rule), default=str) + "\n")

    def get_rules_for_target(self, tech_stack, endpoints) -> list[AttackRule]:
        endpoint_text = " ".join(endpoints or [])
        out = []
        for rule in self._rules.values():
            cond = rule.condition or {}
            stack = cond.get("tech_stack", [])
            pat = cond.get("endpoint_pattern", "")
            if stack and not any(s in (tech_stack or []) for s in stack):
                continue
            if pat and pat.replace("{resource}", "") not in endpoint_text:
                continue
            out.append(rule)
        return out

    def record_rule_outcome(self, rule_id: str, confirmed: bool) -> None:
        rule = self._rules.get(rule_id)
        if not rule:
            return
        rule.times_applied += 1
        if confirmed:
            rule.times_confirmed += 1
        self._persist(rule)

    def _cluster_episodes(self, episodes) -> list[list]:
        buckets: dict[tuple, list] = {}
        for ep in episodes:
            key = (
                (ep.vuln_type or "unknown").lower(),
                self._generalize_endpoint(ep.endpoint or ""),
                tuple(sorted(ep.context.get("tech_stack", []))) if isinstance(ep.context, dict) else tuple(),
            )
            buckets.setdefault(key, []).append(ep)
        return list(buckets.values())

    def _extract_pattern(self, episode_cluster) -> Optional[AttackRule]:
        if not episode_cluster:
            return None
        vuln_type = (episode_cluster[0].vuln_type or "generic").lower()
        endpoint = self._generalize_endpoint(episode_cluster[0].endpoint or "")
        tech_stack = []
        for ep in episode_cluster:
            ctx = ep.context if isinstance(ep.context, dict) else {}
            tech_stack.extend(ctx.get("tech_stack", []))
        condition = self._extract_conditions(episode_cluster)
        action = self._extract_action(episode_cluster)
        rid = f"rule-{uuid.uuid4().hex[:8]}"
        return AttackRule(
            rule_id=rid,
            name=f"{vuln_type}-{endpoint or 'generic'}",
            condition={**condition, "tech_stack": sorted(set(tech_stack)), "endpoint_pattern": endpoint},
            action={**action, "vuln_type": vuln_type},
            expected_outcome="confirmed_vulnerability",
            confidence=min(0.95, 0.5 + (len(episode_cluster) * 0.1)),
            source_episodes=[ep.episode_id for ep in episode_cluster],
        )

    def _generalize_endpoint(self, endpoint) -> str:
        if not endpoint:
            return ""
        endpoint = re.sub(r"/\d+", "/{id}", endpoint)
        endpoint = re.sub(r"/[0-9a-fA-F-]{8,}", "/{id}", endpoint)
        endpoint = re.sub(r"/([a-zA-Z]+)s(?=/|\?|$)", r"/{resource}", endpoint)
        return endpoint

    def _extract_conditions(self, episodes) -> dict:
        has_id = any("{id}" in self._generalize_endpoint(ep.endpoint or "") for ep in episodes)
        return {"has_id_param": has_id}

    def _extract_action(self, episodes) -> dict:
        payloads = []
        for ep in episodes:
            for step in ep.steps:
                if isinstance(step.data, dict) and step.data.get("payload"):
                    payloads.append(step.data["payload"])
        payload = payloads[0] if payloads else ""
        return {"test": "replay_successful_pattern", "payload_template": payload}

    def integrate_failure_taxonomy(self) -> list[dict]:
        patterns = self.failure_taxonomy.get_failure_patterns()
        rules = []
        for p in patterns:
            if p.count < 3:
                continue
            rules.append({
                "type": "skip_rule",
                "vuln_type": p.vuln_type,
                "level": p.level.value,
                "reason": p.common_root_cause or "repeated failure pattern",
                "weight": min(0.8, p.count / 10.0),
            })
        return rules

    def _persist(self, rule: AttackRule) -> None:
        if not self._path:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._path, "a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(rule), default=str) + "\n")

    def _load(self) -> None:
        if not self._path:
            return
        with open(self._path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                rule = AttackRule(**data)
                self._rules[rule.rule_id] = rule
                fp = self._rule_fingerprint(rule)
                self._fingerprint_index[fp] = rule.rule_id
