"""Skill Store — Hermes-style reusable skill documents.

Stores successful attack patterns as skill documents that can be
recalled and applied to similar targets in future engagements.
"""

from __future__ import annotations

import json
import os
import time
from typing import Optional


class SkillStore:
    """Manages reusable attack skill documents."""

    def __init__(self, data_dir: str):
        self.skills_dir = os.path.join(data_dir, "skills")
        os.makedirs(self.skills_dir, exist_ok=True)
        self.index_path = os.path.join(self.skills_dir, "index.json")
        self.index: list[dict] = []
        self._load_index()

    def _load_index(self) -> None:
        if os.path.exists(self.index_path):
            try:
                with open(self.index_path) as f:
                    self.index = json.load(f)
            except (json.JSONDecodeError, Exception):
                self.index = []

    def _save_index(self) -> None:
        with open(self.index_path, "w") as f:
            json.dump(self.index, f, indent=2, default=str)

    def save_skill(self, name: str, vuln_class: str, description: str,
                   tech_stack: list[str] | None = None,
                   payload: str = "", waf_bypass: str = "",
                   success_indicators: list[str] | None = None) -> str:
        """Save a new skill document. Returns skill ID."""
        skill_id = f"{vuln_class.lower()}_{name.lower().replace(' ', '_')}_{int(time.time())}"

        skill = {
            "id": skill_id,
            "name": name,
            "vuln_class": vuln_class,
            "description": description,
            "tech_stack": tech_stack or [],
            "payload": payload,
            "waf_bypass": waf_bypass,
            "success_indicators": success_indicators or [],
            "created_at": time.time(),
            "usage_count": 0,
            "last_used": None,
        }

        # Save skill file
        skill_path = os.path.join(self.skills_dir, f"{skill_id}.json")
        with open(skill_path, "w") as f:
            json.dump(skill, f, indent=2)

        # Update index
        self.index.append({
            "id": skill_id,
            "name": name,
            "vuln_class": vuln_class,
            "tech_stack": tech_stack or [],
            "created_at": skill["created_at"],
        })
        self._save_index()

        return skill_id

    def get_skill(self, skill_id: str) -> dict | None:
        skill_path = os.path.join(self.skills_dir, f"{skill_id}.json")
        if os.path.exists(skill_path):
            with open(skill_path) as f:
                return json.load(f)
        return None

    def find_skills(self, vuln_class: str = "", tech: str = "") -> list[dict]:
        """Find relevant skills by vulnerability class and/or technology."""
        results = []
        for entry in self.index:
            if vuln_class and entry["vuln_class"].lower() != vuln_class.lower():
                continue
            if tech and not any(tech.lower() in t.lower() for t in entry.get("tech_stack", [])):
                continue
            skill = self.get_skill(entry["id"])
            if skill:
                results.append(skill)
        return results

    def record_usage(self, skill_id: str) -> None:
        skill_path = os.path.join(self.skills_dir, f"{skill_id}.json")
        if os.path.exists(skill_path):
            with open(skill_path) as f:
                skill = json.load(f)
            skill["usage_count"] = skill.get("usage_count", 0) + 1
            skill["last_used"] = time.time()
            with open(skill_path, "w") as f:
                json.dump(skill, f, indent=2)

    def get_all_skills(self) -> list[dict]:
        return [entry for entry in self.index]

    def get_count(self) -> int:
        return len(self.index)
