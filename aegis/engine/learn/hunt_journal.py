"""Hunt Journal — persistent memory across all engagements.

Includes:
- HuntJournal: append-only JSONL action log
- PatternDB: successful exploitation patterns indexed by vuln class + tech stack
- AuditLog: compliance-grade request logging
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field


@dataclass
class JournalEntry:
    timestamp: float
    agent: str
    action: str
    details: dict
    session_id: str = ""


@dataclass
class Pattern:
    vuln_class: str
    tech_stack: list[str]
    payload: str
    endpoint_pattern: str
    waf_bypass: str
    success_count: int
    last_used: float
    notes: str = ""


class HuntJournal:
    """Append-only journal of all hunting actions across engagements."""

    def __init__(self, data_dir: str):
        self.journal_path = os.path.join(data_dir, "hunt_journal.jsonl")
        self.pattern_path = os.path.join(data_dir, "patterns.json")
        os.makedirs(data_dir, exist_ok=True)

    def log_action(self, agent: str, action: str, details: dict,
                   session_id: str = "") -> None:
        entry = JournalEntry(
            timestamp=time.time(),
            agent=agent,
            action=action,
            details=details,
            session_id=session_id,
        )
        with open(self.journal_path, "a") as f:
            f.write(json.dumps({
                "ts": entry.timestamp,
                "agent": entry.agent,
                "action": entry.action,
                "details": entry.details,
                "session": entry.session_id,
            }, default=str) + "\n")

    def get_recent(self, limit: int = 50) -> list[dict]:
        if not os.path.exists(self.journal_path):
            return []
        entries = []
        with open(self.journal_path) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return entries[-limit:]

    def search(self, query: str) -> list[dict]:
        """Simple text search across journal entries."""
        if not os.path.exists(self.journal_path):
            return []
        results = []
        query_lower = query.lower()
        with open(self.journal_path) as f:
            for line in f:
                if query_lower in line.lower():
                    try:
                        results.append(json.loads(line.strip()))
                    except json.JSONDecodeError:
                        continue
        return results


class PatternDB:
    """Database of successful exploitation patterns."""

    def __init__(self, data_dir: str):
        self.path = os.path.join(data_dir, "patterns.json")
        self.patterns: list[dict] = []
        self._load()

    def _load(self) -> None:
        if os.path.exists(self.path):
            try:
                with open(self.path) as f:
                    self.patterns = json.load(f)
            except (json.JSONDecodeError, Exception):
                self.patterns = []

    def save(self) -> None:
        with open(self.path, "w") as f:
            json.dump(self.patterns, f, indent=2, default=str)

    def add_pattern(self, vuln_class: str, tech_stack: list[str],
                    payload: str, endpoint_pattern: str = "",
                    waf_bypass: str = "", notes: str = "") -> None:
        # Check for existing similar pattern
        for p in self.patterns:
            if p["vuln_class"] == vuln_class and p["payload"] == payload:
                p["success_count"] = p.get("success_count", 0) + 1
                p["last_used"] = time.time()
                self.save()
                return

        self.patterns.append({
            "vuln_class": vuln_class,
            "tech_stack": tech_stack,
            "payload": payload,
            "endpoint_pattern": endpoint_pattern,
            "waf_bypass": waf_bypass,
            "success_count": 1,
            "last_used": time.time(),
            "notes": notes,
        })
        self.save()

    def get_patterns(self, vuln_class: str = "", tech: str = "") -> list[dict]:
        results = self.patterns
        if vuln_class:
            results = [p for p in results if p["vuln_class"].lower() == vuln_class.lower()]
        if tech:
            results = [p for p in results
                       if any(tech.lower() in t.lower() for t in p.get("tech_stack", []))]
        return sorted(results, key=lambda p: p.get("success_count", 0), reverse=True)
