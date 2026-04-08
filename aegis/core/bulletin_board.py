"""Parallel Bulletin Board — Real-time findings sharing across concurrent specialists.

Inspired by LuaN1aoAgent's shared_findings list.

When 14 specialist agents run concurrently, each is isolated by default.
The bulletin board allows:
- SQLi agent discovers auth bypass → XSS agent immediately checks auth bypass paths
- SSRF agent finds internal IP range → IDOR agent focuses its walk on that range
- Auth bypass confirmed → all agents switch to elevated-privilege endpoints

This is the key mechanism that makes parallel exploitation smarter than
running 14 independent isolated agents.

Thread-safety: Uses asyncio.Lock for concurrent access from async agents.
The GIL protects list.append() in CPython but we use a lock for correctness.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

logger = logging.getLogger("aegis.bulletin_board")


@dataclass
class BulletinEntry:
    """A high-value finding published to the shared board."""
    entry_id: str
    source_agent: str          # Which specialist published this
    finding_type: str          # "vulnerability", "credential", "endpoint", "internal_host"
    summary: str               # Short human-readable description
    data: dict                 # Full structured data
    timestamp: float = field(default_factory=time.time)
    relevance_tags: list[str] = field(default_factory=list)
    consumed_by: list[str] = field(default_factory=list)


class BulletinBoard:
    """Thread-safe shared state for concurrent specialist agents.

    Agents publish high-value discoveries immediately.
    Other agents poll for relevant entries and adapt their strategies.

    Usage:
        board = BulletinBoard()

        # SQLi agent finds auth bypass
        board.publish(
            source="sqli_agent",
            finding_type="auth_bypass",
            summary="Admin auth bypass via SQL injection in /login",
            data={"endpoint": "/login", "payload": "' OR 1=1--"},
            tags=["auth", "admin", "sqli"],
        )

        # IDOR agent checks for relevant new info
        relevant = board.get_relevant(["auth", "admin"], consumed_by="idor_agent")
        for entry in relevant:
            # IDOR agent now knows about the auth bypass and can test admin endpoints
    """

    def __init__(self):
        self._entries: list[BulletinEntry] = []
        self._lock = asyncio.Lock()
        self._subscribers: dict[str, list[Callable]] = {}
        self._counter = 0

    async def publish(self, source_agent: str, finding_type: str,
                      summary: str, data: dict,
                      tags: Optional[list[str]] = None) -> str:
        """Publish a finding to the board. Returns the entry_id."""
        async with self._lock:
            self._counter += 1
            entry = BulletinEntry(
                entry_id=f"bb-{self._counter:04d}",
                source_agent=source_agent,
                finding_type=finding_type,
                summary=summary,
                data=data,
                relevance_tags=tags or [],
            )
            self._entries.append(entry)
            logger.info(f"[BOARD] {source_agent} published: {summary[:80]}")

            # Notify subscribers
            for tag in entry.relevance_tags:
                for callback in self._subscribers.get(tag, []):
                    try:
                        asyncio.create_task(callback(entry))
                    except Exception:
                        pass

        return entry.entry_id

    def get_relevant(self, tags: list[str],
                     consumed_by: str,
                     finding_types: Optional[list[str]] = None) -> list[BulletinEntry]:
        """Get entries relevant to the given tags, marking as consumed.

        Args:
            tags: Relevance tags to filter by (OR match)
            consumed_by: Agent name marking these as consumed
            finding_types: Optional type filter

        Returns:
            List of relevant entries not yet consumed by this agent
        """
        relevant = []
        for entry in self._entries:
            # Skip if already consumed by this agent
            if consumed_by in entry.consumed_by:
                continue
            # Skip if published by this agent (no self-notifications)
            if entry.source_agent == consumed_by:
                continue
            # Type filter
            if finding_types and entry.finding_type not in finding_types:
                continue
            # Tag match (OR)
            if not tags or any(t in entry.relevance_tags for t in tags):
                entry.consumed_by.append(consumed_by)
                relevant.append(entry)

        return relevant

    def get_credentials(self) -> list[dict]:
        """Get any discovered credentials from the board."""
        creds = []
        for entry in self._entries:
            if entry.finding_type == "credential":
                creds.append(entry.data)
        return creds

    def get_internal_hosts(self) -> list[str]:
        """Get internal hosts/IPs discovered via SSRF or other means."""
        hosts = []
        for entry in self._entries:
            if entry.finding_type == "internal_host":
                hosts.extend(entry.data.get("hosts", []))
        return list(set(hosts))

    def get_confirmed_auth_bypasses(self) -> list[dict]:
        """Get confirmed authentication bypass techniques."""
        bypasses = []
        for entry in self._entries:
            if entry.finding_type in ("auth_bypass", "vulnerability") and \
               "auth" in entry.relevance_tags:
                bypasses.append({
                    "endpoint": entry.data.get("endpoint", ""),
                    "method": entry.data.get("method", ""),
                    "payload": entry.data.get("payload", ""),
                    "description": entry.summary,
                })
        return bypasses

    def get_privileged_endpoints(self) -> list[str]:
        """Get admin/privileged endpoints discovered during the hunt."""
        endpoints = []
        for entry in self._entries:
            if "admin" in entry.relevance_tags or "privileged" in entry.relevance_tags:
                ep = entry.data.get("endpoint", "")
                if ep:
                    endpoints.append(ep)
        return list(set(endpoints))

    def subscribe(self, tag: str, callback: Callable) -> None:
        """Subscribe to entries with a specific tag for real-time notification."""
        if tag not in self._subscribers:
            self._subscribers[tag] = []
        self._subscribers[tag].append(callback)

    def summarize(self) -> dict:
        """Return a summary of all board entries for logging."""
        return {
            "total_entries": len(self._entries),
            "by_type": {
                t: sum(1 for e in self._entries if e.finding_type == t)
                for t in set(e.finding_type for e in self._entries)
            },
            "by_agent": {
                a: sum(1 for e in self._entries if e.source_agent == a)
                for a in set(e.source_agent for e in self._entries)
            },
        }

    def get_context_for_agent(self, agent_name: str,
                               tags: Optional[list[str]] = None) -> str:
        """Format board state as LLM-readable context for an agent."""
        relevant = self.get_relevant(tags or [], consumed_by=agent_name)
        if not relevant:
            return ""

        lines = ["\n=== REAL-TIME FINDINGS FROM OTHER SPECIALISTS ==="]
        lines.append("Adapt your strategy based on these concurrent discoveries:\n")
        for entry in relevant[:10]:
            lines.append(f"[{entry.source_agent.upper()}] {entry.summary}")
            if entry.data.get("endpoint"):
                lines.append(f"  Endpoint: {entry.data['endpoint']}")
            if entry.data.get("payload"):
                lines.append(f"  Payload: {entry.data['payload'][:100]}")
            lines.append("")
        return "\n".join(lines)
