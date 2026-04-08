"""Core Ring — Control Primitives.

ACT  — Tool calling / action dispatch
GATE — Conditional logic (WAF detected? auth required?)
WAIT — Rate limiting, backoff, circuit breaker
ERR  — Error handling, retry with mutation
LOG  — Audit trail, session recording
CTX  — Context management, token optimization
MSG  — Inter-agent messaging
FB   — Feedback loop (learn from result -> update strategy)
SYNC — Agent synchronization
LOCK — Resource locking (one agent per endpoint)
RET  — Return findings to orchestrator
GO   — Proceed / continue to next phase
ASK  — Escalate to human (manual review queue)
FMT  — Output formatting
SUMM — Summarization for memory/reports
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.primitives")


@dataclass
class AuditEntry:
    timestamp: float
    primitive: str  # ACT, GATE, WAIT, etc.
    agent: str
    action: str
    details: dict = field(default_factory=dict)
    result: str = ""


class AuditLog:
    """LOG primitive — full audit trail for every action."""

    def __init__(self, log_file: str = ""):
        self.entries: list[AuditEntry] = []
        self.log_file = log_file

    def log(self, primitive: str, agent: str, action: str,
            details: dict | None = None, result: str = "") -> None:
        entry = AuditEntry(
            timestamp=time.time(),
            primitive=primitive,
            agent=agent,
            action=action,
            details=details or {},
            result=result,
        )
        self.entries.append(entry)
        logger.debug(f"[{primitive}] {agent}: {action}")

        if self.log_file:
            try:
                with open(self.log_file, "a") as f:
                    f.write(json.dumps({
                        "ts": entry.timestamp,
                        "p": primitive,
                        "agent": agent,
                        "action": action,
                        "details": details or {},
                        "result": result,
                    }) + "\n")
            except Exception:
                pass


class GateController:
    """GATE primitive — conditional logic for pipeline flow."""

    def __init__(self):
        self.gates: dict[str, bool] = {}

    def set_gate(self, name: str, value: bool) -> None:
        self.gates[name] = value

    def check(self, name: str, default: bool = True) -> bool:
        return self.gates.get(name, default)

    def consensus_gate(self, agreement: int, threshold: int) -> bool:
        return agreement >= threshold

    def confidence_gate(self, confidence: int, threshold: int) -> bool:
        return confidence >= threshold

    def human_review_gate(self) -> bool:
        """ASK primitive — always returns True (require human approval)."""
        return True


class ResourceLock:
    """LOCK primitive — one agent per endpoint."""

    def __init__(self):
        self._locks: dict[str, asyncio.Lock] = {}

    def get_lock(self, resource: str) -> asyncio.Lock:
        if resource not in self._locks:
            self._locks[resource] = asyncio.Lock()
        return self._locks[resource]

    async def acquire(self, resource: str) -> None:
        lock = self.get_lock(resource)
        await lock.acquire()

    def release(self, resource: str) -> None:
        if resource in self._locks and self._locks[resource].locked():
            self._locks[resource].release()


class MessageBus:
    """MSG primitive — inter-agent messaging."""

    def __init__(self):
        self._queues: dict[str, asyncio.Queue] = {}
        self._broadcast_handlers: list = []

    def get_queue(self, agent_name: str) -> asyncio.Queue:
        if agent_name not in self._queues:
            self._queues[agent_name] = asyncio.Queue()
        return self._queues[agent_name]

    async def send(self, to: str, message: dict) -> None:
        queue = self.get_queue(to)
        await queue.put(message)

    async def receive(self, agent_name: str, timeout: float = 1.0) -> dict | None:
        queue = self.get_queue(agent_name)
        try:
            return await asyncio.wait_for(queue.get(), timeout=timeout)
        except asyncio.TimeoutError:
            return None

    async def broadcast(self, message: dict) -> None:
        for queue in self._queues.values():
            await queue.put(message)


class ContextManager:
    """CTX primitive — context and token management."""

    def __init__(self, max_context_tokens: int = 100_000):
        self.max_tokens = max_context_tokens
        self._contexts: dict[str, list[dict]] = {}

    def get_context(self, agent_name: str) -> list[dict]:
        return self._contexts.get(agent_name, [])

    def update_context(self, agent_name: str, messages: list[dict]) -> list[dict]:
        self._contexts[agent_name] = messages
        return self._optimize(agent_name)

    def _optimize(self, agent_name: str) -> list[dict]:
        """Trim context if it's getting too large (rough estimate)."""
        messages = self._contexts.get(agent_name, [])
        total_chars = sum(len(str(m.get("content", ""))) for m in messages)
        estimated_tokens = total_chars // 4

        while estimated_tokens > self.max_tokens and len(messages) > 2:
            # Keep system prompt and last few messages
            messages.pop(1)
            total_chars = sum(len(str(m.get("content", ""))) for m in messages)
            estimated_tokens = total_chars // 4

        self._contexts[agent_name] = messages
        return messages
