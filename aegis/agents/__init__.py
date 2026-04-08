"""AEGIS Agent Framework — BaseAgent with ReACT loop + LoopDetector."""

from __future__ import annotations

import json
import logging
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.agents")


@dataclass
class AgentResult:
    agent_name: str
    success: bool
    findings: list[dict] = field(default_factory=list)
    data: dict = field(default_factory=dict)
    iterations: int = 0
    duration: float = 0.0
    error: str = ""


class LoopDetector:
    """Detects and breaks infinite tool-calling loops."""

    def __init__(self, max_repeats: int = 3, window: int = 6):
        self.max_repeats = max_repeats
        self.window = window
        self.history: list[str] = []

    def record(self, action: str) -> None:
        self.history.append(action)

    def is_looping(self) -> bool:
        if len(self.history) < self.window:
            return False
        recent = self.history[-self.window:]
        # Check if same action repeated
        from collections import Counter
        counts = Counter(recent)
        return any(c >= self.max_repeats for c in counts.values())

    def reset(self) -> None:
        self.history.clear()


class BaseAgent(ABC):
    """Abstract base for all AEGIS agents.

    Implements the ReACT loop:
      REASON → ACT → OBSERVE → REPEAT
    """

    def __init__(self, llm_router, tool_runner, config, audit_log=None):
        self.llm_router = llm_router
        self.tool_runner = tool_runner
        self.config = config
        self.audit_log = audit_log
        self.loop_detector = LoopDetector()
        self.max_iterations = config.max_agent_iterations
        # Scope enforcer — agents use this to gate probing/requests
        self._scope = None
        self.context_compressor = None
        # Native HTTP engine — auto-feeds world model on every exchange
        self.http_engine = None
        # World model reference — for agents that need structured target knowledge
        self.world_model = None
        # Learning memory context — injected by orchestrator for steering
        self._learning_context = ""

    # ── Native HTTP helpers — used by all specialists ────────────────────

    async def _native_request(self, url: str, method: str = "GET",
                                headers: dict = None, body: str = "",
                                timeout: int = 15) -> dict:
        """Send an HTTP request via native HTTPEngine.

        Returns dict with: status_code, headers, body, response_time_ms.
        Every request auto-feeds the world model when http_engine is available.
        Returns error dict (status_code=0, error='no_http_engine') if no engine —
        never falls back to subprocess curl.
        """
        headers = headers or {}

        if self.http_engine:
            try:
                from aegis.core.http_engine import HTTPRequest
                request = HTTPRequest(
                    method=method.upper(), url=url,
                    headers=headers, body=body, timeout=timeout,
                )
                resp = await self.http_engine.send(request)
                return {
                    "status_code": resp.status_code,
                    "headers": resp.headers,
                    "body": resp.body,
                    "response_time_ms": resp.response_time_ms,
                    "error": resp.error,
                }
            except Exception as exc:
                return {
                    "status_code": 0, "headers": {}, "body": "",
                    "response_time_ms": 0, "error": str(exc),
                }

        return {
            "status_code": 0, "headers": {}, "body": "",
            "response_time_ms": 0, "error": "no_http_engine",
        }

    async def _native_request_as(self, role: str, url: str,
                                    method: str = "GET",
                                    headers: dict = None,
                                    body: str = "",
                                    timeout: int = 15) -> dict:
        """Send request as a specific auth role via SessionManager.

        Uses http_engine.send_as() which auto-applies session cookies/tokens
        and feeds world_model.observe_access() for auth boundary mapping.
        Falls back to _native_request with manual auth header if no engine.
        """
        if self.http_engine:
            try:
                from aegis.core.http_engine import HTTPRequest
                request = HTTPRequest(
                    method=method.upper(), url=url,
                    headers=headers or {}, body=body, timeout=timeout,
                )
                resp = await self.http_engine.send_as(role, request)
                return {
                    "status_code": resp.status_code,
                    "headers": resp.headers,
                    "body": resp.body,
                    "response_time_ms": resp.response_time_ms,
                    "error": resp.error,
                }
            except Exception:
                pass

        # Fallback: no role-awareness, just send normally
        return await self._native_request(url, method, headers, body, timeout)

    @property
    def scope(self):
        """Lazy-init scope enforcer from config domains."""
        if self._scope is None:
            from aegis.core.scope import ScopeEnforcer
            all_domains = []
            for t in self.config.targets:
                all_domains.extend(t.domains)
            self._scope = ScopeEnforcer(all_domains)
        return self._scope

    @property
    @abstractmethod
    def name(self) -> str:
        ...

    @property
    @abstractmethod
    def system_prompt(self) -> str:
        ...

    @abstractmethod
    def get_tools(self) -> list[dict]:
        """Return OpenAI function-calling tool definitions."""
        ...

    @abstractmethod
    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        """Execute a tool call and return the result string."""
        ...

    def extract_findings(self, content: str) -> list[dict]:
        """Extract structured findings from LLM output."""
        findings = []
        try:
            # Try to find JSON blocks in the response
            json_pattern = re.compile(r'```json\s*(.*?)\s*```', re.DOTALL)
            matches = json_pattern.findall(content)
            for match in matches:
                try:
                    data = json.loads(match)
                    if isinstance(data, list):
                        findings.extend(data)
                    elif isinstance(data, dict):
                        if "findings" in data:
                            findings.extend(data["findings"])
                        else:
                            findings.append(data)
                except json.JSONDecodeError:
                    continue

            # Try raw JSON parse if no code blocks found
            if not findings:
                try:
                    data = json.loads(content)
                    if isinstance(data, list):
                        findings = data
                    elif isinstance(data, dict) and "findings" in data:
                        findings = data["findings"]
                except json.JSONDecodeError:
                    pass
        except Exception:
            pass

        return findings

    async def _maybe_compress_messages(self, messages: list[dict]) -> list[dict]:
        """Use the configured context compressor when the chat history grows too large."""
        compressor = self.context_compressor
        if compressor is None:
            return messages

        try:
            if not compressor.needs_compression(messages):
                return messages

            hypotheses = compressor.extract_hypotheses(messages)
            compressed = await compressor.compress(messages, hypotheses=hypotheses)

            if self.audit_log:
                self.audit_log.log(
                    "CTX",
                    self.name,
                    "compress_context",
                    {
                        "before_messages": len(messages),
                        "after_messages": len(compressed),
                        "hypotheses": len(hypotheses),
                    },
                )

            return compressed
        except Exception as e:
            logger.debug(f"[{self.name}] Context compression failed: {e}")
            return messages

    async def run(self, context: dict) -> AgentResult:
        """Execute the ReACT loop."""
        start_time = time.time()
        self.loop_detector.reset()

        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": json.dumps(context, indent=2, default=str)},
        ]

        tools = self.get_tools()
        iterations = 0
        all_findings: list[dict] = []

        for iteration in range(self.max_iterations):
            iterations = iteration + 1

            # REASON: Ask LLM what to do next
            try:
                messages = await self._maybe_compress_messages(messages)
                response = await self.llm_router.complete(
                    agent_name=self.name,
                    messages=messages,
                    tools=tools if tools else None,
                    temperature=0.4,
                )
            except Exception as e:
                logger.error(f"[{self.name}] LLM error: {e}")
                return AgentResult(
                    agent_name=self.name, success=False,
                    error=str(e), iterations=iterations,
                    duration=time.time() - start_time,
                )

            # Check if done (no tool calls)
            if not response.tool_calls:
                findings = self.extract_findings(response.content)
                all_findings.extend(findings)

                if self.audit_log:
                    self.audit_log.log("RET", self.name, "completed",
                                       {"iterations": iterations, "findings": len(all_findings)})

                return AgentResult(
                    agent_name=self.name, success=True,
                    findings=all_findings,
                    data={"final_response": response.content},
                    iterations=iterations,
                    duration=time.time() - start_time,
                )

            # ACT: Execute tool calls
            messages.append({
                "role": "assistant",
                "content": response.content,
                "tool_calls": [
                    {"id": tc["id"], "type": "function", "function": tc["function"]}
                    for tc in response.tool_calls
                ],
            })

            for tc in response.tool_calls:
                func_name = tc["function"]["name"]
                try:
                    args = json.loads(tc["function"]["arguments"])
                except json.JSONDecodeError:
                    args = {}

                # Loop detection
                self.loop_detector.record(func_name)
                if self.loop_detector.is_looping():
                    logger.warning(f"[{self.name}] Loop detected on {func_name}, breaking")
                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "content": "LOOP DETECTED: You are repeating the same action. "
                                   "Summarize your findings and conclude.",
                    })
                    continue

                # Execute
                if self.audit_log:
                    self.audit_log.log("ACT", self.name, func_name, args)

                try:
                    result = await self.execute_tool(func_name, args)
                except Exception as e:
                    result = f"Error executing {func_name}: {e}"
                    logger.error(f"[{self.name}] Tool error: {e}")

                # OBSERVE: Feed result back
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "content": str(result)[:10000],
                })

        # Max iterations reached
        return AgentResult(
            agent_name=self.name, success=True,
            findings=all_findings,
            data={"status": "max_iterations_reached"},
            iterations=iterations,
            duration=time.time() - start_time,
        )
