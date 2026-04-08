"""Codex CLI provider — shells out to codex binary for local execution."""

from __future__ import annotations

import asyncio
import json
import re

from aegis.core.providers import LLMProvider, LLMResponse


class CodexProvider(LLMProvider):
    """Codex CLI integration for local model execution."""

    def __init__(self, binary: str = "codex"):
        self.binary = binary

    def _build_prompt(self, messages: list[dict], tools: list[dict] | None = None) -> str:
        parts = []
        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content", "")
            if role == "system":
                parts.append(f"[SYSTEM]\n{content}")
            elif role == "user":
                parts.append(f"[USER]\n{content}")
            elif role == "assistant":
                parts.append(f"[ASSISTANT]\n{content}")
            elif role == "tool":
                parts.append(f"[TOOL RESULT: {msg.get('tool_call_id', '')}]\n{content}")

        if tools:
            parts.append("[AVAILABLE TOOLS]")
            for tool in tools:
                fn = tool.get("function", {})
                name = fn.get("name", "")
                desc = fn.get("description", "")
                params = json.dumps(fn.get("parameters", {}), indent=2)
                parts.append(f"  {name}: {desc}\n  Parameters: {params}")
            parts.append(
                "\nTo call a tool, respond with JSON: "
                '{"tool_calls": [{"function": {"name": "...", "arguments": "{...}"}}]}'
            )

        return "\n\n".join(parts)

    def _parse_tool_calls(self, text: str) -> list[dict]:
        try:
            data = json.loads(text)
            if isinstance(data, dict) and "tool_calls" in data:
                calls = []
                for i, tc in enumerate(data["tool_calls"]):
                    fn = tc.get("function", {})
                    args = fn.get("arguments", "{}")
                    if isinstance(args, dict):
                        args = json.dumps(args)
                    calls.append({
                        "id": f"codex_{i}",
                        "function": {"name": fn.get("name", ""), "arguments": args},
                    })
                return calls
        except json.JSONDecodeError:
            pass

        # Try to extract JSON block from text
        pattern = re.compile(r'\{[^{}]*"tool_calls"\s*:\s*\[.*?\]\s*\}', re.DOTALL)
        match = pattern.search(text)
        if match:
            return self._parse_tool_calls(match.group())

        return []

    async def complete(self, model: str, messages: list[dict],
                       tools: list[dict] | None = None,
                       temperature: float = 0.7,
                       max_tokens: int = 4096) -> LLMResponse:
        prompt = self._build_prompt(messages, tools)

        try:
            proc = await asyncio.create_subprocess_exec(
                self.binary, "--prompt", prompt,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
            output = stdout.decode("utf-8", errors="replace").strip()
        except (FileNotFoundError, asyncio.TimeoutError):
            # Fallback: pipe via stdin
            try:
                proc = await asyncio.create_subprocess_exec(
                    self.binary,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(input=prompt.encode()), timeout=120
                )
                output = stdout.decode("utf-8", errors="replace").strip()
            except Exception as e:
                return LLMResponse(
                    content=f"Codex error: {e}",
                    model="codex-local",
                    finish_reason="error",
                )

        tool_calls = self._parse_tool_calls(output) if tools else []

        return LLMResponse(
            content=output if not tool_calls else "",
            tool_calls=tool_calls,
            model="codex-local",
            finish_reason="stop",
        )
