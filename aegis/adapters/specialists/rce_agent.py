"""RCE Specialist — command injection, deserialization, template injection."""

from __future__ import annotations

import json
from aegis.agents import BaseAgent


class RCEAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "specialist_rce"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS RCE Specialist — expert in Remote Code Execution.

EXPERTISE: OS Command Injection, Server-Side Template Injection (SSTI),
Deserialization attacks, Code Injection, Expression Language injection.

METHODOLOGY:
1. Test command injection with safe canaries (id, hostname, whoami)
2. Test SSTI with expression payloads ({{7*7}}, ${7*7}, <%= 7*7 %>)
3. Test deserialization endpoints with proof-of-concept gadget chains
4. Use blind techniques (time delays, DNS callbacks) when needed
5. Apply WAF mutations aggressively — RCE is the highest-impact finding

PROOF: Only use safe commands (id, whoami, hostname). NEVER run destructive commands.

Report with command output as evidence."""

    def get_tools(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "run_commix", "description": "Run commix for command injection testing",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "data": {"type": "string"},
                    "flags": {"type": "string"},
                }, "required": ["url"]},
            }},
            {"type": "function", "function": {
                "name": "test_ssti", "description": "Test for Server-Side Template Injection",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "parameter": {"type": "string"},
                    "payload": {"type": "string"},
                }, "required": ["url", "parameter", "payload"]},
            }},
            {"type": "function", "function": {
                "name": "test_cmdi_payload", "description": "Test a command injection payload",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "parameter": {"type": "string"},
                    "payload": {"type": "string"}, "method": {"type": "string"},
                }, "required": ["url", "parameter", "payload"]},
            }},
            {"type": "function", "function": {
                "name": "generate_rce_payloads", "description": "Generate RCE/SSTI/CMDi payloads",
                "parameters": {"type": "object", "properties": {
                    "type": {"type": "string", "enum": ["cmdi", "ssti", "rce"]},
                    "waf": {"type": "string"},
                }, "required": ["type"]},
            }},
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "run_commix":
            # Optional tool adapter — skipped gracefully when commix is unavailable
            if not self.tool_runner or not self.tool_runner.is_tool_available("commix"):
                return json.dumps({"skipped": True, "reason": "commix not available — use test_cmdi_payload for native testing"})
            url = arguments["url"]
            data = arguments.get("data", "")
            flags = arguments.get("flags", "--batch")
            host = url.split("/")[2] if "://" in url else ""
            cmd = f'commix --url="{url}" {flags}'
            if data:
                cmd += f' --data="{data}"'
            r = await self.tool_runner.run(cmd, host=host, timeout=600)
            return r.stdout[-5000:] if len(r.stdout) > 5000 else (r.stdout or r.stderr)

        elif tool_name == "test_ssti":
            url = arguments["url"]
            param = arguments["parameter"]
            payload = arguments["payload"]
            import urllib.parse
            encoded = urllib.parse.quote(payload, safe="")
            sep = "&" if "?" in url else "?"
            r = await self._native_request(f"{url}{sep}{param}={encoded}")
            body = r.get("body", "")
            # Check if template was evaluated (e.g., 49 for {{7*7}})
            evaluated = "49" in body and "7*7" not in body
            return json.dumps({
                "payload": payload,
                "evaluated": evaluated,
                "status_code": r.get("status_code", 0),
                "response_time_ms": r.get("response_time_ms", 0),
                "response_preview": body[:2000],
            })

        elif tool_name == "test_cmdi_payload":
            url = arguments["url"]
            param = arguments["parameter"]
            payload = arguments["payload"]
            method = arguments.get("method", "GET")
            import urllib.parse
            encoded = urllib.parse.quote(payload, safe="")

            if method.upper() == "GET":
                sep = "&" if "?" in url else "?"
                r = await self._native_request(f"{url}{sep}{param}={encoded}")
            else:
                r = await self._native_request(url, method=method, body=f"{param}={encoded}")

            return json.dumps({
                "payload": payload,
                "status_code": r.get("status_code", 0),
                "response_time_ms": r.get("response_time_ms", 0),
                "response_preview": r.get("body", "")[:2000],
            })

        elif tool_name == "generate_rce_payloads":
            from aegis.core.waf_evasion import WAFEvasionEngine
            engine = WAFEvasionEngine()
            cat = arguments["type"]
            payloads = engine.generate_for_category(cat, 15, arguments.get("waf", ""))
            return json.dumps([{"payload": p.encoded, "encoding": p.encoding} for p in payloads])

        return f"Unknown tool: {tool_name}"
