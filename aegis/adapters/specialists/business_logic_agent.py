"""Business Logic Specialist — logic flaws, workflow bypass, price manipulation."""

from __future__ import annotations

import json
from aegis.agents import BaseAgent


class BusinessLogicAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "specialist_business_logic"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS Business Logic Specialist.

EXPERTISE: Logic flaws, workflow bypass, price/quantity manipulation, state machine abuse.
METHODOLOGY:
1. Map multi-step workflows (checkout, registration, password reset)
2. Test step skipping (jump from step 1 to step 3)
3. Test negative values (quantity=-1, price=-100)
4. Test parameter manipulation (changing price in POST body)
5. Test coupon/discount stacking and reuse
6. Test for mass assignment (adding admin=true to user update)
7. Test state machine violations (cancel then complete)

Report with clear before/after evidence of logic abuse."""

    def get_tools(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "send_request", "description": "Send a custom HTTP request",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "method": {"type": "string"},
                    "headers": {"type": "object"}, "body": {"type": "string"},
                }, "required": ["url", "method"]},
            }},
            {"type": "function", "function": {
                "name": "test_mass_assignment", "description": "Test for mass assignment by adding extra fields",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "method": {"type": "string"},
                    "original_body": {"type": "string"}, "extra_fields": {"type": "object"},
                }, "required": ["url", "method", "original_body", "extra_fields"]},
            }},
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "send_request":
            url = arguments["url"]
            method = arguments.get("method", "GET")
            headers = arguments.get("headers", {})
            body = arguments.get("body", "")
            r = await self._native_request(url, method=method, headers=headers, body=body)
            return json.dumps({
                "status_code": r.get("status_code", 0),
                "body": r.get("body", "")[:5000],
                "response_time_ms": r.get("response_time_ms", 0),
            })

        elif tool_name == "test_mass_assignment":
            url = arguments["url"]
            method = arguments["method"]
            original = (
                json.loads(arguments["original_body"])
                if isinstance(arguments["original_body"], str)
                else arguments["original_body"]
            )
            extra = arguments["extra_fields"]
            merged = {**original, **extra}
            r = await self._native_request(
                url, method=method,
                headers={"Content-Type": "application/json"},
                body=json.dumps(merged),
            )
            return json.dumps({
                "sent_fields": merged,
                "status_code": r.get("status_code", 0),
                "response": r.get("body", "")[:3000],
            })

        return f"Unknown tool: {tool_name}"
