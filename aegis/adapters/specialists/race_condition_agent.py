"""Race Condition Specialist — TOCTOU and concurrency vulnerabilities."""

from __future__ import annotations

import json
from aegis.agents import BaseAgent


class RaceConditionAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "specialist_race_condition"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS Race Condition Specialist.

EXPERTISE: Time-of-check-to-time-of-use, double spending, limit bypass via concurrency.
METHODOLOGY:
1. Identify state-changing endpoints (purchases, transfers, coupon redemption)
2. Send concurrent requests (10-50 parallel) using curl or custom scripts
3. Compare pre/post state to detect race condition impact
4. Test with varying timing windows
5. Look for: double-spend, coupon reuse, balance manipulation, vote stuffing

Report with pre/post state evidence and timing details."""

    def get_tools(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "test_race_condition", "description": "Send concurrent requests to test for race conditions",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "method": {"type": "string"},
                    "body": {"type": "string"}, "headers": {"type": "object"},
                    "concurrency": {"type": "integer"},
                }, "required": ["url", "method"]},
            }},
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "test_race_condition":
            import asyncio as _asyncio
            url = arguments["url"]
            method = arguments.get("method", "POST")
            body = arguments.get("body", "")
            headers = arguments.get("headers", {})
            concurrency = min(arguments.get("concurrency", 10), 50)

            # Native asyncio concurrent requests — no xargs/curl subprocess
            tasks = [
                self._native_request(url, method=method, headers=headers, body=body)
                for _ in range(concurrency)
            ]
            results = await _asyncio.gather(*tasks, return_exceptions=True)

            codes = []
            timings = []
            for res in results:
                if isinstance(res, dict):
                    codes.append(str(res.get("status_code", 0)))
                    timings.append(res.get("response_time_ms", 0))
                else:
                    codes.append("error")

            return json.dumps({
                "concurrent_requests": concurrency,
                "status_codes": codes,
                "unique_codes": list(set(codes)),
                "avg_response_ms": round(sum(timings) / len(timings), 1) if timings else 0,
                "note": "Multiple 200s on a one-time action may indicate race condition",
            })

        return f"Unknown tool: {tool_name}"
