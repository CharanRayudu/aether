"""Open Redirect Specialist."""

from __future__ import annotations

import json
from aegis.agents import BaseAgent


class OpenRedirectAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "specialist_open_redirect"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS Open Redirect Specialist.

EXPERTISE: Open redirect vulnerabilities, redirect chain exploitation.
METHODOLOGY:
1. Identify redirect parameters (url=, redirect=, next=, return=, goto=, dest=)
2. Test with external domains (https://evil.com)
3. Test bypass techniques (//evil.com, ///evil.com, /\\evil.com)
4. Test URL encoding bypasses
5. Consider chaining with SSRF or OAuth token theft

Report only confirmed redirects to attacker-controlled domains."""

    def get_tools(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "test_redirect", "description": "Test a parameter for open redirect",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "parameter": {"type": "string"},
                    "redirect_target": {"type": "string"},
                }, "required": ["url", "parameter", "redirect_target"]},
            }},
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "test_redirect":
            url = arguments["url"]
            param = arguments["parameter"]
            target = arguments["redirect_target"]
            import urllib.parse
            encoded = urllib.parse.quote(target, safe="")
            sep = "&" if "?" in url else "?"
            r = await self._native_request(f"{url}{sep}{param}={encoded}")

            status = r.get("status_code", 0)
            resp_headers = r.get("headers", {})
            location = resp_headers.get("location", resp_headers.get("Location", ""))
            # A redirect is confirmed if Location header contains the injected target
            redirected = target.lower() in location.lower() if location else False
            is_redirect_code = status in (301, 302, 303, 307, 308)

            return json.dumps({
                "redirected": redirected,
                "status_code": status,
                "location_header": location,
                "is_redirect_status": is_redirect_code,
                "confirmed": redirected and is_redirect_code,
            })

        return f"Unknown tool: {tool_name}"
