"""CSRF Specialist — Cross-Site Request Forgery testing."""

from __future__ import annotations

import json
from aegis.agents import BaseAgent


class CSRFAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "specialist_csrf"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS CSRF Specialist.

EXPERTISE: Cross-Site Request Forgery on state-changing operations.
METHODOLOGY:
1. Identify state-changing endpoints (POST/PUT/DELETE)
2. Check for CSRF token presence and validation
3. Test token reuse, empty token, token from another session
4. Check SameSite cookie attribute
5. Test Content-Type based CSRF (JSON endpoints accepting form data)
6. Generate PoC HTML forms for confirmed CSRF

Report with reproducible PoC HTML."""

    def get_tools(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "test_csrf", "description": "Test an endpoint for CSRF vulnerability",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "method": {"type": "string"},
                    "original_request": {"type": "string"},
                }, "required": ["url", "method"]},
            }},
            {"type": "function", "function": {
                "name": "generate_csrf_poc", "description": "Generate a CSRF PoC HTML page",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "method": {"type": "string"},
                    "params": {"type": "object"},
                }, "required": ["url", "method", "params"]},
            }},
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "test_csrf":
            url = arguments["url"]
            method = arguments["method"]

            # Test without CSRF token, with attacker Origin
            r = await self._native_request(
                url, method=method,
                headers={"Origin": "https://evil.com"},
            )
            body = r.get("body", "")
            status = r.get("status_code", 0)
            resp_headers = r.get("headers", {})
            acao = resp_headers.get("access-control-allow-origin", "")
            csrf_vulnerable = (
                status < 400
                and ("evil.com" in acao or acao == "*")
            )
            return json.dumps({
                "csrf_likely": csrf_vulnerable,
                "status_code": status,
                "access_control_allow_origin": acao,
                "body_preview": body[:3000],
            })

        elif tool_name == "generate_csrf_poc":
            url = arguments["url"]
            method = arguments["method"]
            params = arguments["params"]
            inputs = "\n".join(
                f'    <input type="hidden" name="{k}" value="{v}">'
                for k, v in params.items()
            )
            poc = f"""<html><body>
<h1>CSRF PoC</h1>
<form action="{url}" method="{method}">
{inputs}
    <input type="submit" value="Submit">
</form>
<script>document.forms[0].submit();</script>
</body></html>"""
            return poc

        return f"Unknown tool: {tool_name}"
