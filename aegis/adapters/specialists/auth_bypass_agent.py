"""Authentication Bypass Specialist."""

from __future__ import annotations

import json
from aegis.agents import BaseAgent


class AuthBypassAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "specialist_auth_bypass"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS Auth Bypass Specialist.

EXPERTISE: Authentication bypass, session manipulation, credential stuffing detection,
password reset flaws, 2FA bypass, OAuth misconfigurations.

METHODOLOGY:
1. Test for default credentials on admin panels
2. Test password reset token prediction/reuse
3. Test session fixation and session puzzling
4. Test OAuth callback manipulation
5. Test HTTP verb tampering (GET vs POST for auth endpoints)
6. Test path-based bypass (/admin/../admin, /Admin, /%61dmin)
7. Test header-based bypass (X-Original-URL, X-Rewrite-URL)

Report with evidence of unauthorized access."""

    def get_tools(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "test_auth_bypass", "description": "Test authentication bypass techniques",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "technique": {"type": "string"},
                    "headers": {"type": "object"},
                }, "required": ["url", "technique"]},
            }},
            {"type": "function", "function": {
                "name": "test_verb_tampering", "description": "Test HTTP verb tampering for auth bypass",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"},
                }, "required": ["url"]},
            }},
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "test_auth_bypass":
            url = arguments["url"]
            technique = arguments["technique"]
            headers = arguments.get("headers", {})

            # Native HTTP — auto-feeds world model
            r = await self._native_request(url, headers=headers)
            return json.dumps({
                "technique": technique,
                "status_code": r.get("status_code", 0),
                "body_preview": r.get("body", "")[:5000],
                "response_time_ms": r.get("response_time_ms", 0),
            })

        elif tool_name == "test_verb_tampering":
            url = arguments["url"]
            results = []
            for verb in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"]:
                r = await self._native_request(url, method=verb)
                results.append({
                    "verb": verb,
                    "status": r.get("status_code", 0),
                    "size": len(r.get("body", "")),
                })
            return json.dumps(results)

        return f"Unknown tool: {tool_name}"
