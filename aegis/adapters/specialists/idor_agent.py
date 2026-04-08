"""IDOR/BOLA Specialist — object-level authorization testing."""

from __future__ import annotations

import json
from aegis.agents import BaseAgent


class IDORAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "specialist_idor"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS IDOR/BOLA Specialist — expert in access control testing.

EXPERTISE: Insecure Direct Object References, Broken Object Level Authorization
Testing object-level, function-level, and property-level access controls.

METHODOLOGY:
1. Identify object references (IDs in URLs, request bodies, headers)
2. Create/use two separate user sessions (User A and User B)
3. Access User A's objects using User B's session
4. Test sequential ID walking (id=1, id=2, ...)
5. Test UUID prediction if applicable
6. Test horizontal AND vertical privilege escalation
7. Check for mass assignment (extra fields in PUT/PATCH)

COMMON PATTERNS:
- /api/users/{id}/profile — change ID to another user
- /api/orders/{id} — access other users' orders
- /api/admin/... — access admin endpoints as regular user

Report with clear evidence of unauthorized data access."""

    def get_tools(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "test_idor", "description": "Test an endpoint for IDOR by changing object ID",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "original_id": {"type": "string"},
                    "target_id": {"type": "string"},
                    "role": {"type": "string", "description": "Auth role to use from SessionManager"},
                }, "required": ["url", "original_id", "target_id"]},
            }},
            {"type": "function", "function": {
                "name": "walk_ids", "description": "Walk through sequential IDs to find accessible objects",
                "parameters": {"type": "object", "properties": {
                    "url_template": {"type": "string", "description": "URL with {id} placeholder"},
                    "start_id": {"type": "integer"}, "end_id": {"type": "integer"},
                    "role": {"type": "string", "description": "Auth role to use"},
                }, "required": ["url_template", "start_id", "end_id"]},
            }},
            {"type": "function", "function": {
                "name": "test_privilege_escalation", "description": "Test vertical privilege escalation",
                "parameters": {"type": "object", "properties": {
                    "admin_url": {"type": "string"},
                    "low_role": {"type": "string", "description": "Low-privilege role to test with"},
                }, "required": ["admin_url"]},
            }},
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "test_idor":
            url = arguments["url"]
            orig = arguments["original_id"]
            target = arguments["target_id"]
            role = arguments.get("role", "")

            # Request with original ID
            orig_url = url.replace(orig, orig)
            r1 = await self._native_request_as(role, orig_url) if role else await self._native_request(orig_url)

            # Request with target ID (different user's resource)
            target_url = url.replace(orig, target)
            r2 = await self._native_request_as(role, target_url) if role else await self._native_request(target_url)

            return json.dumps({
                "original_response_length": len(r1.get("body", "")),
                "target_response_length": len(r2.get("body", "")),
                "original_status": r1.get("status_code", 0),
                "target_status": r2.get("status_code", 0),
                "target_accessible": (
                    len(r2.get("body", "")) > 50
                    and "unauthorized" not in r2.get("body", "").lower()
                    and "forbidden" not in r2.get("body", "").lower()
                ),
                "original_preview": r1.get("body", "")[:1000],
                "target_preview": r2.get("body", "")[:1000],
            })

        elif tool_name == "walk_ids":
            template = arguments["url_template"]
            start = arguments["start_id"]
            end = min(arguments["end_id"], start + 20)  # Safety limit
            role = arguments.get("role", "")

            results = []
            for i in range(start, end + 1):
                url = template.replace("{id}", str(i))
                r = await self._native_request_as(role, url) if role else await self._native_request(url)
                results.append({
                    "id": i,
                    "status": r.get("status_code", 0),
                    "size": len(r.get("body", "")),
                })

            return json.dumps(results)

        elif tool_name == "test_privilege_escalation":
            url = arguments["admin_url"]
            low_role = arguments.get("low_role", "user")

            # Try as low-privilege role
            r = await self._native_request_as(low_role, url)
            return json.dumps({
                "url": url,
                "role": low_role,
                "status_code": r.get("status_code", 0),
                "accessible": r.get("status_code", 0) == 200,
                "body_preview": r.get("body", "")[:3000],
            })

        return f"Unknown tool: {tool_name}"
