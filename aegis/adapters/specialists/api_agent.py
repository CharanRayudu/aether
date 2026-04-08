"""API-Specific Specialist — mass assignment, BOLA, rate limit bypass, GraphQL."""

from __future__ import annotations

import json
from aegis.agents import BaseAgent


class APIAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "specialist_api"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS API Security Specialist.

EXPERTISE: REST API, GraphQL, mass assignment, BOLA, rate limiting bypass, API abuse.
METHODOLOGY:
1. Test GraphQL introspection and query batching
2. Test API versioning bypass (v1 vs v2 access controls)
3. Test mass assignment on create/update endpoints
4. Test rate limiting bypass (header manipulation, IP rotation)
5. Test BFLA (Broken Function Level Authorization)
6. Test excessive data exposure in API responses
7. Test GraphQL injection and nested query DoS

Report with API-specific evidence."""

    def get_tools(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "test_graphql_introspection",
                "description": "Test if GraphQL introspection is enabled",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"},
                }, "required": ["url"]},
            }},
            {"type": "function", "function": {
                "name": "test_graphql_batching",
                "description": "Test GraphQL query batching for rate limit bypass",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "query": {"type": "string"},
                    "batch_size": {"type": "integer"},
                }, "required": ["url", "query"]},
            }},
            {"type": "function", "function": {
                "name": "test_api_versioning",
                "description": "Test older API versions for weaker access controls",
                "parameters": {"type": "object", "properties": {
                    "base_url": {"type": "string"}, "endpoint": {"type": "string"},
                    "versions": {"type": "array", "items": {"type": "string"}},
                }, "required": ["base_url", "endpoint"]},
            }},
            {"type": "function", "function": {
                "name": "send_api_request", "description": "Send a custom API request",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "method": {"type": "string"},
                    "headers": {"type": "object"}, "body": {"type": "string"},
                }, "required": ["url"]},
            }},
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "test_graphql_introspection":
            url = arguments["url"]
            query = '{"query":"{ __schema { types { name } } }"}'
            r = await self._native_request(
                url, method="POST",
                headers={"Content-Type": "application/json"},
                body=query,
            )
            body = r.get("body", "")
            return json.dumps({
                "introspection_enabled": "__schema" in body,
                "status_code": r.get("status_code", 0),
                "response_preview": body[:3000],
            })

        elif tool_name == "test_graphql_batching":
            url = arguments["url"]
            query = arguments["query"]
            batch_size = min(arguments.get("batch_size", 10), 50)
            batch = json.dumps([{"query": query}] * batch_size)
            r = await self._native_request(
                url, method="POST",
                headers={"Content-Type": "application/json"},
                body=batch,
            )
            body = r.get("body", "")
            return json.dumps({
                "batch_size": batch_size,
                "batching_supported": body.lstrip().startswith("["),
                "status_code": r.get("status_code", 0),
                "response_preview": body[:3000],
            })

        elif tool_name == "test_api_versioning":
            base = arguments["base_url"].rstrip("/")
            endpoint = arguments["endpoint"]
            versions = arguments.get("versions", ["v1", "v2", "v3"])
            results = []
            for v in versions:
                url = f"{base}/{v}/{endpoint.lstrip('/')}"
                r = await self._native_request(url)
                results.append({
                    "version": v,
                    "status_code": r.get("status_code", 0),
                    "size": len(r.get("body", "")),
                    "error": r.get("error", ""),
                })
            return json.dumps(results)

        elif tool_name == "send_api_request":
            url = arguments["url"]
            method = arguments.get("method", "GET")
            headers = arguments.get("headers", {})
            body = arguments.get("body", "")
            r = await self._native_request(url, method=method, headers=headers, body=body)
            return json.dumps({
                "status_code": r.get("status_code", 0),
                "headers": r.get("headers", {}),
                "body": r.get("body", "")[:5000],
                "response_time_ms": r.get("response_time_ms", 0),
            })

        return f"Unknown tool: {tool_name}"
