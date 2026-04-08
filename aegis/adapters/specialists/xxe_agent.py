"""XXE Specialist — XML External Entity injection."""

from __future__ import annotations

import json
from aegis.agents import BaseAgent


class XXEAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "specialist_xxe"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS XXE Specialist — expert in XML External Entity attacks.

EXPERTISE: Classic XXE, Blind XXE, XXE to SSRF, XXE OOB data exfiltration
METHODOLOGY:
1. Identify XML-accepting endpoints (Content-Type: application/xml, text/xml)
2. Test with file read DTD payloads (file:///etc/passwd)
3. Test blind XXE with OOB interactions (DNS, HTTP callback)
4. Test XXE to SSRF (internal service access)
5. Try SVG upload XXE, XLSX XXE, DOCX XXE

Report with file content or OOB callback evidence."""

    def get_tools(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "test_xxe", "description": "Send an XXE payload to an XML endpoint",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "xml_payload": {"type": "string"},
                    "content_type": {"type": "string"},
                }, "required": ["url", "xml_payload"]},
            }},
            {"type": "function", "function": {
                "name": "generate_xxe_payloads", "description": "Generate XXE payloads for different scenarios",
                "parameters": {"type": "object", "properties": {
                    "target_file": {"type": "string"}, "callback_url": {"type": "string"},
                }, "required": []},
            }},
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "test_xxe":
            url = arguments["url"]
            xml = arguments["xml_payload"]
            ct = arguments.get("content_type", "application/xml")
            r = await self._native_request(
                url, method="POST",
                headers={"Content-Type": ct},
                body=xml,
            )
            body = r.get("body", "")
            # Look for file-read evidence in response
            indicators = ["root:x:0:0", "[boot loader]", "<?php", "#!/bin/", "SYSTEM"]
            file_read = any(ind in body for ind in indicators)
            return json.dumps({
                "status_code": r.get("status_code", 0),
                "file_read_detected": file_read,
                "response_time_ms": r.get("response_time_ms", 0),
                "body_preview": body[:5000],
            })

        elif tool_name == "generate_xxe_payloads":
            from aegis.core.waf_evasion import WAFEvasionEngine
            engine = WAFEvasionEngine()
            payloads = engine.generate_for_category("xxe", 10)
            return json.dumps([{"payload": p.encoded} for p in payloads])

        return f"Unknown tool: {tool_name}"
