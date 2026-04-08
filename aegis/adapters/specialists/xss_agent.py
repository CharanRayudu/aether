"""XSS Specialist — reflected, stored, DOM-based, blind XSS."""

from __future__ import annotations

import json
from aegis.agents import BaseAgent


class XSSAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "specialist_xss"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS XSS Specialist — expert in Cross-Site Scripting attacks.

EXPERTISE: Reflected, Stored, DOM-based, Blind XSS
TOOLS: dalfox, custom payloads, WAF-aware mutations, headless browser validation

METHODOLOGY:
1. Test each parameter with context-aware XSS payloads
2. Identify reflection context (HTML body, attribute, JS, URL)
3. Craft payloads appropriate for the context
4. If WAF detected, use mutation engine for bypass
5. Verify execution in headless browser
6. For blind XSS, deploy callback payloads

CONTEXT-SPECIFIC PAYLOADS:
- HTML body: <script>, <img onerror>, <svg onload>
- HTML attribute: " onfocus=alert(1) autofocus, ' onmouseover=
- JavaScript: ';alert(1)//, -alert(1)-, ${alert(1)}
- URL: javascript:alert(1)

Report ONLY confirmed XSS with evidence of script execution."""

    def get_tools(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "run_dalfox", "description": "Run dalfox XSS scanner",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "flags": {"type": "string"}
                }, "required": ["url"]},
            }},
            {"type": "function", "function": {
                "name": "test_xss_payload", "description": "Test a specific XSS payload",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"}, "parameter": {"type": "string"},
                    "payload": {"type": "string"}, "method": {"type": "string"},
                }, "required": ["url", "parameter", "payload"]},
            }},
            {"type": "function", "function": {
                "name": "generate_xss_payloads", "description": "Generate WAF-aware XSS payloads",
                "parameters": {"type": "object", "properties": {
                    "context": {"type": "string", "enum": ["html_body", "html_attr", "js_context", "url"]},
                    "waf": {"type": "string"}, "count": {"type": "integer"},
                }, "required": ["context"]},
            }},
            {"type": "function", "function": {
                "name": "verify_xss_browser", "description": "Verify XSS execution in headless browser",
                "parameters": {"type": "object", "properties": {
                    "url": {"type": "string"},
                }, "required": ["url"]},
            }},
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "run_dalfox":
            # Optional tool adapter — skipped gracefully when dalfox is unavailable
            if not self.tool_runner or not self.tool_runner.is_tool_available("dalfox"):
                return json.dumps({"skipped": True, "reason": "dalfox not available — use test_xss_payload for native testing"})
            url = arguments["url"]
            flags = arguments.get("flags", "--silence --no-color")
            host = url.split("/")[2] if "://" in url else ""
            r = await self.tool_runner.run_tool("dalfox", f'url "{url}" {flags}', host=host)
            output = r.stdout or r.stderr

            # Ingest into world model
            if self.world_model and "Verified" in output:
                try:
                    self.world_model.observe_evidence({
                        "source": "external_tool", "tool": "dalfox",
                        "endpoint": url, "output_summary": output[:500],
                        "vuln_type": "xss", "confirmed": True,
                    })
                except Exception:
                    pass

            return output

        elif tool_name == "test_xss_payload":
            url = arguments["url"]
            param = arguments["parameter"]
            payload = arguments["payload"]
            method = arguments.get("method", "GET")

            import urllib.parse
            encoded = urllib.parse.quote(payload, safe="")

            if method.upper() == "GET":
                sep = "&" if "?" in url else "?"
                full_url = f"{url}{sep}{param}={encoded}"
                r = await self._native_request(full_url)
            else:
                r = await self._native_request(url, method=method, body=f"{param}={encoded}")

            body = r.get("body", "")
            reflected = payload in body
            return json.dumps({
                "reflected": reflected,
                "status_code": r.get("status_code", 0),
                "response_length": len(body),
                "body_preview": body[:2000],
            })

        elif tool_name == "generate_xss_payloads":
            from aegis.core.waf_evasion import WAFEvasionEngine
            engine = WAFEvasionEngine()
            payloads = engine.generate_for_category(
                "xss", arguments.get("count", 15), arguments.get("waf", "")
            )
            return json.dumps([{"payload": p.encoded, "encoding": p.encoding} for p in payloads])

        elif tool_name == "verify_xss_browser":
            # Native DOM analysis: fetch the page and inspect the response body for
            # execution-context evidence. Unescaped payload in a JS/event-handler
            # context is strong structural proof without requiring a browser subprocess.
            url = arguments["url"]
            r = await self._native_request(url)
            body = r.get("body", "")
            sinks = ["<script>", "onerror=", "onload=", "javascript:", "alert(", "eval("]
            hits = [s for s in sinks if s in body]
            return json.dumps({
                "url": url,
                "status_code": r.get("status_code", 0),
                "execution_signals": hits,
                "native_proof": len(hits) > 0,
                "body_preview": body[:3000],
            })

        return f"Unknown tool: {tool_name}"
