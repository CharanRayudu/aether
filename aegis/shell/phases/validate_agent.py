"""Phase 5: VALIDATE — PoC Confirmation [CHK → VAL → IMG].

Primary path: ValidationPipeline (DifferentialOracle → ReplayHarness → BlastRadius →
VariantDiscovery → 7Q Gate → LearningMemory) for every hypothesis.

The LLM agent tools (screenshot, skeptical_review) are secondary helpers called only
when the pipeline promotes a finding to the 7Q gate stage.
"""

from __future__ import annotations

import json
import logging
from typing import Optional

from aegis.agents import BaseAgent, AgentResult

logger = logging.getLogger("aegis.validate")


class ValidateAgent(BaseAgent):

    async def run(self, context: dict) -> AgentResult:
        """ValidationPipeline-first execution — bypasses the LLM ReACT loop.

        Routes every hypothesis through the canonical pipeline.
        LLM is only called for the 7Q gate judgment on confirmed findings.
        """
        pipeline = getattr(self, "validation_pipeline", None)
        hypotheses = (
            context.get("confirmed_vulns")
            or context.get("hypotheses")
            or []
        )

        if not pipeline or not hypotheses:
            logger.info("[validate] no pipeline or nothing to validate — using LLM fallback")
            return await super().run(context)

        validated: list[dict] = []
        rejected: list[dict] = []

        for raw in hypotheses:
            hyp = self._hydrate_hypothesis(raw)
            if not hyp:
                continue

            try:
                result = await pipeline.validate(
                    hyp,
                    known_endpoints=context.get("endpoints", []),
                    roles=context.get("roles", []),
                    target=context.get("target", ""),
                    tech_stack=context.get("tech_stack", []),
                )
            except Exception as exc:
                logger.debug(f"[validate] pipeline error for {hyp.hypothesis_id}: {exc}")
                rejected.append({
                    "vuln_type": hyp.hypothesis_type.value,
                    "reason": f"pipeline error: {exc}",
                    "gate": "discard",
                })
                continue

            if result.verdict.value == "confirmed":
                finding = result.to_confirmed_vuln()
                gate_out = await self._seven_q_gate({
                    "finding": finding,
                    "evidence": " | ".join(result.evidence[:5]),
                })
                try:
                    gate_data = json.loads(gate_out)
                except Exception:
                    gate_data = {}

                outcome = gate_data.get("outcome", "PASS")
                if outcome == "PASS":
                    finding["seven_q_gate"] = "PASS"
                    finding["confidence"] = round(result.confidence * 100)
                    finding["gate"] = "promote" if result.confidence >= 0.8 else "review"
                    validated.append(finding)
                else:
                    rejected.append({
                        "vuln_type": hyp.hypothesis_type.value,
                        "reason": gate_data.get("kill_reason", "7Q gate killed"),
                        "gate": "discard",
                        "seven_q_gate": outcome,
                    })
            else:
                rejected.append({
                    "vuln_type": hyp.hypothesis_type.value,
                    "reason": result.failure_reason or result.verdict.value,
                    "confidence": result.confidence,
                    "gate": "discard",
                })

        review_queue = [f for f in validated if f.get("gate") == "review"]
        output = json.dumps({
            "validated_findings": validated,
            "rejected_findings": rejected,
            "review_queue": review_queue,
        })
        return AgentResult(
            agent_name=self.name,
            success=len(validated) > 0,
            findings=validated,
            data={
                "validated_findings": validated,
                "rejected_findings": rejected,
                "output": output,
            },
        )

    def _hydrate_hypothesis(self, raw: dict) -> Optional[object]:
        """Reconstruct a Hypothesis object from a stored dict."""
        try:
            from aegis.core.reasoning.hypothesis_generator import (
                Hypothesis, HypothesisType,
            )
            return Hypothesis(
                hypothesis_id=raw.get("hypothesis_id", f"val-{id(raw)}"),
                hypothesis_type=HypothesisType(
                    raw.get("vuln_type", raw.get("hypothesis_type", "auth_bypass"))
                ),
                summary=raw.get("summary", raw.get("title", "")),
                description=raw.get("description", ""),
                endpoint=raw.get("endpoint", ""),
                method=raw.get("method", "GET"),
                parameter=raw.get("parameter", ""),
                vuln_classes=raw.get("vuln_classes", []),
                evidence=raw.get("evidence", []),
                suggested_payloads=raw.get("payloads", raw.get("suggested_payloads", [])),
                confidence=raw.get("confidence", 0.7),
                severity_estimate=raw.get("severity", raw.get("severity_estimate", "medium")),
            )
        except Exception as exc:
            logger.debug(f"[validate] could not hydrate hypothesis {raw.get('hypothesis_id')}: {exc}")
            return None

    @property
    def name(self) -> str:
        return "validate"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS VALIDATE agent — Phase 5 of the autonomous bug bounty pipeline.

Your mission: Confirm REAL impact and eliminate ALL false positives.

Your reputation depends on ZERO false positives. Be extremely skeptical.

VALIDATION PROTOCOL:
1. Re-execute the exploit from a CLEAN state (fresh session, no cookies)
2. Capture screenshot proof via headless Chromium + Vision AI [IMG]
3. Record full HTTP request/response chain as evidence
4. Run Skeptical Reviewer persona one final time [VAL]
5. Assign confidence score (0-100)

PROMOTION GATES:
  - Confidence >= 80: PROMOTE → auto-proceed to report generation
  - Confidence 50-79: REVIEW → queue for human review [ASK]
  - Confidence < 50: DISCARD → log for learning [FB → LOG]

VALIDATION CRITERIA:
- Does the exploit work from a completely fresh session?
- Is the behavior consistent across multiple requests?
- Could this be a WAF response rather than actual vulnerability?
- Is the impact REAL? (Not just reflected text, but actual security impact)
- Would this hold up to triage team scrutiny?

OUTPUT FORMAT (JSON):
{
  "validated_findings": [
    {
      "vuln_type": "XSS",
      "endpoint": "/search",
      "parameter": "q",
      "payload": "...",
      "confidence": 92,
      "gate": "promote",
      "poc_reproduced": true,
      "clean_state_test": true,
      "screenshot_path": "/evidence/xss_001.png",
      "http_evidence": {"request": "...", "response": "..."},
      "skeptic_verdict": "confirmed",
      "seven_q_gate": "PASS",
      "impact": "Session hijacking via reflected XSS"
    }
  ],
  "rejected_findings": [
    {
      "vuln_type": "SQLi",
      "reason": "Response time variation was due to server load, not injection",
      "confidence": 35,
      "gate": "discard",
      "seven_q_gate": "KILL[Q1]"
    }
  ],
  "review_queue": []
}

7-QUESTION GATE (from shuvonsec/claude-bug-bounty — sequential kill):
Answer each in order. One NO = KILL at that question.
Q1: Do I have a working PoC with actual HTTP request/response proof?
Q2: Does this affect a real user taking NO unusual actions?
Q3: Is impact concrete — money lost, PII exposed, ATO, RCE, or data manipulation?
Q4: Is this in-scope per the program policy?
Q5: Checked Hacktivity/changelog for duplicates?
Q6: Not on the always-rejected list (self-XSS, rate limit without impact, CSV injection)?
Q7: Would a triager say "yes, that's a real bug"?

GATE OUTCOMES:
PASS → promote to report
KILL[Q#] → discard at question number
DOWNGRADE → reduce severity if impact is less than claimed
CHAIN REQUIRED → potential is there but needs exploit chain to complete impact"""

    def get_tools(self) -> list[dict]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "oast_confirm_blind",
                    "description": "Confirm blind SSRF/XSS/RCE using OAST out-of-band callback. Returns probe URL to inject into payload. Call wait_oast after sending the payload.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "vuln_type": {"type": "string", "enum": ["ssrf", "blind_xss", "rce", "xxe", "sqli_dns"]},
                            "endpoint": {"type": "string"},
                            "parameter": {"type": "string"},
                        },
                        "required": ["vuln_type", "endpoint"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "wait_oast_callback",
                    "description": "Wait for OAST callback to confirm blind vulnerability. Returns confirmed=true if callback received.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "probe_id": {"type": "string"},
                            "timeout_seconds": {"type": "integer", "description": "Max wait time (default 30)"},
                        },
                        "required": ["probe_id"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "replay_exploit",
                    "description": "Re-execute an exploit from a clean state (fresh session)",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string"},
                            "method": {"type": "string"},
                            "headers": {"type": "object"},
                            "body": {"type": "string"},
                            "payload": {"type": "string"},
                        },
                        "required": ["url", "method", "payload"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "capture_screenshot",
                    "description": "Take a screenshot of a page showing the vulnerability using headless Chromium",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string"},
                            "output_name": {"type": "string", "description": "Filename for the screenshot"},
                            "wait_seconds": {"type": "integer", "description": "Seconds to wait before capture"},
                        },
                        "required": ["url"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "run_skeptical_review",
                    "description": "Run the Skeptical Reviewer persona for final false-positive check",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "finding": {"type": "object", "description": "The finding to review"},
                            "evidence": {"type": "string", "description": "HTTP evidence and context"},
                        },
                        "required": ["finding", "evidence"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "score_confidence",
                    "description": "Calculate confidence score for a validated finding",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "finding": {"type": "object"},
                        },
                        "required": ["finding"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "seven_question_gate",
                    "description": "Run the 7-Question sequential kill gate on a finding. One NO kills the finding.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "finding": {"type": "object"},
                            "evidence": {"type": "string"},
                        },
                        "required": ["finding"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "explore_chains",
                    "description": "Explore A→B→C exploit chains from a confirmed finding (sibling rule + chain table)",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "finding": {"type": "object"},
                        },
                        "required": ["finding"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "consistency_test",
                    "description": "Send the same exploit multiple times to check response consistency",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string"},
                            "method": {"type": "string"},
                            "payload": {"type": "string"},
                            "count": {"type": "integer", "description": "Number of test iterations"},
                        },
                        "required": ["url", "payload"],
                    },
                },
            },
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "seven_question_gate":
            return await self._seven_q_gate(arguments)
        elif tool_name == "explore_chains":
            return await self._explore_chains(arguments)
        elif tool_name == "oast_confirm_blind":
            return await self._oast_confirm(arguments)
        elif tool_name == "wait_oast_callback":
            return await self._wait_oast(arguments)
        elif tool_name == "replay_exploit":
            return await self._replay(arguments)
        elif tool_name == "capture_screenshot":
            return await self._screenshot(arguments)
        elif tool_name == "run_skeptical_review":
            return await self._skeptical_review(arguments)
        elif tool_name == "score_confidence":
            return self._score(arguments)
        elif tool_name == "consistency_test":
            return await self._consistency(arguments)
        return f"Unknown tool: {tool_name}"

    async def _seven_q_gate(self, args: dict) -> str:
        """Run the 7-Question sequential kill gate."""
        finding = args["finding"]
        evidence = args.get("evidence", "")

        response = await self.llm_router.complete(
            agent_name="validate",
            messages=[
                {"role": "system", "content": """You are a ruthless bug bounty triager applying the 7-Question Gate.
Answer each question YES or NO. One NO = KILL at that question.

Q1: Is there a working PoC with actual HTTP request/response (not theoretical)?
Q2: Does this affect a real user taking NO unusual actions?
Q3: Is impact concrete — money lost, PII exposed, ATO, RCE, data manipulation?
Q4: Is this clearly in-scope per program policy?
Q5: Not a known duplicate (checked Hacktivity patterns)?
Q6: Not on the always-rejected list (self-XSS, clickjacking without impact, CSV injection, rate limit without business impact)?
Q7: Would an experienced triager say "yes, that's a real bug"?

Respond with JSON:
{
  "q1": "YES|NO", "q2": "YES|NO", "q3": "YES|NO", "q4": "YES|NO",
  "q5": "YES|NO", "q6": "YES|NO", "q7": "YES|NO",
  "outcome": "PASS|KILL[Q#]|DOWNGRADE|CHAIN_REQUIRED",
  "kill_reason": "reason if killed",
  "severity_if_downgraded": "new severity if downgraded",
  "chain_needed": "what chain would complete the impact"
}"""},
                {"role": "user", "content": f"FINDING:\n{json.dumps(finding, indent=2, default=str)}\n\nEVIDENCE:\n{evidence[:2000]}"},
            ],
            temperature=0.1,
        )
        return response.content

    async def _explore_chains(self, args: dict) -> str:
        """Explore exploit chains from a confirmed finding."""
        from aegis.core.chain_builder import ChainBuilder
        builder = ChainBuilder(self.llm_router, self.tool_runner, self.scope)
        result = await builder.explore_chains(args["finding"])
        return json.dumps({
            "chains_found": result.found_chains,
            "chains_confirmed": [
                {"target_vuln": c.target_vuln, "description": c.description,
                 "payload": c.payload, "result": c.result[:200]}
                for c in result.chains_confirmed
            ],
            "sibling_findings": result.sibling_findings,
            "total_new_findings": len(result.chains_confirmed) + len(result.sibling_findings),
            "report_section": builder.format_chains_for_report(result),
        }, default=str)

    async def _oast_confirm(self, args: dict) -> str:
        """Create an OAST probe for blind vulnerability confirmation."""
        from aegis.core.oast_manager import OASTManager
        oast = OASTManager(self.config)
        registered = await oast.setup()

        vuln_type = args["vuln_type"]
        endpoint = args["endpoint"]
        parameter = args.get("parameter", "")

        probe = oast.create_probe(vuln_type, endpoint, parameter)

        # Get appropriate payloads for the vuln type
        if vuln_type == "ssrf":
            payloads = oast.get_ssrf_payloads(probe)
        elif vuln_type == "blind_xss":
            payloads = oast.get_xss_oast_payloads(probe)
        elif vuln_type == "rce":
            payloads = oast.get_rce_oast_payloads(probe)
        elif vuln_type == "xxe":
            payloads = oast.get_xxe_payloads(probe)
        elif vuln_type == "sqli_dns":
            payloads = oast.get_sqli_dns_payloads(probe)
        else:
            payloads = [probe.url]

        # Store probe reference for wait_oast_callback
        if not hasattr(self, "_oast_probes"):
            self._oast_probes = {}
            self._oast_instance = oast
        self._oast_probes[probe.probe_id] = probe

        return json.dumps({
            "probe_id": probe.probe_id,
            "callback_url": probe.url,
            "dns_host": probe.dns_host,
            "payloads": payloads[:5],
            "instruction": (
                f"Inject one of the payloads into the {parameter or 'parameter'} field. "
                f"Then call wait_oast_callback with probe_id='{probe.probe_id}' to confirm."
            ),
            "oast_registered": registered,
        })

    async def _wait_oast(self, args: dict) -> str:
        """Wait for OAST callback to arrive."""
        probe_id = args["probe_id"]
        timeout = args.get("timeout_seconds", 30)

        if not hasattr(self, "_oast_probes") or probe_id not in self._oast_probes:
            return json.dumps({"confirmed": False, "reason": "Probe not found"})

        probe = self._oast_probes[probe_id]
        oast = getattr(self, "_oast_instance", None)
        if not oast:
            return json.dumps({"confirmed": False, "reason": "OAST not initialized"})

        confirmed = await oast.wait_for_probe(probe, timeout=float(timeout))
        evidence = oast.get_evidence_summary(probe) if confirmed else {}

        return json.dumps({
            "confirmed": confirmed,
            "probe_id": probe_id,
            "vuln_type": probe.vuln_type,
            "evidence": evidence,
            "message": (
                f"OAST CONFIRMED: Callback received from {evidence.get('source_ip', '?')}"
                if confirmed else "No callback received within timeout — blind vuln not confirmed"
            ),
        })

    async def _replay(self, args: dict) -> str:
        """Re-execute exploit from clean state via native HTTPEngine."""
        url = args["url"]
        method = args.get("method", "GET")
        payload = args["payload"]
        headers = args.get("headers", {})
        body = args.get("body", "")

        if not self.http_engine:
            return json.dumps({"error": "no_http_engine — native replay unavailable"})

        from aegis.core.http_engine import HTTPRequest
        if method.upper() == "GET":
            sep = "&" if "?" in url else "?"
            full_url = f"{url}{sep}{payload}"
            req_body = ""
        else:
            full_url = url
            req_body = body or payload

        try:
            request = HTTPRequest(
                method=method.upper(),
                url=full_url,
                headers={**headers, "User-Agent": "Mozilla/5.0 (AEGIS Validation)"},
                body=req_body,
                timeout=30,
            )
            resp = await self.http_engine.send(request)
            return json.dumps({
                "clean_state_replay": True,
                "status_code": resp.status_code,
                "headers": dict(list(resp.headers.items())[:15]),
                "body_preview": resp.body[:5000],
                "response_time_ms": round(resp.response_time_ms, 1),
            })
        except Exception as exc:
            return json.dumps({"error": str(exc)})

    async def _screenshot(self, args: dict) -> str:
        """Browser proof capture.

        Primary: NativeDOMAnalyzer — fetches the page via HTTPEngine and performs
        structural DOM analysis in-process (no subprocess). Returns rich evidence
        about rendering context, script execution surfaces, and cookie attributes.

        Optional adapter: Playwright/Chromium for pixel-level screenshot when
        the tool_runner has playwright available.
        """
        import os
        url = args["url"]
        name = args.get("output_name", "screenshot.png")

        # ── Primary: Native DOM analysis ────────────────────────────────────
        native_evidence = await self._native_dom_analysis(url)

        # ── Optional: Playwright screenshot adapter ──────────────────────────
        screenshot_path = None
        if self.tool_runner:
            output_path = os.path.join(self.config.output_dir, "evidence", name)
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            wait = args.get("wait_seconds", 2)
            r = await self.tool_runner.run(
                f'python -m playwright screenshot --wait-for-timeout={wait * 1000} "{url}" "{output_path}"',
            )
            if r.return_code == 0:
                screenshot_path = output_path
            else:
                r2 = await self.tool_runner.run(
                    f'chromium --headless --screenshot="{output_path}" --window-size=1920,1080 "{url}"',
                )
                if r2.return_code == 0:
                    screenshot_path = output_path

        return json.dumps({
            "native_dom_analysis": native_evidence,
            "screenshot_path": screenshot_path,
            "screenshot_captured": screenshot_path is not None,
        })

    async def _native_dom_analysis(self, url: str) -> dict:
        """Fetch a page via HTTPEngine and analyse its DOM structure in-process.

        Extracts script execution surfaces, cookie attributes, CSP headers,
        and reflection context — providing first-class browser-layer evidence
        without spawning any subprocess.
        """
        if not self.http_engine:
            return {"error": "no_http_engine"}

        try:
            from aegis.core.http_engine import HTTPRequest
            resp = await self.http_engine.send(HTTPRequest(
                method="GET", url=url,
                headers={"User-Agent": "Mozilla/5.0 (AEGIS DOM Analyzer)"},
                timeout=15,
            ))
        except Exception as exc:
            return {"error": str(exc)}

        body = resp.body or ""
        headers = resp.headers or {}

        # ── Script execution surfaces ────────────────────────────────────────
        import re
        inline_scripts = re.findall(r"<script[^>]*>(.*?)</script>", body, re.DOTALL | re.IGNORECASE)
        event_handlers = re.findall(r'\bon\w+\s*=\s*["\'][^"\']*["\']', body, re.IGNORECASE)
        dangerous_sinks = [s for s in ["eval(", "innerHTML", "document.write(", "setTimeout(", "setInterval("]
                           if s in body]

        # ── Security headers ─────────────────────────────────────────────────
        csp = headers.get("content-security-policy", headers.get("Content-Security-Policy", ""))
        xfo = headers.get("x-frame-options", headers.get("X-Frame-Options", ""))
        hsts = headers.get("strict-transport-security", headers.get("Strict-Transport-Security", ""))

        # ── Cookie attributes ────────────────────────────────────────────────
        set_cookie = headers.get("set-cookie", headers.get("Set-Cookie", ""))
        cookie_flags = {
            "httponly": "httponly" in set_cookie.lower(),
            "secure": "secure" in set_cookie.lower(),
            "samesite": re.search(r"samesite=(\w+)", set_cookie, re.IGNORECASE),
        }
        cookie_flags["samesite"] = (
            cookie_flags["samesite"].group(1) if cookie_flags["samesite"] else "not set"
        )

        # ── Forms ────────────────────────────────────────────────────────────
        forms = re.findall(r"<form[^>]*>", body, re.IGNORECASE)
        csrf_inputs = re.findall(r'<input[^>]*(?:csrf|token|nonce)[^>]*>', body, re.IGNORECASE)

        return {
            "status_code": resp.status_code,
            "inline_scripts": len(inline_scripts),
            "event_handlers": len(event_handlers),
            "dangerous_sinks": dangerous_sinks,
            "csp_present": bool(csp),
            "csp_value": csp[:200] if csp else None,
            "x_frame_options": xfo or "not set",
            "hsts_present": bool(hsts),
            "cookie_flags": cookie_flags,
            "forms_count": len(forms),
            "csrf_tokens_present": len(csrf_inputs) > 0,
            "body_length": len(body),
        }

    async def _skeptical_review(self, args: dict) -> str:
        finding = args["finding"]
        evidence = args.get("evidence", "")

        from aegis.agents.personas import get_persona_prompt
        prompt = get_persona_prompt("skeptical_reviewer")

        response = await self.llm_router.complete(
            agent_name="persona_skeptic",
            messages=[
                {"role": "system", "content": prompt},
                {"role": "user", "content": f"""CRITICALLY review this finding for false positives.

FINDING:
{json.dumps(finding, indent=2)}

EVIDENCE:
{evidence}

Respond with JSON:
{{
  "verdict": "confirmed" | "false_positive" | "needs_more_evidence",
  "confidence_adjustment": <-20 to +10>,
  "reasoning": "detailed explanation",
  "concerns": ["list of concerns if any"]
}}"""},
            ],
            temperature=0.2,
        )
        return response.content

    def _score(self, args: dict) -> str:
        from aegis.core.confidence import ConfidenceScorer
        scorer = ConfidenceScorer(
            self.config.confidence_promotion,
            self.config.confidence_review,
        )
        result = scorer.score(args["finding"])
        return json.dumps({
            "score": result.raw_score,
            "gate": result.gate.value,
            "factors": result.factors,
            "explanation": result.explanation,
        })

    async def _consistency(self, args: dict) -> str:
        """Consistency test via native HTTPEngine — no subprocess fallback."""
        url = args["url"]
        payload = args["payload"]
        method = args.get("method", "GET")
        count = args.get("count", 3)

        if not self.http_engine:
            return json.dumps({"error": "no_http_engine — consistency test unavailable"})

        from aegis.core.http_engine import HTTPRequest
        results = []
        for _ in range(count):
            try:
                if method.upper() == "GET":
                    sep = "&" if "?" in url else "?"
                    full_url = f"{url}{sep}{payload}"
                    req_body = ""
                else:
                    full_url = url
                    req_body = payload

                resp = await self.http_engine.send(HTTPRequest(
                    method=method.upper(), url=full_url, body=req_body, timeout=15,
                ))
                results.append({
                    "status": resp.status_code,
                    "size": len(resp.body or ""),
                    "time_ms": round(resp.response_time_ms, 1),
                })
            except Exception as exc:
                results.append({"status": 0, "size": 0, "time_ms": 0, "error": str(exc)})

        codes = [str(r["status"]) for r in results]
        consistent = len(set(codes)) == 1
        return json.dumps({
            "results": results,
            "consistent": consistent,
            "iterations": count,
            "note": "Consistent responses increase confidence" if consistent
                    else "INCONSISTENT responses — may be false positive",
        })
