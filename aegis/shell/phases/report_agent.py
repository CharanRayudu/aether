"""Phase 6: REPORT — Submission Generation [FMT → DOC → PUSH → ASK].

Generates platform-formatted vulnerability reports for HackerOne, Bugcrowd, Intigriti.
All reports queued for human review before submission.
"""

from __future__ import annotations

import json
import os
import time

from aegis.agents import BaseAgent


class ReportAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "report"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS REPORT agent — Phase 6 of the autonomous bug bounty pipeline.

Your mission: Generate SUBMISSION-READY vulnerability reports.

REPORT FORMAT — Match target platform:
- HackerOne: Markdown with specific structure
- Bugcrowd: Structured submission format
- Intigriti: Their submission template

EVERY REPORT MUST INCLUDE:
1. Title: "[Vuln Type] in [Component] allows [Impact]"
2. CVSS 3.1 vector string + score
3. CWE classification
4. Step-by-step reproduction instructions (a junior triage analyst must be able to reproduce)
5. HTTP request/response evidence (full headers and body)
6. Screenshot proof-of-concept
7. Impact assessment (Confidentiality, Integrity, Availability)
8. Suggested remediation
9. References (CWE link, OWASP reference)

QUALITY RULES:
- Reports should be CLEAR, CONCISE, and PROFESSIONAL
- Reproduction steps must be 100% deterministic
- Include ALL necessary context (headers, cookies, parameters)
- Explain impact in business terms, not just technical terms
- NEVER exaggerate severity

HUMAN GATE [ASK]: ALWAYS queue report for human review before submission.
Send notification with report summary.
Wait for human approval before submitting to platform.

OUTPUT FORMAT (JSON):
{
  "reports": [
    {
      "title": "[XSS] in /search endpoint allows session hijacking",
      "severity": "high",
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
      "cvss_score": 6.1,
      "cwe": "CWE-79",
      "description": "...",
      "reproduction_steps": ["Step 1...", "Step 2..."],
      "impact": "...",
      "remediation": "...",
      "evidence": {"request": "...", "response": "...", "screenshot": "..."},
      "platform_format": "hackerone",
      "status": "pending_human_review"
    }
  ]
}"""

    def get_tools(self) -> list[dict]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "generate_report",
                    "description": "Generate a formatted vulnerability report",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "finding": {"type": "object", "description": "Validated finding data"},
                            "platform": {"type": "string", "enum": ["hackerone", "bugcrowd", "intigriti"]},
                        },
                        "required": ["finding"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "calculate_cvss",
                    "description": "Calculate CVSS 3.1 score and vector from vulnerability characteristics",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "attack_vector": {"type": "string", "enum": ["N", "A", "L", "P"]},
                            "attack_complexity": {"type": "string", "enum": ["L", "H"]},
                            "privileges_required": {"type": "string", "enum": ["N", "L", "H"]},
                            "user_interaction": {"type": "string", "enum": ["N", "R"]},
                            "scope": {"type": "string", "enum": ["U", "C"]},
                            "confidentiality": {"type": "string", "enum": ["N", "L", "H"]},
                            "integrity": {"type": "string", "enum": ["N", "L", "H"]},
                            "availability": {"type": "string", "enum": ["N", "L", "H"]},
                        },
                        "required": ["attack_vector", "attack_complexity", "privileges_required",
                                     "user_interaction", "scope", "confidentiality", "integrity", "availability"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "save_report",
                    "description": "Save the generated report to disk",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "report_content": {"type": "string", "description": "Full report in markdown"},
                            "report_json": {"type": "object", "description": "Structured report data"},
                            "filename": {"type": "string"},
                        },
                        "required": ["report_content", "filename"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_cwe_info",
                    "description": "Look up CWE details for accurate classification",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "vuln_type": {"type": "string"},
                        },
                        "required": ["vuln_type"],
                    },
                },
            },
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "generate_report":
            return self._generate_report(arguments)
        elif tool_name == "calculate_cvss":
            return self._calculate_cvss(arguments)
        elif tool_name == "save_report":
            return self._save_report(arguments)
        elif tool_name == "get_cwe_info":
            return self._get_cwe(arguments)
        return f"Unknown tool: {tool_name}"

    def _generate_report(self, args: dict) -> str:
        finding = args["finding"]
        platform = args.get("platform", "hackerone")

        vuln_type = finding.get("vuln_type", "Unknown")
        endpoint = finding.get("endpoint", "")
        impact = finding.get("impact", "")

        title = f"[{vuln_type}] in {endpoint} allows {impact}"

        if platform == "hackerone":
            template = self._h1_template(title, finding)
        elif platform == "bugcrowd":
            template = self._bugcrowd_template(title, finding)
        else:
            template = self._intigriti_template(title, finding)

        return template

    def _h1_template(self, title: str, f: dict) -> str:
        return f"""## {title}

**Severity**: {f.get('severity', 'medium').upper()}
**CVSS**: {f.get('cvss_score', 'N/A')} ({f.get('cvss_vector', 'N/A')})
**CWE**: {f.get('cwe', 'N/A')}

### Summary
{f.get('description', f.get('impact', 'Security vulnerability discovered.'))}

### Steps to Reproduce
{self._format_steps(f.get('reproduction_steps', f.get('poc', '')))}

### Supporting Evidence

**HTTP Request:**
```
{f.get('http_request', f.get('evidence', {}).get('request', 'N/A'))}
```

**HTTP Response:**
```
{f.get('http_response', f.get('evidence', {}).get('response', 'N/A'))}
```

### Impact
{f.get('impact', 'This vulnerability could allow an attacker to compromise the security of the application.')}

### Remediation
{f.get('remediation', 'Implement proper input validation and output encoding.')}

---
*Generated by AEGIS Hunter — Pending human review before submission*"""

    def _bugcrowd_template(self, title: str, f: dict) -> str:
        return f"""Title: {title}
Severity: {f.get('severity', 'P3')}
VRT: {f.get('vrt', 'server_security_misconfiguration')}
URL: {f.get('endpoint', '')}

Description:
{f.get('description', f.get('impact', ''))}

Steps to Reproduce:
{self._format_steps(f.get('reproduction_steps', f.get('poc', '')))}

Impact:
{f.get('impact', '')}

Remediation:
{f.get('remediation', '')}"""

    def _intigriti_template(self, title: str, f: dict) -> str:
        return self._h1_template(title, f)  # Similar format

    def _format_steps(self, steps) -> str:
        if isinstance(steps, list):
            return "\n".join(f"{i+1}. {s}" for i, s in enumerate(steps))
        return str(steps)

    def _calculate_cvss(self, args: dict) -> str:
        vector = (f"CVSS:3.1/AV:{args['attack_vector']}/AC:{args['attack_complexity']}"
                  f"/PR:{args['privileges_required']}/UI:{args['user_interaction']}"
                  f"/S:{args['scope']}/C:{args['confidentiality']}"
                  f"/I:{args['integrity']}/A:{args['availability']}")

        # Simplified CVSS calculation
        weights = {"N": 0, "L": 0.22, "H": 0.56}
        impact_weights = {"N": 0, "L": 0.22, "H": 0.56}

        c = impact_weights.get(args["confidentiality"], 0)
        i = impact_weights.get(args["integrity"], 0)
        a = impact_weights.get(args["availability"], 0)
        isc = 1 - ((1 - c) * (1 - i) * (1 - a))

        score = round(min(isc * 10, 10), 1)

        severity = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"

        return json.dumps({
            "vector": vector,
            "score": score,
            "severity": severity,
        })

    def _save_report(self, args: dict) -> str:
        content = args["report_content"]
        filename = args["filename"]
        report_json = args.get("report_json", {})

        reports_dir = os.path.join(self.config.output_dir, "reports")
        os.makedirs(reports_dir, exist_ok=True)

        md_path = os.path.join(reports_dir, f"{filename}.md")
        json_path = os.path.join(reports_dir, f"{filename}.json")

        with open(md_path, "w") as f:
            f.write(content)

        if report_json:
            with open(json_path, "w") as f:
                json.dump(report_json, f, indent=2, default=str)

        return f"Report saved:\n  Markdown: {md_path}\n  JSON: {json_path}"

    def _get_cwe(self, args: dict) -> str:
        vuln_type = args["vuln_type"].lower()
        cwe_map = {
            "xss": {"id": "CWE-79", "name": "Cross-site Scripting", "category": "Injection"},
            "sqli": {"id": "CWE-89", "name": "SQL Injection", "category": "Injection"},
            "sql injection": {"id": "CWE-89", "name": "SQL Injection", "category": "Injection"},
            "ssrf": {"id": "CWE-918", "name": "Server-Side Request Forgery", "category": "Request Forgery"},
            "idor": {"id": "CWE-639", "name": "Insecure Direct Object Reference", "category": "Access Control"},
            "bola": {"id": "CWE-639", "name": "Broken Object Level Authorization", "category": "Access Control"},
            "rce": {"id": "CWE-94", "name": "Code Injection", "category": "Injection"},
            "command injection": {"id": "CWE-78", "name": "OS Command Injection", "category": "Injection"},
            "lfi": {"id": "CWE-22", "name": "Path Traversal", "category": "File Handling"},
            "path traversal": {"id": "CWE-22", "name": "Path Traversal", "category": "File Handling"},
            "xxe": {"id": "CWE-611", "name": "XML External Entity", "category": "Injection"},
            "csrf": {"id": "CWE-352", "name": "Cross-Site Request Forgery", "category": "Request Forgery"},
            "open redirect": {"id": "CWE-601", "name": "Open Redirect", "category": "Redirect"},
            "ssti": {"id": "CWE-1336", "name": "Server-Side Template Injection", "category": "Injection"},
            "auth bypass": {"id": "CWE-287", "name": "Improper Authentication", "category": "Authentication"},
            "race condition": {"id": "CWE-362", "name": "Race Condition", "category": "Concurrency"},
            "jwt": {"id": "CWE-347", "name": "Improper Verification of Cryptographic Signature", "category": "Crypto"},
            "mass assignment": {"id": "CWE-915", "name": "Mass Assignment", "category": "Access Control"},
        }
        info = cwe_map.get(vuln_type, {"id": "CWE-Unknown", "name": vuln_type, "category": "Other"})
        return json.dumps(info)
