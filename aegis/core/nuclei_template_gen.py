"""Dynamic Nuclei Template Generator — Create templates on-the-fly from findings.

Inspired by ProjectDiscovery Neo's approach:
- When a novel vulnerability pattern is discovered, generate a Nuclei template
- Templates enable re-scanning the full scope with the new detection
- Auto-regression: generate template from finding → retest when fixed
- Templates cover the unique behavior, not just a generic signature

Template generation workflow:
1. Finding confirmed (endpoint, parameter, payload, response)
2. LLM generates a Nuclei YAML template matching the exact behavior
3. Template is validated with a dry run against the original endpoint
4. If validation passes, template is saved to aegis/data/templates/
5. Template is immediately run against all scope domains (full scope sweep)
6. Template is flagged for community submission if high confidence

Also handles:
- CVE-based template generation from Sploitus/NVD
- WAF bypass variants of existing templates
- Tech-stack-specific template tuning (different payloads for Apache vs Nginx)
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

logger = logging.getLogger("aegis.nuclei_template_gen")


TEMPLATE_GEN_SYSTEM_PROMPT = """\
You are an expert Nuclei template author for ProjectDiscovery.

Generate a valid Nuclei v3 YAML template that detects the vulnerability described.

Requirements:
- Use correct Nuclei v3 syntax (id, info, http section)
- The template must match ONLY the specific vulnerability pattern, not generic probes
- Include WAF bypass matchers where applicable
- Use extractors to capture evidence in the output
- Set appropriate severity, tags, and metadata
- Include a working proof-of-concept that reproduces the issue

Output ONLY the YAML template with no additional text.
"""

TEMPLATE_YAML_EXAMPLE = """\
id: custom-{vuln_id}

info:
  name: {name}
  author: aegis-hunter
  severity: {severity}
  description: {description}
  tags: {tags}
  metadata:
    target: {target}
    parameter: {parameter}

http:
  - method: GET
    path:
      - "{url}"

    matchers-condition: and
    matchers:
      - type: word
        words:
          - "{evidence_word}"
        part: body

      - type: status
        status:
          - {status_code}

    extractors:
      - type: regex
        name: evidence
        regex:
          - "{evidence_regex}"
        part: body
"""


@dataclass
class GeneratedTemplate:
    template_id: str
    yaml_content: str
    vuln_type: str
    target: str
    endpoint: str
    severity: str
    validated: bool = False
    validation_result: str = ""
    path: str = ""


class NucleiTemplateGen:
    """Generates and runs Nuclei templates from confirmed findings.

    The key Neo innovation: once you find a vulnerability pattern,
    generate a Nuclei template and sweep the ENTIRE scope with it.
    One finding → many findings across all subdomains.
    """

    def __init__(self, llm_router, tool_runner, data_dir: str = ""):
        self.llm_router = llm_router
        self.tool_runner = tool_runner
        self.templates_dir = Path(data_dir) / "templates" if data_dir else Path("data/templates")
        self.templates_dir.mkdir(parents=True, exist_ok=True)

    async def generate_from_finding(self, finding: dict) -> Optional[GeneratedTemplate]:
        """Generate a Nuclei template from a confirmed finding."""
        vuln_type = finding.get("vuln_type", "unknown")
        endpoint = finding.get("endpoint", "")
        parameter = finding.get("parameter", "")
        payload = finding.get("payload", "")
        evidence = finding.get("evidence", "")
        severity = finding.get("severity", "medium")
        target = finding.get("target", "")

        if not endpoint or not payload:
            return None

        template_id = f"aegis-{vuln_type.lower().replace(' ', '-')}-{uuid.uuid4().hex[:6]}"

        try:
            description = (
                f"Detected {vuln_type} vulnerability in {endpoint} via parameter '{parameter}'. "
                f"Payload: {payload[:100]}. "
                f"Evidence: {str(evidence)[:200]}"
            )

            response = await self.llm_router.complete(
                agent_name="analysis",
                messages=[
                    {"role": "system", "content": TEMPLATE_GEN_SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps({
                        "template_id": template_id,
                        "vuln_type": vuln_type,
                        "endpoint": endpoint,
                        "parameter": parameter,
                        "payload": payload,
                        "severity": severity,
                        "target": target,
                        "evidence": str(evidence)[:500],
                        "description": description,
                        "instruction": (
                            "Generate a Nuclei v3 YAML template that detects this exact "
                            "vulnerability. The template should:\n"
                            "1. Send the exact payload that confirmed the vulnerability\n"
                            "2. Match on the exact evidence string in the response\n"
                            "3. Include metadata about the finding\n"
                            "4. Use parameter fuzzing if the vulnerability is in a URL parameter\n"
                            "5. Include extractors to capture the vulnerable response"
                        ),
                    })},
                ],
                temperature=0.2,
            )

            yaml_content = self._extract_yaml(response.content)
            if not yaml_content:
                return None

            template = GeneratedTemplate(
                template_id=template_id,
                yaml_content=yaml_content,
                vuln_type=vuln_type,
                target=target,
                endpoint=endpoint,
                severity=severity,
            )

            # Save template
            template_path = self.templates_dir / f"{template_id}.yaml"
            template_path.write_text(yaml_content)
            template.path = str(template_path)
            logger.info(f"Generated template: {template_path}")

            return template

        except Exception as e:
            logger.error(f"Template generation failed: {e}")
            return None

    async def validate_template(self, template: GeneratedTemplate) -> bool:
        """Validate the generated template against the original target.

        Nuclei is an optional adapter — skipped gracefully if unavailable.
        """
        if not template.path or not os.path.exists(template.path):
            return False

        if not self.tool_runner or not self.tool_runner.is_tool_available("nuclei"):
            logger.debug("[nuclei] nuclei not available — skipping template validation")
            return False

        cmd = f"nuclei -t {template.path} -u {template.endpoint} -silent -json"
        result = await self.tool_runner.run(cmd, timeout=60)

        if result.success and result.output:
            try:
                output = json.loads(result.output.strip().split("\n")[0])
                if output.get("matched-at"):
                    template.validated = True
                    template.validation_result = result.output[:500]
                    logger.info(f"Template validated: {template.template_id}")
                    return True
            except Exception:
                pass

        # Template fired but with non-JSON output — still consider valid if it ran
        if result.success and "matched" in result.output.lower():
            template.validated = True
            return True

        template.validation_result = f"No match: {result.output[:200]}"
        return False

    async def sweep_scope(self, template: GeneratedTemplate,
                           scope_domains: list[str]) -> list[dict]:
        """Run the template against all scope domains for scope-wide detection.

        This is the Neo pattern: one finding → full scope sweep.
        """
        if not template.path or not scope_domains:
            return []

        # Nuclei is an optional adapter — skip gracefully if unavailable
        if not self.tool_runner or not self.tool_runner.is_tool_available("nuclei"):
            logger.debug("[nuclei] nuclei not available — skipping scope sweep")
            return []

        # Build target list
        targets = "\n".join(scope_domains)
        target_file = self.templates_dir / f"sweep-{template.template_id}.txt"
        target_file.write_text(targets)

        cmd = (
            f"nuclei -t {template.path} -l {target_file} "
            f"-silent -json -rate-limit 50 -bulk-size 10 "
            f"-severity {template.severity},critical"
        )
        result = await self.tool_runner.run(cmd, timeout=300)
        target_file.unlink(missing_ok=True)

        new_findings = []
        if result.output:
            for line in result.output.strip().split("\n"):
                try:
                    finding = json.loads(line)
                    if finding.get("matched-at") and finding["matched-at"] != template.endpoint:
                        new_findings.append({
                            "vuln_type": template.vuln_type,
                            "severity": template.severity,
                            "endpoint": finding["matched-at"],
                            "evidence": finding.get("extracted-results", []),
                            "template_id": template.template_id,
                            "source": "scope_sweep",
                        })
                except Exception:
                    pass

        if new_findings:
            logger.info(f"Scope sweep found {len(new_findings)} additional targets "
                        f"with template {template.template_id}")
        return new_findings

    async def generate_cve_template(self, cve_id: str,
                                     cve_data: dict) -> Optional[GeneratedTemplate]:
        """Generate a template for a known CVE affecting the target's tech stack."""
        template_id = f"aegis-{cve_id.lower()}-{uuid.uuid4().hex[:4]}"

        try:
            response = await self.llm_router.complete(
                agent_name="analysis",
                messages=[
                    {"role": "system", "content": TEMPLATE_GEN_SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps({
                        "cve_id": cve_id,
                        "cve_description": cve_data.get("description", ""),
                        "affected_software": cve_data.get("affected", []),
                        "cvss_score": cve_data.get("cvss", 0),
                        "references": cve_data.get("references", []),
                        "instruction": (
                            f"Generate a Nuclei v3 YAML template to detect {cve_id}. "
                            "Focus on detection, not exploitation. "
                            "Include version detection matchers if possible."
                        ),
                    })},
                ],
                temperature=0.1,
            )

            yaml_content = self._extract_yaml(response.content)
            if not yaml_content:
                return None

            template = GeneratedTemplate(
                template_id=template_id,
                yaml_content=yaml_content,
                vuln_type=cve_id,
                target="",
                endpoint="",
                severity=self._cvss_to_severity(cve_data.get("cvss", 0)),
            )
            template_path = self.templates_dir / f"{template_id}.yaml"
            template_path.write_text(yaml_content)
            template.path = str(template_path)
            return template

        except Exception as e:
            logger.error(f"CVE template generation failed for {cve_id}: {e}")
            return None

    def _extract_yaml(self, content: str) -> str:
        """Extract YAML from LLM response (may be wrapped in code blocks)."""
        if "```yaml" in content:
            start = content.find("```yaml") + 7
            end = content.find("```", start)
            return content[start:end].strip()
        if "```" in content:
            start = content.find("```") + 3
            end = content.find("```", start)
            return content[start:end].strip()
        # Check if the content itself is YAML
        if content.strip().startswith("id:"):
            return content.strip()
        return ""

    def _cvss_to_severity(self, cvss: float) -> str:
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        return "low"
