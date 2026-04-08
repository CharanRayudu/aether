"""Intel Engine — Memory-Aware CVE Intelligence with Cross-Target Pattern Learning.

Inspired by shuvonsec/claude-bug-bounty's intel_engine.py.

Key innovation: cross-target pattern learning.
When technique X worked on NextJS target A (and paid $X), it's automatically
surfaced and prioritized when hunting another NextJS target B.

Memory integration:
- Loads per-target memory from findings_db and pattern_db
- Checks hunt_journal for previously tested CVE IDs (avoid wasted retesting)
- Returns prioritized CVE candidates: critical (untested) / high / already_tested

Output categories:
- critical: Untested CVE matching tech stack (test immediately)
- high: High-severity CVE, may have been tested on similar target
- cross_target: Technique that paid on another target with same tech
- already_tested: CVE confirmed tested this scan cycle (skip)
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.intel_engine")


@dataclass
class IntelEntry:
    """A prioritized intelligence entry for a target."""
    category: str           # "critical", "high", "cross_target", "already_tested"
    id: str                 # CVE ID or pattern ID
    title: str
    description: str
    tech_match: list[str]   # Which tech stack entries triggered this
    cvss: float = 0.0
    payout: float = 0.0     # From cross-target patterns
    technique: str = ""     # Specific technique to use
    endpoint_hint: str = "" # Endpoint pattern to check
    tested: bool = False


@dataclass
class IntelReport:
    """Full intelligence report for a target."""
    target: str
    tech_stack: list[str]
    last_hunted: Optional[str] = None
    hunt_sessions: int = 0
    tested_endpoints: int = 0
    tested_cves: list[str] = field(default_factory=list)
    critical_items: list[IntelEntry] = field(default_factory=list)
    high_items: list[IntelEntry] = field(default_factory=list)
    cross_target_patterns: list[IntelEntry] = field(default_factory=list)
    already_tested: list[IntelEntry] = field(default_factory=list)

    def to_llm_context(self) -> str:
        """Format as structured LLM-readable context."""
        lines = [f"=== INTEL REPORT: {self.target} ==="]
        lines.append(f"Tech Stack: {', '.join(self.tech_stack)}")
        if self.last_hunted:
            lines.append(f"Last hunted: {self.last_hunted} ({self.hunt_sessions} sessions)")
        lines.append(f"Endpoints tested: {self.tested_endpoints}")
        lines.append(f"CVEs previously tested: {len(self.tested_cves)}")
        lines.append("")

        if self.critical_items:
            lines.append("CRITICAL — Test immediately (untested, high impact):")
            for item in self.critical_items[:5]:
                lines.append(f"  [{item.id}] CVSS {item.cvss}: {item.title}")
                if item.technique:
                    lines.append(f"    Technique: {item.technique}")
                if item.endpoint_hint:
                    lines.append(f"    Check: {item.endpoint_hint}")

        if self.cross_target_patterns:
            lines.append("\nCROSS-TARGET PATTERNS (worked on other targets with same tech):")
            for item in self.cross_target_patterns[:5]:
                payout_str = f" [paid ${item.payout:.0f}]" if item.payout > 0 else ""
                lines.append(f"  {item.tech_match[0]} pattern{payout_str}: {item.title}")
                if item.technique:
                    lines.append(f"    → {item.technique}")

        if self.high_items:
            lines.append(f"\nHIGH — {len(self.high_items)} additional CVEs to check")

        if self.tested_cves:
            lines.append(f"\nALREADY TESTED (skip): {', '.join(self.tested_cves[:10])}")

        return "\n".join(lines)


class IntelEngine:
    """Memory-aware intelligence engine for CVE and pattern lookup.

    Before each hunt, call gather() to:
    1. Load target memory (what's already been tested)
    2. Fetch live CVEs for detected tech stack
    3. Surface cross-target patterns from pattern_db
    4. Return prioritized intel to guide the analysis phase
    """

    def __init__(self, sploitus_client, findings_db, pattern_db, hunt_journal):
        self.sploitus = sploitus_client
        self.findings_db = findings_db
        self.pattern_db = pattern_db
        self.hunt_journal = hunt_journal

    async def gather(self, target: str, tech_stack: list[str]) -> IntelReport:
        """Gather all intelligence for a target before hunting."""
        report = IntelReport(target=target, tech_stack=tech_stack)

        # 1. Load target memory from findings DB
        await self._load_target_memory(report, target)

        # 2. Fetch live CVEs for tech stack
        await self._fetch_cve_intel(report, tech_stack)

        # 3. Load cross-target patterns
        self._load_cross_target_patterns(report, tech_stack)

        logger.info(f"Intel for {target}: {len(report.critical_items)} critical, "
                    f"{len(report.cross_target_patterns)} cross-target patterns, "
                    f"{len(report.tested_cves)} already tested")
        return report

    async def _load_target_memory(self, report: IntelReport, target: str) -> None:
        """Load what's been tested on this target from all memory systems."""
        try:
            # Get findings already stored for this target
            existing_findings = self.findings_db.get_findings(target=target)
            report.tested_endpoints = len(set(
                f.endpoint for f in existing_findings if f.endpoint
            ))

            # Get CVEs tested from hunt journal
            journal_entries = self.hunt_journal.search(target)
            for entry in journal_entries:
                details = entry.get("details", {})
                cve_id = details.get("cve_id", "")
                if cve_id and cve_id.startswith("CVE-"):
                    report.tested_cves.append(cve_id)
            report.tested_cves = list(set(report.tested_cves))

            # Get last hunt metadata
            if journal_entries:
                last = max(journal_entries, key=lambda e: e.get("ts", ""))
                report.last_hunted = last.get("ts", "")[:10]
                report.hunt_sessions = len([
                    e for e in journal_entries
                    if e.get("action") == "scan_start"
                ])

        except Exception as e:
            logger.debug(f"Target memory load failed: {e}")

    async def _fetch_cve_intel(self, report: IntelReport,
                                tech_stack: list[str]) -> None:
        """Fetch and categorize CVEs from Sploitus/NVD."""
        try:
            exploits = await self.sploitus.search_for_tech_stack(
                tech_stack, max_results=25
            )

            for exploit in exploits:
                already_tested = exploit.id in report.tested_cves
                entry = IntelEntry(
                    category="already_tested" if already_tested else
                              ("critical" if exploit.cvss >= 9.0 else "high"),
                    id=exploit.id,
                    title=exploit.title,
                    description=exploit.description[:300],
                    tech_match=[t for t in tech_stack
                                if any(a.lower() in t.lower()
                                       for a in exploit.affected_software)],
                    cvss=exploit.cvss,
                    tested=already_tested,
                )

                if already_tested:
                    report.already_tested.append(entry)
                elif exploit.cvss >= 9.0:
                    report.critical_items.append(entry)
                else:
                    report.high_items.append(entry)

        except Exception as e:
            logger.debug(f"CVE fetch failed: {e}")

    def _load_cross_target_patterns(self, report: IntelReport,
                                     tech_stack: list[str]) -> None:
        """Load patterns from past hunts on targets with matching tech stack."""
        try:
            all_patterns = self.pattern_db.get_patterns()
            tech_lower = [t.lower() for t in tech_stack]

            matching = []
            for p in all_patterns:
                p_tech = [t.lower() for t in p.get("tech_stack", [])]
                overlap = [t for t in p_tech if any(tl in t for tl in tech_lower)]
                if overlap:
                    matching.append((p, overlap))

            # Sort by payout descending (highest-value patterns first)
            matching.sort(key=lambda x: x[0].get("payout", 0), reverse=True)

            for p, tech_match in matching[:10]:
                entry = IntelEntry(
                    category="cross_target",
                    id=f"pattern-{p.get('vuln_class', '?')}",
                    title=f"{p.get('vuln_class', '?')} pattern on {p.get('tech_stack', [])[:2]}",
                    description=p.get("notes", ""),
                    tech_match=tech_match,
                    payout=p.get("payout", 0),
                    technique=p.get("payload", "")[:200],
                    endpoint_hint=p.get("endpoint_pattern", ""),
                )
                report.cross_target_patterns.append(entry)

        except Exception as e:
            logger.debug(f"Cross-target patterns load failed: {e}")

    def get_priority_attacks(self, report: IntelReport) -> list[str]:
        """Return ordered list of attack classes to prioritize."""
        attacks = []

        # Critical CVEs first
        for item in report.critical_items[:3]:
            cve_lower = item.description.lower()
            if "rce" in cve_lower or "remote code" in cve_lower:
                attacks.append("rce")
            elif "sqli" in cve_lower or "sql injection" in cve_lower:
                attacks.append("sqli")
            elif "ssrf" in cve_lower:
                attacks.append("ssrf")
            elif "xss" in cve_lower:
                attacks.append("xss")
            elif "auth" in cve_lower or "bypass" in cve_lower:
                attacks.append("auth_bypass")

        # Cross-target patterns (known to pay)
        for item in report.cross_target_patterns[:3]:
            vuln = item.id.replace("pattern-", "").lower()
            if vuln and vuln not in attacks:
                attacks.append(vuln)

        return list(dict.fromkeys(attacks))  # Deduplicate, preserve order
