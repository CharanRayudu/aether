"""Sploitus Client — CVE and exploit intelligence for the hunt pipeline.

Inspired by PentAGI's Sploitus integration.

Sploitus aggregates exploit-db, GitHub PoCs, Packet Storm, and other sources.
Used in two phases:
1. Analysis phase: Given detected tech stack, find known CVEs/exploits
2. 0-day reasoning: Compare target behavior against known vulnerability patterns

Also integrates:
- NVD API for CVE details (CVSS, affected versions, CWE)
- ExploitDB for working PoC code
- GitHub security advisories via API

The key 0-day insight from Neo:
- Specification-level reasoning: read library/protocol specs for capabilities
  that could be weaponized, not just pattern-match against known CVE signatures
- When you find a novel behavior, check if it's a variant of a known CVE class
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("aegis.sploitus")


@dataclass
class ExploitRecord:
    """A known exploit or CVE relevant to the target."""
    id: str                  # CVE-2024-XXXX or EDB-XXXXX
    title: str
    description: str
    severity: str            # critical/high/medium/low
    cvss: float
    affected_software: list[str] = field(default_factory=list)
    affected_versions: list[str] = field(default_factory=list)
    exploit_available: bool = False
    poc_url: str = ""
    references: list[str] = field(default_factory=list)
    cwe: str = ""
    source: str = ""         # sploitus/nvd/github/exploitdb


class SploitusClient:
    """Searches Sploitus, NVD, and GitHub for exploits relevant to target tech stack.

    Usage in analysis phase:
        client = SploitusClient(config)
        # After tech fingerprinting:
        exploits = await client.search_for_tech_stack(
            ["Apache 2.4.49", "PHP 8.0", "WordPress 5.8"]
        )
        # Returns CVEs with matching exploits, sorted by CVSS
    """

    SPLOITUS_API = "https://sploitus.com/search"
    NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    GITHUB_ADVISORY_API = "https://api.github.com/graphql"

    def __init__(self, config):
        self.config = config
        self._cache: dict[str, list[ExploitRecord]] = {}

    async def search_for_tech_stack(self, technologies: list[str],
                                     max_results: int = 20) -> list[ExploitRecord]:
        """Find known exploits for detected technologies."""
        all_exploits = []
        seen_ids = set()

        tasks = [self._search_sploitus(tech, max_results // len(technologies) + 2)
                 for tech in technologies[:8]]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in results:
            if isinstance(result, list):
                for exp in result:
                    if exp.id not in seen_ids:
                        all_exploits.append(exp)
                        seen_ids.add(exp.id)

        # Sort by CVSS descending, prefer exploits with PoC
        all_exploits.sort(key=lambda e: (e.exploit_available, e.cvss), reverse=True)
        return all_exploits[:max_results]

    async def search_cve(self, cve_id: str) -> Optional[ExploitRecord]:
        """Get detailed CVE information from NVD."""
        if cve_id in self._cache:
            return self._cache.get(cve_id, [None])[0]

        try:
            import aiohttp
            async with aiohttp.ClientSession() as session:
                params = {"cveId": cve_id}
                async with session.get(
                    self.NVD_API, params=params,
                    timeout=aiohttp.ClientTimeout(total=15),
                    headers={"User-Agent": "aegis-hunter/1.0"},
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        vulns = data.get("vulnerabilities", [])
                        if vulns:
                            return self._parse_nvd_entry(vulns[0])
        except Exception as e:
            logger.debug(f"NVD lookup failed for {cve_id}: {e}")

        return None

    async def search_exploitdb(self, query: str) -> list[ExploitRecord]:
        """Search ExploitDB for working PoC code."""
        results = []
        try:
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    "https://www.exploit-db.com/search",
                    params={"q": query, "type": "exploits"},
                    timeout=aiohttp.ClientTimeout(total=15),
                    headers={"Accept": "application/json",
                             "X-Requested-With": "XMLHttpRequest"},
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for item in data.get("data", [])[:10]:
                            results.append(ExploitRecord(
                                id=f"EDB-{item.get('id', '?')}",
                                title=item.get("description", ""),
                                description=item.get("description", ""),
                                severity="high",
                                cvss=7.0,
                                exploit_available=True,
                                poc_url=f"https://www.exploit-db.com/exploits/{item.get('id')}",
                                source="exploitdb",
                            ))
        except Exception as e:
            logger.debug(f"ExploitDB search failed: {e}")
        return results

    async def get_0day_context(self, vuln_type: str, tech_stack: list[str],
                                endpoint: str) -> dict:
        """Get context for 0-day reasoning: what's known + what's novel.

        Returns structured context for LLM specification-level reasoning.
        """
        known_exploits = await self.search_for_tech_stack(tech_stack, max_results=10)

        # Map by vulnerability class
        related_cves = [e for e in known_exploits
                        if any(v.lower() in e.title.lower() or v.lower() in e.description.lower()
                               for v in [vuln_type, vuln_type.replace("_", " ")])]

        return {
            "vuln_type": vuln_type,
            "tech_stack": tech_stack,
            "endpoint": endpoint,
            "known_related_cves": [
                {
                    "id": e.id,
                    "title": e.title,
                    "cvss": e.cvss,
                    "description": e.description[:300],
                    "affected": e.affected_software,
                    "poc_available": e.exploit_available,
                }
                for e in related_cves[:5]
            ],
            "novel_pattern_hint": (
                "Compare the application behavior against the patterns above. "
                "If the behavior matches a known CVE pattern but the specific endpoint "
                "or parameter wasn't previously reported, this may be a new instance. "
                "If the behavior is entirely novel, reason from specification: "
                "what capabilities does this library/protocol expose that could be weaponized?"
            ),
        }

    async def _search_sploitus(self, query: str,
                                max_results: int = 10) -> list[ExploitRecord]:
        """Search Sploitus for exploits matching a query."""
        cache_key = f"sploitus:{query}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        results = []
        try:
            import aiohttp
            payload = {
                "query": query,
                "type": "exploits",
                "sort": "default",
                "offset": 0,
            }
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.SPLOITUS_API, json=payload,
                    timeout=aiohttp.ClientTimeout(total=15),
                    headers={"Content-Type": "application/json",
                             "User-Agent": "aegis-hunter/1.0"},
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for item in data.get("exploits", [])[:max_results]:
                            results.append(self._parse_sploitus_entry(item))

        except Exception as e:
            logger.debug(f"Sploitus search failed for '{query}': {e}")

        self._cache[cache_key] = results
        return results

    def _parse_sploitus_entry(self, item: dict) -> ExploitRecord:
        """Parse a Sploitus API response entry."""
        cvss = 0.0
        if item.get("cvss"):
            try:
                cvss = float(item["cvss"])
            except Exception:
                pass

        return ExploitRecord(
            id=item.get("id", item.get("href", "?")[:20]),
            title=item.get("title", ""),
            description=item.get("description", item.get("title", ""))[:500],
            severity=self._cvss_to_severity(cvss),
            cvss=cvss,
            exploit_available=True,
            poc_url=item.get("href", ""),
            references=item.get("references", []),
            source="sploitus",
        )

    def _parse_nvd_entry(self, entry: dict) -> ExploitRecord:
        """Parse an NVD API response entry."""
        cve = entry.get("cve", {})
        cve_id = cve.get("id", "")

        # Extract description
        descriptions = cve.get("descriptions", [])
        desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")

        # Extract CVSS
        metrics = cve.get("metrics", {})
        cvss = 0.0
        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if key in metrics:
                try:
                    cvss = metrics[key][0]["cvssData"]["baseScore"]
                    break
                except Exception:
                    pass

        # Extract affected software
        affected = []
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    criteria = match.get("criteria", "")
                    parts = criteria.split(":")
                    if len(parts) > 4:
                        affected.append(f"{parts[3]} {parts[4]}")

        # CWE
        weaknesses = cve.get("weaknesses", [])
        cwe = ""
        if weaknesses:
            try:
                cwe = weaknesses[0]["description"][0]["value"]
            except Exception:
                pass

        return ExploitRecord(
            id=cve_id,
            title=f"{cve_id}: {desc[:80]}",
            description=desc[:500],
            severity=self._cvss_to_severity(cvss),
            cvss=cvss,
            affected_software=list(set(affected))[:10],
            exploit_available=bool(cve.get("cisaExploitAdd")),
            references=[r["url"] for r in cve.get("references", [])[:5]],
            cwe=cwe,
            source="nvd",
        )

    def _cvss_to_severity(self, cvss: float) -> str:
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        return "low"

    def format_for_llm(self, exploits: list[ExploitRecord]) -> str:
        """Format exploit records as LLM-readable context."""
        if not exploits:
            return "No known exploits found for detected tech stack."

        lines = ["=== KNOWN EXPLOITS FOR TARGET TECH STACK ==="]
        for exp in exploits[:10]:
            lines.append(f"\n[{exp.id}] {exp.title}")
            lines.append(f"  CVSS: {exp.cvss} ({exp.severity})")
            lines.append(f"  Affects: {', '.join(exp.affected_software[:3])}")
            if exp.poc_url:
                lines.append(f"  PoC: {exp.poc_url}")
            lines.append(f"  Description: {exp.description[:200]}")

        lines.append("\nUse these as attack hypotheses. Test each against the target.")
        lines.append("If a CVE pattern matches but is unreported for this specific target, "
                     "treat it as a new finding with appropriate attribution.")
        return "\n".join(lines)
