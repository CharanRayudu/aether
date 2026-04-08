# Public Security Research Batch 02 - 2026-04-07

**Back to [[Security Research Notes]]**

---

## Purpose

This note indexes the second larger ingestion batch from the public security resource manifest.

The emphasis in this batch is:
- parser discrepancies
- request smuggling and protocol anomalies
- cache poisoning
- business logic
- advanced IDOR and SSRF
- XSS escalation
- exploit chains

---

## Ingested Notes

| Resource | Source | Focus |
|---|---|---|
| [[2026-04-07 - PortSwigger - HTTP Request Smuggling Research Hub]] | PortSwigger | desync research hub |
| [[2026-04-07 - PortSwigger - Cross Site Scripting Research Hub]] | PortSwigger | XSS research hub |
| [[2026-04-07 - PortSwigger - HTTP Desync Attacks Request Smuggling Reborn]] | PortSwigger | request smuggling foundation |
| [[2026-04-07 - PortSwigger - Practical Web Cache Poisoning]] | PortSwigger | cache poisoning methodology |
| [[2026-04-07 - PortSwigger - Responsible denial of service with web cache poisoning]] | PortSwigger | cache-driven availability impact |
| [[2026-04-07 - PortSwigger - Making HTTP header injection critical via response queue poisoning]] | PortSwigger | escalation through queue poisoning |
| [[2026-04-07 - PortSwigger - Splitting the email atom]] | PortSwigger | parser discrepancy and auth bypass |
| [[2026-04-07 - HackerOne - GraphQL auth bypass]] | HackerOne | alternate-surface auth bypass |
| [[2026-04-07 - HackerOne - Business logic unlimited discount redemption]] | HackerOne | workflow and economic abuse |
| [[2026-04-07 - Intigriti - Advanced IDOR guide]] | Intigriti | advanced object access reasoning |
| [[2026-04-07 - Intigriti - Advanced SSRF guide]] | Intigriti | advanced SSRF sink and pivot reasoning |
| [[2026-04-07 - Intigriti - Business logic guide]] | Intigriti | logic flaws and state abuse |
| [[2026-04-07 - Bugcrowd - Blind XSS guide]] | Bugcrowd | blind execution and delayed proof |
| [[2026-04-07 - Bugcrowd - How to find IDOR]] | Bugcrowd | practical IDOR hunting |
| [[2026-04-07 - Bugcrowd - Ultimate XSS guide]] | Bugcrowd | XSS escalation and impact |
| [[2026-04-07 - Orange Tsai - Confusion Attacks]] | Orange Tsai | parser ambiguity in Apache |
| [[2026-04-07 - Orange Tsai - GitHub Enterprise SSRF to RCE]] | Orange Tsai | exploit chaining from SSRF |

---

## Best Uses In AEGIS

- [[Reasoning Layer]] for parser, protocol, and workflow hypotheses
- [[Observation Layer]] for alternate-surface and state exploration
- [[Validation Layer]] for proof quality, exploit-chain evidence, and impact framing
- [[Security Memory and Learning]] for technique genealogy and case-study promotion

---

## Related

- [[Public Security Research Seed Set - 2026-04-07]]
- [[Public Security Resource Manifest - 2026-04-07]]
- [[Public Disclosed Bug Bounty Reports - 2026-04-07]]
