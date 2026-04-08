# How To: Server-Side Request Forgery (SSRF)

## Source Metadata

- Source: HackerOne Blog
- URL: https://www.hackerone.com/blog/how-server-side-request-forgery-ssrf
- Published: 2017-06-14
- Saved: 2026-04-07
- Category: SSRF, internal reachability, pivoting

## Why This Matters

Classic reference for SSRF impact framing, feature identification, and safe proof thinking.

## Summary

This article breaks SSRF into practical scenarios such as webhooks, document processing, link expansion, and file handling. It also covers the difference between response-returning and blind cases, along with common impact narratives.

## AEGIS Relevance

- Hypothesis / reasoning: Useful for sink discovery and SSRF surface classification.
- Validation / triage: Helpful when designing safe evidence standards for blind and non-blind SSRF.
- Memory / indexing: Good source for SSRF sink families and impact categories.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]