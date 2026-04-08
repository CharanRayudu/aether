# Introducing the URL validation bypass cheat sheet

## Source Metadata

- Source: PortSwigger Research
- URL: https://portswigger.net/research/introducing-the-url-validation-bypass-cheat-sheet
- Published: 2024-09-03
- Saved: 2026-04-07
- Category: URL parsing, SSRF, CORS, open redirect

## Why This Matters

Useful for URL parser discrepancy reasoning and building safer, context-aware URL test inputs.

## Summary

This article introduces a maintained cheat sheet for URL validation bypasses. It focuses on parser discrepancies, ambiguous URLs, alternate IP representations, normalization edge cases, and context-specific payload generation for URL-related testing.

## AEGIS Relevance

- Hypothesis / reasoning: Strengthens hypotheses around parser confusion, allow-list bypass, and validation gaps.
- Validation / triage: Useful when a target normalizes or validates attacker-controlled URLs differently across layers.
- Memory / indexing: Good source for tagging payload families and bypass categories rather than single payload strings.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]