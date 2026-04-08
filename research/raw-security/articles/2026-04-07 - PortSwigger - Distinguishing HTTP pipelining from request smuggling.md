# Beware the false false-positive: how to distinguish HTTP pipelining from request smuggling

## Source Metadata

- Source: PortSwigger Research
- URL: https://portswigger.net/research/how-to-distinguish-http-pipelining-from-request-smuggling
- Published: see source page
- Saved: 2026-04-07
- Category: request smuggling, false positives

## Why This Matters

Excellent reference for reducing false positives in desync testing.

## Summary

This article focuses on separating genuine request smuggling from benign or unrelated pipelining behavior. It is useful for building stronger validation heuristics and avoiding confidence inflation in protocol testing.

## AEGIS Relevance

- Hypothesis / reasoning: Supports protocol anomaly interpretation.
- Validation / triage: Directly useful for skeptical review and proof quality.
- Memory / indexing: Should influence false-positive taxonomy for desync work.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]