# Introducing HTTP Anomaly Rank

## Source Metadata

- Source: PortSwigger Research
- URL: https://portswigger.net/research/introducing-http-anomaly-rank
- Published: 2025-11-11
- Saved: 2026-04-07
- Category: Response diffing, anomaly detection, ranking

## Why This Matters

Directly relevant to AEGIS response differencing and hypothesis ranking.

## Summary

This article explains an algorithm for surfacing the most unusual responses in large result sets. It grows out of earlier diffing work and focuses on stable response attributes, scoring, and practical prioritization of interesting anomalies.

## AEGIS Relevance

- Hypothesis / reasoning: Supports ranking and triage of suspicious responses during large-scale experiments.
- Validation / triage: Useful for reducing manual review load when hunting subtle behavior differences.
- Memory / indexing: Should inform anomaly-scoring notes and validation heuristics.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]