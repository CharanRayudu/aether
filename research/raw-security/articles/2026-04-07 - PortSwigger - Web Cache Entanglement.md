# Web Cache Entanglement: Novel Pathways to Poisoning

## Source Metadata

- Source: PortSwigger Research
- URL: https://portswigger.net/research/web-cache-entanglement
- Published: 2020-08-05
- Saved: 2026-04-07
- Category: Cache poisoning, normalization, exploit chaining

## Why This Matters

High-signal reference for cache behavior, normalization flaws, and exploit chains that arise from subtle request handling differences.

## Summary

This research explores how caches and upstream application behavior can disagree in ways that create poisoning opportunities. The paper emphasizes normalization issues, gadget discovery, and remote probing strategies.

## AEGIS Relevance

- Hypothesis / reasoning: Useful for reasoning about inconsistent normalization, cache keys, and attack preconditions.
- Validation / triage: Helps define what evidence matters when differentiating real cache poisoning from noisy cache behavior.
- Memory / indexing: Strong candidate for technique genealogy and case-study style indexing.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]