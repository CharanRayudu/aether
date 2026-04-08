# Browser-Powered Desync Attacks: A New Frontier in HTTP Request Smuggling

## Source Metadata

- Source: PortSwigger Research
- URL: https://portswigger.net/research/browser-powered-desync-attacks
- Published: 2022-08-10
- Saved: 2026-04-07
- Category: HTTP request smuggling, desync, protocol anomalies

## Why This Matters

Important for protocol-layer reasoning and for understanding how browser and server handling differences produce exploitable state.

## Summary

This paper expands desync research into browser-triggerable scenarios. It covers client-side desync, pause-based desync, case-study methodology, and practical guidance for finding parser and connection-pool inconsistencies.

## AEGIS Relevance

- Hypothesis / reasoning: Supports hypotheses around protocol mismatch, connection reuse, and browser-induced server anomalies.
- Validation / triage: Useful for distinguishing protocol parsing anomalies from one-off transport noise.
- Memory / indexing: Good long-term source for protocol anomaly patterns and experiment design.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]