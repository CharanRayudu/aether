# Splitting the email atom: exploiting parsers to bypass access controls

## Source Metadata

- Source: PortSwigger Research
- URL: https://portswigger.net/kb/papers/rclapqr/splitting-the-email-atom.pdf
- Published: 2024-08-07
- Saved: 2026-04-07
- Category: parser discrepancies, access control

## Why This Matters

Excellent reference for parser mismatch as an access-control weakness rather than a pure input-validation bug.

## Summary

This whitepaper explains how inconsistent email parsing can break access-control assumptions. It is useful for thinking about identity, allow-lists, registration logic, and normalization gaps across libraries and layers.

## AEGIS Relevance

- Hypothesis / reasoning: Very useful for parser discrepancy and identity-boundary hypotheses.
- Validation / triage: Helpful for proving that different components interpret the same email differently.
- Memory / indexing: Should promote into parser-discrepancy and auth-boundary notes.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]