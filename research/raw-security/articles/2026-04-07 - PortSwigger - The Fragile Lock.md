# The Fragile Lock: Novel Bypasses For SAML Authentication

## Source Metadata

- Source: PortSwigger Research
- URL: https://portswigger.net/research/the-fragile-lock
- Published: see source page
- Saved: 2026-04-07
- Category: SAML, authentication bypass, parser logic

## Why This Matters

Important auth-bypass research around protocol and parser assumptions.

## Summary

This research explores SAML authentication bypasses that emerge from fragile assumptions in parsing and trust handling. It is relevant for any system that models auth logic as a first-class attack surface rather than only login forms.

## AEGIS Relevance

- Hypothesis / reasoning: Supports auth-protocol and trust-boundary hypotheses.
- Validation / triage: Useful for understanding how auth bypass evidence should be structured when identity assertions are involved.
- Memory / indexing: Good input for auth-boundary and protocol-specific knowledge notes.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]