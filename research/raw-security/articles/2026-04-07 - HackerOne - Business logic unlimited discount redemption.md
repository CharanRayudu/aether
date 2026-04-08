# How a Business Logic Vulnerability Led to Unlimited Discount Redemption

## Source Metadata

- Source: HackerOne Blog
- URL: https://www.hackerone.com/blog/how-business-logic-vulnerability-led-unlimited-discount-redemption
- Published: see source page
- Saved: 2026-04-07
- Category: business logic, workflow abuse

## Why This Matters

High-value business logic case for state assumptions and economic abuse.

## Summary

This article focuses on a workflow flaw that enabled repeated discount redemption. It is a useful reminder that high-impact bugs often arise from state transitions, accounting assumptions, or redemption logic rather than classic injection bugs.

## AEGIS Relevance

- Hypothesis / reasoning: Supports workflow, state-machine, and replay-abuse hypotheses.
- Validation / triage: Useful for thinking about reproducible economic impact and non-destructive proof.
- Memory / indexing: Good candidate for logic-flaw and state-transition case studies.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]