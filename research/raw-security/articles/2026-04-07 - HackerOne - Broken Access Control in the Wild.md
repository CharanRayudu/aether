# How To Find Broken Access Control Vulnerabilities in the Wild

## Source Metadata

- Source: HackerOne Blog
- URL: https://www.hackerone.com/blog/how-find-broken-access-control-vulnerabilities-wild
- Published: 2024-09-30
- Saved: 2026-04-07
- Category: Broken access control, IDOR, permission mapping

## Why This Matters

High-value methodology note for auth boundary analysis, role mapping, and object access reasoning.

## Summary

This article explains broken access control and IDOR hunting from a practical perspective. It highlights permission mapping, common identifier types, and the importance of reasoning about who should and should not be able to perform each action.

## AEGIS Relevance

- Hypothesis / reasoning: Useful for auth-boundary graphs, role testing, and object-level access hypotheses.
- Validation / triage: Helpful for structuring multi-role confirmation and distinguishing BAC from adjacent bugs.
- Memory / indexing: Good fit for case-study tags around roles, objects, and authorization drift.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]