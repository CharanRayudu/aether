# GraphQL Authentication Bypass Case Study

**Back to [[Vulnerability Case Studies]]**

---

## Finding Summary

- Title: authentication bypass via alternate GraphQL surface
- Target surface: GraphQL API
- Vulnerability class: auth bypass / broken access control
- Impact: unauthorized access through a secondary application surface
- Source: [[2026-04-07 - HackerOne - GraphQL auth bypass]]

## What Was Vulnerable

The key failure pattern is that the alternate GraphQL surface did not enforce the same protections as the primary application path.

## Why It Worked

The application treated GraphQL as a different path with different assumptions about authentication and authorization.

## Proof

The critical proof pattern is showing that:
- the normal surface blocks access
- the GraphQL surface still exposes or mutates protected data

## Generalization

- Sibling endpoints:
  look for equivalent REST, mobile, and GraphQL surfaces
- Role variants:
  compare user, staff, and admin-facing fields or mutations
- Method variants:
  query versus mutation drift
- State variants:
  pre-auth, partially authenticated, and expired-session states

## AEGIS Lessons

- Hypothesis patterns:
  alternate-surface auth drift
- Validation signals:
  same object behaves differently across API types
- Memory tags:
  GraphQL, BAC, auth bypass, secondary interface

## Related

- [[Validation and Triage]]
- [[Framework Security Notes]]
- [[Web Vulnerability Classes]]
