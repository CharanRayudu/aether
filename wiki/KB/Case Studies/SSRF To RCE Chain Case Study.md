# SSRF To RCE Chain Case Study

**Back to [[Vulnerability Case Studies]]**

---

## Finding Summary

- Title: chained SSRF to remote code execution
- Target surface: server-side fetch feature plus reachable internal functionality
- Vulnerability class: SSRF, exploit chain, RCE
- Impact: full compromise through chained weaknesses
- Source: [[2026-04-07 - Orange Tsai - GitHub Enterprise SSRF to RCE]]

## What Was Vulnerable

The initial flaw was not the whole story. The system allowed server-side requests that could then be used to reach additional internal functionality and chain into much higher impact.

## Why It Worked

The root cause pattern was compounding trust:
- external input reached an internal fetch path
- internal reachability exposed sensitive secondary surfaces
- subsequent weaknesses amplified the initial foothold

## Proof

Strong proof means documenting:
- the SSRF sink
- what internal surface became reachable
- how that second surface changed the impact model

## Generalization

- Sibling endpoints:
  other importers, webhooks, previewers, metadata fetchers
- Role variants:
  low-privilege versus unauthenticated SSRF triggers
- Method variants:
  GET-only versus arbitrary method or body control
- State variants:
  internal-only routes and service-to-service assumptions

## AEGIS Lessons

- Hypothesis patterns:
  medium-severity primitives can become severe through internal pivoting
- Validation signals:
  secondary reachability, alternate trust zones, chained effect
- Memory tags:
  SSRF, pivot, internal surface, chain, RCE

## Related

- [[Validation and Triage]]
- [[Framework Security Notes]]
- [[Security Research Notes]]
