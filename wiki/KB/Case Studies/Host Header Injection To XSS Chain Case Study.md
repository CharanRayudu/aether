# Host Header Injection To XSS Chain Case Study

**Back to [[Vulnerability Case Studies]]**

---

## Finding Summary

- Title: host header injection and open redirect escalation into XSS
- Target surface: routing, redirect generation, downstream client rendering
- Vulnerability class: host header injection, open redirect, XSS
- Impact: client-side execution through chained server-side trust failures
- Source: [[2026-04-07 - Bugcrowd - Host header injection to XSS chain]]

## What Was Vulnerable

The system trusted externally supplied host or redirect-related values in a way that later influenced client-visible behavior.

## Why It Worked

The root cause is usually split trust:
- infrastructure or application logic trusts a host-related value
- redirect or rendering logic carries that trust forward
- the final client-facing behavior becomes attacker-controlled

## Proof

Strong proof requires documenting each stage:
- host influence
- redirect or transformation behavior
- final client-visible execution or redirect outcome

## Generalization

- Sibling endpoints:
  password reset, invite flows, email links, absolute-URL builders
- Role variants:
  public flows, authenticated flows, email-triggered flows
- Method variants:
  header injection, alternate proxy headers, redirect params
- State variants:
  logged-out links versus authenticated post-action flows

## AEGIS Lessons

- Hypothesis patterns:
  cross-layer trust drift, redirect-to-XSS escalation
- Validation signals:
  server-side trust input becomes client-side control
- Memory tags:
  host header, redirect, chain, XSS

## Related

- [[Validation and Triage]]
- [[Payload Pattern Library]]
- [[Security Research Notes]]
