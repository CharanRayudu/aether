# Business Logic Discount Redemption Case Study

**Back to [[Vulnerability Case Studies]]**

---

## Finding Summary

- Title: unlimited discount redemption through workflow flaw
- Target surface: checkout, discount, or redemption workflow
- Vulnerability class: business logic
- Impact: repeated economic abuse
- Source: [[2026-04-07 - HackerOne - Business logic unlimited discount redemption]]

## What Was Vulnerable

The vulnerable behavior came from incorrect assumptions about how often or in what order a redemption action could occur.

## Why It Worked

The application’s state model failed to enforce the intended business constraints consistently.

## Proof

The strongest proof pattern is:
- show intended single-use or limited-use behavior
- demonstrate repeatability
- quantify the economic or policy impact

## Generalization

- Sibling endpoints:
  coupon, credits, gift cards, loyalty, referral, refunds
- Role variants:
  standard users, privileged accounts, invited users
- Method variants:
  app UI flow versus direct API replay
- State variants:
  race, replay, duplicate confirmation, partial checkout states

## AEGIS Lessons

- Hypothesis patterns:
  state-machine abuse, accounting drift, replayable value transfer
- Validation signals:
  repeated value extraction with stable evidence
- Memory tags:
  business logic, redemption, replay, economic impact

## Related

- [[Validation and Triage]]
- [[Security Research Notes]]
- [[Web Vulnerability Classes]]
