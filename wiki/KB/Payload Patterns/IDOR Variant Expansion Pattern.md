# IDOR Variant Expansion Pattern

**Back to [[Payload Pattern Library]]**

---

## Pattern Summary

- Pattern name: IDOR sibling and variant expansion
- Vulnerability class: IDOR, broken access control
- Target surface: object identifiers in paths, query params, bodies, GraphQL fields, secondary APIs
- Preconditions: one object access check is weak or inconsistent

## Payload Family

This is a variant-expansion pattern rather than a single payload string.

Once one object-level weakness appears, expand across:
- sibling object types
- adjacent roles
- alternate identifiers
- hidden or secondary endpoints
- list versus detail versus update operations

## Expected Signals

- access to another user’s object
- inconsistent allow versus deny decisions across endpoints
- different behavior when using related identifiers
- successful read but denied update, or denied read but successful mutation

## False-Positive Traps

- intentionally shared resources
- cached or stale authorization artifacts
- public objects mistaken for private ones

## Useful Variants

- Encoding variants:
  integer, UUID, slug, email-like, composite identifiers
- Context variants:
  REST detail endpoints, bulk endpoints, exports, GraphQL queries, mobile APIs
- Role variants:
  same-tenant, cross-tenant, low-to-high privilege, staff-to-user
- Workflow variants:
  create, read, update, delete, download, share, clone

## AEGIS Lessons

- When to try this:
  after any confirmed or suspected object-boundary weakness
- When not to try this:
  when the resource model is clearly public or intentionally shared
- Related hypotheses:
  BAC drift, object ownership mismatch, auth-boundary inconsistency

## Source Anchors

- [[2026-04-07 - HackerOne - Broken Access Control in the Wild]]
- [[2026-04-07 - Intigriti - Advanced IDOR guide]]
- [[2026-04-07 - Bugcrowd - How to find IDOR]]
- [[2026-04-07 - Intigriti - IDOR Hackademy]]

## Related

- [[Validation and Triage]]
- [[Web Vulnerability Classes]]
- [[Security Research Notes]]
