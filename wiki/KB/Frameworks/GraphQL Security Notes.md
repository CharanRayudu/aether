# GraphQL Security Notes

**Back to [[Framework Security Notes]]**

---

## Framework Summary

- Name: GraphQL
- Version / branch: implementation-dependent
- Source: public GraphQL auth-bypass and attack-surface guides

## Relevant Security Behavior

GraphQL often creates a second application surface with:
- different routing
- different access checks
- different introspection behavior
- different assumptions about object and field authorization

## Common Risk Areas

- alternate-path auth bypass
- field-level authorization drift
- overfetching sensitive fields
- introspection leakage
- secondary mutations that bypass business rules enforced elsewhere

## Useful Test Ideas

- compare REST and GraphQL authorization for equivalent objects
- test field visibility across roles
- look for mutations that skip validations present in primary flows
- map identifiers and nested objects for BAC drift

## False Assumptions To Avoid

- assuming auth is identical between the main app and GraphQL
- assuming hiding introspection equals securing the API

## Source Anchors

- [[2026-04-07 - HackerOne - GraphQL auth bypass]]
- [[2026-04-07 - Intigriti - GraphQL targets guide]]

## Related

- [[Web Vulnerability Classes]]
- [[Security Research Notes]]
- [[Security Agent Architecture]]
