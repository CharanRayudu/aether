# Framework Security Notes

**Back to [[Security Knowledge Base]]**

---

## Purpose

This hub captures framework-specific behavior that changes how bugs appear.

Good notes here cover:
- routing behavior
- parser quirks
- auth/session conventions
- serialization rules
- template/runtime sinks
- common dangerous defaults

---

## Why It Matters

A top security research system should not only know bug classes.

It should also know:
- where those bug classes tend to show up
- what framework behavior makes them easier or harder to trigger
- what signals are framework-specific rather than universal

---

## Good Source Material

- vendor docs
- framework security guides
- patch analyses
- incident writeups
- deep technical blog posts

---

## Core Notes

- [[Apache Request Ambiguity Notes]]
- [[GraphQL Security Notes]]

---

## Related

- [[Security Research Notes]]
- [[Web Vulnerability Classes]]
- [[Security Agent Architecture]]
