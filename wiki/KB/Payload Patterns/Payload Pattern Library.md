# Payload Pattern Library

**Back to [[Security Knowledge Base]]**

---

## Purpose

This hub stores payload families as structured patterns, not random payload dumps.

Each payload note should explain:
- what condition it tests
- what signal to look for
- when it fails
- what adjacent variants are worth trying

---

## What Belongs Here

- encoding variants
- parser mismatch probes
- auth bypass mutation families
- SSRF sink probes
- XSS context-specific families
- state-machine perturbation patterns
- business-logic test patterns

Do not optimize this hub for giant lists with no explanation.

---

## What Each Pattern Should Include

- target surface
- preconditions
- payload family
- success signals
- false-positive traps
- safe variants to try next
- related vuln classes

---

## Core Notes

- [[URL Parser Ambiguity Payload Families]]
- [[Blind XSS Placement and Callback Patterns]]
- [[IDOR Variant Expansion Pattern]]
- [[Cache Poisoning Probe Patterns]]

---

## Related

- [[Web Vulnerability Classes]]
- [[Validation and Triage]]
- [[Security Research Notes]]
- [[Vulnerability Case Studies]]
