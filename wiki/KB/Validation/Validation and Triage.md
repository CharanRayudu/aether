# Validation and Triage

**Back to [[Security Knowledge Base]]**

---

## Goal

This note organizes the discipline layer of the system:
- proving a finding is real
- reproducing it cleanly
- estimating impact honestly
- surviving human triage

---

## Core Questions

- is the behavior payload-caused?
- can it be replayed from a clean state?
- is the effect stable enough to trust?
- does the impact matter to a real user or asset?
- is it a one-off or part of a larger pattern?

These map directly onto:
- [[Validation Layer]]
- [[Core Engine]]

---

## Important Standards

- evidence-first, not vibes-first
- differential testing over single-shot guesses
- reproducibility over anecdotal success
- blast radius after confirmation
- report only what the evidence supports

---

## Source Anchors

- [[Claude Bug Bounty Source]]
- [[Shannon Source]]
- [[PentAGI Source]]
- [[BugTraceAI-CLI Source]]

---

## Runtime Mappings

- `aegis/core/validation/pipeline.py`
- `aegis/core/validation/differential_oracle.py`
- `aegis/core/validation/replay_harness.py`
- `aegis/core/blast_radius.py`
- `aegis/agents/phases/validate_agent.py`

---

## Related

- [[Bug Bounty Methodology]]
- [[Web Vulnerability Classes]]
- [[Security Agent Architecture]]
