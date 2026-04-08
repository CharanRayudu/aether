# Bug Bounty Methodology

**Back to [[Security Knowledge Base]]**

---

## Goal

Organize the operational method for an autonomous, authorized black-box hunting system.

This note is about:
- how to explore targets
- how to prioritize work
- how to decide what is worth validating
- how to turn findings into reports

---

## Core Loop

```
scope -> observe -> prioritize -> hypothesize -> validate -> report -> learn
```

This should stay aligned with the runtime system:
- [[Pipeline Phases]]
- [[Validation and Triage]]
- [[Security Memory and Learning]]

---

## High-Value Topics

- recon strategy for large surfaces
- ranking and prioritization
- auth and role-boundary testing
- state-machine and business-logic hunting
- exploit-chain reasoning
- proof quality and triage survival
- report quality and severity framing

---

## Source Anchors

- [[Claude Bug Bounty Source]]
- [[Apex Source]]
- [[BugTraceAI-CLI Source]]
- [[Shannon Source]]

---

## Runtime Mappings

- `aegis/agents/phases/recon_agent.py`
- `aegis/core/recon_ranker.py`
- `aegis/agents/phases/report_agent.py`

---

## Related

- [[Web Vulnerability Classes]]
- [[Validation and Triage]]
- [[Security Agent Architecture]]
