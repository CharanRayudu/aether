# Security Agent Architecture

**Back to [[Security Knowledge Base]]**

---

## Goal

Capture the architectural ideas that make AEGIS a security research system instead of a tool wrapper.

This includes:
- orchestration
- world models
- hypothesis systems
- controlled experiments
- memory and learning loops

---

## Desired System Shape

```
observe -> model -> hypothesize -> experiment -> validate -> generalize -> learn
```

This should be the stable mental model for the whole project.

---

## Key Subsystems

- observation layer
- world model
- hypothesis generation and ranking
- controlled validation pipeline
- specialists as bounded adapters
- memory and learning stores
- reporting and notification

These map closely to:
- [[Architecture]]
- [[Agents]]
- [[Core Engine]]

---

## Source Anchors

- [[Apex Source]]
- [[PentAGI Source]]
- [[LuaN1aoAgent Source]]
- [[Hermes Agent Source]]

---

## Runtime Mappings

- `aegis/agents/orchestrator.py`
- `aegis/core/http_engine.py`
- `aegis/core/world_model/`
- `aegis/core/reasoning/`
- `aegis/core/validation/`

---

## Related

- [[Security Memory and Learning]]
- [[Validation and Triage]]
- [[Research Corpus]]
