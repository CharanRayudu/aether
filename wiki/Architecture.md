# Architecture

**Back to [[Home]]**

---

## Mental Model

```
observe → model → hypothesize → validate → learn
```

Every component exists to serve exactly one step in this chain. Nothing runs outside it.

---

## Three Rings

```
┌─────────────────────────────────┐
│   OUTER RING (I/O)              │
│   CLI → Orchestrator → Notify   │
├─────────────────────────────────┤
│   MIDDLE RING (Decisions)       │
│   7-Phase Pipeline              │
├─────────────────────────────────┤
│   CORE RING (Primitives)        │
│   HTTPEngine · WorldModel ·     │
│   ValidationPipeline · Memory   │
└─────────────────────────────────┘
```

---

## The One Request Path

`HTTPEngine` in `aegis/core/http_engine.py` is the only HTTP client in the system.

- Every agent uses `BaseAgent._native_request()` → HTTPEngine
- Every request feeds `WorldModel.observe_exchange()` automatically
- No curl fallbacks anywhere in core paths
- External tools are adapters, not the path

---

## Data Flow (full scan)

```
CLI
 └─► Orchestrator
      ├─► ScopeAgent         → TargetScope (domains, excluded paths)
      ├─► ReconAgent          → NativeCrawler → WorldModel
      │    ├─ AuthMatrixBuilder → BoundaryViolations → hypothesis_inputs
      │    └─ StateExplorer   → WorkflowMaps → hypothesis_inputs
      ├─► AnalysisAgent       → HypothesisGenerator (rule-based)
      │    └─ LLM novel pass  → novel hypothesis candidates
      ├─► ExploitAgent        → ValidationPipeline × each hypothesis
      │    ├─ DifferentialOracle → oracle_result
      │    ├─ ReplayHarness   → replay_result
      │    ├─ BlastRadiusMapper → blast_result
      │    └─ VariantDiscovery → variant hypotheses
      ├─► ValidateAgent       → ValidationPipeline + 7Q Gate
      ├─► ReportAgent         → findings → HackerOne/Bugcrowd/Intigriti
      └─► LearnAgent          → EpisodicMemory + TechniqueGenealogy
```

---

## Key Design Decisions

See [[Design Decisions]] for full rationale. Short version:

| Decision | Why |
|---|---|
| Native HTTP only, no curl fallbacks | Every request must feed WorldModel |
| Rule-based hypothesis first, LLM second | Deterministic, traceable, fast |
| One canonical ValidationPipeline | Prevent 4 overlapping validation paths from diverging |
| Specialists use shared HTTPEngine | Consistent session/auth handling across all vuln types |
| External tools as optional adapters | System works without any tools installed |

---

## Related

- [[Pipeline Phases]]
- [[Core Engine]]
- [[Observation Layer]]
