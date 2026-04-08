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
      ├─► ScopeAgent              → TargetScope (domains, excluded paths)
      ├─► ReconAgent               → NativeCrawler → WorldModel
      │    ├─ AuthMatrixBuilder    → BoundaryViolations → hypothesis_inputs
      │    ├─ SourceInferrer       → framework/ORM/DB/timing inference
      │    ├─ BackendModelInferrer → entity/relationship/missing-op model → hypothesis_inputs
      │    ├─ EndpointImportanceRanker → rank 1-5 by exploitation likelihood [MYTHOS]
      │    ├─ JSSourceAnalyzer     → hidden endpoints, secrets, GQL ops [MYTHOS]
      │    └─ StateExplorer        → WorkflowMaps → hypothesis_inputs
      ├─► AnalysisAgent            → HypothesisGenerator (rule-based + backend model + learned rules)
      │    └─ LLM novel pass       → novel hypothesis candidates
      ├─► ExploitAgent             → parallel ValidationPipeline × each hypothesis [MYTHOS]
      │    ├─ DifferentialOracle   → oracle_result
      │    ├─ ReplayHarness        → replay_result
      │    ├─ SecondaryValidator   → "is this real?" pre-filter [MYTHOS]
      │    ├─ BlastRadiusMapper    → blast_result
      │    ├─ VariantDiscovery     → variant hypotheses (re-queued same scan)
      │    ├─ PartialSignalTracker → INCONCLUSIVE → persist + retry angles
      │    └─ ExploitChainPlanner  → 4+ hop DAG chain planning
      ├─► ValidateAgent            → ValidationPipeline + 7Q Gate
      ├─► ReportAgent              → findings → HackerOne/Bugcrowd/Intigriti
      └─► LearnAgent               → EpisodicMemory + SemanticLearner (episode→rules)
```

---

## Mythos-Level Components (new)

Components added to close the gap with Anthropic's Mythos architecture:

| Component | File | Mythos insight it implements |
|---|---|---|
| `EndpointImportanceRanker` | `aegis/engine/observe/endpoint_ranker.py` | Mythos ranks every file 1-5 before scanning — focus on auth/ingestion/admin surfaces |
| `JSSourceAnalyzer` | `aegis/engine/observe/js_source_analyzer.py` | Mythos reverses stripped binaries — web equivalent: parse JS bundles for hidden routes + secrets |
| `SecondaryValidator` | `aegis/engine/validate/secondary_validator.py` | Mythos secondary model call: "is this real and interesting?" — structural pre-filter, 89% accuracy |
| Parallel hypothesis execution | `aegis/shell/phases/exploit_agent.py` | Mythos runs parallel Claude instances per file — CONCURRENCY_LIMIT=4 concurrent validates |
| `SourceInferrer` | `aegis/engine/observe/source_inferrer.py` | Infer ORM/framework/DB from timing+headers — semantic payload targeting |
| `BackendModelInferrer` | `aegis/engine/observe/backend_model_inferrer.py` | Build entity/relationship model → implied attack surface not visible in crawl |
| `PartialSignalTracker` | `aegis/engine/validate/partial_signal_tracker.py` | Persist INCONCLUSIVE signals, retry with encoding/method/role angles |
| `ExploitChainPlanner` | `aegis/engine/reason/exploit_chain_planner.py` | 4+ hop DAG chain planning (vs ChainBuilder's 1-hop table) |
| `SemanticLearner` | `aegis/engine/learn/semantic_learner.py` | Episodes → executable AttackRules that improve next scan |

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
