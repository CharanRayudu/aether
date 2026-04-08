# Design Decisions

**Back to [[Home]]** | See also: [[Architecture]], [[Core Engine]]

---

## Summary Table

| Decision | Why |
|---|---|
| Native HTTP only, no curl fallbacks | Every request must feed WorldModel |
| Observation before LLM interpretation | Deterministic, traceable, low hallucination |
| One canonical ValidationPipeline | Prevent exploit/validate paths from diverging |
| Rule-based hypotheses first | Traceable and fast; LLM fills gaps only |
| Specialists use shared HTTPEngine | Consistent session/auth handling across all vuln types |
| External tools as optional adapters | System works with zero tools installed |
| Three separate memory layers | Each answers a different question about the past |
| Research/wiki/runtime are separate tiers | Noise isolation + clear compilation boundary |

---

## 1. Native HTTP Is The Only Core Path

**Decision:** All core request flows go through `HTTPEngine`. No curl subprocess anywhere in core paths.

**Why:** The WorldModel is only as complete as the requests fed to it. A curl fallback means some requests are invisible to the model — hypotheses generated from incomplete data. Removing fallbacks forces every request to go through `observe_exchange()`.

**Enforcement:** `BaseAgent._native_request()` returns `{"error": "no_http_engine"}` instead of spawning curl. `DifferentialOracle._send_curl()` deleted. `ReplayHarness._run_step_curl()` deleted.

---

## 2. Structured Observation Before LLM Interpretation

**Decision:** `NativeCrawler`, `AuthMatrixBuilder`, `StateExplorer` produce typed facts before any LLM call.

**Why:** LLMs asked to reason over raw HTTP text hallucinate endpoint behaviors and misread auth logic. LLMs asked to reason over `PermissionMatrix.violations` with typed `BoundaryViolation` objects make coherent decisions.

**Result:** `HypothesisGenerator` is purely algorithmic. The LLM gap-fill pass gets a focused, narrow question about novelty — not a broad "what might be vulnerable?"

---

## 3. One Canonical ValidationPipeline

**Decision:** Both `ExploitAgent` and `ValidateAgent` use the same `ValidationPipeline`. No separate validation logic in either.

**Why:** Before this decision, three overlapping validation approaches existed. Findings from exploit and validate phases were not comparable. Replay logic diverged. Blast radius was computed inconsistently.

**Current state:** `pipeline.validate(hypothesis)` is the only path. `DifferentialOracle → ReplayHarness → BlastRadius → VariantDiscovery → _record_success()` runs in that order, always.

---

## 4. Rule-Based Hypotheses First, LLM Second

**Decision:** `HypothesisGenerator` generates all deterministic hypotheses first. LLM gets one focused call for business logic and novel patterns the rules don't cover.

**Why:** Deterministic generation is traceable (`evidence_source` points to exactly which WorldModel component triggered it), fast (no LLM latency), and repeatable. The top 40 ranked hypotheses typically include everything worth testing — the LLM pass is a gap-filler, not the primary source.

---

## 5. Specialists Use the Shared HTTPEngine

**Decision:** All 14 specialists use `_native_request()` from `BaseAgent`. They do not manage their own HTTP clients.

**Why:** Session handling, auth tokens, cookie jars, and scope enforcement are all managed by the shared engine. A specialist that makes its own requests bypasses scope enforcement and produces observations invisible to WorldModel.

---

## 6. External Tools Are Optional Adapters

**Decision:** `sqlmap`, `dalfox`, `commix`, `nuclei`, `subfinder`, `gau`, `nmap`, `httpx` are all gated with `is_tool_available()`. Return `{"skipped": True}` when absent.

**Why:** The system should produce a coherent scan with zero tools installed. Tool outputs are additive evidence — not the primary reasoning path. Subprocess text parsing is fragile and untyped.

---

## 7. Three Separate Memory Layers

**Decision:** Keep `EpisodicMemory` (what happened), `TechniqueGenealogy` (what worked), and `FailureTaxonomy` (what failed) as separate stores.

**Why:** One generic memory store conflates very different kinds of knowledge. Success patterns and failure patterns have different retrieval semantics. Technique families have parent-child structure that a flat log cannot represent.

---

## 8. Research / Wiki / Runtime Are Separate Tiers

**Decision:**
- `research/` — raw source material (noisy, unprocessed)
- `wiki/` — compiled knowledge base (curated, structured)
- `aegis/memory/` — runtime execution history

**Why:** Raw sources are high-noise. Mixing them with runtime memory pollutes retrieval. The wiki is the compiled understanding layer — analogous to Karpathy's "raw → LLM-compiled → Q&A" workflow. Runtime memory stores what happened on actual scans, which has different access patterns.

---

## Related

- [[Architecture]]
- [[Core Engine]]
- [[Memory System]]
- [[Tests]]
