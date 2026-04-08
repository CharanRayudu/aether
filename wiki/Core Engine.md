# Core Engine

**Back to [[Home]]**

---

## HTTPEngine

**File:** `aegis/core/http_engine.py`

The **only** HTTP client in the system. Every request in AEGIS goes through here.

- Replaces all curl subprocess calls
- Auto-feeds `WorldModel.observe_exchange()` on every response
- Used via `BaseAgent._native_request()` in all agents
- Returns structured `HTTPResponse` — no raw string parsing

```python
# Every agent uses this pattern:
r = await self._native_request(url, method="POST", headers={...}, body="{...}")
status = r["status_code"]
body   = r["body"]
```

**No fallbacks.** If no engine configured, returns `{"error": "no_http_engine"}` — never spawns curl.

---

## WorldModel

**Files:** `aegis/core/world_model/`

Structured model of the target built from every HTTP exchange. Five sub-models:

| Sub-model | File | What it tracks |
|---|---|---|
| `AppStateModel` | `app_state_model.py` | Page transitions, session state, workflows |
| `AuthBoundaryGraph` | `auth_boundary_graph.py` | Which roles can access which endpoints |
| `DataFlowTracker` | `data_flow_tracker.py` | Where parameters end up in responses |
| `ProtocolAnalyzer` | `protocol_analyzer.py` | Headers, cookies, CSP, security config |
| `TrustBoundaryMapper` | `trust_boundary_mapper.py` | Internal/external service boundaries |

**Fed by:** NativeCrawler, AuthMatrixBuilder, DifferentialOracle, ReplayHarness (every native request auto-feeds it)

**Consumed by:** HypothesisGenerator via `get_hypothesis_inputs()`

---

## ValidationPipeline

**File:** `aegis/core/validation/pipeline.py`

The **one canonical validation path**. Both ExploitAgent and ValidateAgent use this.

```
hypothesis
  → DifferentialOracle     (is the behavior payload-caused?)
  → ReplayHarness          (is it reproducible?)
  → BlastRadiusMapper      (how many users/endpoints affected?)
  → VariantDiscovery       (what related bugs exist?)
  → _record_success()      → EpisodicMemory + TechniqueGenealogy
```

Returns `ValidationResult` with `verdict` (CONFIRMED/REFUTED/INCONCLUSIVE/ERROR), `evidence`, `blast_radius`, `variants`.

---

## DifferentialOracle

**File:** `aegis/core/validation/differential_oracle.py`

Tests whether a response difference is caused by the payload vs benign variance.

- Sends baseline, benign probe, payload probe
- Compares structural fingerprints (status, length, timing, body structure)
- `_send_curl()` deleted — native HTTP only via `_send_native()`

---

## ReplayHarness

**File:** `aegis/core/validation/replay_harness.py`

Replays exploit steps from a clean session to confirm reproducibility.

- `_run_step_curl()` and `_build_curl()` deleted — native HTTP only
- `poc_curl` replaced with `poc_steps` (structured dicts: method/url/headers/body)
- Returns `ReplayResult` with `reproduced`, `success_rate`, `poc_steps`

---

## BlastRadiusMapper

**File:** `aegis/core/blast_radius.py`

Estimates how many users/endpoints are affected.

- SSRF blast: probes cloud metadata, internal services
- IDOR blast: checks sequential ID enumeration scope
- LFI blast: checks readable file paths
- All probes via `_native_get()` → HTTPEngine only

---

## ChainBuilder

**File:** `aegis/core/chain_builder.py`

Explores A→B→C exploit chains from a confirmed finding.

- Sibling endpoint discovery (same resource, different operations)
- GraphQL GID enumeration
- All probes via `_native_request()` → HTTPEngine only

---

## ReconRanker

**File:** `aegis/core/recon_ranker.py`

Scores endpoints with 8 signals before exploitation:
1. Path parameters (IDOR candidates)
2. Admin/privileged paths
3. GraphQL endpoints (autopromote)
4. High-risk tech stack (PHP, Struts)
5. API endpoints
6. Auth-required endpoints
7. Historical success patterns (from `EpisodicMemory`)
8. Status code (404s filtered out)

---

## Related

- [[Observation Layer]]
- [[Validation Layer]]  
- [[Reasoning Layer]]
- [[Architecture]]
