# Validation Layer

**Back to [[Home]]** | See also: [[Core Engine]], [[Pipeline Phases]]

---

## Overview

The discipline layer. Every hypothesis must pass four gates before becoming a confirmed finding.

```
hypothesis
  → DifferentialOracle    (is the behavior payload-caused?)
  → ReplayHarness         (is it reproducible from a clean session?)
  → BlastRadiusMapper     (how many users/endpoints are affected?)
  → VariantDiscovery      (what related bugs exist?)
  → _record_success()     → EpisodicMemory + TechniqueGenealogy
```

Returns `ValidationResult` with `verdict` (`CONFIRMED` / `REFUTED` / `INCONCLUSIVE` / `ERROR`), `evidence`, `blast_radius`, `variants`.

---

## ValidationPipeline

**File:** `aegis/core/validation/pipeline.py`

The **one canonical path** from hypothesis to confirmed finding. Both `ExploitAgent` and `ValidateAgent` use this — no separate validation logic in either.

```python
result = await pipeline.validate(hypothesis)
if result.verdict == "CONFIRMED":
    # blast_radius, variants, evidence all populated
```

---

## DifferentialOracle

**File:** `aegis/core/validation/differential_oracle.py`

Tests whether a response difference is **caused by the payload** vs normal variance.

**Three probes sent:**
1. Baseline — clean request, no payload
2. Benign probe — request with an inert value
3. Payload probe — request with the exploit payload

Compares structural fingerprints: status code, response length, timing, body structure.

`_send_curl()` deleted — `_send_native()` only. No fallback.

---

## ReplayHarness

**File:** `aegis/core/validation/replay_harness.py`

Replays exploit steps from a **clean session** to confirm reproducibility.

**Output:** `ReplayResult` with `reproduced`, `success_rate`, `poc_steps`

`poc_steps` are structured dicts `{method, url, headers, body}` — not raw curl commands.

`_run_step_curl()`, `_build_curl()`, `to_curl()`, `_extract_status()` — all deleted. Native HTTP only.

---

## BlastRadiusMapper

**File:** `aegis/core/blast_radius.py`

Estimates impact scope after a confirmation.

| Vuln type | What it probes |
|---|---|
| SSRF | Cloud metadata endpoints, internal service IPs |
| IDOR | Sequential ID enumeration — how many IDs are accessible? |
| LFI | Readable file paths — how many sensitive files? |

All probes via `_native_get()` → HTTPEngine only. No curl fallback.

---

## 7Q Gate (ValidateAgent)

**File:** `aegis/agents/phases/validate_agent.py`

After `ValidationPipeline` returns `CONFIRMED`, the validate phase runs a 7-question LLM gate:

1. Is the impact clearly demonstrated?
2. Is it reproducible without special conditions?
3. Is the affected scope accurately described?
4. Is there evidence of real user impact?
5. Does it meet the program's severity bar?
6. Is the PoC complete and submittable?
7. Are there any false-positive indicators?

**Gate outcome:** `PASS` → promote finding | `KILL[Q#]` → discard with reason

---

## Native DOM Analysis

**File:** `aegis/agents/phases/validate_agent.py` — `_native_dom_analysis()`

In-process HTML parsing for browser proof — runs **before** any Playwright call.

Checks:
- script sinks (`innerHTML`, `document.write`, `eval`)
- event handlers on elements
- CSP header presence and directives
- cookie security flags (`Secure`, `HttpOnly`, `SameSite`)
- CSRF token patterns in forms

Playwright is an optional adapter after this — evidence capture only, not validation logic.

---

## Related

- [[Core Engine]]
- [[Reasoning Layer]]
- [[Pipeline Phases]]
- [[Tests]]
