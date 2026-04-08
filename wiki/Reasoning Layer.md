# Reasoning Layer

**Back to [[Home]]** | See also: [[Observation Layer]], [[Validation Layer]]

---

## Overview

Turns structured observations into ranked, testable hypotheses — then expands confirmed findings into variants.

| Component | File | Role |
|---|---|---|
| `HypothesisGenerator` | `aegis/core/reasoning/hypothesis_generator.py` | Algorithmic generation from world model |
| `HypothesisRanker` | `aegis/core/reasoning/hypothesis_ranker.py` | 8-signal expected-value ranking |
| `HypothesisExecutor` | `aegis/core/reasoning/hypothesis_executor.py` | Payload selection + experiment execution |
| `VariantDiscoveryEngine` | `aegis/core/reasoning/variant_discovery.py` | Expand one confirmed finding into siblings/chains |
| `SemanticDiffer` | `aegis/core/reasoning/semantic_differ.py` | Structural response comparison |

---

## HypothesisGenerator

**File:** `aegis/core/reasoning/hypothesis_generator.py`

**Purely algorithmic** — no LLM speculation. Generates hypotheses from structured world model inputs.

**Generation methods:**

| Method | Triggered by |
|---|---|
| `generate_from_data_flows(flows)` | DataFlowTracker output |
| `generate_from_auth_boundaries(boundaries)` | AuthMatrixBuilder violations |
| `generate_from_state_anomalies(anomalies)` | StateExplorer bypasses |
| `generate_from_tech_stack(tech_stack)` | Known CVE patterns for detected tech |
| `generate_from_parser_mismatches(mismatches)` | ProtocolAnalyzer differences |
| `generate_from_response_diffs(diffs)` | SemanticDiffer anomalies |

**Hypothesis types:** `INJECTION_SINK`, `AUTH_BYPASS`, `IDOR`, `STATE_MACHINE`, `PARSER_MISMATCH`, `PROTOCOL_ISSUE`, `FRAMEWORK_VULN`, `SEMANTIC_VARIANT`, `CHAIN`, `TRUST_VIOLATION`, `BEHAVIORAL_ANOMALY`, `CROSS_TARGET`

Every `Hypothesis` carries: `endpoint`, `method`, `parameter`, `vuln_classes`, `evidence`, `evidence_source`, `confidence`, `severity_estimate`, `test_instructions`, `suggested_payloads`.

Deduplication via `fingerprint()` = `(hypothesis_type, endpoint, parameter, sorted(vuln_classes))`.

---

## HypothesisRanker

**File:** `aegis/core/reasoning/hypothesis_ranker.py`

Scores by **expected value** (probability × impact × novelty).

**8 signals with weights:**

| Signal | Weight | What it measures |
|---|---|---|
| Evidence strength | 0.25 | Observed probe vs inferred rule |
| Vuln class severity | 0.20 | RCE=10 > SQLi=9 > Auth bypass=8 > XSS=6 > CSRF=4 |
| Historical success | 0.15 | Has this pattern worked on past targets? |
| Target-specific fit | 0.10 | Tech stack match to known-vulnerable libs |
| Novelty | 0.10 | Untested hypothesis > re-tested |
| Chain potential | 0.08 | Does this enable a higher-severity chain? |
| Payout potential | 0.07 | Cross-target: what did this class pay? |
| Confidence decay | 0.05 | Penalizes stale hypotheses |

**Evidence strength by hypothesis type:**
- `INJECTION_SINK`: 0.85 | `AUTH_BYPASS`: 0.80 | `IDOR`: 0.75 | `BEHAVIORAL_ANOMALY`: 0.70 | `STATE_MACHINE`: 0.60 | `PARSER_MISMATCH`: 0.50

---

## HypothesisExecutor

**File:** `aegis/core/reasoning/hypothesis_executor.py`

The bridge between "ranked hypothesis" and "validated finding".

- Selects payloads from `suggested_payloads` + `TechniqueGenealogy`
- Checks `FailureTaxonomy` to skip known-dead approaches
- Runs controlled experiments via `HTTPEngine`
- Records outcomes into `EpisodicMemory`
- Queues variants for confirmed findings

---

## VariantDiscoveryEngine

**File:** `aegis/core/reasoning/variant_discovery.py`

Takes a confirmed vuln and systematically expands coverage.

**Variant strategies:**

| Strategy | Example |
|---|---|
| `SIBLING` | `/users` → also test `/accounts`, `/profiles`, `/members` |
| `PARAMETER` | Same endpoint, different param: `id` → `name`, `email`, `username` |
| `METHOD` | `GET /resource` → also test `POST`, `PUT`, `PATCH` |
| `VERSION` | `/v1/endpoint` → `/v2/endpoint`, `/v3/endpoint` |
| `ROLE` | Same endpoint as `user` → also as `admin` |
| `ENCODING` | Same payload: URL-encoded, base64, double-encoded |
| `CHAIN` | Use this vuln as input to higher-severity attack |

**Chain escalation map:**
- `sqli` → data_exfiltration, auth_bypass, rce
- `xss` → session_theft, account_takeover, csrf_bypass
- `ssrf` → cloud_metadata, internal_scan, rce
- `idor` → mass_data_theft, account_takeover, privilege_escalation
- `lfi` → credential_theft, rce, ssrf
- `ssti` → rce, data_exfiltration

---

## SemanticDiffer

**File:** `aegis/core/reasoning/semantic_differ.py`

Structural + semantic response comparison. Answers: "did the payload actually change behavior, or is this normal variance?" Used by `DifferentialOracle` to reduce false positives.

---

## Reasoning Flow

```
WorldModel observations
  → HypothesisGenerator (rule-based, deterministic)
  → LLM novel pass (gap-filler for business logic / unusual patterns)
  → HypothesisRanker (8-signal expected value)
  → top 40 → ExploitAgent
  → HypothesisExecutor → ValidationPipeline
  → confirmed → VariantDiscoveryEngine → new hypotheses queued
  → EpisodicMemory + TechniqueGenealogy updated
```

---

## Related

- [[Observation Layer]]
- [[Validation Layer]]
- [[Memory System]]
- [[Architecture]]