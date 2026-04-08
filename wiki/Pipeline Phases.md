# Pipeline Phases

**Back to [[Home]]** | See also: [[Agents]]

---

## Overview

AEGIS runs a **7-phase linear pipeline** per scan. Each phase is an agent that overrides `run()` — no LLM ReACT loop is the primary path.

| # | Phase | Agent | Primary mechanism |
|---|---|---|---|
| 1 | SCOPE | `ScopeAgent` | Config + native HTTP probe |
| 2 | RECON | `ReconAgent` | NativeCrawler + AuthMatrix + StateExplorer |
| 3 | ANALYSIS | `AnalysisAgent` | HypothesisGenerator (rule-based) + LLM gaps |
| 4 | EXPLOIT | `ExploitAgent` | ValidationPipeline × each hypothesis |
| 5 | VALIDATE | `ValidateAgent` | ValidationPipeline + 7Q Gate |
| 6 | REPORT | `ReportAgent` | Structured findings → platform submission |
| 7 | LEARN | `LearnAgent` | EpisodicMemory + TechniqueGenealogy update |

---

## Phase 1 — SCOPE

**File:** `aegis/agents/phases/scope_agent.py`

- Reads `config.yaml` targets as primary source
- Falls back to native HTTP fetch of HackerOne/Bugcrowd policy
- `_probe_domain()` → httpx optional adapter, `_native_request` as primary
- `_check_alive()` → `_native_request` only
- Outputs: `TargetScope` with domains, excluded paths, wildcard scopes

---

## Phase 2 — RECON

**File:** `aegis/agents/phases/recon_agent.py`

Overrides `run()` — no LLM ReACT loop.

**Primary (always runs):**
1. `NativeCrawler` → crawls seed URL, feeds WorldModel every request
2. `AuthMatrixBuilder` → probes each endpoint × each role → finds IDOR/escalation
3. `StateExplorer` → matches workflow patterns, fuzzes state transitions

**Optional adapters (runs if tool available):**
- subfinder → subdomain enumeration
- gau → historical URLs
- nmap → port scan

All adapter results are merged into `recon_data`, not required for the pipeline to continue.

**Outputs:** `recon_data` with `endpoints`, `tech_stack`, `hypothesis_inputs`, `subdomains`

---

## Phase 3 — ANALYSIS

**File:** `aegis/agents/phases/analysis_agent.py`

Overrides `run()` — no LLM ReACT loop.

1. **Rule-based (primary):** `HypothesisGenerator.generate_all(hypothesis_inputs)` → deterministic, traceable
2. **Ranking:** `HypothesisRanker` with 8 signals (path params, admin paths, tech stack, etc.)
3. **Learning enrichment:** `EpisodicMemory.get_successful_patterns()` fed to ranker
4. **LLM novel pass (gap-filler):** one focused call for business logic / novel patterns not covered by rules
5. **Dedup:** by `(endpoint, vuln_type)` pair

**Outputs:** ranked hypotheses list, top 40 passed to exploit phase

---

## Phase 4 — EXPLOIT

**File:** `aegis/agents/phases/exploit_agent.py`

Overrides `run()` — ValidationPipeline is primary.

- Splits hypotheses: generic (pipeline) vs specialist types (xss/sqli/rce/xxe/lfi/ssrf)
- Generic: routed directly through `ValidationPipeline`
- Specialist: `get_specialist_agent()` with injected `http_engine` + `world_model`
- Chain exploration: `ChainBuilder` with `http_engine`

---

## Phase 5 — VALIDATE

**File:** `aegis/agents/phases/validate_agent.py`

Overrides `run()` — ValidationPipeline is primary.

For each hypothesis:
1. `ValidationPipeline.validate()` → full oracle/replay/blast/variant pass
2. If `CONFIRMED` → `_seven_q_gate()` → LLM judgment on 7 questions
3. Gate outcome: PASS → promote, KILL[Q#] → discard

**Native DOM analysis:** `_native_dom_analysis()` runs first for browser proof — in-process HTML parsing for script sinks, event handlers, CSP, cookie flags. Playwright is optional adapter after.

---

## Phase 6 — REPORT

**File:** `aegis/agents/phases/report_agent.py`

- Formats confirmed findings into structured report
- Submits to HackerOne / Bugcrowd / Intigriti
- Nuclei template generation: `NucleiTemplateGen` — optional adapter (gated by `is_tool_available("nuclei")`)

---

## Phase 7 — LEARN

**File:** `aegis/agents/phases/learn_agent.py`

- Updates `EpisodicMemory` with scan outcomes
- Updates `TechniqueGenealogy` with what worked
- Updates `FailureTaxonomy` with what failed and why
- Persists `KnowledgeGraph` entity relationships
- `get_successful_patterns()` output feeds next scan's `ReconRanker`

---

## Related

- [[Agents]]
- [[Validation Layer]]
- [[Observation Layer]]
- [[Memory System]]
